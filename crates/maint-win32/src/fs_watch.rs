//! Event-driven Windows directory change watcher backed by `ReadDirectoryChangesW`
//! (eliminating idle 3-second full-tree `read_dir` scans while preserving deterministic fallback).

use crate::companion::snapshot_watch_tree;
use crate::os_env::to_wide_nul;
use maint_core::config::{expand_env_vars, CompanionWatchReloadCfg};
use std::collections::{BTreeSet, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
    FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

#[derive(Debug, Clone, Default)]
pub struct NativeWatchPollResult {
    pub changed: bool,
    pub overflow_recalibrate: bool,
    pub event_count: u64,
    pub touched_json_files: Vec<PathBuf>,
}

struct WatchTarget {
    dir: PathBuf,
    single_file_filter: Option<String>,
}

#[derive(Default)]
struct WatchSharedState {
    event_seq: AtomicU64,
    overflow: AtomicBool,
    stop: AtomicBool,
    touched_json: Mutex<BTreeSet<PathBuf>>,
    active_handles: Mutex<Vec<usize>>,
}

/// Event-driven directory watcher using `ReadDirectoryChangesW` with instant clean shutdown on Drop.
pub struct NativeDirWatcher {
    shared: Arc<WatchSharedState>,
    threads: Vec<JoinHandle<()>>,
    seen_seq: u64,
    pub active_dirs: usize,
    include_exts: Vec<String>,
    ignore_dirs: Vec<String>,
}

impl std::fmt::Debug for NativeDirWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeDirWatcher")
            .field("active_dirs", &self.active_dirs)
            .field("seen_seq", &self.seen_seq)
            .field("threads", &self.threads.len())
            .finish()
    }
}

fn should_accept_rel_path(
    rel: &str,
    single_file_filter: Option<&str>,
    include_exts: &[String],
    ignore_dirs: &[String],
) -> bool {
    if let Some(want_name) = single_file_filter {
        let leaf = rel.rsplit(['\\', '/']).next().unwrap_or(rel);
        return leaf.eq_ignore_ascii_case(want_name);
    }
    for seg in rel.split(['\\', '/']) {
        if !seg.is_empty() && ignore_dirs.iter().any(|d| d.eq_ignore_ascii_case(seg)) {
            return false;
        }
    }
    if include_exts.is_empty() {
        return true;
    }
    Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| include_exts.iter().any(|want| e.eq_ignore_ascii_case(want)))
}

fn watch_dir_thread(
    target: WatchTarget,
    include_exts: Vec<String>,
    ignore_dirs: Vec<String>,
    shared: Arc<WatchSharedState>,
) {
    let wide = to_wide_nul(&target.dir);
    // SAFETY: Open directory handle with `FILE_LIST_DIRECTORY` + overlapped I/O for `ReadDirectoryChangesW`.
    let h_dir = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if h_dir == INVALID_HANDLE_VALUE || h_dir.is_null() {
        return;
    }
    if let Ok(mut list) = shared.active_handles.lock() {
        list.push(h_dir as usize);
    }

    let watch_subtree = i32::from(target.single_file_filter.is_none());
    let notify_filter =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
    let mut buf = vec![0u8; 32 * 1024];

    while !shared.stop.load(Ordering::Acquire) {
        let mut overlapped: OVERLAPPED =
            // SAFETY: POD C struct zero-initialized per overlapped ReadDirectoryChangesW call.
            unsafe { std::mem::zeroed() };
        let mut bytes_ret: u32 = 0;
        // SAFETY: `h_dir` is an open overlapped directory handle, `buf` stays pinned until `GetOverlappedResult` completes or `CancelIoEx` cancels it.
        let started = unsafe {
            ReadDirectoryChangesW(
                h_dir,
                buf.as_mut_ptr().cast::<c_void>(),
                u32::try_from(buf.len()).unwrap_or(32 * 1024),
                watch_subtree,
                notify_filter,
                &mut bytes_ret,
                &mut overlapped,
                None,
            )
        };
        if started == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                break;
            }
        }
        // SAFETY: Wait until I/O finishes or `CancelIoEx` wakes us during `Drop`.
        let done = unsafe { GetOverlappedResult(h_dir, &overlapped, &mut bytes_ret, 1) };
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        if done == 0 {
            shared.overflow.store(true, Ordering::Release);
            shared.event_seq.fetch_add(1, Ordering::AcqRel);
            break;
        }
        if bytes_ret == 0 {
            // Buffer overflow signaled by Win32 (`bytes_ret == 0`).
            shared.overflow.store(true, Ordering::Release);
            shared.event_seq.fetch_add(1, Ordering::AcqRel);
            continue;
        }

        let mut offset = 0usize;
        let limit = usize::try_from(bytes_ret).unwrap_or(0).min(buf.len());
        let mut accepted = 0u64;
        while offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= limit {
            // SAFETY: `offset` is bounds-checked and aligned to `FILE_NOTIFY_INFORMATION` records returned by Win32.
            let info = unsafe { &*(buf.as_ptr().add(offset).cast::<FILE_NOTIFY_INFORMATION>()) };
            let name_bytes = usize::try_from(info.FileNameLength).unwrap_or(0);
            let name_start = offset + 12; // offsetof(FILE_NOTIFY_INFORMATION, FileName)
            if name_start + name_bytes <= limit && name_bytes >= 2 {
                // SAFETY: UTF-16 slice lies strictly inside `buf[..limit]`.
                let utf16_slice = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(name_start).cast::<u16>(),
                        name_bytes / 2,
                    )
                };
                let rel = String::from_utf16_lossy(utf16_slice);
                if matches!(
                    info.Action,
                    FILE_ACTION_ADDED
                        | FILE_ACTION_REMOVED
                        | FILE_ACTION_MODIFIED
                        | FILE_ACTION_RENAMED_OLD_NAME
                        | FILE_ACTION_RENAMED_NEW_NAME
                ) && should_accept_rel_path(
                    &rel,
                    target.single_file_filter.as_deref(),
                    &include_exts,
                    &ignore_dirs,
                ) {
                    accepted += 1;
                    let full = target.dir.join(&rel);
                    if full
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    {
                        if let Ok(mut set) = shared.touched_json.lock() {
                            if set.len() < 256 {
                                set.insert(full);
                            }
                        }
                    }
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(usize::try_from(info.NextEntryOffset).unwrap_or(0));
        }
        if accepted > 0 {
            shared.event_seq.fetch_add(accepted, Ordering::AcqRel);
        }
    }

    if let Ok(mut list) = shared.active_handles.lock() {
        list.retain(|&raw| raw != h_dir as usize);
    }
    // SAFETY: Close directory handle owned solely by this watcher thread.
    unsafe { CloseHandle(h_dir) };
}

impl NativeDirWatcher {
    /// Start an event-driven watcher for `cfg.watch_paths`.
    #[must_use]
    pub fn start(cfg: &CompanionWatchReloadCfg) -> Self {
        let include_exts: Vec<String> = cfg
            .include_extensions
            .iter()
            .filter_map(|e| {
                let t = e.trim().trim_start_matches('.');
                (!t.is_empty()).then(|| t.to_owned())
            })
            .collect();
        let ignore_dirs: Vec<String> = cfg
            .ignore_dirs
            .iter()
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
            .collect();

        let mut targets: Vec<WatchTarget> = Vec::new();
        let mut seen_dirs: HashSet<(PathBuf, Option<String>)> = HashSet::new();
        for raw in &cfg.watch_paths {
            let expanded = expand_env_vars(raw.trim());
            if expanded.is_empty() || expanded.contains("..") {
                continue;
            }
            let p = PathBuf::from(&expanded);
            if p.is_dir() {
                if seen_dirs.insert((p.clone(), None)) {
                    targets.push(WatchTarget {
                        dir: p,
                        single_file_filter: None,
                    });
                }
            } else if p.is_file() {
                if let (Some(parent), Some(leaf)) = (
                    p.parent().map(Path::to_path_buf),
                    p.file_name()
                        .and_then(|s| s.to_str())
                        .map(ToOwned::to_owned),
                ) {
                    if seen_dirs.insert((parent.clone(), Some(leaf.to_ascii_lowercase()))) {
                        targets.push(WatchTarget {
                            dir: parent,
                            single_file_filter: Some(leaf),
                        });
                    }
                }
            }
        }

        let shared = Arc::new(WatchSharedState::default());
        let mut threads = Vec::with_capacity(targets.len());
        let active_dirs = targets.len();
        for (idx, tgt) in targets.into_iter().enumerate() {
            let sh = Arc::clone(&shared);
            let exts = include_exts.clone();
            let igns = ignore_dirs.clone();
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("maint-fswatch-{idx}"))
                .spawn(move || watch_dir_thread(tgt, exts, igns, sh))
            {
                threads.push(h);
            }
        }

        Self {
            shared,
            threads,
            seen_seq: 0,
            active_dirs,
            include_exts,
            ignore_dirs,
        }
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active_dirs > 0 && !self.threads.is_empty()
    }

    /// Non-blocking poll for accumulated directory change events since previous poll.
    pub fn poll_changes(&mut self, cfg: &CompanionWatchReloadCfg) -> NativeWatchPollResult {
        let cur_seq = self.shared.event_seq.load(Ordering::Acquire);
        let overflow = self.shared.overflow.swap(false, Ordering::AcqRel);
        if cur_seq == self.seen_seq && !overflow {
            return NativeWatchPollResult::default();
        }
        let delta = cur_seq.saturating_sub(self.seen_seq);
        self.seen_seq = cur_seq;
        let mut touched_json_files = Vec::new();
        if let Ok(mut set) = self.shared.touched_json.lock() {
            touched_json_files = set.iter().cloned().collect();
            set.clear();
        }
        if overflow {
            let snap = snapshot_watch_tree(cfg);
            touched_json_files = snap.json_files;
        }
        let _ = (&self.include_exts, &self.ignore_dirs);
        NativeWatchPollResult {
            changed: delta > 0 || overflow,
            overflow_recalibrate: overflow,
            event_count: delta,
            touched_json_files,
        }
    }
}

impl Drop for NativeDirWatcher {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Ok(list) = self.shared.active_handles.lock() {
            for &raw in list.iter() {
                let h = raw as HANDLE;
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    // SAFETY: Cancel blocking `GetOverlappedResult` / `ReadDirectoryChangesW` so watcher threads exit immediately.
                    unsafe { CancelIoEx(h, std::ptr::null()) };
                }
            }
        }
        for th in self.threads.drain(..) {
            let _ = th.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::TempSandboxDir;

    #[test]
    fn native_dir_watcher_detects_file_writes_and_ignores_excluded_dirs() {
        let Ok(sb) = TempSandboxDir::create("maint_native_fswatch") else {
            return;
        };
        let watch_root = sb.path().join("plugins");
        let cache_dir = watch_root.join("__pycache__");
        assert!(std::fs::create_dir_all(&cache_dir).is_ok());
        let cfg = CompanionWatchReloadCfg {
            enabled: true,
            watch_paths: vec![watch_root.display().to_string()],
            include_extensions: vec![".py".to_owned(), ".json".to_owned()],
            ignore_dirs: vec!["__pycache__".to_owned()],
            ..Default::default()
        };
        let mut watcher = NativeDirWatcher::start(&cfg);
        assert!(watcher.is_active());
        std::thread::sleep(std::time::Duration::from_millis(80));

        // Ignored directory write should not trigger.
        assert!(std::fs::write(cache_dir.join("ignored.py"), b"x=1").is_ok());
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(!watcher.poll_changes(&cfg).changed);

        // Tracked JSON file write triggers and reports touched_json_files.
        let json_f = watch_root.join("config.json");
        assert!(std::fs::write(&json_f, br#"{"ok":true}"#).is_ok());
        let mut detected = false;
        for _ in 0..20 {
            let res = watcher.poll_changes(&cfg);
            if res.changed {
                detected = res.touched_json_files.iter().any(|p| p == &json_f);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(detected);
    }
}
