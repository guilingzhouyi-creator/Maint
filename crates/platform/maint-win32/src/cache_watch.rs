//! Single-handle recursive asynchronous cache watcher backed by `ReadDirectoryChangesExW`
//! (with automatic fallback to `ReadDirectoryChangesW`) for incremental project cache refresh.
//!
//! Zero background threads and zero polling: `changes()` performs a non-blocking
//! `WaitForSingleObject(0)` + bounded unaligned buffer parse + immediate re-arm.

use crate::constants::is_link_or_cloud_dehydrated;
use crate::handles::OwnedWinHandle;
use maint_core::FastHashMap;
use maint_core::pal::cache::{Changes, DirectoryWatch};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, GetLastError, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_MODIFIED, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_EXTENDED_INFORMATION, FILE_NOTIFY_INFORMATION,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
    ReadDirectoryNotifyExtendedInformation,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

const EVENT_LIMIT: usize = 1024;
const UNIT_LIMIT: usize = 256;
const BUF_WORDS: usize = 16_384; // 64 KiB 4-byte-aligned buffer (max SMB/NTFS safe size)
const MAX_NOISE_DRAINS: usize = 4;
const MAX_BURST_DRAINS: usize = 16;

const CACHE_NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_SECURITY
    | FILE_NOTIFY_CHANGE_CREATION;

fn current_filetime_i64() -> i64 {
    const WINDOWS_EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ticks = d
        .as_secs()
        .saturating_add(WINDOWS_EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(d.subsec_nanos() / 100));
    i64::try_from(ticks).unwrap_or(i64::MAX)
}

fn normalize_rel_dir_key(root: &Path, dir: &Path) -> Option<String> {
    let rel = dir.strip_prefix(root).ok()?;
    let mut key = String::new();
    for (idx, comp) in rel.components().enumerate() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if idx > 0 && !key.is_empty() {
                    key.push('\\');
                }
                key.extend(seg.to_str()?.chars().map(|c| c.to_ascii_lowercase()));
            }
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return None,
        }
    }
    Some(key)
}

fn normalize_rel_parent_from_u16(wslice: &[u16]) -> String {
    let raw = crate::simd_utf16::utf16_decode_compact(wslice);
    let trimmed = raw.as_str().trim_end_matches(['\\', '/']);
    let parent = trimmed.rsplit_once(['\\', '/']).map_or("", |(p, _)| p);
    parent
        .chars()
        .map(|c| {
            if c == '/' {
                '\\'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn decode_parent_key(view: &[u8], fn_off: usize, fn_bytes: usize) -> Option<String> {
    if fn_bytes < 2 || fn_off + fn_bytes > view.len() || !fn_bytes.is_multiple_of(2) {
        return None;
    }
    let wchar_cnt = fn_bytes / 2;
    let name_ptr = view.as_ptr().wrapping_add(fn_off);
    if (name_ptr as usize).is_multiple_of(2) {
        // SAFETY: `fn_off..fn_off+fn_bytes` is bounded inside `view` and 2-byte aligned.
        let wslice = unsafe { std::slice::from_raw_parts(name_ptr.cast::<u16>(), wchar_cnt) };
        Some(normalize_rel_parent_from_u16(wslice))
    } else {
        let scratch: Vec<u16> = (0..wchar_cnt)
            .map(|i| u16::from_le_bytes([view[fn_off + i * 2], view[fn_off + i * 2 + 1]]))
            .collect();
        Some(normalize_rel_parent_from_u16(&scratch))
    }
}

fn next_record_offset(off: usize, delta: u32, len: usize) -> Option<Option<usize>> {
    if delta == 0 {
        return Some(None);
    }
    let next = off.checked_add(delta as usize)?;
    (next > off && next < len).then_some(Some(next))
}

/// Non-blocking recursive cache directory watcher with strict fail-closed invalidation.
pub struct Win32CacheWatcher {
    root: PathBuf,
    dir_handle: HANDLE,
    event_handle: HANDLE,
    overlapped: Pin<Box<OVERLAPPED>>,
    buffer: Pin<Box<[u32]>>,
    unit_by_rel_dir: FastHashMap<String, Option<usize>>,
    armed_at_ft: i64,
    allow_incremental: bool,
    pending_read: bool,
    extended_mode: bool,
    broken: bool,
}

// SAFETY: kernel handles and heap-pinned IO buffers are owned solely by `&mut self` (single owner).
unsafe impl Send for Win32CacheWatcher {}

impl Win32CacheWatcher {
    #[must_use]
    pub fn start(root: &Path, allow_incremental: bool) -> Option<Self> {
        if !root.is_dir() {
            return None;
        }
        let wide = crate::filesystem_ntfs::to_extended_wide(root);
        // SAFETY: open directory handle with `FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT`.
        let dir_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        let dir_guard = OwnedWinHandle::from_raw(dir_handle)?;
        // SAFETY: unnamed manual-reset event (`bManualReset = 1`) for overlapped notification polling.
        let event_handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        let evt_guard = OwnedWinHandle::from_raw(event_handle)?;
        let mut overlapped = Box::pin(OVERLAPPED::default());
        overlapped.hEvent = evt_guard.as_raw();
        let mut watcher = Self {
            root: root.to_path_buf(),
            dir_handle: dir_guard.into_raw(),
            event_handle: evt_guard.into_raw(),
            overlapped,
            buffer: Pin::from(vec![0u32; BUF_WORDS].into_boxed_slice()),
            unit_by_rel_dir: FastHashMap::default(),
            armed_at_ft: current_filetime_i64(),
            allow_incremental,
            pending_read: false,
            extended_mode: crate::usn_journal::resolve_read_dir_changes_ex().is_some(),
            broken: false,
        };
        watcher.arm_read().then_some(watcher)
    }

    fn arm_legacy(&mut self, buf_bytes: u32, bytes_ret: &mut u32) -> i32 {
        // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for the IO lifetime.
        unsafe {
            ReadDirectoryChangesW(
                self.dir_handle,
                self.buffer.as_mut_ptr().cast(),
                buf_bytes,
                1,
                CACHE_NOTIFY_FILTER,
                bytes_ret,
                &raw mut *self.overlapped,
                None,
            )
        }
    }

    fn arm_read(&mut self) -> bool {
        if self.broken {
            return false;
        }
        if self.pending_read {
            return true;
        }
        // SAFETY: `self.event_handle` is a live manual-reset event owned by this watcher.
        unsafe {
            let _ = ResetEvent(self.event_handle);
        }
        *self.overlapped = OVERLAPPED {
            hEvent: self.event_handle,
            ..Default::default()
        };
        let buf_bytes = (self.buffer.len() * std::mem::size_of::<u32>()) as u32;
        let mut bytes_ret = 0u32;
        let ok = if self.extended_mode {
            if let Some(ex_fn) = crate::usn_journal::resolve_read_dir_changes_ex() {
                // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for the IO lifetime.
                let rc = unsafe {
                    ex_fn(
                        self.dir_handle,
                        self.buffer.as_mut_ptr().cast(),
                        buf_bytes,
                        1,
                        CACHE_NOTIFY_FILTER,
                        &mut bytes_ret,
                        &raw mut *self.overlapped,
                        None,
                        ReadDirectoryNotifyExtendedInformation,
                    )
                };
                if rc == 0 {
                    // SAFETY: capture error immediately after `ReadDirectoryChangesExW` returns 0.
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING && matches!(err, 1 | 50 | 87) {
                        self.extended_mode = false;
                        self.arm_legacy(buf_bytes, &mut bytes_ret)
                    } else {
                        rc
                    }
                } else {
                    rc
                }
            } else {
                self.extended_mode = false;
                self.arm_legacy(buf_bytes, &mut bytes_ret)
            }
        } else {
            self.arm_legacy(buf_bytes, &mut bytes_ret)
        };
        // SAFETY: capture error immediately if `ReadDirectoryChanges*` returned 0.
        if ok != 0 || unsafe { GetLastError() } == ERROR_IO_PENDING {
            self.pending_read = true;
            true
        } else {
            self.broken = true;
            false
        }
    }

    fn record_unit(&self, parent_key: &str, units: &mut Vec<usize>) -> bool {
        let Some(Some(id)) = self.unit_by_rel_dir.get(parent_key) else {
            return false;
        };
        if let Err(pos) = units.binary_search(id) {
            if units.len() >= UNIT_LIMIT {
                return false;
            }
            units.insert(pos, *id);
        }
        true
    }

    fn is_pre_watch_dir_noise(&self, info: &FILE_NOTIFY_EXTENDED_INFORMATION, tag: u32) -> bool {
        info.Action == FILE_ACTION_MODIFIED
            && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && !is_link_or_cloud_dehydrated(info.FileAttributes, tag)
            && info.LastChangeTime > 0
            && info.LastChangeTime < self.armed_at_ft
    }

    fn parse_records(
        &self,
        view: &[u8],
        allow_units: bool,
        units: &mut Vec<usize>,
        seen: &mut usize,
    ) -> bool {
        let mut off = 0usize;
        if self.extended_mode {
            let hdr_off = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName);
            while off + hdr_off <= view.len() {
                if *seen >= EVENT_LIMIT {
                    return false;
                }
                *seen += 1;
                // SAFETY: header bounds verified above; `read_unaligned` handles arbitrary offsets.
                let info = unsafe {
                    std::ptr::read_unaligned(
                        view.as_ptr()
                            .add(off)
                            .cast::<FILE_NOTIFY_EXTENDED_INFORMATION>(),
                    )
                };
                // SAFETY: `ReparsePointTag` is a plain `u32` union field populated on reparse items.
                let tag = unsafe { info.Anonymous.ReparsePointTag };
                if is_link_or_cloud_dehydrated(info.FileAttributes, tag) {
                    return false;
                }
                if !self.is_pre_watch_dir_noise(&info, tag) {
                    if !allow_units || info.Action != FILE_ACTION_MODIFIED {
                        return false;
                    }
                    let Some(key) =
                        decode_parent_key(view, off + hdr_off, info.FileNameLength as usize)
                    else {
                        return false;
                    };
                    if !self.record_unit(&key, units) {
                        return false;
                    }
                }
                match next_record_offset(off, info.NextEntryOffset, view.len()) {
                    Some(None) => return true,
                    Some(Some(next)) => off = next,
                    None => return false,
                }
            }
            return false;
        }
        if !allow_units {
            return false;
        }
        let hdr_off = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
        while off + hdr_off <= view.len() {
            if *seen >= EVENT_LIMIT {
                return false;
            }
            *seen += 1;
            // SAFETY: header bounds verified above; `read_unaligned` handles arbitrary offsets.
            let info = unsafe {
                std::ptr::read_unaligned(view.as_ptr().add(off).cast::<FILE_NOTIFY_INFORMATION>())
            };
            if info.Action != FILE_ACTION_MODIFIED {
                return false;
            }
            let Some(key) = decode_parent_key(view, off + hdr_off, info.FileNameLength as usize)
            else {
                return false;
            };
            if !self.record_unit(&key, units) {
                return false;
            }
            match next_record_offset(off, info.NextEntryOffset, view.len()) {
                Some(None) => return true,
                Some(Some(next)) => off = next,
                None => return false,
            }
        }
        false
    }

    fn poll_once(
        &mut self,
        allow_units: bool,
        units: &mut Vec<usize>,
        seen: &mut usize,
    ) -> Option<bool> {
        if !self.pending_read && !self.arm_read() {
            return Some(false);
        }
        // SAFETY: zero-timeout non-blocking poll on manual-reset OVERLAPPED event.
        match unsafe { WaitForSingleObject(self.event_handle, 0) } {
            WAIT_TIMEOUT => None,
            WAIT_OBJECT_0 => {
                let mut transferred = 0u32;
                // SAFETY: `self.overlapped` event is signalled; non-blocking completion query.
                let ok = unsafe {
                    GetOverlappedResult(
                        self.dir_handle,
                        &raw const *self.overlapped,
                        &mut transferred,
                        0,
                    )
                };
                self.pending_read = false;
                if ok == 0 || transferred == 0 {
                    self.broken = true;
                    return Some(false);
                }
                let max_bytes =
                    (transferred as usize).min(self.buffer.len() * std::mem::size_of::<u32>());
                // SAFETY: kernel filled `self.buffer` up to `max_bytes` bytes.
                let view = unsafe {
                    std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), max_bytes)
                };
                Some(self.parse_records(view, allow_units, units, seen))
            }
            _ => {
                self.broken = true;
                Some(false)
            }
        }
    }
}

impl DirectoryWatch for Win32CacheWatcher {
    fn include(&mut self, directory: &Path, unit: Option<usize>) -> bool {
        if self.broken {
            return false;
        }
        let Some(key) = normalize_rel_dir_key(&self.root, directory) else {
            self.broken = true;
            return false;
        };
        if self.unit_by_rel_dir.insert(key, unit).is_some() {
            // Case-folding collision on Windows cannot distinguish two separate watched units safely.
            self.broken = true;
            return false;
        }
        true
    }

    fn changes(&mut self) -> Changes {
        if self.broken {
            return Changes::Reset;
        }
        let mut units = Vec::new();
        let mut seen = 0usize;
        for _ in 0..MAX_BURST_DRAINS {
            match self.poll_once(self.allow_incremental, &mut units, &mut seen) {
                None => {
                    return if units.is_empty() {
                        Changes::Quiet
                    } else {
                        Changes::Units(units)
                    };
                }
                Some(true) => {
                    if !self.arm_read() {
                        return Changes::Reset;
                    }
                }
                Some(false) => {
                    self.broken = true;
                    return Changes::Reset;
                }
            }
        }
        self.broken = true;
        Changes::Reset
    }

    fn unchanged(&mut self) -> bool {
        if self.broken {
            return false;
        }
        let mut ignored = Vec::new();
        let mut seen = 0usize;
        for _ in 0..MAX_NOISE_DRAINS {
            match self.poll_once(false, &mut ignored, &mut seen) {
                None => return true,
                Some(true) => {
                    if !self.arm_read() {
                        return false;
                    }
                }
                Some(false) => {
                    self.broken = true;
                    return false;
                }
            }
        }
        self.broken = true;
        false
    }
}

impl Drop for Win32CacheWatcher {
    fn drop(&mut self) {
        if self.pending_read {
            // SAFETY: cancel pending overlapped ReadDirectoryChanges* and wait (`bWait = 1`)
            // until kernel releases references to `self.overlapped` and `self.buffer`.
            unsafe {
                let _ = CancelIoEx(self.dir_handle, &raw const *self.overlapped);
                let mut ignored = 0u32;
                let _ = GetOverlappedResult(
                    self.dir_handle,
                    &raw const *self.overlapped,
                    &mut ignored,
                    1,
                );
            }
        }
        crate::handles::close_raw_handle(self.event_handle);
        crate::handles::close_raw_handle(self.dir_handle);
    }
}
