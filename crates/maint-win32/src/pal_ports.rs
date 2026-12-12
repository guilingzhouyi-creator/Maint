//! Platform adapters implementing OS-agnostic [`maint_core`] PAL traits on Win32.

use crate::filesystem_ntfs::{
    filetime_to_datetime_utc, get_dir_stats_kernel_simple, is_file_locked, stat_file_physical,
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use crate::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use crate::wof::sqlite_has_active_sidecar;
use chrono::{DateTime, Utc};
use maint_core::{KernelDirStats, KernelEntryInfo, KernelFileStat, KernelPathProbePort};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Concrete Win32 kernel filesystem & subprocess port registered at daemon/CLI startup.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32KernelProbePort;

/// Process-wide static instance of [`Win32KernelProbePort`].
pub static WIN32_KERNEL_PROBE_PORT: Win32KernelProbePort = Win32KernelProbePort;

/// Register Win32 kernel PAL ports into `maint_core` (idempotent).
pub fn init_win32_pal_ports() {
    maint_core::register_kernel_probe_port(&WIN32_KERNEL_PROBE_PORT);
}

struct OwnedWalkEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    is_compressed: bool,
    size_bytes: u64,
    physical_bytes: u64,
    modified_utc: Option<DateTime<Utc>>,
}

struct CollectTreeSink {
    include_files: bool,
    out: Mutex<Vec<OwnedWalkEntry>>,
}

impl DirVisitSink for CollectTreeSink {
    type Local = Vec<OwnedWalkEntry>;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: true,
            is_compressed: false,
            size_bytes: 0,
            physical_bytes: 0,
            modified_utc,
        });
        true
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if !self.include_files {
            return;
        }
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: false,
            is_compressed: (entry.attributes & 0x800) != 0,
            size_bytes: entry.logical_eof,
            physical_bytes: entry.physical_bytes,
            modified_utc,
        });
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut guard) = self.out.lock() {
            for batch in locals {
                guard.extend(batch);
            }
        }
    }
}

impl KernelPathProbePort for Win32KernelProbePort {
    fn is_file_locked(&self, path: &Path) -> bool {
        is_file_locked(path)
    }

    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool {
        sqlite_has_active_sidecar(db_path)
    }

    fn stat_file_physical(&self, path: &Path) -> KernelFileStat {
        let st = stat_file_physical(path);
        KernelFileStat {
            logical: st.logical,
            physical: st.physical,
            is_compressed: st.is_compressed,
            mtime_secs: st.mtime_secs,
        }
    }

    fn get_dir_stats(&self, root: &Path, compute_physical: bool) -> KernelDirStats {
        let st = get_dir_stats_kernel_simple(root, compute_physical);
        KernelDirStats {
            file_count: st.file_count,
            logical_bytes: st.logical_bytes,
            physical_bytes: st.physical_bytes,
            max_write_ft: st.max_write_ft,
        }
    }

    fn filetime_to_utc(&self, filetime: u64) -> Option<DateTime<Utc>> {
        (filetime != 0).then(|| filetime_to_datetime_utc(filetime))
    }

    fn decode_cli_bytes(&self, bytes: &[u8]) -> String {
        decode_win_cli_bytes(bytes)
    }

    fn run_command_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        let (ok, mut out) = run_command_capture_bounded(
            program,
            args,
            None,
            Duration::from_millis(u64::from(timeout_ms)),
        )?;
        if out.len() > max_bytes {
            out.truncate(max_bytes);
        }
        Some((ok, out))
    }

    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    ) {
        let sink = CollectTreeSink {
            include_files,
            out: Mutex::new(Vec::new()),
        };
        let (threads, bg_prio) = maint_core::active_guard_pool_hints();
        let opts = KernelDirScanOpts {
            max_depth: max_depth.map(|d| d as usize),
            ..KernelDirScanOpts::default()
        };
        walk_kernel_tree_with(root, opts, threads.min(4), bg_prio, &sink);
        if let Ok(entries) = sink.out.into_inner() {
            for e in entries {
                visitor(&KernelEntryInfo {
                    path: &e.path,
                    name: &e.name,
                    is_dir: e.is_dir,
                    is_compressed: e.is_compressed,
                    size_bytes: e.size_bytes,
                    physical_bytes: e.physical_bytes,
                    modified_utc: e.modified_utc,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_kernel_probe_port_probes_sandbox_files_and_trees() {
        init_win32_pal_ports();
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let sub = tmp.path().join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let file_p = sub.join("sample.txt");
        assert!(std::fs::write(&file_p, b"hello-pal").is_ok());

        let port = &WIN32_KERNEL_PROBE_PORT;
        let st = port.stat_file_physical(&file_p);
        assert_eq!(st.logical, 9);
        assert!(!port.is_file_locked(&file_p));
        assert!(!port.sqlite_has_active_sidecar(&file_p));

        let dir_st = port.get_dir_stats(tmp.path(), false);
        assert_eq!(dir_st.file_count, 1);
        assert_eq!(dir_st.logical_bytes, 9);

        let mut seen = Vec::new();
        port.walk_tree(tmp.path(), true, Some(4), &mut |ent| {
            seen.push((ent.name.to_owned(), ent.is_dir));
        });
        assert!(seen.iter().any(|(n, is_dir)| n == "nested" && *is_dir));
        assert!(seen.iter().any(|(n, is_dir)| n == "sample.txt" && !*is_dir));

        assert!(port.filetime_to_utc(0).is_none());
        assert!(port.filetime_to_utc(133_000_000_000_000_000).is_some());
        assert_eq!(port.decode_cli_bytes(b"utf8-ok"), "utf8-ok");
    }
}
