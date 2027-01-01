//! Adaptive quarantine volume probing and crash-safe streaming SHA-256 cross-volume transfer.

use super::ops::{
    QuarantineLockedItem, QuarantineTransferReport, delete_path_posix_or_clear_readonly,
};
use super::{
    DRIVE_FIXED_U32, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW,
    GetVolumeInformationW, normalized_drive_prefix_upper, normalized_drive_root_upper,
};
use crate::os_env::{metadata_is_reparse_or_symlink, to_wide_nul};
use maint_core::sync::StreamingSha256;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FILE_READ_ONLY_VOLUME_FLAG: u32 = 0x0008_0000;
const MAX_READBACK_VERIFY_BYTES: u64 = 256 * 1024 * 1024;
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct FixedVolumeCandidate {
    pub drive_root: String,
    pub drive_prefix: String,
    pub fs: String,
    pub volume_serial: u32,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub is_read_only: bool,
}

/// Enumerate all fixed local volumes with exact byte headroom, volume serial, and read-only flag.
#[must_use]
pub fn query_fixed_volume_candidates() -> Vec<FixedVolumeCandidate> {
    let mut buf = [0u16; 256];
    // SAFETY: `buf` accommodates all DOS drive letters (`A:\..Z:\` <= 104 UTF-16 code units).
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n > buf.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < n {
        let start = idx;
        while idx < n && buf[idx] != 0 {
            idx += 1;
        }
        if idx == start {
            break;
        }
        let drive_wide = &buf[start..=idx];
        idx += 1;
        // SAFETY: `drive_wide` is NUL-terminated UTF-16 drive root.
        if unsafe { GetDriveTypeW(drive_wide.as_ptr()) } != DRIVE_FIXED_U32 {
            continue;
        }
        let (mut avail_b, mut tot_b, mut free_b) = (0u64, 0u64, 0u64);
        // SAFETY: valid root path and three initialized stack `u64` pointers.
        if unsafe {
            GetDiskFreeSpaceExW(drive_wide.as_ptr(), &mut avail_b, &mut tot_b, &mut free_b)
        } == 0
        {
            continue;
        }
        let mut serial = 0u32;
        let mut flags = 0u32;
        let mut fs_buf = [0u16; 64];
        // SAFETY: valid NUL-terminated root path and output buffers.
        let info_ok = unsafe {
            GetVolumeInformationW(
                drive_wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                &mut flags,
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            ) != 0
        };
        let fs_name = if info_ok {
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&fs_buf[..end])
        } else {
            String::new()
        };
        let drive_root =
            String::from_utf16_lossy(&drive_wide[..drive_wide.len().saturating_sub(1)]);
        let drive_prefix = drive_root.trim_end_matches('\\').to_ascii_uppercase();
        out.push(FixedVolumeCandidate {
            drive_root,
            drive_prefix,
            fs: fs_name,
            volume_serial: serial,
            available_bytes: avail_b,
            total_bytes: tot_b,
            is_read_only: info_ok && (flags & FILE_READ_ONLY_VOLUME_FLAG) != 0,
        });
    }
    out
}

/// Probe whether `dir` is writable by creating and immediately deleting a unique sentinel file.
/// Refuses symlink / reparse point directories.
pub fn probe_dir_writable(dir: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if !meta.is_dir() || metadata_is_reparse_or_symlink(&meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "quarantine root is not a regular directory",
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let sentinel = dir.join(format!(".maint-write-probe-{}-{seq}", std::process::id()));
    let _f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&sentinel)?;
    drop(_f);
    let _ = fs::remove_file(&sentinel);
    Ok(())
}

/// Resolve canonical uppercase volume key (`"C:"`) for a path, handling extended paths cleanly.
#[must_use]
pub fn query_volume_key_upper(path: &Path) -> Option<String> {
    normalized_drive_prefix_upper(path)
}

/// Query exact available bytes for the volume hosting `path`.
#[must_use]
pub fn query_volume_available_bytes(path: &Path) -> Option<u64> {
    let root = normalized_drive_root_upper(path)?;
    let wide = to_wide_nul(&root);
    let (mut avail, mut tot, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: NUL-terminated UTF-16 drive root and valid output pointers.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut tot, &mut free) } != 0 {
        Some(avail)
    } else {
        None
    }
}

fn copy_and_hash_file_verified(src: &Path, dst: &Path) -> std::io::Result<(u64, String)> {
    if let Some(par) = dst.parent() {
        fs::create_dir_all(par)?;
    }
    let src_len = fs::symlink_metadata(src)?.len();
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dst.with_extension(format!("maint-tmp-{}-{seq}", std::process::id()));
    let mut reader = File::open(src)?;
    let mut writer = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let mut hasher = StreamingSha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut copied = 0u64;
    let copy_res: std::io::Result<()> = (|| {
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
            copied = copied.saturating_add(n as u64);
        }
        writer.flush()?;
        writer.sync_data()?;
        Ok(())
    })();
    drop(writer);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let src_hash = hasher.finalize_hex();
    if copied != src_len {
        let _ = fs::remove_file(&tmp);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("copy byte mismatch: expected {src_len}, wrote {copied}"),
        ));
    }
    if copied <= MAX_READBACK_VERIFY_BYTES {
        let (dst_hash, dst_len) = maint_core::sha256_hex_file(&tmp).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            std::io::Error::other(e.to_string())
        })?;
        if dst_len != src_len || dst_hash != src_hash {
            let _ = fs::remove_file(&tmp);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "cross-volume SHA-256 readback verification failed",
            ));
        }
    }
    if let Err(e) = super::ops::rename_posix_or_std(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok((copied, src_hash))
}

fn collect_verified_copies(
    src: &Path,
    dst: &Path,
    copied_files: &mut Vec<(PathBuf, PathBuf, String)>,
    dirs_to_remove: &mut Vec<PathBuf>,
    report: &mut QuarantineTransferReport,
) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        let entries = match fs::read_dir(src) {
            Ok(rd) => rd,
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
                report.skipped_locked.push(QuarantineLockedItem {
                    path: src.to_path_buf(),
                    os_error: e.raw_os_error().unwrap_or(5),
                    locking_processes: Vec::new(),
                });
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for ent in entries {
            let ent = ent?;
            collect_verified_copies(
                &ent.path(),
                &dst.join(ent.file_name()),
                copied_files,
                dirs_to_remove,
                report,
            )?;
        }
        dirs_to_remove.push(src.to_path_buf());
    } else {
        match copy_and_hash_file_verified(src, dst) {
            Ok((_len, sha)) => {
                copied_files.push((src.to_path_buf(), dst.to_path_buf(), sha));
                report.moved_files += 1;
            }
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
                let _ = delete_path_posix_or_clear_readonly(dst);
                let locking_processes = crate::lock_probe::query_locking_processes(src, 4)
                    .into_iter()
                    .map(|p| format!("{}({})", p.app_name, p.pid))
                    .collect();
                report.skipped_locked.push(QuarantineLockedItem {
                    path: src.to_path_buf(),
                    os_error: e.raw_os_error().unwrap_or(5),
                    locking_processes,
                });
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Crash-safe cross-volume quarantine transfer:
/// 1. Copy every unlocked file with streaming SHA-256 + `sync_data` + readback check (<=256 MiB);
/// 2. Invoke `before_delete(&aggregate_sha256)` to persist `rollback.json` BEFORE deleting any source;
/// 3. Delete verified source files and empty directories bottom-up.
pub fn copy_tree_verified_and_delete(
    src: &Path,
    dst: &Path,
    before_delete: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<(QuarantineTransferReport, Option<String>)> {
    let mut report = QuarantineTransferReport::default();
    let mut copied_files: Vec<(PathBuf, PathBuf, String)> = Vec::new();
    let mut dirs_to_remove: Vec<PathBuf> = Vec::new();
    collect_verified_copies(
        src,
        dst,
        &mut copied_files,
        &mut dirs_to_remove,
        &mut report,
    )?;
    if copied_files.is_empty() {
        return Ok((report, None));
    }
    let mut tree_hasher = StreamingSha256::new();
    for (s, _, sha) in &copied_files {
        tree_hasher.update(s.to_string_lossy().as_bytes());
        tree_hasher.update(b":");
        tree_hasher.update(sha.as_bytes());
        tree_hasher.update(b"\n");
    }
    let agg_sha = tree_hasher.finalize_hex();
    before_delete(&agg_sha)?;

    for (src_f, dst_f, _) in copied_files {
        if let Err(e) = delete_path_posix_or_clear_readonly(&src_f) {
            if matches!(e.raw_os_error(), Some(5 | 32)) {
                let _ = delete_path_posix_or_clear_readonly(&dst_f);
                report.moved_files = report.moved_files.saturating_sub(1);
                let locking_processes = crate::lock_probe::query_locking_processes(&src_f, 4)
                    .into_iter()
                    .map(|p| format!("{}({})", p.app_name, p.pid))
                    .collect();
                report.skipped_locked.push(QuarantineLockedItem {
                    path: src_f,
                    os_error: e.raw_os_error().unwrap_or(5),
                    locking_processes,
                });
            } else {
                return Err(e);
            }
        }
    }
    for dir in dirs_to_remove {
        if let Err(e) = delete_path_posix_or_clear_readonly(&dir)
            && !matches!(e.raw_os_error(), Some(5 | 32 | 145))
        {
            return Err(e);
        }
    }
    Ok((report, Some(agg_sha)))
}
