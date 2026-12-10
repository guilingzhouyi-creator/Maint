use super::*;

/// Schedule a locked file or empty directory for deletion on the next Windows reboot
/// via `MoveFileExW(..., NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`.
pub fn schedule_delete_on_reboot(path: &Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot schedule empty path for deletion",
        ));
    }
    let norm = maint_core::lexically_normalize_abs(path)?;
    let wide = to_extended_wide(&norm);
    // SAFETY: `wide` is NUL-terminated UTF-16 path; `lpNewFileName` is NULL for `MOVEFILE_DELAY_UNTIL_REBOOT`.
    let ok = unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Check if an arbitrary file is currently held open by another running process (`ERROR_SHARING_VIOLATION`)
/// without misclassifying read-only files as locked or failing on `>260`-character paths.
#[must_use]
pub fn is_file_locked(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let wide = to_extended_wide(path);
    // SAFETY: NUL-terminated extended path opened read-only with `dwShareMode = 0`; closes immediately if unshared.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if !h.is_null() && h != INVALID_HANDLE_VALUE {
        // SAFETY: valid handle opened above.
        unsafe {
            let _ = CloseHandle(h);
        }
        return false;
    }
    // SAFETY: immediate error check after failed `CreateFileW`.
    unsafe { GetLastError() == ERROR_SHARING_VIOLATION_U32 }
}

pub(crate) fn clear_readonly_attr(p: &Path, cur_attrs: u32) {
    if (cur_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        let wide = to_extended_wide(p);
        let cleared = cur_attrs & !FILE_ATTRIBUTE_READONLY;
        // SAFETY: `wide` is NUL-terminated UTF-16 path.
        unsafe {
            let _ = SetFileAttributesW(wide.as_ptr(), cleared);
        }
    }
}

/// Delete a file or empty directory via `SetFileInformationByHandle(FileDispositionInfoEx)`
/// using `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`,
/// falling back cleanly to clearing `FILE_ATTRIBUTE_READONLY` + standard removal on older filesystems.
pub fn delete_path_posix_or_clear_readonly(path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfoEx, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO_EX,
    };

    let meta = std::fs::symlink_metadata(path)?;
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is NUL-terminated extended UTF-16 path; opens file or directory without following reparse points.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        let _guard = OwnedWinHandle(h);
        let mut info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        // SAFETY: `h` opened with `DELETE` access; `info` is `#[repr(C)]` `FILE_DISPOSITION_INFO_EX`.
        let ok = unsafe {
            SetFileInformationByHandle(
                h,
                FileDispositionInfoEx,
                (&raw mut info).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        // SAFETY: immediate Win32 error check after failed `SetFileInformationByHandle`.
        let err = unsafe { GetLastError() };
        if !crate::constants::FILE_DISPOSITION_UNSUPPORTED_ERRS.contains(&err) {
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
    }

    use std::os::windows::fs::MetadataExt;
    clear_readonly_attr(path, meta.file_attributes());
    if meta.is_dir() {
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Rename `src` -> `dst` on the same volume, retrying via `SetFileInformationByHandle(FileRenameInfoEx)`
/// with `FILE_RENAME_FLAG_POSIX_SEMANTICS | FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE` if `std::fs::rename`
/// hits `ERROR_ACCESS_DENIED (5)` or `ERROR_SHARING_VIOLATION (32)` on read-only/shared targets.
pub fn rename_posix_or_std(src: &Path, dst: &Path) -> std::io::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => return Ok(()),
        Err(e) if !matches!(e.raw_os_error(), Some(5 | 32)) => return Err(e),
        Err(_) => {}
    }

    use windows_sys::Win32::Storage::FileSystem::{
        FileRenameInfoEx, SetFileInformationByHandle, DELETE, FILE_RENAME_INFO,
    };
    use windows_sys::Win32::System::WindowsProgramming::{
        FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
    };

    let src_w = to_extended_wide(src);
    // SAFETY: `src_w` is NUL-terminated UTF-16 path; requests `DELETE` for handle-based rename.
    let h = unsafe {
        CreateFileW(
            src_w.as_ptr(),
            DELETE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        let _guard = OwnedWinHandle(h);
        let dst_abs =
            maint_core::lexically_normalize_abs(dst).unwrap_or_else(|_| dst.to_path_buf());
        let mut dst_w = to_extended_wide(&dst_abs);
        if dst_w.last() == Some(&0) {
            dst_w.pop();
        }
        let fn_bytes = dst_w.len() * std::mem::size_of::<u16>();
        let header_off = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let total_bytes = header_off + fn_bytes + std::mem::size_of::<u16>();
        let mut buf = vec![0u64; total_bytes.div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and large enough for `FILE_RENAME_INFO` header + UTF-16 target + NUL.
        unsafe {
            let info = &mut *buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            info.Anonymous.Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS
                | FILE_RENAME_FLAG_POSIX_SEMANTICS
                | crate::constants::FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE_U32;
            info.RootDirectory = std::ptr::null_mut();
            info.FileNameLength = fn_bytes as u32;
            let dst_ptr = buf.as_mut_ptr().cast::<u8>().add(header_off).cast::<u16>();
            std::ptr::copy_nonoverlapping(dst_w.as_ptr(), dst_ptr, dst_w.len());
            *dst_ptr.add(dst_w.len()) = 0;
        }
        // SAFETY: `h` valid with `DELETE`; `buf` holds valid `FILE_RENAME_INFO` of `total_bytes` length.
        let ok = unsafe {
            SetFileInformationByHandle(
                h,
                FileRenameInfoEx,
                buf.as_mut_ptr().cast(),
                total_bytes as u32,
            )
        };
        if ok != 0 {
            return Ok(());
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(src) {
        use std::os::windows::fs::MetadataExt;
        clear_readonly_attr(src, meta.file_attributes());
    }
    std::fs::rename(src, dst)
}

fn remove_file_clearing_readonly(p: &Path, _attrs: u32) -> bool {
    delete_path_posix_or_clear_readonly(p).is_ok()
}

fn remove_dir_tree_clearing_readonly(policy: &Policy, dir: &Path) -> u32 {
    use std::os::windows::fs::MetadataExt;
    const MAX_RM_DEPTH: usize = 512;

    let mut skipped = 0u32;
    let mut stack: Vec<(PathBuf, usize, bool)> = vec![(dir.to_path_buf(), 0, false)];
    while let Some((cur_dir, depth, expanded)) = stack.pop() {
        let cur_fs = extended_path_if_long(&cur_dir);
        if expanded {
            if delete_path_posix_or_clear_readonly(cur_fs.as_ref()).is_err() {
                skipped += 1;
            }
            continue;
        }
        let Ok(rd) = std::fs::read_dir(cur_fs.as_ref()) else {
            skipped += 1;
            continue;
        };
        stack.push((cur_dir, depth, true));
        for ent in rd {
            let Ok(de) = ent else {
                skipped += 1;
                continue;
            };
            let p = de.path();
            let Ok(meta) = symlink_metadata_long_safe(&p) else {
                skipped += 1;
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || meta.file_type().is_symlink()
            {
                skipped += 1;
                continue;
            }
            if meta.is_dir() {
                if depth >= MAX_RM_DEPTH || policy.ensure_safe_to_delete_tree(&p).is_err() {
                    skipped += 1;
                    continue;
                }
                stack.push((p, depth + 1, false));
            } else if !policy.is_protected_path(&p)
                && !remove_file_clearing_readonly(
                    extended_path_if_long(&p).as_ref(),
                    meta.file_attributes(),
                )
            {
                skipped += 1;
            }
        }
    }
    skipped
}

/// Safe bounded removal matching `Remove-TreeFast`, guarded against protected prefixes,
/// ancestor directories of protected prefixes, and NTFS reparse points / symlinks.
pub fn remove_tree_safe(policy: &Policy, target: &Path, contents_only: bool) -> Result<u32> {
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = symlink_metadata_long_safe(target) else {
        policy.ensure_unprotected(target)?;
        return Ok(0);
    };
    let is_reparse = (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || meta.file_type().is_symlink();
    if is_reparse {
        return Err(MaintError::ProtectedPath {
            path: format!("reparse point/symlink refused: {}", target.display()),
        });
    }
    if contents_only {
        policy.ensure_unprotected(target)?;
    } else if meta.is_dir() {
        policy.ensure_safe_to_delete_tree(target)?;
    } else {
        policy.ensure_unprotected(target)?;
    }

    let mut skipped = 0u32;
    if meta.is_file() {
        if !remove_file_clearing_readonly(target, meta.file_attributes()) {
            skipped += 1;
        }
        return Ok(skipped);
    }
    if contents_only {
        let entries = std::fs::read_dir(target).map_err(|source| MaintError::IoPath {
            path: target.to_path_buf(),
            source,
        })?;
        for ent in entries {
            let Ok(de) = ent else {
                skipped += 1;
                continue;
            };
            let p = de.path();
            let Ok(cmeta) = std::fs::symlink_metadata(&p) else {
                skipped += 1;
                continue;
            };
            let child_reparse = (cmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || cmeta.file_type().is_symlink();
            if child_reparse {
                skipped += 1;
                continue;
            }
            if cmeta.is_dir() {
                if policy.ensure_safe_to_delete_tree(&p).is_err() {
                    skipped += 1;
                    continue;
                }
                skipped += remove_dir_tree_clearing_readonly(policy, &p);
            } else {
                if policy.is_protected_path(&p) {
                    skipped += 1;
                    continue;
                }
                if !remove_file_clearing_readonly(&p, cmeta.file_attributes()) {
                    skipped += 1;
                }
            }
        }
        return Ok(skipped);
    }
    skipped += remove_dir_tree_clearing_readonly(policy, target);
    Ok(skipped)
}

/// Enumerate all fixed local NTFS/ReFS volumes cleanly via Win32 `GetLogicalDriveStringsW`.
#[must_use]
pub fn query_fixed_volumes() -> Vec<VolumeSpaceInfo> {
    let mut buf = [0u16; 256];
    // SAFETY: `buf` fits all DOS drive letters cleanly (`A:\..Z:\` <= 104 chars).
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n > buf.len() {
        return Vec::new();
    }
    let mut vols = Vec::new();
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
        // SAFETY: `drive_wide` is NUL-terminated root path (e.g. `C:\`).
        if unsafe { GetDriveTypeW(drive_wide.as_ptr()) } != DRIVE_FIXED_U32 {
            continue;
        }
        let (mut avail_b, mut tot_b, mut free_b) = (0u64, 0u64, 0u64);
        // SAFETY: valid root path and three output `u64` pointers.
        if unsafe {
            GetDiskFreeSpaceExW(drive_wide.as_ptr(), &mut avail_b, &mut tot_b, &mut free_b)
        } == 0
        {
            continue;
        }
        let mut fs_buf = [0u16; 64];
        // SAFETY: fetches filesystem name (`NTFS`/`ReFS`) cleanly into fixed stack buffer.
        let fs_ok = unsafe {
            GetVolumeInformationW(
                drive_wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            ) != 0
        };
        let fs_name = if fs_ok {
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&fs_buf[..end])
        } else {
            String::new()
        };
        let drive_s = String::from_utf16_lossy(&drive_wide[..drive_wide.len().saturating_sub(2)]);
        let size_gb = (tot_b as f64 / 1073741824.0 * 10.0).round() / 10.0;
        let free_gb = (avail_b as f64 / 1073741824.0 * 100.0).round() / 100.0;
        let free_pct = if tot_b > 0 {
            ((avail_b as f64 / tot_b as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        vols.push(VolumeSpaceInfo {
            drive: drive_s,
            fs: fs_name,
            size_gb,
            free_gb,
            free_pct,
            used_pct: ((100.0 - free_pct) * 10.0).round() / 10.0,
        });
    }
    vols
}

/// Convenience helper returning free space in GiB for one drive root like `C:\` or `R:\`.
#[must_use]
pub fn query_drive_free_gb(root: &str) -> Option<f64> {
    let mut v: Vec<u16> = root.encode_utf16().collect();
    if !root.ends_with('\\') {
        v.push(b'\\' as u16);
    }
    v.push(0);
    let (mut avail, mut tot, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: `v` NUL-terminated root path; three valid stack u64 outputs.
    if unsafe { GetDiskFreeSpaceExW(v.as_ptr(), &mut avail, &mut tot, &mut free) } != 0 {
        Some((avail as f64 / 1073741824.0 * 100.0).round() / 100.0)
    } else {
        None
    }
}

/// Empty the Windows Recycle Bin silently without UI confirmations (`SHEmptyRecycleBinW`).
pub fn empty_recycle_bin_safe(drive_root: Option<&str>) -> Result<()> {
    const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
    const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
    const SHERB_NOSOUND: u32 = 0x0000_0004;
    if let Some((bytes, items)) = query_recycle_bin_bytes(drive_root) {
        if bytes == 0 && items == 0 {
            return Ok(());
        }
    }
    let wide = drive_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let mut root = raw.replace('/', "\\");
            if !root.ends_with('\\') {
                root.push('\\');
            }
            to_wide_nul(&root)
        });
    let ptr = wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: null or NUL-terminated drive root; silent non-interactive flags.
    let hr = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            ptr,
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    if hr == 0 || hr == -2147418113_i32 {
        Ok(())
    } else {
        Err(MaintError::Win32 {
            api: "SHEmptyRecycleBinW",
            code: hr as u32,
            detail: drive_root.unwrap_or("all").to_owned(),
        })
    }
}

/// Query Recycle Bin total bytes and item count via `SHQueryRecycleBinW` without enumerating `C:\$Recycle.Bin`.
#[must_use]
pub fn query_recycle_bin_bytes(drive_root: Option<&str>) -> Option<(u64, u64)> {
    let wide = drive_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let mut root = raw.replace('/', "\\");
            if !root.ends_with('\\') {
                root.push('\\');
            }
            to_wide_nul(&root)
        });
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    let ptr = wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: `info.cbSize` is initialized and `ptr` is either null or NUL-terminated UTF-16.
    let hr = unsafe { SHQueryRecycleBinW(ptr, &mut info) };
    if hr == 0 {
        Some((
            u64::try_from(info.i64Size).unwrap_or(0),
            u64::try_from(info.i64NumItems).unwrap_or(0),
        ))
    } else {
        None
    }
}

/// Normalize path list returned from `PathBuf` without panicking.
#[must_use]
pub fn join_nonempty_children(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect()
}

/// Detailed lock entry captured during resilient quarantine transfer.
#[derive(Debug, Clone)]
pub struct QuarantineLockedItem {
    pub path: PathBuf,
    pub os_error: i32,
    pub locking_processes: Vec<String>,
}

/// Summary of moving a file or tree into quarantine with per-entry lock isolation.
#[derive(Debug, Clone, Default)]
pub struct QuarantineTransferReport {
    pub moved_files: usize,
    pub skipped_locked: Vec<QuarantineLockedItem>,
}

impl QuarantineTransferReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.skipped_locked.is_empty()
    }
}

/// Move a file or directory safely across volumes with reparse-point / symlink refusal
/// and POSIX read-only-tolerant deletion semantics.
///
/// Only falls back to recursive copy + delete when same-volume rename fails with
/// `ERROR_NOT_SAME_DEVICE` (Win32 error 17) unless `always_fallback` is true.
pub fn move_cross_volume_safe(
    src: &Path,
    dst: &Path,
    always_fallback: bool,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if crate::os_env::metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match rename_posix_or_std(src, dst) {
        Ok(()) => return Ok(()),
        Err(e) if !always_fallback && e.raw_os_error() != Some(17) => return Err(e),
        Err(_) => {}
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for ent in std::fs::read_dir(src)? {
            let ent = ent?;
            let em = std::fs::symlink_metadata(ent.path())?;
            if crate::os_env::metadata_is_reparse_or_symlink(&em) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing nested symlink/reparse point",
                ));
            }
            move_cross_volume_safe(&ent.path(), &dst.join(ent.file_name()), true)?;
        }
        delete_path_posix_or_clear_readonly(src)?;
    } else {
        std::fs::copy(src, dst)?;
        delete_path_posix_or_clear_readonly(src)?;
    }
    Ok(())
}

fn probe_locking_labels(path: &Path) -> Vec<String> {
    crate::lock_probe::query_locking_processes(path, 4)
        .into_iter()
        .map(|p| format!("{}({})", p.app_name, p.pid))
        .collect()
}

fn quarantine_tree_resilient_inner(
    src: &Path,
    dst: &Path,
    report: &mut QuarantineTransferReport,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if crate::os_env::metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        let entries = match std::fs::read_dir(src) {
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
            let child_src = ent.path();
            let child_dst = dst.join(ent.file_name());
            quarantine_tree_resilient_inner(&child_src, &child_dst, report)?;
        }
        if let Err(e) = delete_path_posix_or_clear_readonly(src) {
            if !matches!(e.raw_os_error(), Some(5 | 32 | 145)) {
                return Err(e);
            }
        }
    } else {
        let op_res = std::fs::copy(src, dst).and_then(|_| delete_path_posix_or_clear_readonly(src));
        match op_res {
            Ok(()) => {
                report.moved_files += 1;
            }
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
                // Clean up copied destination stub if deleting `src` failed due to a lock.
                if dst.exists() {
                    let _ = delete_path_posix_or_clear_readonly(dst);
                }
                report.skipped_locked.push(QuarantineLockedItem {
                    path: src.to_path_buf(),
                    os_error: e.raw_os_error().unwrap_or(5),
                    locking_processes: probe_locking_labels(src),
                });
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Move `src` -> `dst` into quarantine with POSIX semantics and per-file lock isolation.
/// Unlike [`move_cross_volume_safe`], an individual locked (`os error 5` / `32`) child file
/// is attributed via Restart Manager and skipped instead of aborting the entire batch.
pub fn move_to_quarantine_resilient(
    src: &Path,
    dst: &Path,
) -> std::io::Result<QuarantineTransferReport> {
    let meta = std::fs::symlink_metadata(src)?;
    if crate::os_env::metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match rename_posix_or_std(src, dst) {
        Ok(()) => {
            return Ok(QuarantineTransferReport {
                moved_files: 1,
                skipped_locked: Vec::new(),
            });
        }
        Err(e) if matches!(e.raw_os_error(), Some(5 | 17 | 32)) => {}
        Err(e) => return Err(e),
    }
    let mut report = QuarantineTransferReport::default();
    quarantine_tree_resilient_inner(src, dst, &mut report)?;
    Ok(report)
}

/// Iteratively collect `.pdb` symbol files beneath `dir` (skipping `.git` and optionally Cargo scratch subdirs).
pub fn collect_pdb_files_in(dir: &Path, allow_cargo_scratch: bool, hits: &mut Vec<String>) {
    const MAX_PDB_SCAN_DEPTH: usize = 512;
    let mut stack: Vec<(PathBuf, usize, bool)> = vec![(dir.to_path_buf(), 0, allow_cargo_scratch)];
    while let Some((cur, depth, check_cargo_scratch)) = stack.pop() {
        let cur_fs = extended_path_if_long(&cur);
        let Ok(rd) = std::fs::read_dir(cur_fs.as_ref()) else {
            continue;
        };
        let is_cargo_profile = check_cargo_scratch
            && (cur_fs.join("deps").is_dir() || cur_fs.join(".cargo-lock").is_file());
        for ent in rd.flatten() {
            let p = ent.path();
            if ent.file_type().is_ok_and(|t| t.is_dir()) {
                let name_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if name_low == ".git" || depth >= MAX_PDB_SCAN_DEPTH {
                    continue;
                }
                if is_cargo_profile
                    && matches!(
                        name_low.as_str(),
                        "build" | "deps" | "incremental" | ".fingerprint" | "examples"
                    )
                {
                    continue;
                }
                stack.push((p, depth + 1, false));
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
            {
                hits.push(p.display().to_string());
            }
        }
    }
}

/// Fail-closed check refusing any `.pdb` symbol file under `dir`.
pub fn check_no_pdbs_in(dir: &Path, allow_cargo_scratch: bool) -> Result<()> {
    let mut hits = Vec::new();
    collect_pdb_files_in(dir, allow_cargo_scratch, &mut hits);
    if let Some(first) = hits.first() {
        return Err(MaintError::InvalidConfig(format!(
            "refusing deployment containing .pdb symbol file: {first}"
        )));
    }
    Ok(())
}

/// Probe a CLI executable's `--version` token as a strict [`maint_core::SemVer3`].
pub fn probe_cli_version(exe: &Path) -> Result<maint_core::SemVer3> {
    let out = crate::os_env::hidden_command(exe)
        .arg("--version")
        .output()
        .map_err(|source| MaintError::IoPath {
            path: exe.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(MaintError::ExternalCommand {
            cmd: format!("{} --version", exe.display()),
            exit_code: out.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let token = txt.split_whitespace().last().unwrap_or("");
    maint_core::SemVer3::parse_strict(token).map_err(|e| {
        MaintError::InvalidConfig(format!(
            "invalid --version output from {}: {:?} ({e})",
            exe.display(),
            txt.trim()
        ))
    })
}

/// Probe a Windows PE binary's embedded `FileVersion` and verify CLI `--version` parity when executable at current IL.
pub fn probe_binary_version(exe: &Path) -> Result<maint_core::SemVer3> {
    if let Some(pe_ver_str) = crate::pe_audit::read_pe_file_version(exe) {
        let pe_ver = maint_core::SemVer3::parse_strict(&pe_ver_str).map_err(|e| {
            MaintError::InvalidConfig(format!(
                "invalid PE FileVersion resource in {}: {:?} ({e})",
                exe.display(),
                pe_ver_str
            ))
        })?;
        let is_sys_daemon = exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
            n.eq_ignore_ascii_case(maint_core::config::catalog::BIN_MAINTD_SYS_EXE)
        });
        if !is_sys_daemon || crate::os_env::is_current_process_admin() {
            let cli_ver = probe_cli_version(exe)?;
            if cli_ver != pe_ver {
                return Err(MaintError::InvalidConfig(format!(
                    "version drift inside {}: PE FileVersion={pe_ver}, CLI --version={cli_ver}",
                    exe.display()
                )));
            }
        }
        return Ok(pe_ver);
    }
    probe_cli_version(exe)
}
