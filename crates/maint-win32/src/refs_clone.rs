use crate::filesystem_ntfs::is_refs_volume_path;
use crate::os_env::to_wide_nul;
use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE};
use windows_sys::Win32::System::IO::DeviceIoControl;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: closes a valid Win32 handle obtained from `CreateFileW`.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Outcome of attempting a ReFS Copy-on-Write block clone (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefsCloneOutcome {
    Cloned {
        logical_bytes: u64,
        cluster_bytes: u64,
    },
    SkippedUnsupported(&'static str),
}

fn normalized_drive_root(path: &Path) -> Option<String> {
    let abs = std::path::absolute(path).ok()?;
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some(format!("{}:\\", (b[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn query_cluster_bytes(drive_root: &str) -> Option<u64> {
    let wide = to_wide_nul(drive_root);
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_clusters = 0u32;
    let mut total_clusters = 0u32;
    // SAFETY: `wide` is NUL-terminated drive root path; out pointers point to local `u32`s.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            wide.as_ptr(),
            &mut spc,
            &mut bps,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if ok == 0 || spc == 0 || bps == 0 {
        None
    } else {
        Some(u64::from(spc).saturating_mul(u64::from(bps)))
    }
}

/// Zero-copy ReFS Copy-on-Write block clone (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`):
/// shares physical allocation clusters from `src` into equal-length `dst` while keeping independent paths.
/// Safely returns `SkippedUnsupported` on non-ReFS volumes (e.g., NTFS), cross-drive pairs, or reparse points.
pub fn clone_file_extents_refs(src: &Path, dst: &Path) -> Result<RefsCloneOutcome> {
    let Some(src_drv) = normalized_drive_root(src) else {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "unrecognized_src_drive",
        ));
    };
    let Some(dst_drv) = normalized_drive_root(dst) else {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "unrecognized_dst_drive",
        ));
    };
    if !src_drv.eq_ignore_ascii_case(&dst_drv) {
        return Ok(RefsCloneOutcome::SkippedUnsupported("cross_volume"));
    }
    if !is_refs_volume_path(src) {
        return Ok(RefsCloneOutcome::SkippedUnsupported("not_refs_volume"));
    }
    let Some(cluster_bytes) = query_cluster_bytes(&src_drv) else {
        return Ok(RefsCloneOutcome::SkippedUnsupported("unknown_cluster_size"));
    };

    let src_meta = std::fs::symlink_metadata(src).map_err(|source| MaintError::IoPath {
        path: src.to_path_buf(),
        source,
    })?;
    let dst_meta = std::fs::symlink_metadata(dst).map_err(|source| MaintError::IoPath {
        path: dst.to_path_buf(),
        source,
    })?;
    {
        use std::os::windows::fs::MetadataExt;
        if !src_meta.is_file()
            || !dst_meta.is_file()
            || (src_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (dst_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Ok(RefsCloneOutcome::SkippedUnsupported("not_regular_files"));
        }
    }

    let len = src_meta.len();
    if len == 0 || len != dst_meta.len() {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "size_mismatch_or_empty",
        ));
    }

    let src_w = to_wide_nul(src);
    // SAFETY: `src_w` is NUL-terminated UTF-16 path; opens read-only with permissive sharing.
    let src_raw = unsafe {
        CreateFileW(
            src_w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if src_raw == INVALID_HANDLE_VALUE {
        return Ok(RefsCloneOutcome::SkippedUnsupported("open_src_failed"));
    }
    let src_h = OwnedHandle(src_raw);

    let dst_w = to_wide_nul(dst);
    // SAFETY: `dst_w` is NUL-terminated UTF-16 path; requests write-data for extent remapping.
    let dst_raw = unsafe {
        CreateFileW(
            dst_w.as_ptr(),
            FILE_GENERIC_READ | FILE_WRITE_DATA,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if dst_raw == INVALID_HANDLE_VALUE {
        return Ok(RefsCloneOutcome::SkippedUnsupported("open_dst_failed"));
    }
    let dst_h = OwnedHandle(dst_raw);

    let aligned_bytes = len.next_multiple_of(cluster_bytes);
    let Ok(byte_count) = i64::try_from(aligned_bytes) else {
        return Ok(RefsCloneOutcome::SkippedUnsupported("file_too_large"));
    };

    let mut req = DUPLICATE_EXTENTS_DATA {
        FileHandle: src_h.0,
        SourceFileOffset: 0,
        TargetFileOffset: 0,
        ByteCount: byte_count,
    };
    let mut returned = 0u32;
    // SAFETY: `dst_h` and `src_h` are open Win32 file handles on the same ReFS volume, and
    // `req` matches the kernel `DUPLICATE_EXTENTS_DATA` ABI expected by `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.
    let ok = unsafe {
        DeviceIoControl(
            dst_h.0,
            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            (&raw mut req).cast(),
            size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: immediate Win32 GetLastError after DeviceIoControl failure.
        let _err = unsafe { GetLastError() };
        return Ok(RefsCloneOutcome::SkippedUnsupported("ioctl_rejected"));
    }

    Ok(RefsCloneOutcome::Cloned {
        logical_bytes: len,
        cluster_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_file_extents_skips_cleanly_on_non_refs_or_mismatched_files() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let a = td.path().join("a.bin");
        let b = td.path().join("b.bin");
        let payload = vec![0x5Au8; 128 * 1024];
        assert!(std::fs::write(&a, &payload).is_ok());
        assert!(std::fs::write(&b, &payload).is_ok());

        let res = clone_file_extents_refs(&a, &b);
        assert!(res.is_ok(), "unexpected error: {res:?}");
        if let Ok(outcome) = res {
            if is_refs_volume_path(td.path()) {
                assert!(matches!(outcome, RefsCloneOutcome::Cloned { .. }));
            } else {
                assert!(matches!(
                    outcome,
                    RefsCloneOutcome::SkippedUnsupported("not_refs_volume")
                ));
            }
        }
    }
}
