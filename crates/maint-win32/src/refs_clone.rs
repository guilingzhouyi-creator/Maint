use crate::filesystem_ntfs::{
    handles_share_same_extents, is_refs_volume_path, normalized_drive_root_upper,
    query_volume_cluster_bytes, to_extended_wide,
};
use crate::os_env::OwnedWinHandle as OwnedHandle;
use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_WRITE_DATA, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// Outcome of attempting a ReFS Copy-on-Write block clone (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefsCloneOutcome {
    Cloned {
        logical_bytes: u64,
        cluster_bytes: u64,
    },
    SkippedUnsupported(&'static str),
}

/// Zero-copy ReFS Copy-on-Write block clone (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`):
/// shares physical allocation clusters from `src` into equal-length `dst` while keeping independent paths.
/// Safely returns `SkippedUnsupported` on non-ReFS volumes (e.g., NTFS), cross-drive pairs, cloud placeholders,
/// encrypted/sparse files, or files already sharing physical extents.
pub fn clone_file_extents_refs(src: &Path, dst: &Path) -> Result<RefsCloneOutcome> {
    let Some(src_drv) = normalized_drive_root_upper(src) else {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "unrecognized_src_drive",
        ));
    };
    let Some(dst_drv) = normalized_drive_root_upper(dst) else {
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
    let cluster_bytes = query_volume_cluster_bytes(src);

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
        let blocked_mask = FILE_ATTRIBUTE_REPARSE_POINT
            | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK
            | crate::constants::FILE_ATTR_SPARSE_U32
            | crate::constants::FILE_ATTR_ENCRYPTED_U32;
        if !src_meta.is_file()
            || !dst_meta.is_file()
            || (src_meta.file_attributes() & blocked_mask) != 0
            || (dst_meta.file_attributes() & blocked_mask) != 0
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

    let src_w = to_extended_wide(src);
    // SAFETY: `src_w` is NUL-terminated extended UTF-16 path; opens read-only denying concurrent writers during extent cloning.
    let src_raw = unsafe {
        CreateFileW(
            src_w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if src_raw == INVALID_HANDLE_VALUE || src_raw.is_null() {
        return Ok(RefsCloneOutcome::SkippedUnsupported("open_src_failed"));
    }
    let src_h = OwnedHandle(src_raw);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(src_h.0);

    let dst_w = to_extended_wide(dst);
    // SAFETY: `dst_w` is NUL-terminated extended UTF-16 path; requests write-data for extent remapping.
    let dst_raw = unsafe {
        CreateFileW(
            dst_w.as_ptr(),
            FILE_GENERIC_READ | FILE_WRITE_DATA,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if dst_raw == INVALID_HANDLE_VALUE || dst_raw.is_null() {
        return Ok(RefsCloneOutcome::SkippedUnsupported("open_dst_failed"));
    }
    let dst_h = OwnedHandle(dst_raw);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(dst_h.0);

    let mut src_info = BY_HANDLE_FILE_INFORMATION::default();
    let mut dst_info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: valid file handles and zero-initialized `BY_HANDLE_FILE_INFORMATION`.
    let got_info = unsafe {
        GetFileInformationByHandle(src_h.0, &mut src_info) != 0
            && GetFileInformationByHandle(dst_h.0, &mut dst_info) != 0
    };
    if !got_info {
        return Ok(RefsCloneOutcome::SkippedUnsupported("handle_stat_failed"));
    }
    if src_info.dwVolumeSerialNumber != dst_info.dwVolumeSerialNumber {
        return Ok(RefsCloneOutcome::SkippedUnsupported("cross_volume"));
    }
    let src_fid = ((src_info.nFileIndexHigh as u64) << 32) | (src_info.nFileIndexLow as u64);
    let dst_fid = ((dst_info.nFileIndexHigh as u64) << 32) | (dst_info.nFileIndexLow as u64);
    if src_fid != 0 && src_fid == dst_fid {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "same_file_or_hardlink",
        ));
    }
    let src_h_len = ((src_info.nFileSizeHigh as u64) << 32) | (src_info.nFileSizeLow as u64);
    let dst_h_len = ((dst_info.nFileSizeHigh as u64) << 32) | (dst_info.nFileSizeLow as u64);
    if src_h_len != len || dst_h_len != len {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "concurrent_modification",
        ));
    }
    if handles_share_same_extents(src_h.0, dst_h.0) {
        return Ok(RefsCloneOutcome::SkippedUnsupported(
            "already_shared_extents",
        ));
    }

    let aligned_bytes = len.next_multiple_of(cluster_bytes);
    let max_chunk_u64 = (4u64 * 1024 * 1024 * 1024).saturating_sub(cluster_bytes);
    let mut offset = 0u64;
    while offset < aligned_bytes {
        let chunk = (aligned_bytes - offset).min(max_chunk_u64);
        let Ok(offset_i64) = i64::try_from(offset) else {
            return Ok(RefsCloneOutcome::SkippedUnsupported("file_too_large"));
        };
        let Ok(chunk_i64) = i64::try_from(chunk) else {
            return Ok(RefsCloneOutcome::SkippedUnsupported("file_too_large"));
        };
        let mut req = DUPLICATE_EXTENTS_DATA {
            FileHandle: src_h.0,
            SourceFileOffset: offset_i64,
            TargetFileOffset: offset_i64,
            ByteCount: chunk_i64,
        };
        let mut returned = 0u32;
        // SAFETY: `dst_h` and `src_h` are open Win32 file handles on the same ReFS volume, and
        // `req` respects the `< 4 GiB` per-IOCTL limit with cluster-aligned offsets.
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
        offset = offset.saturating_add(chunk);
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
