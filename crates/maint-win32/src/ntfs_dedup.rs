//! Safe immutable NTFS same-volume hardlink deduplication for frozen read-only artifacts.
//! Never mutates active/locked files or ReFS volumes (which use CoW block cloning instead).

use crate::filesystem_ntfs::{
    clear_readonly_attr, is_file_locked, is_refs_volume_path, normalized_drive_prefix_upper,
    query_file_identity,
};
use maint_core::error::{MaintError, Result};
use maint_core::sync::sha256_file_raw;
use std::fs::{self};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
};

/// Outcome of attempting safe immutable NTFS hardlink deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtfsImmutableLinkOutcome {
    Linked { saved_bytes: u64 },
    Skipped(&'static str),
}

/// Replace `duplicate` with a hard link to `canonical` after enforcing same-volume NTFS,
/// unlock, byte-for-byte SHA-256 equality, and `FILE_ATTRIBUTE_READONLY` guards.
pub fn link_immutable_duplicate_ntfs(
    canonical: &Path,
    duplicate: &Path,
) -> Result<NtfsImmutableLinkOutcome> {
    link_immutable_duplicate_ntfs_impl(canonical, duplicate, None)
}

/// Variant of [`link_immutable_duplicate_ntfs`] for callers (such as 3-stage `dedup`) that already
/// completed a full cryptographic hash verification: skips the redundant second SHA-256 pass while
/// still verifying `len` and both `last_write_time` stamps immediately before linking.
pub fn link_immutable_duplicate_ntfs_preverified(
    canonical: &Path,
    duplicate: &Path,
    expected_len: u64,
    canonical_write_ft: u64,
    duplicate_write_ft: u64,
) -> Result<NtfsImmutableLinkOutcome> {
    link_immutable_duplicate_ntfs_impl(
        canonical,
        duplicate,
        Some((expected_len, canonical_write_ft, duplicate_write_ft)),
    )
}

fn link_immutable_duplicate_ntfs_impl(
    canonical: &Path,
    duplicate: &Path,
    preverified: Option<(u64, u64, u64)>,
) -> Result<NtfsImmutableLinkOutcome> {
    if canonical == duplicate {
        return Ok(NtfsImmutableLinkOutcome::Skipped("same_path"));
    }
    let Some(c_drv) = normalized_drive_prefix_upper(canonical) else {
        return Ok(NtfsImmutableLinkOutcome::Skipped("unrecognized_src_drive"));
    };
    let Some(d_drv) = normalized_drive_prefix_upper(duplicate) else {
        return Ok(NtfsImmutableLinkOutcome::Skipped("unrecognized_dst_drive"));
    };
    if !c_drv.eq_ignore_ascii_case(&d_drv) {
        return Ok(NtfsImmutableLinkOutcome::Skipped("cross_volume"));
    }
    if is_refs_volume_path(canonical) {
        return Ok(NtfsImmutableLinkOutcome::Skipped("use_refs_clone_on_refs"));
    }

    let c_meta = fs::symlink_metadata(canonical).map_err(|source| MaintError::IoPath {
        path: canonical.to_path_buf(),
        source,
    })?;
    let d_meta = fs::symlink_metadata(duplicate).map_err(|source| MaintError::IoPath {
        path: duplicate.to_path_buf(),
        source,
    })?;
    let blocked_mask = FILE_ATTRIBUTE_REPARSE_POINT
        | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK
        | crate::constants::FILE_ATTR_ENCRYPTED_U32;
    if !c_meta.is_file()
        || !d_meta.is_file()
        || (c_meta.file_attributes() & blocked_mask) != 0
        || (d_meta.file_attributes() & blocked_mask) != 0
    {
        return Ok(NtfsImmutableLinkOutcome::Skipped("non_regular_or_reparse"));
    }
    if c_meta.len() == 0 || c_meta.len() != d_meta.len() {
        return Ok(NtfsImmutableLinkOutcome::Skipped("length_mismatch"));
    }
    if let (Some(c_id), Some(d_id)) = (
        query_file_identity(canonical),
        query_file_identity(duplicate),
    ) {
        if c_id == d_id {
            return Ok(NtfsImmutableLinkOutcome::Skipped("already_hardlinked"));
        }
    }
    if is_file_locked(canonical) || is_file_locked(duplicate) {
        return Ok(NtfsImmutableLinkOutcome::Skipped("file_locked"));
    }

    let verified_fresh = matches!(
        preverified,
        Some((exp_len, exp_c_ft, exp_d_ft))
            if exp_len == c_meta.len()
                && exp_c_ft == c_meta.last_write_time()
                && exp_d_ft == d_meta.last_write_time()
    );
    if !verified_fresh {
        let (c_hash, c_hashed_len) = sha256_file_raw(canonical)?;
        let (d_hash, d_hashed_len) = sha256_file_raw(duplicate)?;
        if c_hashed_len != d_hashed_len || c_hash != d_hash {
            return Ok(NtfsImmutableLinkOutcome::Skipped("content_mismatch"));
        }
    }

    // Freeze canonical target as read-only before linking so normal writers cannot mutate shared link data.
    if (c_meta.file_attributes() & FILE_ATTRIBUTE_READONLY) == 0 {
        let mut perms = c_meta.permissions();
        perms.set_readonly(true);
        fs::set_permissions(canonical, perms).map_err(|source| MaintError::IoPath {
            path: canonical.to_path_buf(),
            source,
        })?;
    }

    let Some(parent) = duplicate.parent() else {
        return Ok(NtfsImmutableLinkOutcome::Skipped("no_parent_dir"));
    };
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_link = parent.join(format!(".maint_hl_tmp_{}_{}", std::process::id(), nonce));
    let tmp_bak = parent.join(format!(".maint_hl_bak_{}_{}", std::process::id(), nonce));

    fs::hard_link(canonical, &tmp_link).map_err(|source| MaintError::IoPath {
        path: tmp_link.clone(),
        source,
    })?;
    // Make writable temporarily if needed to move duplicate aside safely.
    clear_readonly_attr(duplicate, d_meta.file_attributes());
    if let Err(err) = fs::rename(duplicate, &tmp_bak) {
        let _ = fs::remove_file(&tmp_link);
        return Err(MaintError::IoPath {
            path: duplicate.to_path_buf(),
            source: err,
        });
    }
    if let Err(err) = fs::rename(&tmp_link, duplicate) {
        let _ = fs::rename(&tmp_bak, duplicate);
        let _ = fs::remove_file(&tmp_link);
        return Err(MaintError::IoPath {
            path: duplicate.to_path_buf(),
            source: err,
        });
    }
    let _ = fs::remove_file(&tmp_bak);
    Ok(NtfsImmutableLinkOutcome::Linked {
        saved_bytes: d_meta.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn immutable_hardlink_checks_content_and_locks() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        if is_refs_volume_path(root) {
            return;
        }
        let a = root.join("a.bin");
        let b = root.join("b.bin");
        let c = root.join("c.bin");
        let _ = fs::write(&a, vec![0x5A; 16 * 1024]);
        let _ = fs::write(&b, vec![0x5A; 16 * 1024]);
        let _ = fs::write(&c, vec![0x5B; 16 * 1024]);

        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &c).ok(),
            Some(NtfsImmutableLinkOutcome::Skipped("content_mismatch"))
        );

        {
            let Ok(_lock) = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&b)
            else {
                return;
            };
            assert_eq!(
                link_immutable_duplicate_ntfs(&a, &b).ok(),
                Some(NtfsImmutableLinkOutcome::Skipped("file_locked"))
            );
        }

        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &b).ok(),
            Some(NtfsImmutableLinkOutcome::Linked {
                saved_bytes: 16 * 1024
            })
        );
        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &b).ok(),
            Some(NtfsImmutableLinkOutcome::Skipped("already_hardlinked"))
        );
        assert!(fs::metadata(&a).is_ok_and(|m| m.permissions().readonly()));
        assert_eq!(fs::read(&b).map(|v| v.len()).ok(), Some(16 * 1024));

        // Preverified hardlink validates metadata & timestamp atomically without re-hashing
        let d = root.join("d.bin");
        let _ = fs::write(&d, vec![0x5A; 16 * 1024]);
        let m_a = fs::metadata(&a).ok();
        let m_d = fs::metadata(&d).ok();
        if let (Some(ma), Some(md)) = (m_a, m_d) {
            assert_eq!(
                link_immutable_duplicate_ntfs_preverified(
                    &a,
                    &d,
                    ma.len(),
                    ma.last_write_time(),
                    md.last_write_time(),
                )
                .ok(),
                Some(NtfsImmutableLinkOutcome::Linked {
                    saved_bytes: 16 * 1024
                })
            );
        }
    }
}
