//! Lightweight NTFS USN Change Journal cursor query (`FSCTL_QUERY_USN_JOURNAL`, `<0.1 ms` metadata IOCTL).
//! Inspired by WizTree/Everything: detects volume churn without walking the filesystem or scanning MFT.

use crate::os_env::to_wide_nul;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, OpenFileById, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
    USN_RECORD_V2,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UsnJournalHead {
    pub journal_id: u64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
}

/// Query NTFS USN Journal header (`<0.1 ms`) via `\\.\X:` without scanning `$MFT`.
/// Returns `None` gracefully on ReFS, unprivileged Medium-IL handles, or disabled USN journals.
#[must_use]
pub fn query_ntfs_usn_head(drive: &str) -> Option<UsnJournalHead> {
    let bytes = drive.trim().as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let vol_path = format!(r"\\.\{}:", (bytes[0] as char).to_ascii_uppercase());
    let wide = to_wide_nul(std::path::Path::new(&vol_path));
    // SAFETY: NUL-terminated volume device path opened read-only for metadata IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | windows_sys::Win32::Foundation::GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    let mut data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: `h` is open volume handle and `data` matches `USN_JOURNAL_DATA_V0`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_QUERY_USN_JOURNAL,
            std::ptr::null(),
            0,
            (&raw mut data).cast(),
            std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: closes valid handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok == 0 {
        return None;
    }
    Some(UsnJournalHead {
        journal_id: data.UsnJournalID,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
    })
}

/// Incremental dirty parent summary returned by [`read_usn_dirty_parents`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsnDirtySummary {
    pub journal_id: u64,
    pub next_usn: i64,
    pub records_read: usize,
    pub unique_parent_frns: Vec<u64>,
    pub dirty_paths: Vec<String>,
}

fn open_volume_handle(drive: &str) -> Option<HANDLE> {
    let bytes = drive.trim().as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let vol_path = format!(r"\\.\{}:", (bytes[0] as char).to_ascii_uppercase());
    let wide = to_wide_nul(std::path::Path::new(&vol_path));
    // SAFETY: NUL-terminated volume device path opened read-only for metadata/USN IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | windows_sys::Win32::Foundation::GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(h)
}

fn resolve_dir_frn_path(
    vol_handle: HANDLE,
    parent_frn: u64,
    wide_buf: &mut Vec<u16>,
) -> Option<String> {
    if wide_buf.len() < 512 {
        wide_buf.resize(512, 0);
    }
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: 0, // FileIdType (8-byte i64)
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: parent_frn as i64,
        },
    };
    // SAFETY: `vol_handle` is open volume handle, `desc` initialized to 8-byte FileId.
    let fh = unsafe {
        OpenFileById(
            vol_handle,
            &desc,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if fh == INVALID_HANDLE_VALUE || fh.is_null() {
        return None;
    }
    // SAFETY: `fh` is valid file handle; `wide_buf` writable buffer.
    let n =
        unsafe { GetFinalPathNameByHandleW(fh, wide_buf.as_mut_ptr(), wide_buf.len() as u32, 0) }
            as usize;
    // SAFETY: closes handle opened above.
    unsafe {
        let _ = CloseHandle(fh);
    }
    if n == 0 || n >= wide_buf.len() {
        return None;
    }
    let raw = String::from_utf16_lossy(&wide_buf[..n]);
    Some(raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned())
}

/// High-IL incremental USN journal consumer (`FSCTL_READ_USN_JOURNAL`).
/// Collects changed parent directory FRNs & resolved DOS paths since `since_usn`; gracefully returns
/// `None` on unprivileged Medium-IL handles, ReFS, or wrapped journals.
#[must_use]
pub fn read_usn_dirty_parents(
    drive: &str,
    since_usn: i64,
    journal_id: u64,
    max_records: usize,
) -> Option<UsnDirtySummary> {
    let h = open_volume_handle(drive)?;
    let mut query = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: since_usn,
        ReasonMask: 0xFFFF_FFFF,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal_id,
    };
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    const SLAB_U64S: usize = 8192; // 64 KiB aligned buffer
    if raw_buf.len() < SLAB_U64S {
        raw_buf.resize(SLAB_U64S, 0);
    }
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    let mut cur_usn = since_usn;
    let mut records_read = 0usize;
    let mut frns: BTreeSet<u64> = BTreeSet::new();
    let rec_cap = max_records.clamp(16, 4096);

    loop {
        query.StartUsn = cur_usn;
        let mut ret = 0u32;
        // SAFETY: `h` open volume handle; `query` and `raw_buf` valid 8-byte aligned buffers.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_READ_USN_JOURNAL,
                (&raw const query).cast(),
                std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                raw_buf.as_mut_ptr().cast(),
                buf_bytes as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (ret as usize) <= 8 {
            if records_read == 0 && ok == 0 {
                // SAFETY: close volume handle on failure exit.
                unsafe {
                    let _ = CloseHandle(h);
                }
                return None;
            }
            break;
        }
        let valid_bytes = (ret as usize).min(buf_bytes);
        // SAFETY: `raw_buf` initialized for `valid_bytes`.
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let next_usn = i64::from_le_bytes([
            byte_view[0],
            byte_view[1],
            byte_view[2],
            byte_view[3],
            byte_view[4],
            byte_view[5],
            byte_view[6],
            byte_view[7],
        ]);
        if next_usn <= cur_usn {
            break;
        }
        cur_usn = next_usn;

        let mut off = 8usize;
        while off + std::mem::size_of::<USN_RECORD_V2>() <= valid_bytes {
            // SAFETY: alignment and bounds verified above.
            let rec = unsafe { &*(byte_view.as_ptr().add(off).cast::<USN_RECORD_V2>()) };
            let rlen = rec.RecordLength as usize;
            if rlen < 60 || off + rlen > valid_bytes {
                break;
            }
            if rec.MajorVersion == 2 {
                frns.insert(rec.ParentFileReferenceNumber);
            }
            records_read += 1;
            if records_read >= rec_cap || frns.len() >= 128 {
                break;
            }
            off += rlen;
        }
        if records_read >= rec_cap || frns.len() >= 128 || valid_bytes < buf_bytes / 2 {
            break;
        }
    }

    let mut wide_buf = maint_core::global_u16_scratch_pool().acquire();
    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    for &frn in frns.iter().take(48) {
        if let Some(p) = resolve_dir_frn_path(h, frn, &mut wide_buf) {
            dirty_set.insert(p);
            if dirty_set.len() >= 24 {
                break;
            }
        }
    }
    // SAFETY: closes valid volume handle.
    unsafe {
        let _ = CloseHandle(h);
    }

    Some(UsnDirtySummary {
        journal_id,
        next_usn: cur_usn,
        records_read,
        unique_parent_frns: frns.into_iter().collect(),
        dirty_paths: dirty_set.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usn_head_rejects_invalid_drive_without_panic() {
        assert!(query_ntfs_usn_head("").is_none());
        assert!(query_ntfs_usn_head("invalid").is_none());
        // On host C:, either returns valid head (when elevated) or None (Medium IL).
        let _ = query_ntfs_usn_head("C:");
    }
}
