//! Lightweight NTFS USN Change Journal cursor query (`FSCTL_QUERY_USN_JOURNAL`, `<0.1 ms` metadata IOCTL).
//! Inspired by WizTree/Everything: detects volume churn without walking the filesystem or scanning MFT.

use crate::os_env::to_wide_nul;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, USN_JOURNAL_DATA_V0};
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
