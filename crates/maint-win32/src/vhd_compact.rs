use crate::filesystem_ntfs::{get_physical_file_size, is_file_locked};
use crate::os_env::to_wide_nul;
use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::Vhd::{
    CompactVirtualDisk, OpenVirtualDisk, COMPACT_VIRTUAL_DISK_FLAG_NONE,
    COMPACT_VIRTUAL_DISK_PARAMETERS, COMPACT_VIRTUAL_DISK_VERSION_1, OPEN_VIRTUAL_DISK_FLAG_NONE,
    VIRTUAL_DISK_ACCESS_ATTACH_RO, VIRTUAL_DISK_ACCESS_METAOPS, VIRTUAL_STORAGE_TYPE,
    VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};

struct VhdHandleGuard(HANDLE);

impl Drop for VhdHandleGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: owns valid virtual disk handle returned by `OpenVirtualDisk`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Outcome of an in-process Win32 `virtdisk.dll` offline VHDX compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdCompactResult {
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub reclaimed_bytes: u64,
    pub method: &'static str,
}

/// Compact a detached `.vhdx` image natively via `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk`),
/// eliminating external `diskpart.exe` temp scripts. Returns `Err` if file is locked or unsupported.
pub fn compact_vhdx_native(vhdx_path: &Path) -> Result<VhdCompactResult> {
    if !vhdx_path.is_file()
        || !vhdx_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
    {
        return Err(MaintError::InvalidConfig(format!(
            "compact_vhdx_native requires an existing .vhdx file: {}",
            vhdx_path.display()
        )));
    }
    if is_file_locked(vhdx_path) {
        return Err(MaintError::Win32 {
            api: "compact_vhdx_native(locked)",
            code: 32, // ERROR_SHARING_VIOLATION
            detail: vhdx_path.display().to_string(),
        });
    }

    let before_bytes = get_physical_file_size(vhdx_path).unwrap_or(0);
    let wide = to_wide_nul(vhdx_path);
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let mut handle: HANDLE = INVALID_HANDLE_VALUE;
    let access = VIRTUAL_DISK_ACCESS_METAOPS | VIRTUAL_DISK_ACCESS_ATTACH_RO;
    // SAFETY: valid VHDX storage descriptor, NUL-terminated UTF-16 path, valid out handle pointer.
    let open_rc = unsafe {
        OpenVirtualDisk(
            &storage_type,
            wide.as_ptr(),
            access,
            OPEN_VIRTUAL_DISK_FLAG_NONE,
            std::ptr::null(),
            &mut handle,
        )
    };
    if open_rc != ERROR_SUCCESS || handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(MaintError::Win32 {
            api: "OpenVirtualDisk",
            code: open_rc,
            detail: vhdx_path.display().to_string(),
        });
    }
    let _guard = VhdHandleGuard(handle);

    let params = COMPACT_VIRTUAL_DISK_PARAMETERS {
        Version: COMPACT_VIRTUAL_DISK_VERSION_1,
        ..Default::default()
    };
    // SAFETY: `handle` opened with `VIRTUAL_DISK_ACCESS_METAOPS | VIRTUAL_DISK_ACCESS_ATTACH_RO`; params Version1 zero-reserved.
    let cmp_rc = unsafe {
        CompactVirtualDisk(
            handle,
            COMPACT_VIRTUAL_DISK_FLAG_NONE,
            &params,
            std::ptr::null(),
        )
    };
    if cmp_rc != ERROR_SUCCESS {
        return Err(MaintError::Win32 {
            api: "CompactVirtualDisk",
            code: cmp_rc,
            detail: vhdx_path.display().to_string(),
        });
    }
    drop(_guard);

    let after_bytes = get_physical_file_size(vhdx_path).unwrap_or(before_bytes);
    Ok(VhdCompactResult {
        before_bytes,
        after_bytes,
        reclaimed_bytes: before_bytes.saturating_sub(after_bytes),
        method: "virtdisk_native",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_vhdx_native_rejects_non_vhdx_or_missing_safely() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let txt = td.path().join("not_a_disk.txt");
        let _ = std::fs::write(&txt, b"hello");
        assert!(compact_vhdx_native(&txt).is_err());
        let missing = td.path().join("missing.vhdx");
        assert!(compact_vhdx_native(&missing).is_err());
    }
}
