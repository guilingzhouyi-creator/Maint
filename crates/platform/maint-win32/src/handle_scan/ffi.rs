//! Raw NT & Win32 FFI bindings and bounded handle-table snapshot helpers (`raw-dylib +verbatim`).

use crate::handles::close_raw_handle;
use crate::nt_constants::{
    MAX_PROC_HANDLE_BUF_BYTES, MAX_SYS_HANDLE_BUF_BYTES, PROCESS_HANDLE_INFO_CLASS,
    SYSTEM_EXTENDED_HANDLE_INFO_CLASS,
};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, STATUS_INFO_LENGTH_MISMATCH};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawSystemHandleEntryEx {
    pub object: usize,
    pub unique_process_id: usize,
    pub handle_value: usize,
    pub granted_access: u32,
    pub creator_back_trace_index: u16,
    pub object_type_index: u16,
    pub handle_attributes: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawProcessHandleEntry {
    pub handle_value: usize,
    pub handle_count: usize,
    pub pointer_count: usize,
    pub granted_access: u32,
    pub object_type_index: u32,
    pub handle_attributes: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RawFileIdInfo {
    pub volume_serial_number: u64,
    pub file_id: [u8; 16],
}

#[repr(C)]
pub(super) struct RawUnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
pub(super) struct RawObjectAttributes {
    pub length: u32,
    pub root_directory: HANDLE,
    pub object_name: *const RawUnicodeString,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality_of_service: *mut c_void,
}

#[repr(C)]
pub(super) struct RawIoStatusBlock {
    pub status_or_ptr: usize,
    pub information: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<RawSystemHandleEntryEx>() == 40);
    assert!(core::mem::size_of::<RawProcessHandleEntry>() == 40);
    assert!(core::mem::size_of::<RawFileIdInfo>() == 24);
    assert!(core::mem::size_of::<RawUnicodeString>() == 16);
    assert!(core::mem::size_of::<RawObjectAttributes>() == 48);
};

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented 64-bit Windows `ntdll.dll` native syscall ABIs.
#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    pub(super) fn NtQuerySystemInformation(
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
    pub(super) fn NtQueryInformationProcess(
        proc_handle: HANDLE,
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
    pub(super) fn NtQueryObject(
        handle: HANDLE,
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
    pub(super) fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const RawObjectAttributes,
        io_status_block: *mut RawIoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
}

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented Windows `kernel32.dll` public API ABIs.
#[link(name = "kernel32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    pub(super) fn DuplicateHandle(
        src_proc: HANDLE,
        src_handle: HANDLE,
        dst_proc: HANDLE,
        dst_handle: *mut HANDLE,
        desired_access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    pub(super) fn GetFileType(handle: HANDLE) -> u32;
    pub(super) fn QueryDosDeviceW(device_name: *const u16, target_path: *mut u16, max: u32) -> u32;
}

pub(super) struct HandleGuard(pub HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            close_raw_handle(self.0);
        }
    }
}

pub(super) fn query_self_process_handles() -> Result<Vec<u8>, String> {
    let mut cap = 64 * 1024usize;
    loop {
        let mut buf = vec![0u8; cap];
        let mut ret_len = 0u32;
        // SAFETY: current-process pseudo-handle and writable `buf` of length `cap`.
        let st = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                PROCESS_HANDLE_INFO_CLASS,
                buf.as_mut_ptr().cast(),
                cap as u32,
                &mut ret_len,
            )
        };
        if st >= 0 {
            let used = (ret_len as usize).min(cap);
            buf.truncate(used);
            return Ok(buf);
        }
        if st != STATUS_INFO_LENGTH_MISMATCH {
            return Err(format!(
                "NtQueryInformationProcess(51) failed: 0x{:08X}",
                st as u32
            ));
        }
        let next = (ret_len as usize)
            .saturating_add(16 * 1024)
            .max(cap.saturating_mul(2));
        if next > MAX_PROC_HANDLE_BUF_BYTES {
            return Err("process handle table exceeded safety cap".to_owned());
        }
        cap = next;
    }
}

pub(super) fn query_system_handles_ex() -> Result<Vec<u8>, String> {
    let mut cap = 2 * 1024 * 1024usize;
    loop {
        let mut buf = vec![0u8; cap];
        let mut ret_len = 0u32;
        // SAFETY: writable `buf` of length `cap` for `SystemExtendedHandleInformation (64)`.
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFO_CLASS,
                buf.as_mut_ptr().cast(),
                cap as u32,
                &mut ret_len,
            )
        };
        if st >= 0 {
            let used = (ret_len as usize).min(cap);
            buf.truncate(used);
            return Ok(buf);
        }
        if st != STATUS_INFO_LENGTH_MISMATCH {
            return Err(format!(
                "NtQuerySystemInformation(64) failed: 0x{:08X}",
                st as u32
            ));
        }
        let next = (ret_len as usize)
            .saturating_add(256 * 1024)
            .max(cap.saturating_mul(2));
        if next > MAX_SYS_HANDLE_BUF_BYTES {
            return Err("system handle table exceeded 128 MiB cap".to_owned());
        }
        cap = next;
    }
}
