//! Raw WinTrust & Catalog FFI declarations linked via `raw-dylib +verbatim`.

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::{BOOL, GUID};

#[repr(C)]
pub(super) struct RawWinTrustFileInfo {
    pub cb_struct: u32,
    pub pcwsz_file_path: *const u16,
    pub h_file: HANDLE,
    pub pg_known_subject: *mut GUID,
}

#[repr(C)]
pub(super) struct RawWinTrustCatalogInfo {
    pub cb_struct: u32,
    pub dw_catalog_version: u32,
    pub pcwsz_catalog_file_path: *const u16,
    pub pcwsz_member_tag: *const u16,
    pub pcwsz_member_file_path: *const u16,
    pub h_member_file: HANDLE,
    pub pb_calculated_file_hash: *mut u8,
    pub cb_calculated_file_hash: u32,
    pub pc_catalog_context: *mut core::ffi::c_void,
    pub h_cat_admin: isize,
}

#[repr(C)]
pub(super) union RawWinTrustUnion {
    pub p_file: *mut RawWinTrustFileInfo,
    pub p_catalog: *mut RawWinTrustCatalogInfo,
}

#[repr(C)]
pub(super) struct RawWinTrustData {
    pub cb_struct: u32,
    pub p_policy_callback_data: *mut core::ffi::c_void,
    pub p_sip_client_data: *mut core::ffi::c_void,
    pub dw_ui_choice: u32,
    pub fdw_revocation_checks: u32,
    pub dw_union_choice: u32,
    pub subject: RawWinTrustUnion,
    pub dw_state_action: u32,
    pub h_wvt_state_data: HANDLE,
    pub pwsz_url_reference: *mut u16,
    pub dw_prov_flags: u32,
    pub dw_ui_context: u32,
    pub p_signature_settings: *mut core::ffi::c_void,
}

#[repr(C)]
pub(super) struct RawCatalogInfo {
    pub cb_struct: u32,
    pub wsz_catalog_file: [u16; 260],
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<RawWinTrustFileInfo>() == 32);
    assert!(core::mem::size_of::<RawWinTrustCatalogInfo>() == 72);
    assert!(core::mem::size_of::<RawWinTrustData>() == 88);
    assert!(core::mem::size_of::<RawCatalogInfo>() == 524);
};

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented Windows `wintrust.dll` Authenticode/Catalog ABIs.
#[link(name = "wintrust.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    pub(super) fn WinVerifyTrust(
        hwnd: HANDLE,
        pg_action_id: *mut GUID,
        p_wvt_data: *mut core::ffi::c_void,
    ) -> i32;
    pub(super) fn CryptCATAdminAcquireContext2(
        ph_cat_admin: *mut isize,
        pg_subsystem: *const GUID,
        pwsz_hash_algorithm: *const u16,
        p_strong_hash_policy: *const core::ffi::c_void,
        dw_flags: u32,
    ) -> BOOL;
    pub(super) fn CryptCATAdminReleaseContext(h_cat_admin: isize, dw_flags: u32) -> BOOL;
    pub(super) fn CryptCATAdminCalcHashFromFileHandle2(
        h_cat_admin: isize,
        h_file: HANDLE,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> BOOL;
    pub(super) fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: isize,
        pb_hash: *const u8,
        cb_hash: u32,
        dw_flags: u32,
        ph_prev_cat_info: *mut isize,
    ) -> isize;
    pub(super) fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: isize,
        h_cat_info: isize,
        dw_flags: u32,
    ) -> BOOL;
    pub(super) fn CryptCATCatalogInfoFromContext(
        h_cat_info: isize,
        ps_cat_info: *mut RawCatalogInfo,
        dw_flags: u32,
    ) -> BOOL;
}

pub(super) struct CatAdminGuard(pub isize);

impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: releases context obtained from `CryptCATAdminAcquireContext2`.
            unsafe {
                let _ = CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
}
