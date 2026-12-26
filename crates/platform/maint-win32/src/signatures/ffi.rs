//! Raw WinTrust & Catalog FFI declarations linked via `raw-dylib +verbatim`.

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::{BOOL, GUID};

pub(super) const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
pub(super) const ERROR_NOT_FOUND: u32 = 1168;
pub(super) const S_OK: i32 = 0;
pub(super) const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
pub(super) const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
pub(super) const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
pub(super) const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;
pub(super) const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
pub(super) const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
pub(super) const CERT_E_UNTRUSTEDTESTROOT: i32 = 0x800B_010D_u32 as i32;
pub(super) const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
pub(super) const CRYPT_E_REVOKED: i32 = 0x8009_2010_u32 as i32;

pub(super) const WTD_UI_NONE: u32 = 2;
pub(super) const WTD_REVOKE_NONE: u32 = 0;
pub(super) const WTD_CHOICE_FILE: u32 = 1;
pub(super) const WTD_CHOICE_CATALOG: u32 = 2;
pub(super) const WTD_STATEACTION_VERIFY: u32 = 1;
pub(super) const WTD_STATEACTION_CLOSE: u32 = 2;
pub(super) const WTD_REVOCATION_CHECK_NONE: u32 = 0x0010;
pub(super) const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;
pub(super) const WTD_DISABLE_MD2_MD4: u32 = 0x2000;

pub(super) const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00aa_c56b,
    data2: 0xcd44,
    data3: 0x11d0,
    data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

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
