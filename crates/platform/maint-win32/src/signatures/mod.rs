//! Offline, low-priority Authenticode & Windows system-catalog signature verification.
//!
//! Strictly forbids network revocation checks or chain downloads, skips UNC and cloud
//! placeholder (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) files, and pairs every
//! `WTD_STATEACTION_VERIFY` with `WTD_STATEACTION_CLOSE`. Uses `raw-dylib +verbatim` for
//! zero `Cargo.toml` / `Cargo.lock` churn across both MSVC and GNU toolchains.

mod ffi;

use self::ffi::{
    CatAdminGuard, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATCatalogInfoFromContext, RawCatalogInfo, RawWinTrustCatalogInfo, RawWinTrustData,
    RawWinTrustFileInfo, RawWinTrustUnion, WinVerifyTrust,
};
use crate::constants::{NT_EXTENDED_PREFIX, NT_EXTENDED_UNC_PREFIX};
use crate::hw_guard::BackgroundThreadPriorityGuard;
use crate::nt_constants::{
    CATALOG_HASH_ALGORITHMS, CERT_E_EXPIRED_HR, CERT_E_REVOKED_HR, CERT_E_UNTRUSTEDROOT_HR,
    CERT_E_UNTRUSTEDTESTROOT_HR, CRYPT_E_REVOKED_HR, ERROR_NOT_FOUND_U32, HRESULT_S_OK,
    INVALID_FILE_ATTRIBUTES_U32, TRUST_E_BAD_DIGEST_HR, TRUST_E_EXPLICIT_DISTRUST_HR,
    TRUST_E_NOSIGNATURE_HR, TRUST_E_SUBJECT_NOT_TRUSTED_HR, WINTRUST_ACTION_GENERIC_VERIFY_V2_GUID,
    WTD_CACHE_ONLY_URL_RETRIEVAL_U32, WTD_CHOICE_CATALOG_U32, WTD_CHOICE_FILE_U32,
    WTD_DISABLE_MD2_MD4_U32, WTD_REVOCATION_CHECK_NONE_U32, WTD_REVOKE_NONE_U32,
    WTD_STATEACTION_CLOSE_U32, WTD_STATEACTION_VERIFY_U32, WTD_UI_NONE_U32,
};
use crate::os_env::to_wide_nul;
use maint_core::{FileStamp, SignatureAuditPolicy, SignatureAuditResult, SignatureState};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_BASIC_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileBasicInfo, GetFileAttributesW, GetFileInformationByHandleEx,
};

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn is_unc_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with(NT_EXTENDED_UNC_PREFIX)
        || (s.starts_with(r"\\") && !s.starts_with(NT_EXTENDED_PREFIX))
}

fn is_under_system_root(path: &Path) -> bool {
    let sys_root = crate::os_env::cached_system_root();
    let p_low = path.to_string_lossy().to_ascii_lowercase();
    let r_low = sys_root.to_string_lossy().to_ascii_lowercase();
    let prefix = r_low.trim_end_matches('\\');
    if prefix.is_empty() {
        return false;
    }
    p_low
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

fn read_file_stamp(file: &File, size: u64) -> Option<FileStamp> {
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `file` is open and `basic` is initialized stack storage for `FileBasicInfo`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as HANDLE,
            FileBasicInfo,
            (&raw mut basic).cast(),
            core::mem::size_of::<FILE_BASIC_INFO>() as u32,
        ) != 0
    };
    ok.then_some(FileStamp {
        size,
        last_write_100ns: basic.LastWriteTime,
        change_time_100ns: basic.ChangeTime,
    })
}

fn pe_has_cert_table(file: &mut File, file_size: u64) -> bool {
    let mut dos = [0u8; 64];
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_exact(&mut dos).is_err() {
        return false;
    }
    if dos[0] != b'M' || dos[1] != b'Z' {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if e_lfanew < 64 || e_lfanew.saturating_add(24) > file_size {
        return false;
    }
    let mut pe = [0u8; 256];
    if file.seek(SeekFrom::Start(e_lfanew)).is_err() {
        return false;
    }
    let Ok(n) = file.read(&mut pe) else {
        return false;
    };
    if n < 24 || &pe[0..4] != b"PE\0\0" {
        return false;
    }
    let opt = &pe[24..n];
    if opt.len() < 2 {
        return false;
    }
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    let (rva_cnt_off, dd_off) = match magic {
        0x10b => (92usize, 96usize),   // PE32
        0x20b => (108usize, 112usize), // PE32+
        _ => return false,
    };
    let cert_off = dd_off + 4 * 8;
    if opt.len() < cert_off + 8 {
        return false;
    }
    let num_rvas = u32::from_le_bytes([
        opt[rva_cnt_off],
        opt[rva_cnt_off + 1],
        opt[rva_cnt_off + 2],
        opt[rva_cnt_off + 3],
    ]);
    if num_rvas <= 4 {
        return false;
    }
    let cert_addr = u32::from_le_bytes([
        opt[cert_off],
        opt[cert_off + 1],
        opt[cert_off + 2],
        opt[cert_off + 3],
    ]);
    let cert_size = u32::from_le_bytes([
        opt[cert_off + 4],
        opt[cert_off + 5],
        opt[cert_off + 6],
        opt[cert_off + 7],
    ]);
    cert_addr != 0 && cert_size != 0
}

fn map_wvt_result(hr: i32, good: SignatureState) -> SignatureState {
    match hr {
        HRESULT_S_OK => good,
        TRUST_E_NOSIGNATURE_HR => SignatureState::Unsigned,
        TRUST_E_BAD_DIGEST_HR => SignatureState::Modified,
        CERT_E_EXPIRED_HR => SignatureState::Expired,
        CERT_E_UNTRUSTEDROOT_HR
        | CERT_E_UNTRUSTEDTESTROOT_HR
        | CERT_E_REVOKED_HR
        | CRYPT_E_REVOKED_HR
        | TRUST_E_SUBJECT_NOT_TRUSTED_HR
        | TRUST_E_EXPLICIT_DISTRUST_HR => SignatureState::Untrusted,
        _ => SignatureState::Unconfirmed,
    }
}

fn run_wvt_offline(choice: u32, subject: RawWinTrustUnion, good: SignatureState) -> SignatureState {
    let mut data = RawWinTrustData {
        cb_struct: core::mem::size_of::<RawWinTrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE_U32,
        fdw_revocation_checks: WTD_REVOKE_NONE_U32,
        dw_union_choice: choice,
        subject,
        dw_state_action: WTD_STATEACTION_VERIFY_U32,
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null_mut(),
        dw_prov_flags: WTD_REVOCATION_CHECK_NONE_U32
            | WTD_CACHE_ONLY_URL_RETRIEVAL_U32
            | WTD_DISABLE_MD2_MD4_U32,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2_GUID;
    // SAFETY: `data` and `action` live across both `VERIFY` and mandatory paired `CLOSE`.
    let hr = unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast()) };
    let state = map_wvt_result(hr, good);
    data.dw_state_action = WTD_STATEACTION_CLOSE_U32;
    // SAFETY: releases provider state allocated during `WTD_STATEACTION_VERIFY`.
    unsafe {
        let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
    }
    state
}

fn check_catalogs_offline(path_w: &[u16], file: &File) -> SignatureState {
    let mut saw_error = false;
    for alg in CATALOG_HASH_ALGORITHMS {
        let alg_w = to_wide_nul(Path::new(alg));
        let mut admin = CatAdminGuard(0);
        // SAFETY: `alg_w` is NUL-terminated UTF-16 hash algorithm name.
        let ok = unsafe {
            CryptCATAdminAcquireContext2(
                &mut admin.0,
                std::ptr::null(),
                alg_w.as_ptr(),
                std::ptr::null(),
                0,
            ) != 0
        };
        if !ok {
            saw_error = true;
            continue;
        }
        let mut hash = [0u8; 64];
        let mut hash_len = hash.len() as u32;
        let h_file = file.as_raw_handle() as HANDLE;
        // SAFETY: `admin.0` valid, `h_file` open read handle, `hash` writable 64B buffer.
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin.0,
                h_file,
                &mut hash_len,
                hash.as_mut_ptr(),
                0,
            ) != 0
        };
        if !hashed || (hash_len as usize) > hash.len() {
            saw_error = true;
            continue;
        }
        let h_slice = &mut hash[..hash_len as usize];
        let mut tag = String::with_capacity(h_slice.len() * 2);
        for b in h_slice.iter() {
            let _ = core::fmt::Write::write_fmt(&mut tag, format_args!("{b:02X}"));
        }
        let tag_w = to_wide_nul(Path::new(&tag));
        let mut prev: isize = 0;
        loop {
            // SAFETY: `admin.0` valid; Windows releases non-zero `prev` and returns next handle.
            let cat = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    admin.0,
                    h_slice.as_ptr(),
                    h_slice.len() as u32,
                    0,
                    &mut prev,
                )
            };
            if cat == 0 {
                // SAFETY: inspect error immediately after catalog enumeration terminates.
                let err = unsafe { GetLastError() };
                if err != ERROR_NOT_FOUND_U32 {
                    saw_error = true;
                }
                break;
            }
            // Advance `prev` unconditionally so the next iteration releases this context cleanly.
            prev = cat;
            let mut info = RawCatalogInfo {
                cb_struct: core::mem::size_of::<RawCatalogInfo>() as u32,
                wsz_catalog_file: [0; 260],
            };
            // SAFETY: `cat` is valid catalog context; `info.cb_struct` initialized.
            let got = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 };
            if !got {
                saw_error = true;
                continue;
            }
            let mut subject = RawWinTrustCatalogInfo {
                cb_struct: core::mem::size_of::<RawWinTrustCatalogInfo>() as u32,
                dw_catalog_version: 2,
                pcwsz_catalog_file_path: info.wsz_catalog_file.as_ptr(),
                pcwsz_member_tag: tag_w.as_ptr(),
                pcwsz_member_file_path: path_w.as_ptr(),
                h_member_file: h_file,
                pb_calculated_file_hash: h_slice.as_mut_ptr(),
                cb_calculated_file_hash: h_slice.len() as u32,
                pc_catalog_context: std::ptr::null_mut(),
                h_cat_admin: admin.0,
            };
            let st = run_wvt_offline(
                WTD_CHOICE_CATALOG_U32,
                RawWinTrustUnion {
                    p_catalog: &mut subject,
                },
                SignatureState::Catalog,
            );
            if st.is_verified() {
                // SAFETY: returning early without looping back, so release `cat` explicitly.
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(admin.0, cat, 0);
                }
                return st;
            }
        }
    }
    if saw_error {
        SignatureState::Unknown
    } else {
        SignatureState::Unsigned
    }
}

/// Verify a local file's Authenticode or system-catalog signature strictly offline.
///
/// Uses background thread I/O priority while inspecting the file (never holding a lock).
#[must_use]
pub fn verify_file_signature_offline(
    path: &Path,
    policy: &SignatureAuditPolicy,
) -> SignatureAuditResult {
    let now = now_unix_ms();
    let unknown = |stamp: FileStamp| SignatureAuditResult {
        state: SignatureState::Unknown,
        signer_cn: None,
        stamp,
        checked_unix_ms: now,
    };
    if is_unc_path(path) {
        return unknown(FileStamp::default());
    }
    let path_w = to_wide_nul(path);
    // SAFETY: NUL-terminated UTF-16 path; avoids hydrating cloud placeholders.
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES_U32 || (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
        return unknown(FileStamp::default());
    }
    let _bg = BackgroundThreadPriorityGuard::enter(true);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    let Ok(mut file) = opts.open(path) else {
        return unknown(FileStamp::default());
    };
    let size = file.metadata().map_or(0, |m| m.len());
    let Some(stamp) = read_file_stamp(&file, size) else {
        return unknown(FileStamp::default());
    };
    let has_embedded = pe_has_cert_table(&mut file, size);
    let state = if has_embedded {
        let mut fi = RawWinTrustFileInfo {
            cb_struct: core::mem::size_of::<RawWinTrustFileInfo>() as u32,
            pcwsz_file_path: path_w.as_ptr(),
            h_file: file.as_raw_handle() as HANDLE,
            pg_known_subject: std::ptr::null_mut(),
        };
        let st = run_wvt_offline(
            WTD_CHOICE_FILE_U32,
            RawWinTrustUnion { p_file: &mut fi },
            SignatureState::Embedded,
        );
        if st == SignatureState::Unsigned {
            check_catalogs_offline(&path_w, &file)
        } else {
            st
        }
    } else if size <= policy.quick_hash_max_bytes || is_under_system_root(path) {
        check_catalogs_offline(&path_w, &file)
    } else {
        SignatureState::Unknown
    };
    SignatureAuditResult {
        state,
        signer_cn: None,
        stamp,
        checked_unix_ms: now,
    }
}
