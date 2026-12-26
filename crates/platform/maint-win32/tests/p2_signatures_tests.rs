#![cfg(windows)]

use maint_core::{SignatureAuditPolicy, SignatureState};
use maint_win32::signatures::verify_file_signature_offline;
use std::path::Path;

#[test]
fn system_kernel32_verifies_offline() {
    let policy = SignatureAuditPolicy::default();
    let res =
        verify_file_signature_offline(Path::new(r"C:\Windows\System32\kernel32.dll"), &policy);
    assert!(
        res.state.is_verified(),
        "expected verified kernel32.dll, got {res:?}"
    );
}

#[test]
fn unsigned_temp_file_and_oversized_cap_behave_safely() {
    let dir_res = tempfile::tempdir();
    assert!(dir_res.is_ok());
    let Ok(dir) = dir_res else { return };

    let small = dir.path().join("unsigned.bin");
    assert!(std::fs::write(&small, b"not signed").is_ok());
    let small_res = verify_file_signature_offline(&small, &SignatureAuditPolicy::default());
    assert_eq!(small_res.state, SignatureState::Unsigned, "{small_res:?}");

    let big = dir.path().join("big.bin");
    assert!(std::fs::write(&big, vec![0u8; 80 * 1024]).is_ok());
    let tight = SignatureAuditPolicy {
        quick_hash_max_bytes: 64 * 1024,
        ..SignatureAuditPolicy::default()
    };
    let big_res = verify_file_signature_offline(&big, &tight);
    assert_eq!(big_res.state, SignatureState::Unknown, "{big_res:?}");
}
