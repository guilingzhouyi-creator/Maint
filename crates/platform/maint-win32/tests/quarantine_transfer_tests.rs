//! Unit tests for crash-safe SHA-256 verified cross-volume quarantine transfer (#154).

#![cfg(windows)]

use maint_win32::filesystem_ntfs::{copy_tree_verified_and_delete, probe_dir_writable};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn copy_tree_verified_calls_before_delete_before_removing_source() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let src = td.path().join("src");
    let dst = td.path().join("dst");
    assert!(fs::create_dir_all(src.join("sub")).is_ok());
    assert!(fs::write(src.join("a.bin"), vec![42u8; 8192]).is_ok());
    assert!(fs::write(src.join("sub").join("b.txt"), b"hello-quarantine").is_ok());
    assert!(probe_dir_writable(&td.path().join("probe")).is_ok());

    let saw_src_intact = AtomicBool::new(false);
    let res = copy_tree_verified_and_delete(&src, &dst, &mut |sha| {
        assert_eq!(sha.len(), 64);
        assert!(
            src.join("a.bin").is_file(),
            "source must remain until checkpoint completes"
        );
        assert!(
            dst.join("a.bin").is_file(),
            "destination must already exist before delete"
        );
        saw_src_intact.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert!(res.is_ok(), "copy_tree_verified_and_delete failed: {res:?}");
    assert!(saw_src_intact.load(Ordering::SeqCst));
    assert!(!src.exists());
    assert!(dst.join("a.bin").is_file());
    assert_eq!(
        fs::read_to_string(dst.join("sub").join("b.txt")).unwrap_or_default(),
        "hello-quarantine"
    );
}

#[test]
fn copy_tree_verified_preserves_source_when_checkpoint_fails() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let src = td.path().join("src");
    let dst = td.path().join("dst");
    assert!(fs::create_dir_all(&src).is_ok());
    assert!(fs::write(src.join("keep.txt"), b"important").is_ok());

    let res = copy_tree_verified_and_delete(&src, &dst, &mut |_| {
        Err(std::io::Error::other("simulated checkpoint write failure"))
    });
    assert!(res.is_err());
    assert!(
        src.join("keep.txt").is_file(),
        "source MUST stay intact if rollback checkpoint fails"
    );
}
