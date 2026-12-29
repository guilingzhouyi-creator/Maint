//! Regression tests for Issue #104: `orphanAudit` must distinguish `PermissionDenied`
//! (Medium-IL ACL-protected running services) from `NotFound` (confirmed missing targets).

use maint_win32::{TargetExistence, classify_metadata_result, classify_target_existence};
use std::io::{Error, ErrorKind};

#[test]
fn classify_metadata_result_distinguishes_access_denied_and_sharing_violation() {
    assert_eq!(
        classify_metadata_result(&Ok::<(), Error>(())),
        TargetExistence::Present
    );
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::new(ErrorKind::NotFound, "missing"))),
        TargetExistence::Missing
    );
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::new(
            ErrorKind::PermissionDenied,
            "access denied"
        ))),
        TargetExistence::AccessDenied
    );
    // ERROR_ACCESS_DENIED (5)
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::from_raw_os_error(5))),
        TargetExistence::AccessDenied
    );
    // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33) mean file exists and is locked.
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::from_raw_os_error(32))),
        TargetExistence::Present
    );
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::from_raw_os_error(33))),
        TargetExistence::Present
    );
    assert_eq!(
        classify_metadata_result::<()>(&Err(Error::new(ErrorKind::TimedOut, "timeout"))),
        TargetExistence::OtherError
    );
}

#[test]
fn classify_target_existence_handles_live_present_and_missing_paths() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let present = td.path().join("exists.bin");
    assert!(std::fs::write(&present, b"ok").is_ok());
    let missing = td.path().join("does-not-exist.bin");

    assert_eq!(
        classify_target_existence(&present),
        TargetExistence::Present
    );
    assert_eq!(
        classify_target_existence(&missing),
        TargetExistence::Missing
    );
}
