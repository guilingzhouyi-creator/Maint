#![cfg(windows)]

use maint_primitives::{
    NtBirthTicks, ProcessInstanceId, ProcessInstanceState, ProcessTerminateOutcome,
};
use maint_win32::{
    check_process_instance_alive, query_memory_compression_stats, snapshot_processes_soa,
    terminate_process_instance, try_query_locking_processes,
};

#[test]
fn birth_verified_liveness_distinguishes_self_mismatch_and_invalid() {
    let my_pid = std::process::id();
    let table = snapshot_processes_soa();
    let found = table.iter().find(|r| r.pid == my_pid);
    assert!(
        found.is_some(),
        "current test process should appear in SystemProcessInformation"
    );
    let Some(row) = found else {
        return;
    };
    let exact = ProcessInstanceId::new(my_pid, NtBirthTicks(row.create_filetime_100ns));
    assert!(exact.is_actionable_user_process());
    assert_eq!(
        check_process_instance_alive(exact),
        ProcessInstanceState::Alive
    );

    let wrong_birth = ProcessInstanceId::new(my_pid, NtBirthTicks(row.create_filetime_100ns + 1));
    assert_eq!(
        check_process_instance_alive(wrong_birth),
        ProcessInstanceState::Gone
    );
    assert_eq!(
        terminate_process_instance(wrong_birth),
        ProcessTerminateOutcome::IdentityMismatch
    );

    assert_eq!(
        check_process_instance_alive(ProcessInstanceId::new(4, NtBirthTicks(1))),
        ProcessInstanceState::Unchecked
    );
    assert_eq!(
        terminate_process_instance(ProcessInstanceId::new(4, NtBirthTicks(1))),
        ProcessTerminateOutcome::InvalidIdentity
    );
    assert_eq!(
        terminate_process_instance(ProcessInstanceId::new(my_pid, NtBirthTicks::UNKNOWN)),
        ProcessTerminateOutcome::InvalidIdentity
    );
}

#[test]
fn memory_compression_store_query_returns_consistent_stats() {
    if let Some(stats) = query_memory_compression_stats() {
        assert!(stats.store_pid > 0);
        if let Some(ratio) = stats.compression_ratio {
            assert!(ratio.is_finite() && ratio >= 0.0);
        }
    }
}

#[test]
fn lock_probe_nonexistent_and_unlocked_temp_file() {
    let dir_res = tempfile::tempdir();
    assert!(dir_res.is_ok(), "tempdir failed: {dir_res:?}");
    let Ok(dir) = dir_res else {
        return;
    };
    let missing = dir.path().join("does-not-exist.bin");
    let missing_res = try_query_locking_processes(&missing, 8);
    assert!(
        matches!(missing_res, Ok(ref v) if v.is_empty()),
        "{missing_res:?}"
    );

    let unlocked = dir.path().join("unlocked.bin");
    let write_res = std::fs::write(&unlocked, b"ok");
    assert!(write_res.is_ok(), "write failed: {write_res:?}");
    let res = try_query_locking_processes(&unlocked, 4);
    assert!(res.is_ok(), "unexpected RM error: {res:?}");
}
