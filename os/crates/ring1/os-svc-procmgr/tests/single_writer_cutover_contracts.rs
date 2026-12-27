//! Contract tests for `SingleWriterCutoverFsm` covering the 5-step cutover protocol,
//! all 4 crash-injection points, anti-split-brain invariants, and non-rollback recovery.

use os_abi::error::KernelErrorCode;
use os_svc_procmgr::{
    CutoverServiceKind, CutoverState, REVOKE_BIT_CAP, REVOKE_BIT_CHANNEL, REVOKE_BIT_DEVICE,
    REVOKE_BIT_MAPPING, REVOKE_MASK_LOGD, REVOKE_MASK_STORAGED, SingleWriterCutoverFsm,
};

#[test]
fn happy_five_step_logd_cutover_enforces_monotonic_single_writer() {
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Logd, 1);
    assert!(fsm.can_old_writer_commit());
    assert!(!fsm.can_new_writer_commit());
    assert_eq!(fsm.validate_write_gen(1), Ok(()));
    assert_eq!(
        fsm.validate_write_gen(2),
        Err(KernelErrorCode::InvalidGeneration)
    );

    // Non-monotonic generation rejected.
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Logd, 4, 100, 1, 1, 1),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Logd, 4, 100, 1, 1, 2),
        Ok(())
    );
    assert_eq!(fsm.state, CutoverState::Preflight);

    // Freeze rejects unresolved in-flight work.
    assert_eq!(
        fsm.freeze_old_writer(10, 8, 1, 1),
        Err(KernelErrorCode::Busy)
    );
    assert_eq!(fsm.freeze_old_writer(10, 9, 1, 0), Ok(()));
    assert_eq!(fsm.state, CutoverState::Frozen);
    assert!(!fsm.can_old_writer_commit());
    assert!(!fsm.can_new_writer_commit());
    assert_eq!(fsm.validate_write_gen(1), Err(KernelErrorCode::Suspended));
    assert_eq!(fsm.validate_write_gen(2), Err(KernelErrorCode::Suspended));

    // Revoke requires every service bit before publish.
    assert_eq!(fsm.begin_revoke(), Ok(()));
    assert_eq!(fsm.confirm_revoke_bits(REVOKE_BIT_CAP), Ok(false));
    assert_eq!(fsm.begin_publish(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(fsm.confirm_revoke_bits(REVOKE_BIT_CHANNEL), Ok(true));
    assert_eq!(fsm.revoke_confirmed_mask, REVOKE_MASK_LOGD);

    // Publish requires BOTH live-op and readback before ActiveNewWriter.
    assert_eq!(fsm.begin_publish(), Ok(2));
    assert_eq!(
        fsm.validate_write_gen(1),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(fsm.validate_write_gen(2), Ok(()));
    assert_eq!(fsm.commit_active(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(
        fsm.record_live_op_verified(1, 11),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(fsm.record_live_op_verified(2, 11), Ok(()));
    assert_eq!(fsm.commit_active(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(fsm.record_readback_verified(2), Ok(()));
    assert_eq!(fsm.commit_active(), Ok(2));
    assert!(fsm.is_active_new_writer());
    assert!(!fsm.can_old_writer_commit());
    assert!(fsm.can_new_writer_commit());
    assert_eq!(
        fsm.validate_write_gen(1),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(fsm.validate_write_gen(2), Ok(()));
}

#[test]
fn crash_point_1_before_freeze_cancels_cleanly_to_old_writer() {
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Logd, 1);
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Logd, 4, 100, 1, 1, 2),
        Ok(())
    );
    assert_eq!(fsm.abort_before_revoke(), Ok(()));
    assert_eq!(fsm.state, CutoverState::CoLocatedOldWriter);
    assert!(fsm.can_old_writer_commit());
    assert_eq!(fsm.validate_write_gen(1), Ok(()));
    assert_eq!(fsm.daemon_slot, 0);
}

#[test]
fn crash_point_2_in_frozen_before_revoke_can_abort_with_zero_new_writes() {
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Compd, 3);
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Compd, 5, 101, 2, 3, 4),
        Ok(())
    );
    assert_eq!(fsm.freeze_old_writer(42, 42, 0, 0), Ok(()));
    assert_eq!(fsm.abort_before_revoke(), Ok(()));
    assert_eq!(fsm.state, CutoverState::CoLocatedOldWriter);
    assert_eq!(fsm.validate_write_gen(3), Ok(()));
}

#[test]
fn crash_point_3_mid_revoke_forbids_rollback_and_enters_forward_recovery() {
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Storaged, 7);
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Storaged, 6, 102, 1, 7, 8),
        Ok(())
    );
    assert_eq!(fsm.freeze_old_writer(100, 100, 0, 0), Ok(()));
    assert_eq!(fsm.begin_revoke(), Ok(()));
    assert_eq!(
        fsm.confirm_revoke_bits(REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL | REVOKE_BIT_MAPPING),
        Ok(false)
    );
    // Missing REVOKE_BIT_DEVICE -> publish denied!
    assert_eq!(fsm.begin_publish(), Err(KernelErrorCode::PermissionDenied));
    // Old writer already revoked -> abort/rollback strictly forbidden!
    assert_eq!(
        fsm.abort_before_revoke(),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
    assert!(!fsm.can_old_writer_commit());
    assert!(!fsm.can_new_writer_commit());
    assert_eq!(fsm.validate_write_gen(7), Err(KernelErrorCode::Suspended));
    assert_eq!(fsm.validate_write_gen(8), Err(KernelErrorCode::Suspended));
    assert_eq!(
        CutoverServiceKind::Storaged.required_revoke_mask(),
        REVOKE_MASK_STORAGED
    );
    assert_eq!(REVOKE_BIT_DEVICE, 1 << 3);
}

#[test]
fn crash_point_4_post_publish_before_reply_stays_in_forward_recovery_never_rolls_back() {
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Logd, 1);
    assert_eq!(
        fsm.begin_preflight(CutoverServiceKind::Logd, 4, 100, 1, 1, 2),
        Ok(())
    );
    assert_eq!(fsm.freeze_old_writer(5, 5, 0, 0), Ok(()));
    assert_eq!(fsm.begin_revoke(), Ok(()));
    assert_eq!(fsm.confirm_revoke_bits(REVOKE_MASK_LOGD), Ok(true));
    assert_eq!(fsm.begin_publish(), Ok(2));
    assert_eq!(fsm.record_live_op_verified(2, 6), Ok(()));
    // Daemon faults before readback reply completes.
    assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
    assert_eq!(
        fsm.abort_before_revoke(),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(!fsm.can_old_writer_commit());
    assert!(!fsm.can_new_writer_commit());
    assert_eq!(fsm.validate_write_gen(1), Err(KernelErrorCode::Suspended));
    assert_eq!(fsm.validate_write_gen(2), Err(KernelErrorCode::Suspended));
    fsm.record_dropped();
    assert_eq!(fsm.dropped_records, 1);
}
