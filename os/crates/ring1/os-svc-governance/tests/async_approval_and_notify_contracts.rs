//! Contract tests for `PendingAsyncApprovalQueue<8>` (TOCTOU defense) and `PublicNotificationRing<8>`.

use os_abi::constants::{DOMAIN_STORAGE, OP_STORAGE_MOUNT};
use os_abi::error::KernelErrorCode;
use os_abi::public_notify::{
    PublicNotificationKind, PublicNotificationRing, SystemNotificationRecord,
};
use os_svc_governance::{AsyncApprovalState, PendingAsyncApprovalQueue, StateObjectRef};

#[test]
fn async_approval_enforces_toctou_version_and_policy_epoch() {
    let mut q = PendingAsyncApprovalQueue::<8>::ZERO;
    let anchor = StateObjectRef {
        object_id: 42,
        expected_version: 7,
        policy_epoch: 3,
    };
    let id1 = q
        .enqueue(
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            21,
            anchor,
            b"storage.mount --vol 1 --mode rw",
            1_000,
            5_000,
        )
        .ok()
        .unwrap_or(0);
    assert_eq!(id1, 1);
    assert_eq!(q.pending_count(), 1);

    // Object version drifted (7 -> 8): must fail closed with ApprovalConflict (TOCTOU).
    assert_eq!(
        q.decide(id1, true, 8, 3, 2_000),
        Err(KernelErrorCode::ApprovalConflict)
    );
    assert_eq!(q.pending_count(), 0);
    assert_eq!(q.entries()[0].state, AsyncApprovalState::StaleConflict);

    // Fresh ticket with matching version & policy succeeds cleanly.
    let id2 = q
        .enqueue(
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            21,
            anchor,
            b"storage.mount retry",
            2_100,
            5_000,
        )
        .ok()
        .unwrap_or(0);
    let dec = q.decide(id2, true, 7, 3, 2_500);
    assert!(dec.is_ok());
    assert_eq!(q.pending_count(), 0);
    assert_eq!(q.counters(), (2, 1, 0, 1));
}

#[test]
fn async_approval_expires_after_ttl_and_allows_explicit_deny() {
    let mut q = PendingAsyncApprovalQueue::<4>::ZERO;
    let id1 = q
        .enqueue(
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            21,
            StateObjectRef::ZERO,
            b"expired task",
            100,
            500,
        )
        .ok()
        .unwrap_or(0);
    assert_eq!(
        q.decide(id1, true, 0, 1, 600),
        Err(KernelErrorCode::ApprovalExpired)
    );

    let id2 = q
        .enqueue(
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            21,
            StateObjectRef::ZERO,
            b"denied task",
            700,
            500,
        )
        .ok()
        .unwrap_or(0);
    let dec = q.decide(id2, false, 0, 1, 800);
    assert!(dec.is_ok());
    assert_eq!(q.pending_count(), 0);
}

#[test]
fn public_notification_ring_publishes_orders_newest_first_and_dismisses() {
    let mut ring = PublicNotificationRing::<8>::new_zeroed();
    let n1 = ring.publish(
        PublicNotificationKind::StoragePersisted,
        DOMAIN_STORAGE,
        10,
        b"settings persisted to blk0",
        100,
        1_000,
    );
    let n2 = ring.publish(
        PublicNotificationKind::AsyncApprovalPending,
        DOMAIN_STORAGE,
        1,
        b"1 async approval pending",
        200,
        1_000,
    );
    ring.set_pending_async_approvals(1);
    assert_eq!(ring.pending_async_approvals(), 1);

    let mut out = [SystemNotificationRecord::EMPTY; 8];
    let (cnt, seq) = ring.snapshot_active(&mut out);
    assert!(seq >= 3);
    assert_eq!(cnt, 2);
    assert_eq!(out[0].id, n2);
    assert_eq!(out[1].id, n1);
    assert_eq!(out[0].message_str(), "1 async approval pending");

    assert_eq!(ring.dismiss(n1), 1);
    let (cnt2, _) = ring.snapshot_active(&mut out);
    assert_eq!(cnt2, 1);
    assert_eq!(out[0].id, n2);
    assert_eq!(ring.dismiss(0), 1);
    let (cnt3, _) = ring.snapshot_active(&mut out);
    assert_eq!(cnt3, 0);
}
