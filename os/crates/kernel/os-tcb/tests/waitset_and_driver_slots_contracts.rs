//! M4 contracts: Unified Ring 0 `KernelWaitsetTable<8>` event multiplexing & deadline expiration
//! + generalized `DriverSlotRegistry<4>` multi-driver isolation and independent quarantine.

use os_abi::async_abi::{WaitInterestMask, WaitWakeReason};
use os_abi::error::KernelErrorCode;
use os_tcb::driver_slots::{DriverSlotKind, DriverSlotRegistry, DriverSlotState};
use os_tcb::waitset::KernelWaitsetTable;

#[test]
fn waitset_multiplexes_events_expires_deadlines_and_prevents_lost_wakeups() {
    let mut ws = KernelWaitsetTable::<8>::new();

    // 1. Pre-signaled event returns immediately on `arm_wait` (zero spurious sleep / lost wakeup).
    assert!(!ws.signal_interest(1, WaitInterestMask::INPUT));
    let immediate = ws.arm_wait(
        1,
        WaitInterestMask::INPUT.union(WaitInterestMask::TIMER),
        100,
    );
    assert!(immediate.is_some());
    assert_eq!(
        immediate.map(|o| o.reason),
        Some(WaitWakeReason::InputReady)
    );
    assert!(!ws.is_waiting(1));

    // 2. Arm multiple slots with distinct interests and deadlines.
    assert!(
        ws.arm_wait(
            1,
            WaitInterestMask::INPUT.union(WaitInterestMask::UPCALL),
            50
        )
        .is_none()
    );
    assert!(
        ws.arm_wait(
            3,
            WaitInterestMask::STORAGE_WATCH.union(WaitInterestMask::TIMER),
            20
        )
        .is_none()
    );
    assert!(ws.is_waiting(1) && ws.is_waiting(3));

    // 3. Deadline expiration wakes only slot 3 at tick 20, leaving slot 1 waiting until tick 50.
    let woken_20 = ws.expire_deadlines(20);
    assert_eq!(woken_20, 1u64 << 3);
    assert!(!ws.is_waiting(3));
    assert!(ws.is_waiting(1));
    assert_eq!(ws.take_ready(3).reason, WaitWakeReason::TimerExpired);

    // 4. Priority resolution: UPCALL beats INPUT when both arrive before `take_ready`.
    assert!(ws.signal_interest(1, WaitInterestMask::INPUT));
    assert!(!ws.signal_interest(1, WaitInterestMask::UPCALL));
    let out = ws.take_ready(1);
    assert_eq!(out.reason, WaitWakeReason::UpcallReady);
    assert!(out.ready_mask.intersects(WaitInterestMask::INPUT));
    assert!(out.ready_mask.intersects(WaitInterestMask::UPCALL));

    // 5. Broadcast wakes all interested slots simultaneously in O(k).
    assert!(ws.arm_wait(1, WaitInterestMask::STORAGE_WATCH, 0).is_none());
    assert!(ws.arm_wait(3, WaitInterestMask::STORAGE_WATCH, 0).is_none());
    assert!(ws.arm_wait(2, WaitInterestMask::DRIVER_IRQ, 0).is_none());
    let bw = ws.broadcast_interest(WaitInterestMask::STORAGE_WATCH);
    assert_eq!(bw, (1u64 << 1) | (1u64 << 3));
    assert!(ws.is_waiting(2));
}

#[test]
fn driver_slot_registry_isolates_faults_and_quarantines_independently() {
    let mut reg = DriverSlotRegistry::<4>::new();
    assert!(
        reg.register_driver(2, DriverSlotKind::Block, 5, true, 2)
            .is_ok()
    );
    assert!(
        reg.register_driver(4, DriverSlotKind::Input, 8, false, 2)
            .is_ok()
    );

    // Bind both BLKDRV (slot 2) and INPUTDRV (slot 4) independently.
    assert_eq!(reg.bind_slot(2), Ok(1));
    assert_eq!(reg.bind_slot(4), Ok(1));

    // Repeated crashes on BLKDRV consume its restart budget and quarantine slot 2 ONLY.
    assert_eq!(reg.record_fault(2, 14), Ok(DriverSlotState::Crashed));
    assert_eq!(reg.bind_slot(2), Ok(2)); // restart #1
    assert_eq!(reg.record_fault(2, 14), Ok(DriverSlotState::Crashed));
    assert_eq!(reg.bind_slot(2), Ok(3)); // restart #2 (hits max_restarts = 2)
    assert_eq!(reg.record_fault(2, 14), Ok(DriverSlotState::Quarantined));
    assert_eq!(reg.bind_slot(2), Err(KernelErrorCode::Suspended));

    // INPUTDRV (slot 4) remains completely healthy & unaffected!
    let input_desc = reg.lookup(4);
    assert_eq!(input_desc.map(|d| d.state), Some(DriverSlotState::Bound));
    assert_eq!(input_desc.map(|d| d.total_faults), Some(0));
    assert_eq!(input_desc.map(|d| d.grant_epoch), Some(1));
}
