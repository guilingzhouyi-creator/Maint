//! Contract tests for Ring 0 `HierarchicalTimerWheel`, `CpuCoreScheduler`, and `KernelAsyncPort`.

use os_abi::async_abi::{
    ASYNC_CQE_FLAG_CANCELLED, ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE,
    AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
};
use os_abi::error::KernelErrorCode;
use os_tcb::async_port::KernelAsyncPort;
use os_tcb::objects::SchedulingContext;
use os_tcb::sched::{
    CpuCoreScheduler, DualBandPick, EevdfTaskSpec, ExpiredTimer, HierarchicalTimerWheel,
    IpcTcbMeta, SwitchDecision, TcbSchedState,
};

#[test]
fn timer_wheel_levels_cancel_zero_aba_and_large_jump() {
    let mut wheel: HierarchicalTimerWheel<16> = HierarchicalTimerWheel::new(10);
    let h_l0 = wheel.arm(1, 15, 101).ok().unwrap_or_default();
    let h_l1 = wheel.arm(1, 200, 102).ok().unwrap_or_default();
    let h_l2 = wheel.arm(2, 10_000, 103).ok().unwrap_or_default();
    assert_eq!(wheel.active_count(), 3);

    // Owner mismatch must fail closed.
    assert_eq!(wheel.cancel(h_l0, 99), Err(KernelErrorCode::OwnerMismatch));
    assert_eq!(wheel.cancel(h_l0, 1), Ok(()));
    // Stale generation retry must fail closed (zero ABA).
    assert_eq!(
        wheel.cancel(h_l0, 1),
        Err(KernelErrorCode::InvalidGeneration)
    );

    let mut out = [ExpiredTimer::default(); 8];
    assert_eq!(wheel.advance_to(199, &mut out), 0);
    assert_eq!(wheel.advance_to(200, &mut out), 1);
    assert_eq!(out[0].notif_token, 102);

    // Large tick jump fires L2 without missing deadline.
    assert_eq!(wheel.advance_to(20_000, &mut out), 1);
    assert_eq!(out[0].notif_token, 103);
    assert_eq!(wheel.active_count(), 0);
    let _ = h_l1;
    let _ = h_l2;
}

#[test]
fn sched_controller_unifies_bands_direct_ipc_and_telemetry() {
    let mut ctrl: CpuCoreScheduler<16> = CpuCoreScheduler::new(0, 0);
    assert_eq!(ctrl.enqueue_rt(1, 40, 1, 0), Ok(()));
    assert_eq!(
        ctrl.enqueue_fair(EevdfTaskSpec {
            tcb_idx: 2,
            nice_idx: 20,
            slice_ticks: 4,
        }),
        Ok(())
    );
    // Band 0 RT strictly preempts Band 1 fair.
    assert!(matches!(
        ctrl.pick_next_on_cpu(),
        Some(DualBandPick::RtMcs { tcb_idx: 1, .. })
    ));
    assert!(matches!(
        ctrl.pick_next_on_cpu(),
        Some(DualBandPick::FairEevdf { tcb_idx: 2, .. })
    ));

    let mut caller = IpcTcbMeta::new(3, 30, 0, TcbSchedState::Running)
        .ok()
        .unwrap_or(IpcTcbMeta {
            tcb_id: 3,
            base_prio: 30,
            effective_prio: 30,
            state: TcbSchedState::Running,
            home_sc_idx: 0,
            active_sc_idx: 0,
            caller_tcb: u16::MAX,
            borrowed_depth: 0,
        });
    let mut server = IpcTcbMeta::new(4, 10, 1, TcbSchedState::BlockedOnRecv)
        .ok()
        .unwrap_or(IpcTcbMeta {
            tcb_id: 4,
            base_prio: 10,
            effective_prio: 10,
            state: TcbSchedState::BlockedOnRecv,
            home_sc_idx: 1,
            active_sc_idx: 1,
            caller_tcb: u16::MAX,
            borrowed_depth: 0,
        });
    let sc0_res = SchedulingContext::new(1, 1, 100, 1000, 0, 30);
    assert!(sc0_res.is_ok());
    let Ok(sc0) = sc0_res else {
        return;
    };
    let sc1_res = SchedulingContext::new(2, 1, 50, 1000, 0, 10);
    assert!(sc1_res.is_ok());
    let Ok(sc1) = sc1_res else {
        return;
    };
    let mut scs = [sc0, sc1];
    let sw = ctrl.direct_ipc_call_switch(&mut caller, &mut server, &mut scs);
    assert!(matches!(
        sw,
        Ok(SwitchDecision::DirectSwitch { to_tcb: 4, .. })
    ));

    let snap = ctrl.snapshot_sched_telemetry();
    assert_eq!(snap.rt_picks, 1);
    assert_eq!(snap.fair_picks, 1);
    assert_eq!(snap.direct_ipc_switches, 1);
}

#[test]
fn async_port_batch_submit_complete_and_domain_teardown() {
    let mut wheel: HierarchicalTimerWheel<16> = HierarchicalTimerWheel::new(10);
    let mut port: KernelAsyncPort<16> = KernelAsyncPort::new();
    assert!(port.arm_doorbell_if_empty());

    let sqes = [
        AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            priority_class: AsyncPriorityClass::InteractiveForeground as u8,
            domain_id: 5,
            cancel_epoch: 1,
            task_token: 501,
            deadline_or_arg0: 25,
            flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: AsyncEventKind::DRIVER_IO_SUBMIT.0,
            priority_class: AsyncPriorityClass::ControlPlane as u8,
            domain_id: 5,
            cancel_epoch: 1,
            task_token: 502,
            target_cap_slot: 1,
            target_cap_gen: 1,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            priority_class: AsyncPriorityClass::BackgroundBatch as u8,
            domain_id: 9,
            cancel_epoch: 1,
            task_token: 901,
            deadline_or_arg0: 500,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
    ];
    let res = port.submit_batch(&sqes, &mut wheel, 10);
    assert_eq!(res.accepted, 3);
    assert_eq!(res.rejected, 0);
    assert_eq!(port.pending_count(), 3);

    // Cross-domain completion denied.
    assert_eq!(
        port.complete_by_token(9, 502, 4096, 0, 12),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(port.complete_by_token(5, 502, 4096, 0, 12), Ok(()));
    assert_eq!(port.poll_timer_completions(&mut wheel, 25), 1);

    let mut cqes = [AsyncCqeV2::EMPTY; 4];
    let n = port.drain_cqes(&mut cqes);
    assert_eq!(n, 2);
    assert_eq!(cqes[0].validate(), Ok(()));
    assert_eq!(cqes[1].validate(), Ok(()));

    // Domain 9 teardown cleans both async slot and wheel timer.
    assert_eq!(port.teardown_domain(9, &mut wheel), 1);
    assert_eq!(port.pending_count(), 0);
    assert_eq!(wheel.active_count(), 0);
}

#[test]
fn w3_full_cqe_ring_preserves_timers_and_epoch_cancel_sqe_cancels_inflight() {
    let mut wheel: HierarchicalTimerWheel<4> = HierarchicalTimerWheel::new(10);
    let mut port: KernelAsyncPort<4> = KernelAsyncPort::new();

    // 1. Arm 3 timers due at tick 20, then saturate the 4-slot CQE ring with inline expired timers.
    let armed = [
        AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            domain_id: 3,
            cancel_epoch: 1,
            task_token: 101,
            deadline_or_arg0: 20,
            arg1: 0,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            domain_id: 3,
            cancel_epoch: 1,
            task_token: 102,
            deadline_or_arg0: 20,
            arg1: 1,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            domain_id: 3,
            cancel_epoch: 1,
            task_token: 103,
            deadline_or_arg0: 20,
            arg1: 2,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
    ];
    assert_eq!(port.submit_batch(&armed, &mut wheel, 10).accepted, 3);
    for tok in 201..=204u64 {
        let imm = AsyncSqeV2 {
            event_kind: AsyncEventKind::TIMER_ARM.0,
            domain_id: 4,
            cancel_epoch: 1,
            task_token: tok,
            deadline_or_arg0: 5,
            ..AsyncSqeV2::EMPTY
        }
        .seal();
        assert_eq!(
            port.submit_batch(&[imm], &mut wheel, 10).completed_inline,
            1
        );
    }
    // CQE ring is completely full (4/4): polling due timers MUST emit 0 and drop 0 timers!
    assert_eq!(port.ready_cqe_count(), 4);
    assert_eq!(port.poll_timer_completions(&mut wheel, 20), 0);
    assert_eq!(port.pending_count(), 3);
    assert_eq!(wheel.active_count(), 3);

    // Drain 2 CQEs -> exactly 2 of the 3 due timers materialize; 1 remains safely armed!
    let mut drain2 = [AsyncCqeV2::EMPTY; 2];
    assert_eq!(port.drain_cqes(&mut drain2), 2);
    assert_eq!(port.poll_timer_completions(&mut wheel, 20), 2);
    assert_eq!(port.pending_count(), 1);
    assert_eq!(wheel.active_count(), 1);

    // Drain all remaining CQEs -> final due timer fires with zero loss!
    let mut drain4 = [AsyncCqeV2::EMPTY; 4];
    assert_eq!(port.drain_cqes(&mut drain4), 4);
    assert_eq!(port.poll_timer_completions(&mut wheel, 20), 1);
    assert_eq!(port.pending_count(), 0);
    assert_eq!(wheel.active_count(), 0);
    assert_eq!(port.drain_cqes(&mut drain4), 1);
    assert_eq!(drain4[0].domain_id, 3);
    assert_eq!(drain4[0].cancel_epoch, 1);

    // 2. Open EXT_BASE event kind + ASYNC_SQE_FLAG_CANCEL_ON_EPOCH cancels only epoch <= 1.
    let ext_kind = AsyncEventKind(AsyncEventKind::EXT_BASE + 7);
    let ops = [
        AsyncSqeV2 {
            event_kind: ext_kind.0,
            domain_id: 5,
            cancel_epoch: 1,
            task_token: 301,
            arg1: 11,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: ext_kind.0,
            domain_id: 5,
            cancel_epoch: 2,
            task_token: 302,
            arg1: 12,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
    ];
    assert_eq!(port.submit_batch(&ops, &mut wheel, 25).accepted, 2);
    let cancel_sqe = AsyncSqeV2 {
        event_kind: ext_kind.0,
        domain_id: 5,
        cancel_epoch: 1,
        task_token: 301,
        arg2: 1,
        flags: ASYNC_SQE_FLAG_CANCEL_ON_EPOCH,
        ..AsyncSqeV2::EMPTY
    }
    .seal();
    let res = port.submit_batch(&[cancel_sqe], &mut wheel, 26);
    assert_eq!(res.cancelled_inline, 1);
    assert_eq!(port.pending_count(), 1);
    assert_eq!(port.drain_cqes(&mut drain4), 1);
    assert_eq!(drain4[0].task_token, 301);
    assert_eq!(drain4[0].status_code, KernelErrorCode::Cancelled.as_u16());
    assert_ne!(drain4[0].flags & ASYNC_CQE_FLAG_CANCELLED, 0);
    assert_eq!(drain4[0].user_slot_hint, 11);

    // Remaining epoch-2 op still completes cleanly with full u16 status code.
    assert_eq!(
        port.complete_by_token(5, 302, 777, KernelErrorCode::Overrun.as_u16(), 27),
        Ok(())
    );
    assert_eq!(port.drain_cqes(&mut drain4), 1);
    assert_eq!(drain4[0].status_code, KernelErrorCode::Overrun.as_u16());
    assert_eq!(drain4[0].user_slot_hint, 12);
}

#[test]
fn d4_reply_bitmask_and_async_slot_hint_contracts() {
    use os_tcb::ipc::ReplyTable;

    // 1. ReplyTable bitmask O(1) mint / expire / one-shot.
    let mut replies: ReplyTable<4> = ReplyTable::new();
    let Ok(h1) = replies.mint(10, 0xAA, 50) else {
        assert_eq!(1, 0, "mint h1 failed");
        return;
    };
    let Ok(h2) = replies.mint(10, 0xBB, 200) else {
        assert_eq!(1, 0, "mint h2 failed");
        return;
    };
    assert_eq!(replies.live_count(), 2);
    assert_eq!(replies.expire(100), 1);
    assert_eq!(replies.live_count(), 1);
    assert_eq!(
        replies.reply_once(h1, 10, 100),
        Err(KernelErrorCode::ReplyConsumed)
    );
    assert_eq!(replies.reply_once(h2, 10, 100), Ok(0xBB));
    assert_eq!(replies.live_count(), 0);

    // 2. KernelAsyncPort::complete_by_slot_hint (O(1) hit + miss fallback + owner check).
    let mut wheel: HierarchicalTimerWheel<4> = HierarchicalTimerWheel::new(0);
    let mut port: KernelAsyncPort<4> = KernelAsyncPort::new();
    let ext = AsyncEventKind(AsyncEventKind::EXT_BASE + 1);
    let sqes = [
        AsyncSqeV2 {
            event_kind: ext.0,
            domain_id: 7,
            cancel_epoch: 1,
            task_token: 901,
            arg1: 11,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
        AsyncSqeV2 {
            event_kind: ext.0,
            domain_id: 7,
            cancel_epoch: 1,
            task_token: 902,
            arg1: 12,
            ..AsyncSqeV2::EMPTY
        }
        .seal(),
    ];
    assert_eq!(port.submit_batch(&sqes, &mut wheel, 10).accepted, 2);
    // Exact O(1) slot hint hit on slot 0.
    assert_eq!(port.complete_by_slot_hint(7, 0, 901, 42, 0, 11), Ok(()));
    // Stale slot hint (0) falls back cleanly to token scan finding slot 1.
    assert_eq!(
        port.complete_by_slot_hint(99, 0, 902, 43, 0, 12),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(port.complete_by_slot_hint(7, 0, 902, 43, 0, 12), Ok(()));
    let mut cqes = [AsyncCqeV2::EMPTY; 4];
    assert_eq!(port.drain_cqes(&mut cqes), 2);
    assert_eq!(cqes[0].result_value, 42);
    assert_eq!(cqes[1].result_value, 43);
}
