//! Stage P5 scheduler & tickless timer-wheel regression contracts:
//! 1. `EevdfRunQueue` single-task O(1) fastpath + bounded `vlag` interactive wake conservation.
//! 2. `HierarchicalTimerWheel::next_expiry_tick` exact O(1) minimum across L0–L3 & wraparound.
//! 3. `TopologySmpScheduler::select_target_cpu_hybrid` hot-wakeup short-circuit equivalence.

use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::{CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDescV2};
use os_tcb::sched::{EevdfRunQueue, HierarchicalTimerWheel, NICE_ZERO_IDX, TopologySmpScheduler};

#[test]
fn eevdf_single_task_fastpath_and_bounded_vlag_wake_priority() {
    let mut rq: EevdfRunQueue<8> = EevdfRunQueue::new();
    // 1. Single-task O(1) fastpath: exactly 1 bit set in queued_mask.
    assert!(rq.enqueue(1, NICE_ZERO_IDX, 4, Some(0)).is_ok());
    let picked = rq.pick_next();
    assert!(matches!(picked, Some((1, _))));
    assert_eq!(rq.current_tcb(), Some(1));

    // 2. Task 1 (CPU-bound) completes a full 4-tick quantum while task 3 (interactive) arrives.
    assert!(rq.enqueue(3, NICE_ZERO_IDX, 4, Some(0)).is_ok());
    assert!(rq.finish_quantum_and_requeue(4).is_ok());

    // 3. Task 3 runs only 1 tick and blocks early -> acquires positive bounded vlag (+3).
    assert!(matches!(rq.pick_next(), Some((3, _))));
    assert!(rq.charge_execution(3, 1).is_ok());
    let (blocked_id, lag) = rq.block_current_preserve_lag().unwrap_or((u16::MAX, 0));
    assert_eq!(blocked_id, 3);
    assert!(
        lag > 0 && lag <= 4,
        "expected positive bounded lag, got {lag}"
    );

    // 4. Task 1 runs another full quantum (advancing min_vruntime and avg_vruntime).
    assert!(matches!(rq.pick_next(), Some((1, _))));
    assert!(rq.finish_quantum_and_requeue(4).is_ok());

    // 5. Waking interactive task 3 with preserved positive vlag MUST preempt CPU-bound task 1!
    let vdl3_res = rq.wake_enqueue_with_lag(3, NICE_ZERO_IDX, 4);
    assert!(vdl3_res.is_ok());
    let vdl3 = vdl3_res.unwrap_or(0);
    let next = rq.pick_next().unwrap_or((u16::MAX, 0));
    assert_eq!(
        next.0, 3,
        "waking interactive task with preserved vlag must run first"
    );
    assert_eq!(next.1, vdl3);
}

#[test]
fn timer_wheel_next_expiry_matches_exact_minimum_across_levels() {
    let mut wheel: HierarchicalTimerWheel<16> = HierarchicalTimerWheel::new(100);
    assert_eq!(wheel.next_expiry_tick(), None);

    let r_l3 = wheel.arm(1, 100 + 300_000, 1);
    assert!(r_l3.is_ok());
    assert_eq!(wheel.next_expiry_tick(), Some(100 + 300_000));

    let r_l2 = wheel.arm(1, 100 + 8_000, 2);
    assert!(r_l2.is_ok());
    assert_eq!(wheel.next_expiry_tick(), Some(100 + 8_000));

    let r_l1 = wheel.arm(1, 100 + 250, 3);
    assert!(r_l1.is_ok());
    assert_eq!(wheel.next_expiry_tick(), Some(100 + 250));

    let r_l0 = wheel.arm(1, 100 + 17, 4);
    assert!(r_l0.is_ok());
    assert_eq!(wheel.next_expiry_tick(), Some(100 + 17));

    if let (Ok(h_l0), Ok(h_l1), Ok(h_l2), Ok(h_l3)) = (r_l0, r_l1, r_l2, r_l3) {
        // Cancel L0 -> next expiry jumps cleanly to L1 without scanning all slots.
        assert!(wheel.cancel(h_l0, 1).is_ok());
        assert_eq!(wheel.next_expiry_tick(), Some(100 + 250));

        let mut out = [os_tcb::sched::ExpiredTimer::default(); 4];
        assert_eq!(wheel.advance_to(100 + 250, &mut out), 1);
        assert_eq!(out[0].handle, h_l1);
        assert_eq!(wheel.next_expiry_tick(), Some(100 + 8_000));

        assert!(wheel.cancel(h_l2, 1).is_ok());
        assert_eq!(wheel.next_expiry_tick(), Some(100 + 300_000));
        assert!(wheel.cancel(h_l3, 1).is_ok());
        assert_eq!(wheel.next_expiry_tick(), None);
    }
}

#[test]
fn hybrid_smp_hot_wakeup_short_circuit_preserves_class_placement() {
    let mut topo: CoreTopologyTable<4> = CoreTopologyTable::new();
    let specs = [
        (0u16, CpuCoreClass::Performance, 0u8, 1024u16, 700u16),
        (1u16, CpuCoreClass::Performance, 1u8, 1024u16, 700u16),
        (2u16, CpuCoreClass::Efficiency, 0u8, 640u16, 1024u16),
        (3u16, CpuCoreClass::LowPowerEfficiency, 0u8, 384u16, 1024u16),
    ];
    for (id, cls, smt, cap, eff) in specs {
        assert!(
            topo.register_core(CpuCoreDescV2 {
                logical_id: id,
                flags: CPU_CORE_FLAG_ONLINE,
                hw_cpu_id: u32::from(id),
                core_class: cls as u8,
                smt_rank: smt,
                llc_cluster_id: 0,
                numa_node_id: 0,
                capacity_1024: cap,
                efficiency_1024: eff,
            })
            .is_ok()
        );
    }
    let sched = TopologySmpScheduler::new(topo);
    // Primary P-core idle -> RtLatencyPinned & InteractiveForeground hit hot path on CPU 0.
    assert_eq!(
        sched.select_target_cpu_hybrid(0, 0xF, TaskPlacementClass::RtLatencyPinned),
        Some(0)
    );
    assert_eq!(
        sched.select_target_cpu_hybrid(0, 0xF, TaskPlacementClass::InteractiveForeground),
        Some(0)
    );
    // SMT sibling (CPU 1) must NOT bypass primary P-core preference for RtLatencyPinned.
    assert_eq!(
        sched.select_target_cpu_hybrid(1, 0xF, TaskPlacementClass::RtLatencyPinned),
        Some(0)
    );
    // BackgroundMaintenance on preferred E-core 2 hits hot path; on P-core 0 routes to LP-E 3.
    assert_eq!(
        sched.select_target_cpu_hybrid(2, 0xF, TaskPlacementClass::BackgroundMaintenance),
        Some(2)
    );
    assert_eq!(
        sched.select_target_cpu_hybrid(0, 0xF, TaskPlacementClass::BackgroundMaintenance),
        Some(3)
    );
}
