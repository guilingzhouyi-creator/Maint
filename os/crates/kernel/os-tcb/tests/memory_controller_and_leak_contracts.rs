//! Hierarchical `KernelMemoryController`, `MemCgWatermarks`, and `SlotLeakDetector` contracts:
//! page conservation (`free + used + quarantined == total`), 4-watermark pressure classification,
//! and strict Ring 0 / Ring 1 / DriverHost leak-victim immunity.

use os_abi::arch_port::FrameId;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::MemoryPressureLevel;
use os_tcb::mm::{KernelMemoryController, LeakVerdict, MemCgWatermarks, ZoneBitmapAccess};

struct MemBm([[u64; 4]; 2]);

impl ZoneBitmapAccess for MemBm {
    fn word_load(&self, zone_idx: usize, word_idx: usize) -> u64 {
        self.0[zone_idx & 1][word_idx & 3]
    }
    fn word_store(&mut self, zone_idx: usize, word_idx: usize, val: u64) {
        self.0[zone_idx & 1][word_idx & 3] = val;
    }
}

#[test]
fn memory_controller_enforces_conservation_watermarks_and_three_tier_plans() {
    let mut mc = KernelMemoryController::<2, 8>::new_zero();
    let mut bm = MemBm([[0; 4]; 2]);
    assert_eq!(mc.pool_mut().register_zone(0x0100_0000, 100), Ok(0));
    assert!(mc.pool_mut().set_domain_quota(2, 100).is_ok());
    mc.refresh_watermarks_from_pool();
    assert!(mc.verify_conservation());

    let wm = mc.watermarks();
    assert_eq!(
        wm,
        MemCgWatermarks::derive_for_total_pages(100, wm.min_reserve_pages)
    );
    assert_eq!(wm.low_compact_pages, 65);
    assert_eq!(wm.high_reclaim_pages, 80);
    assert_eq!(wm.max_hard_pages, 90);

    // Normal pressure (< 65%)
    let p_norm = mc.evaluate_pressure();
    assert_eq!(p_norm.level, MemoryPressureLevel::Normal);
    assert_eq!(p_norm.compact_budget_pages, 0);
    assert!(!p_norm.evict_clean_cache);

    // Allocate 66 pages -> Elevated pressure, compaction + cache eviction enabled, no shrink yet.
    let mut frames: Vec<FrameId> = Vec::new();
    for _ in 0..66 {
        let res = mc.pool_mut().alloc_contiguous_for(&mut bm, 2, 1);
        assert!(res.is_ok(), "expected frame alloc for domain 2");
        if let Ok(f) = res {
            frames.push(f);
        }
    }
    assert!(mc.verify_conservation());
    let p_elev = mc.evaluate_pressure();
    assert_eq!(p_elev.level, MemoryPressureLevel::Elevated);
    assert!(p_elev.compact_budget_pages > 0);
    assert!(p_elev.evict_clean_cache);
    assert!(!p_elev.shrink_render_buffers);

    // Allocate 15 more (81 pages >= high_reclaim_pages 80) -> shrink_render_buffers flips on.
    // Use rescue domain (ZONE_RESCUE_DOMAIN_ID) to exercise crossing into rescue reserve up to Critical.
    for _ in 0..15 {
        let res = mc
            .pool_mut()
            .alloc_contiguous_for(&mut bm, os_tcb::mm::ZONE_RESCUE_DOMAIN_ID, 1);
        assert!(res.is_ok(), "expected rescue frame alloc (high)");
        if let Ok(f) = res {
            frames.push(f);
        }
    }
    let p_high = mc.evaluate_pressure();
    assert_eq!(p_high.level, MemoryPressureLevel::Elevated);
    assert!(p_high.shrink_render_buffers);

    // Allocate 10 more (91 pages >= max_hard_pages 90) -> Critical pressure.
    for _ in 0..10 {
        let res = mc
            .pool_mut()
            .alloc_contiguous_for(&mut bm, os_tcb::mm::ZONE_RESCUE_DOMAIN_ID, 1);
        assert!(res.is_ok(), "expected rescue frame alloc (critical)");
        if let Ok(f) = res {
            frames.push(f);
        }
    }
    let p_crit = mc.evaluate_pressure();
    assert_eq!(p_crit.level, MemoryPressureLevel::Critical);
    assert!(p_crit.compact_budget_pages >= p_elev.compact_budget_pages);
    assert!(p_crit.shrink_render_buffers);
    assert!(mc.pressure_transitions() >= 2);

    // Free all frames with scrub -> returns cleanly to Normal with 100% conservation.
    for (idx, f) in frames.into_iter().enumerate() {
        let dom = if idx < 66 {
            2
        } else {
            os_tcb::mm::ZONE_RESCUE_DOMAIN_ID
        };
        assert!(mc.pool_mut().free_frame_for(&mut bm, dom, f, true));
    }
    assert!(mc.verify_conservation());
    assert_eq!(mc.evaluate_pressure().level, MemoryPressureLevel::Normal);
}

#[test]
fn leak_detector_shields_ring0_ring1_driverhost_and_selects_highest_ring2_leaker() {
    let mut mc = KernelMemoryController::<2, 16>::new_zero();
    assert_eq!(mc.pool_mut().register_zone(0x0100_0000, 128), Ok(0));
    mc.refresh_watermarks_from_pool();

    // Protected slots: Ring 0 KernelCore, Ring 1 GovernanceControl, SystemDaemon, DriverHost.
    mc.on_slot_spawned(0, 1, 1, ProcessRealm::KernelCore, 8, 20);
    mc.on_slot_spawned(1, 2, 1, ProcessRealm::GovernanceControl, 8, 20);
    mc.on_slot_spawned(2, 3, 1, ProcessRealm::SystemDaemon, 8, 20);
    mc.on_slot_spawned(3, 4, 1, ProcessRealm::DriverHost, 8, 20);

    // Ring 2 slots: UserSession (Desktop) + two UserApplication windowed terminals.
    mc.on_slot_spawned(4, 5, 1, ProcessRealm::UserSession, 10, 40);
    mc.on_slot_spawned(5, 6, 1, ProcessRealm::UserApplication, 10, 40);
    mc.on_slot_spawned(6, 7, 1, ProcessRealm::UserApplication, 10, 40);

    // Simulate runaway monotonic zero-reclaim growth across ALL slots.
    for step in 1..=7u32 {
        for immune_slot in 0..4 {
            assert_eq!(
                mc.observe_slot_pages(immune_slot, 8 + step * 5, 0),
                LeakVerdict::Healthy,
                "Ring 0/1/DriverHost slot {immune_slot} must stay strictly immune"
            );
        }
        let _ = mc.observe_slot_pages(4, 10 + step * 5, 0);
        let _ = mc.observe_slot_pages(5, 10 + step * 4, 0);
        let _ = mc.observe_slot_pages(6, 10 + step * 5, 0);
    }

    // Even when UserSession is allowed, UserApplication with largest pages (slot 6) wins.
    let opt_v1 = mc.leak_detector().select_victim(true);
    assert!(opt_v1.is_some(), "expected Ring 2 leak victim");
    if let Some(v1) = opt_v1 {
        assert_eq!(v1.slot_idx, 6);
        assert_eq!(v1.pid, 7);
        assert_eq!(v1.verdict, LeakVerdict::QuarantineRequired);
    }

    // After reaping slots 6 and 5, UserSession (slot 4) is selected only if allow_user_session == true.
    mc.on_slot_reaped(6);
    mc.on_slot_reaped(5);
    assert_eq!(mc.leak_detector().select_victim(false), None);
    let opt_v2 = mc.leak_detector().select_victim(true);
    assert!(
        opt_v2.is_some(),
        "expected UserSession victim when allow_user_session=true"
    );
    if let Some(v2) = opt_v2 {
        assert_eq!(v2.slot_idx, 4);
        assert_eq!(v2.pid, 5);
    }

    // After reaping slot 4, ZERO immune slots can ever be selected.
    mc.on_slot_reaped(4);
    assert_eq!(mc.leak_detector().select_victim(true), None);
}
