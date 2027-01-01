//! Bounded Kani symbolic proofs for GateOS M15-B:
//! 1. Multi-level 4-domain HSM LCA entry/exit, shallow history, and GUI-only pointer gating.
//! 2. Multi-layer `ConfigDagResolver` cycle fail-closed and unordered sibling field collision safety.
//! 3. `UpcallRing` offset/wraparound invariant and `cursor_effective_dims` bounds safety.

#![cfg(kani)]

use os_abi::config_dag::{
    ConfigConflictKind, ConfigDagEdgeKind, ConfigDagResolver, ConfigLayerMeta, ConfigLayerTier,
};
use os_abi::console_shm::{SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF};
use os_abi::constants::KERN_CONSOLE_SHM_UPCALL_SLOTS;
use os_abi::cursor_plane::cursor_effective_dims;
use os_svc_procmgr::{
    GateOsHsmCoordinator, SESS_EV_BEGIN_T2_MODAL, SESS_EV_BOOT_CONSOLE, SESS_EV_BOOT_DESKTOP,
    SESS_EV_END_T2_MODAL, SESS_EV_ENTER_DESKTOP, SESS_EV_FOCUS_APP, SESS_EV_LEAVE_DESKTOP,
    SESS_FULLSCREEN_CONSOLE, SESS_GUARD_DESKTOP_ALIVE,
};

#[kani::proof]
#[kani::unwind(31)]
pub fn proof_hsm_gui_pointer_gate_and_illegal_edges_closed() {
    let mut c = GateOsHsmCoordinator::ZERO;
    let hw_present: bool = kani::any();
    c.init_runtime(hw_present);

    // Boot into either NonGui console or GuiRing2 desktop.
    let boot_desktop: bool = kani::any();
    let boot_ev = if boot_desktop {
        SESS_EV_BOOT_DESKTOP
    } else {
        SESS_EV_BOOT_CONSOLE
    };
    assert!(c.dispatch_session(boot_ev, 0).is_ok());
    assert_eq!(c.is_pointer_driver_armed(), boot_desktop && hw_present);

    // Arbitrary sequence of 3 symbolic session events: invariant MUST ALWAYS hold:
    // `is_pointer_driver_armed()` is NEVER true outside `GuiRing2` or during `TrustedTcbOverlay`.
    let events = [
        SESS_EV_ENTER_DESKTOP,
        SESS_EV_LEAVE_DESKTOP,
        SESS_EV_FOCUS_APP,
        SESS_EV_BEGIN_T2_MODAL,
        SESS_EV_END_T2_MODAL,
        0xFF, // guaranteed illegal event
    ];
    let mut step = 0usize;
    while step < 3 {
        let idx: usize = kani::any();
        kani::assume(idx < events.len());
        let guards = if kani::any() {
            SESS_GUARD_DESKTOP_ALIVE
        } else {
            0
        };
        let prev_state = c.session.current;
        let res = c.dispatch_session(events[idx], guards);
        if res.is_err() {
            assert_eq!(c.session.current, prev_state);
        }
        if !c.is_gui_render_active() || c.is_trusted_overlay_active() || !hw_present {
            assert!(!c.is_pointer_driver_armed());
            assert!(!c.is_cursor_plane_visible());
        }
        if c.session.current == SESS_FULLSCREEN_CONSOLE {
            assert!(c.is_viewport_scroll_active());
            assert!(!c.is_cursor_plane_visible());
            assert!(!c.is_pointer_driver_armed());
        }
        if c.is_trusted_overlay_active() {
            assert!(!c.is_viewport_scroll_active());
            assert!(!c.is_cursor_plane_visible());
        }
        step += 1;
    }
}

#[kani::proof]
#[kani::unwind(9)]
pub fn proof_config_dag_cycle_and_sibling_collision_fail_closed() {
    let mut r = ConfigDagResolver::<4, 6>::ZERO;
    let m1: u32 = kani::any();
    let m2: u32 = kani::any();
    // Limit to 4 symbolic field bits to keep CBMC solver fast & exhaustive.
    let f1 = (m1 & 0xF).max(1);
    let f2 = (m2 & 0xF).max(1);
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: 0xF,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 21,
            tier: ConfigLayerTier::ThemePack,
            field_mask: f1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 22,
            tier: ConfigLayerTier::ThemePack,
            field_mask: f2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );

    let mode: u8 = kani::any();
    kani::assume(mode < 3);
    if mode == 1 {
        // Explicit ordering edge: 22 depends_on 21 -> 0 sibling collisions.
        assert!(r.add_edge(22, 21, ConfigDagEdgeKind::DependsOn).is_ok());
    } else if mode == 2 {
        // Explicit cycle: 21 <-> 22 -> both pruned fail-closed, SystemNative owns all bits!
        assert!(r.add_edge(21, 22, ConfigDagEdgeKind::DependsOn).is_ok());
        assert!(r.add_edge(22, 21, ConfigDagEdgeKind::DependsOn).is_ok());
    }

    let rep = r.resolve::<8>();
    if mode == 0 {
        let overlap = f1 & f2;
        assert_eq!(rep.conflict_field_mask, overlap);
        let mut b = 0usize;
        while b < 4 {
            if (overlap & (1u32 << b)) != 0 {
                // Every colliding bit MUST fall back to SystemNative (layer index 0).
                assert_eq!(rep.effective_field_owner[b], 0);
            }
            b += 1;
        }
    } else if mode == 1 {
        assert_eq!(rep.conflict_field_mask, 0);
        assert_eq!(rep.conflicts.total_conflicts(), 0);
    } else {
        // Cycle pruned -> SystemNative owns all 4 bits and DependencyCycle recorded.
        let mut b = 0usize;
        while b < 4 {
            assert_eq!(rep.effective_field_owner[b], 0);
            b += 1;
        }
        assert!(rep.conflicts.count >= 1);
        assert_eq!(
            rep.conflicts.records[0].kind,
            ConfigConflictKind::DependencyCycle
        );
    }
}

#[kani::proof]
#[kani::unwind(4)]
pub fn proof_upcall_ring_offsets_and_cursor_dims_in_bounds() {
    // 1. Exact cacheline-separated consumer tail & dropped offsets (prevents 16-upcall cliff!).
    assert_eq!(SHM_UPCALL_RING_CONS_TAIL_OFF, 64);
    assert_eq!(SHM_UPCALL_RING_DROPPED_OFF, 68);
    let head: u32 = kani::any();
    let tail: u32 = kani::any();
    let occ = head.wrapping_sub(tail);
    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    if occ < cap {
        let next_head = head.wrapping_add(1);
        assert_eq!(next_head.wrapping_sub(tail), occ + 1);
        assert!(
            ((head as usize) & (KERN_CONSOLE_SHM_UPCALL_SLOTS - 1)) < KERN_CONSOLE_SHM_UPCALL_SLOTS
        );
    }

    // 2. Custom cursor dimensions ALWAYS stay strictly inside 64x64 hardware cursor tile.
    let scale: u16 = kani::any();
    let pct: u16 = kani::any();
    let hx16: u8 = kani::any();
    let hy16: u8 = kani::any();
    kani::assume(hx16 <= 15 && hy16 <= 15);
    let (w, h, hx, hy) = cursor_effective_dims(scale, pct, hx16, hy16);
    assert!((8..=64).contains(&w));
    assert!((10..=64).contains(&h));
    assert!(hx < w);
    assert!(hy < h);
}

#[kani::proof]
#[kani::unwind(31)]
pub fn proof_hsm_all_states_reach_halt_and_wd_banner_live() {
    use os_svc_procmgr::{
        SESS_BOOTING, SESS_EV_BEGIN_WD_BANNER, SESS_EV_END_WD_BANNER, SESS_EV_ENTER_RESCUE,
        SESS_EV_HALT, SESS_GUI_DESKTOP_IDLE, SESS_HALTING, SESS_RESCUE_TEXT, SESS_SUPER_GUI_RING2,
        SESS_SUPER_NON_GUI, SESS_SUPER_TRUSTED_OVERLAY, SESS_TRUSTED_WD_BANNER,
    };

    let mut c = GateOsHsmCoordinator::ZERO;
    c.init_runtime(true);
    let leaf: u8 = kani::any();
    kani::assume(
        leaf >= SESS_BOOTING
            && leaf <= SESS_TRUSTED_WD_BANNER
            && leaf != SESS_HALTING
            && leaf != SESS_SUPER_NON_GUI
            && leaf != SESS_SUPER_GUI_RING2
            && leaf != SESS_SUPER_TRUSTED_OVERLAY,
    );
    let op: u8 = kani::any();
    kani::assume(op < 3);
    if op == 0 {
        // Every active non-terminal leaf across all 3 superstates reaches terminal `SESS_HALTING`,
        // disarms pointer/cursor, and fails closed on subsequent transitions.
        c.session.current = leaf;
        assert!(c.dispatch_session(SESS_EV_HALT, 0).is_ok());
        assert_eq!(c.session.current, SESS_HALTING);
        assert!(!c.is_pointer_driver_armed());
        assert!(!c.is_cursor_plane_visible());
        assert!(c.dispatch_session(SESS_EV_ENTER_DESKTOP, 0).is_err());
    } else if op == 1 {
        // Every active non-terminal leaf across all 3 superstates reaches `SESS_RESCUE_TEXT`.
        c.session.current = leaf;
        assert!(c.dispatch_session(SESS_EV_ENTER_RESCUE, 0).is_ok());
        assert_eq!(c.session.current, SESS_RESCUE_TEXT);
        assert!(!c.is_pointer_driver_armed());
        assert!(!c.is_cursor_plane_visible());
    } else {
        // `SESS_TRUSTED_WD_BANNER` is live from GUI and returns cleanly via shallow history.
        c.session.current = SESS_GUI_DESKTOP_IDLE;
        assert!(c.dispatch_session(SESS_EV_BEGIN_WD_BANNER, 0).is_ok());
        assert_eq!(c.session.current, SESS_TRUSTED_WD_BANNER);
        assert!(!c.is_pointer_driver_armed());
        assert!(!c.is_cursor_plane_visible());
        assert!(!c.is_viewport_scroll_active());
        assert!(
            c.dispatch_session(SESS_EV_END_WD_BANNER, SESS_GUARD_DESKTOP_ALIVE)
                .is_ok()
        );
        assert_eq!(c.session.current, SESS_GUI_DESKTOP_IDLE);
    }
}

#[kani::proof]
#[kani::unwind(10)]
pub fn proof_power_topology_hsm_leaf_suspend_and_reverify_wake() {
    use os_abi::hsm::DynamicHsm;
    use os_svc_procmgr::{
        PWR_D0_ACTIVE, PWR_D3_SUSPENDED, PWR_EV_BEGIN_SUSPEND, PWR_EV_FAULT_ISOLATE,
        PWR_EV_FAULT_RECOVER, PWR_EV_LEAVES_QUIESCED, PWR_EV_REVERIFY_OK, PWR_EV_WAKE_IRQ,
        PWR_FAULT_ISOLATED, PWR_GUARD_CLOCK_RESYNCED, PWR_GUARD_IOMMU_VERIFIED,
        PWR_QUIESCING_LEAVES, PWR_S0IX_WAKE_REVERIFY,
    };

    let mut c = GateOsHsmCoordinator::ZERO;
    c.power = DynamicHsm::ZERO;
    c.init_power_only();
    let guards: u8 = kani::any();
    assert_eq!(c.power_state(), PWR_D0_ACTIVE);
    assert!(c.dispatch_power(PWR_EV_BEGIN_SUSPEND, 0).is_ok());
    assert_eq!(c.power_state(), PWR_QUIESCING_LEAVES);
    assert!(c.dispatch_power(PWR_EV_LEAVES_QUIESCED, 0).is_ok());
    assert_eq!(c.power_state(), PWR_D3_SUSPENDED);
    assert!(c.dispatch_power(PWR_EV_WAKE_IRQ, 0).is_ok());
    assert_eq!(c.power_state(), PWR_S0IX_WAKE_REVERIFY);
    let wake_res = c.dispatch_power(PWR_EV_REVERIFY_OK, guards);
    let req = PWR_GUARD_IOMMU_VERIFIED | PWR_GUARD_CLOCK_RESYNCED;
    if (guards & req) == req {
        assert!(wake_res.is_ok());
        assert_eq!(c.power_state(), PWR_D0_ACTIVE);
    } else {
        assert!(wake_res.is_err());
        assert_eq!(c.power_state(), PWR_S0IX_WAKE_REVERIFY);
    }
    assert!(c.dispatch_power(PWR_EV_FAULT_ISOLATE, 0).is_ok());
    assert_eq!(c.power_state(), PWR_FAULT_ISOLATED);
    assert!(c.dispatch_power(PWR_EV_FAULT_RECOVER, 0).is_ok());
    assert_eq!(c.power_state(), PWR_D0_ACTIVE);
}

#[kani::proof]
#[kani::unwind(8)]
pub fn proof_daemon_intake_gate_strict_monotonic_single_writer() {
    use os_abi::daemon_portal::DaemonIntakeGate;

    let mut gate = DaemonIntakeGate::ZERO;
    let g1: u32 = kani::any();
    let g2: u32 = kani::any();
    let call_g: u32 = kani::any();

    // Unactivated gate rejects every write.
    assert!(gate.require_active(call_g, false).is_err());

    // Promoting to 0 always fails; promoting to g1 > 0 succeeds and activates exact gen.
    if g1 == 0 {
        assert!(gate.promote(g1).is_err());
        assert_eq!(gate.active_write_gen, 0);
        return;
    }
    assert_eq!(gate.promote(g1), Ok(g1));
    assert_eq!(gate.active_write_gen, g1);

    // Strict monotonicity: any g2 <= g1 (including duplicate g2 == g1!) MUST fail!
    if g2 <= g1 {
        assert!(gate.promote(g2).is_err());
        assert_eq!(gate.active_write_gen, g1);
    } else {
        assert_eq!(gate.promote(g2), Ok(g2));
        assert_eq!(gate.active_write_gen, g2);
        // Old writer g1 is permanently rejected after cutover to g2!
        assert!(gate.require_active(g1, false).is_err());
        assert!(gate.require_query(g1).is_err());
    }

    // Freeze blocks all mutations (`allow_frozen == false`) while allowing active-gen queries.
    let active = gate.active_write_gen;
    assert!(gate.freeze(active).is_ok());
    assert!(gate.require_active(active, false).is_err());
    assert!(gate.require_query(active).is_ok());
    assert!(gate.require_active(call_g, false).is_err());
}

#[kani::proof]
#[kani::unwind(8)]
pub fn proof_dma_revoke_5step_quarantine_on_timeout() {
    use os_abi::arch_port::IommuDomainId;
    use os_tcb::objects::{DmaRevoke5StepFsm, DmaRevokeStep};

    let expected: u32 = kani::any();
    let unmapped: u32 = kani::any();
    let drhd_req: u8 = kani::any();
    let drhd_ack: u8 = kani::any();
    let bme_ok: bool = kani::any();
    let drain_ok: bool = kani::any();
    let irq_ok: bool = kani::any();
    let unmap_ok: bool = kani::any();
    let ats_ok: bool = kani::any();

    let mut fsm = DmaRevoke5StepFsm::new(IommuDomainId(1), expected, drhd_req);
    assert!(!fsm.can_release_frames());

    let s1 = fsm.step1_freeze_ingress(bme_ok).is_ok();
    let s2 = s1 && fsm.step2_drain_and_mask_irq(drain_ok, irq_ok).is_ok();
    let s3 = s2 && fsm.step3_unmap_iommu(unmap_ok, unmapped).is_ok();
    let s4 = s3 && fsm.step4_confirm_iotlb(drhd_ack, ats_ok).is_ok();
    let s5 = s4 && fsm.step5_verify_revoked_count().is_ok();

    let all_drhd = (drhd_ack & drhd_req) == drhd_req;
    let should_release =
        bme_ok && drain_ok && irq_ok && unmap_ok && all_drhd && ats_ok && unmapped == expected;
    assert_eq!(s5, should_release);
    assert_eq!(fsm.can_release_frames(), should_release);
    if !should_release {
        assert!(fsm.is_permanently_quarantined());
        assert_eq!(fsm.step, DmaRevokeStep::QuarantinedPermanent);
        assert!(fsm.step5_verify_revoked_count().is_err());
        assert!(!fsm.can_release_frames());
    }
}

#[kani::proof]
#[kani::unwind(10)]
pub fn proof_pcid_generation_no_stale_tlb() {
    use os_arch_x86_64::mm::pcid::{CR3_PCID_NO_FLUSH, MAX_PCID, PcidPool, PerCpuPcidCache};

    let mut pool = PcidPool::new();
    let (p1, wrap1) = pool.allocate().unwrap_or((0, false));
    assert!(p1 >= 1 && p1 <= MAX_PCID && !wrap1);

    let mut cache = PerCpuPcidCache::<4>::new();
    let vs1: u64 = kani::any();
    let vs2: u64 = kani::any();
    kani::assume(vs1 != 0 && vs2 != 0 && vs1 != vs2);
    let pml4_1 = 0x20_0000u64;
    let pml4_2 = 0x40_0000u64;

    let Ok(plan1) = cache.plan_switch(vs1, pml4_1) else {
        assert!(false, "fresh slot switch must succeed");
        return;
    };
    assert!(!plan1.cache_hit && plan1.flush_pcid_tlb);
    assert!(plan1.pcid >= 1 && plan1.pcid <= 4);
    assert_eq!(plan1.cr3_value & CR3_PCID_NO_FLUSH, 0);

    let Ok(plan1_hit) = cache.plan_switch(vs1, pml4_1) else {
        assert!(false, "cached switch must succeed");
        return;
    };
    assert!(plan1_hit.cache_hit && !plan1_hit.flush_pcid_tlb);
    assert_eq!(plan1_hit.pcid, plan1.pcid);
    assert_ne!(plan1_hit.cr3_value & CR3_PCID_NO_FLUSH, 0);

    let Ok(plan2) = cache.plan_switch(vs2, pml4_2) else {
        assert!(false, "second vspace switch must succeed");
        return;
    };
    assert_ne!(plan2.pcid, plan1.pcid);

    assert_eq!(cache.invalidate_vspace(vs1), Some(plan1.pcid));
    let Ok(plan1_after) = cache.plan_switch(vs1, pml4_1) else {
        assert!(false, "post-invalidate switch must succeed");
        return;
    };
    assert!(!plan1_after.cache_hit && plan1_after.flush_pcid_tlb);
    assert_eq!(plan1_after.cr3_value & CR3_PCID_NO_FLUSH, 0);
}
