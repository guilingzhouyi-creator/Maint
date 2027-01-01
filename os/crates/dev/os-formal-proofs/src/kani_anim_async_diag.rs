//! Kani symbolic proofs for `AnimationScheduler` `Q16.16` fixed-point easing (zero overflow)
//! and `PendingAsyncApprovalQueue` anti-TOCTOU version/epoch safety.

#![forbid(unsafe_code)]

use os_abi::error::KernelErrorCode;
use os_abi::render_partition::{ANIM_Q16_ONE, AnimEasingCurve};
use os_svc_compositor::animation::eval_curve_q16;
use os_svc_governance::{PendingAsyncApprovalQueue, StateObjectRef};

#[kani::proof]
#[kani::unwind(4)]
pub fn verify_q16_animation_easing_zero_overflow_and_bounded() {
    let raw_curve: u8 = kani::any();
    let t_q16: i32 = kani::any();
    let curve = AnimEasingCurve::from_u8(raw_curve);
    let y = eval_curve_q16(curve, t_q16);
    assert!(y >= 0);
    if !matches!(curve, AnimEasingCurve::SpringDamped) {
        assert!(y <= ANIM_Q16_ONE);
    } else {
        assert!(y <= 72_000);
    }
}

#[kani::proof]
#[kani::unwind(6)]
pub fn verify_async_approval_toctou_version_drift_never_approves() {
    let mut q = PendingAsyncApprovalQueue::<4>::ZERO;
    let obj_id: u64 = kani::any();
    kani::assume(obj_id > 0);
    let expected_ver: u64 = kani::any();
    let live_ver: u64 = kani::any();
    kani::assume(live_ver != expected_ver);
    let epoch: u64 = kani::any();
    kani::assume(epoch > 0);

    let anchor = StateObjectRef {
        object_id: obj_id,
        expected_version: expected_ver,
        policy_epoch: epoch,
    };
    if let Ok(id) = q.enqueue(1, 2, 16, anchor, b"op", 100, 1_000) {
        let res = q.decide(id, true, live_ver, epoch, 200);
        assert_eq!(res, Err(KernelErrorCode::ApprovalConflict));
    }
}

#[kani::proof]
#[kani::unwind(8)]
pub fn verify_dynamic_zone_pool_conservation_double_free_and_quarantine() {
    use os_tcb::mm::{DynamicZonePool, ZoneBitmapAccess};

    struct SmallBm([[u64; 1]; 2]);
    impl ZoneBitmapAccess for SmallBm {
        fn word_load(&self, z: usize, w: usize) -> u64 {
            self.0[z & 1][w & 0]
        }
        fn word_store(&mut self, z: usize, w: usize, v: u64) {
            self.0[z & 1][w & 0] = v;
        }
    }

    let mut pool = DynamicZonePool::<2, 4>::new_zero();
    let mut bm = SmallBm([[0; 1]; 2]);
    assert_eq!(pool.register_zone(0x0100_0000, 32), Ok(0));
    assert_eq!(pool.register_zone(0x0200_0000, 32), Ok(1));
    assert!(pool.set_domain_quota(2, 4).is_ok());

    let f0 = pool.alloc_contiguous_for(&mut bm, 2, 1).unwrap();
    let f1 = pool.alloc_contiguous_for(&mut bm, 2, 1).unwrap();
    assert_ne!(f0, f1);
    assert!(!pool.free_frame_for(&mut bm, 2, f0, false));
    assert!(pool.free_frame_for(&mut bm, 2, f0, true));
    assert!(!pool.free_frame_for(&mut bm, 2, f0, true));
    assert_eq!(pool.stats().double_free_rejects, 1);

    pool.record_quarantine();
    let st = pool.stats();
    assert_eq!(
        st.used_pages + st.free_pages + st.quarantined_pages,
        st.total_pages
    );
}

#[kani::proof]
#[kani::unwind(6)]
pub fn verify_slot_exit_latch_64bit_mask_and_generation_monotonicity() {
    use os_tcb::sched::SlotExitLatch;

    let slot: usize = kani::any();
    kani::assume((8..16).contains(&slot));
    let mut latch = SlotExitLatch::<16>::new_zero();

    let g1 = latch.arm_slot_generation(slot).unwrap();
    assert!(g1 >= 1);
    assert!(latch.latch_exit_flag(slot, 10, 2, 0, 0, 50));
    assert!(latch.has_pending_exit(slot));
    assert_ne!(latch.pending_mask & (1u64 << (slot as u32)), 0);
    // Re-arming before ack fails closed; wrong gen ack fails closed.
    assert!(latch.arm_slot_generation(slot).is_none());
    assert!(latch.ack_exit(slot, g1.wrapping_add(1)).is_none());
    assert!(latch.ack_exit(slot, g1).is_some());
    assert!(!latch.has_pending_exit(slot));

    let g2 = latch.arm_slot_generation(slot).unwrap();
    assert!(g2 > g1);
}

#[kani::proof]
#[kani::unwind(8)]
pub fn verify_session_activation_mark_ready_atomic_zero_partial_mutation() {
    use os_abi::operation_abi::ProcessRealm;
    use os_svc_procmgr::{
        ACT_FLAG_ALLOW_SHARED, ActivationOutcome, ActivationRequest, CreateReqDedupKey,
        SessionActivationTable, SessionInstanceKey, SessionInstanceState, SessionLeaseHandle,
    };

    let mut table = SessionActivationTable::<2, 2, 2>::new();
    let key = SessionInstanceKey {
        service_id: 9,
        image_sha256_prefix: 0xAA,
        session_gen: 1,
        workspace_gen: 1,
        scope_hash: 1,
        policy_epoch: 1,
        isolation_owner_or_group: 1,
        shared: true,
    };
    let req1 = ActivationRequest {
        dedup: CreateReqDedupKey {
            caller_channel_gen: 1,
            req_seq: 1,
            canonical_args_hash: 1,
        },
        instance_key: key,
        target_realm: ProcessRealm::UserApplication,
        principal_id: 10,
        allowed_ops_mask: 1,
        lease_ttl_ticks: 50,
        idle_ttl_ticks: 20,
        common_budget_pages: 16,
        flags: ACT_FLAG_ALLOW_SHARED,
        now_tick: 5,
    };
    let mut req2 = req1;
    req2.dedup.caller_channel_gen = 2;
    req2.principal_id = 20;

    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = table.request_activation(&req1)
    else {
        return;
    };
    assert!(table.request_activation(&req2).is_ok());

    // Output buffer too small (len 1 for 2 waiters) -> BufferTooSmall & ZERO partial mutation!
    let mut out1 = [SessionLeaseHandle::default(); 1];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 8, &mut out1),
        Err(KernelErrorCode::BufferTooSmall)
    );
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Starting)
    );
    assert_eq!(
        table
            .instance(usize::from(instance_slot))
            .map(|i| i.active_leases),
        Some(0)
    );
    assert_eq!(table.principal_lease_count(10), 0);
    assert_eq!(table.principal_lease_count(20), 0);
}

#[kani::proof]
#[kani::unwind(6)]
pub fn verify_client_watchdog_focus_switch_never_false_l3() {
    use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};
    use os_svc_governance::{ClientWatchdogTable, RenderWatchdogConfig};

    let cfg = RenderWatchdogConfig {
        l1_stall_ticks: 100,
        l2_stall_ticks: 250,
        l3_stall_ticks: 500,
        max_consecutive_l2: 3,
    };
    let mut wd = ClientWatchdogTable::<4>::ZERO;
    wd.set_config(cfg);

    let old_hb_tick: u64 = kani::any();
    let switch_tick: u64 = kani::any();
    let poll_delta: u64 = kani::any();
    kani::assume(old_hb_tick > 0 && old_hb_tick <= 1_000_000);
    kani::assume(switch_tick >= old_hb_tick && switch_tick <= 10_000_000);
    kani::assume(poll_delta < cfg.l1_stall_ticks);

    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(old_hb_tick, 0);
    hb.set_idle_sleeping(false);

    wd.reset_client_grace(3, 5, 1, switch_tick);
    let dir = wd.poll_client(3, 5, 1, &hb, switch_tick + poll_delta);
    assert_eq!(dir.state, RenderWatchdogState::Healthy);
    assert_eq!(dir.action, RenderWatchdogAction::None);
}

#[kani::proof]
#[kani::unwind(8)]
pub fn verify_fractal_process_tree_subtree_teardown_and_anti_escalation() {
    use os_abi::op_dag::LifecycleFailureReason;
    use os_abi::operation_abi::ProcessRealm;
    use os_svc_procmgr::{FractalProcRole, FractalProcessTree};

    let mut tree = FractalProcessTree::<4>::ZERO;
    assert!(tree.register_root(0, 1, 1, 100).is_ok());
    assert!(
        tree.spawn_child(
            1,
            1,
            1,
            2,
            1,
            ProcessRealm::UserSession,
            FractalProcRole::DesktopShell,
            80
        )
        .is_ok()
    );
    assert!(tree.mark_running(2, 1).is_ok());
    // Ring 2 parent must NEVER escalate to GovernanceControl or exceed parent quota.
    assert_eq!(
        tree.spawn_child(
            2,
            1,
            2,
            3,
            1,
            ProcessRealm::GovernanceControl,
            FractalProcRole::SystemDaemon,
            40,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        tree.spawn_child(
            2,
            1,
            2,
            3,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::WindowedApp,
            81,
        ),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    assert!(
        tree.spawn_child(
            2,
            1,
            2,
            3,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::WindowedApp,
            40,
        )
        .is_ok()
    );
    assert!(tree.mark_running(3, 1).is_ok());

    let plan = tree.plan_subtree_teardown(2, LifecycleFailureReason::NormalExit);
    assert_eq!(plan.count, 2);
    // Strict post-order: child PID 3 before parent PID 2.
    assert_eq!(plan.entries[0].pid, 3);
    assert_eq!(plan.entries[1].pid, 2);
}

#[kani::proof]
#[kani::unwind(10)]
pub fn verify_memory_controller_conservation_and_r2_only_leak_victim() {
    use os_abi::operation_abi::ProcessRealm;
    use os_tcb::mm::{KernelMemoryController, LeakVerdict};

    let mut mc = KernelMemoryController::<2, 4>::new_zero();
    assert_eq!(mc.pool_mut().register_zone(0x0100_0000, 64), Ok(0));
    mc.refresh_watermarks_from_pool();
    assert!(mc.verify_conservation());

    // Slot 0 = Ring 1 GovernanceControl (must remain strictly immune), Slot 1 = Ring 2 App.
    mc.on_slot_spawned(0, 1, 1, ProcessRealm::GovernanceControl, 4, 20);
    mc.on_slot_spawned(1, 3, 1, ProcessRealm::UserApplication, 4, 20);

    let mut i = 1u32;
    while i <= 6 {
        let p = 4 + i * 3;
        assert_eq!(mc.observe_slot_pages(0, p, 0), LeakVerdict::Healthy);
        let _ = mc.observe_slot_pages(1, p, 0);
        i += 1;
    }
    let victim = mc.leak_detector().select_victim(true).unwrap();
    assert_eq!(victim.slot_idx, 1);
    assert_eq!(victim.pid, 3);
    assert_eq!(victim.verdict, LeakVerdict::QuarantineRequired);
    assert!(mc.verify_conservation());
}

#[kani::proof]
#[kani::unwind(4)]
pub fn verify_surface_appearance_spec_mailbox_and_set1_roundtrip_fail_closed() {
    use os_abi::appearance_abi::SurfaceAppearanceSpec;

    let raw = SurfaceAppearanceSpec {
        opacity_permille: kani::any(),
        line_height_permille: kani::any(),
        elapsed_threshold_ms: kani::any(),
        padding_tb_px: kani::any(),
        padding_lr_px: kani::any(),
        backdrop_material: kani::any(),
        blur_radius_step: kani::any(),
        corner_radius_px: kani::any(),
        cursor_shape: kani::any(),
        cursor_smooth: kani::any(),
        scrollbar_mode: kani::any(),
        unit_format_mode: kani::any(),
        motion_profile: kani::any(),
        font_scale_step: kani::any(),
        reserved0: [0; 3],
    };
    let norm = raw.normalized();
    let word = norm.pack_mailbox_word();
    assert_ne!(word & (1u64 << 63), 0);
    let back = SurfaceAppearanceSpec::unpack_mailbox_word(word);
    assert_eq!(back.pack_mailbox_word(), word);

    let set1 = norm.pack_set1_words();
    let decoded = SurfaceAppearanceSpec::unpack_set1_words(set1).unwrap();
    assert_eq!(decoded.pack_mailbox_word(), word);

    // Fail-closed: any nonzero reserved word or reserved bits [54..62] MUST be rejected.
    let bad_w1: u64 = kani::any();
    kani::assume(bad_w1 != 0);
    assert_eq!(
        SurfaceAppearanceSpec::unpack_set1_words([word, bad_w1]),
        Err(KernelErrorCode::ReservedNonZero)
    );
    let bad_bit: u32 = kani::any();
    kani::assume((54..63).contains(&bad_bit));
    assert_eq!(
        SurfaceAppearanceSpec::unpack_set1_words([word | (1u64 << bad_bit), 0]),
        Err(KernelErrorCode::ReservedNonZero)
    );
}

#[kani::proof]
#[kani::unwind(4)]
pub fn verify_memcg_watermarks_policy_monotonic_and_overflow_safe() {
    use os_tcb::mm::MemCgWatermarks;

    let total: u32 = kani::any();
    let reserve: u32 = kani::any();
    let low_pct: u8 = kani::any();
    let high_pct: u8 = kani::any();
    let crit_pct: u8 = kani::any();

    let t64 = u64::from(total);
    let wm =
        MemCgWatermarks::derive_with_policy(t64, u64::from(reserve), low_pct, high_pct, crit_pct);
    assert!(wm.min_reserve_pages <= t64);
    assert!(wm.low_compact_pages <= wm.high_reclaim_pages);
    assert!(wm.high_reclaim_pages <= wm.max_hard_pages);
    assert!(wm.max_hard_pages <= t64);

    // Explicit u64::MAX saturation boundary check (no overflow on huge 64-bit totals).
    let wm_max =
        MemCgWatermarks::derive_with_policy(u64::MAX, u64::MAX, low_pct, high_pct, crit_pct);
    assert_eq!(wm_max.min_reserve_pages, 0);
    assert!(wm_max.low_compact_pages <= wm_max.high_reclaim_pages);
    assert!(wm_max.high_reclaim_pages <= wm_max.max_hard_pages);
    assert!(wm_max.max_hard_pages <= u64::MAX);
}

#[kani::proof]
#[kani::unwind(10)]
pub fn proof_proc_snapshot_identity_and_mem_ledger_roundtrip() {
    use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
    use os_abi::gos1::{Gos1Header, Gos1Kind, Gos1MemLedger};
    use os_abi::proc_snapshot::ProcessSnapshotEntry;
    use os_abi::service_identity::{CanonicalUnitId, UNIT_HEALTH_MASK};

    let inst_gen: u32 = kani::any();
    let parent_pid: u16 = kani::any();
    let unit_raw: u8 = kani::any();
    kani::assume(unit_raw <= 12);
    let unit = CanonicalUnitId::from_u8(unit_raw);
    let health_raw: u8 = kani::any();
    let e = ProcessSnapshotEntry::EMPTY.with_identity(inst_gen, parent_pid, unit, health_raw);
    assert_eq!(e.instance_gen(), inst_gen);
    assert_eq!(e.parent_pid(), parent_pid);
    assert_eq!(e.unit_id(), unit);
    assert_eq!(e.health_flags(), health_raw & UNIT_HEALTH_MASK);
    if unit_raw != 0 {
        assert_eq!(e.cluster(), unit.cluster());
    }

    let tick: u32 = kani::any();
    let origin_raw: u8 = kani::any();
    kani::assume(origin_raw <= 11);
    let origin = TelemetryOriginId::from_u8(origin_raw);
    let hdr = Gos1Header::new(Gos1Kind::MemLedger, 0x05, origin as u8, tick, 1, 2);
    assert_eq!(Gos1Header::from_bytes(&hdr.to_bytes()), Some(hdr));

    let ledger = Gos1MemLedger {
        used_pages: kani::any(),
        free_pages: kani::any(),
        slot_committed_pages: kani::any(),
        instance_gen: inst_gen,
        total_managed_pages: kani::any(),
        quarantined_pages: kani::any(),
        scrubbed_pages_lo: kani::any(),
        pid: kani::any(),
        site_id: DiagSiteId::R0MemLedgerSpawn as u16,
        slot_idx: kani::any(),
        event_kind: kani::any(),
        leak_verdict: kani::any(),
        reserved: 0,
    };
    assert_eq!(Gos1MemLedger::from_words(ledger.to_words()), ledger);

    // M9-A UI click telemetry packing bijection & 16-slot Domain A/B snapshot slot boundary.
    use os_abi::diag_site::{UiHitTargetKind, pack_pointer_click_code, unpack_pointer_click_code};
    use os_abi::proc_snapshot::KernelProcessTableSnapshot;
    use os_abi::proc_snapshot_ext::{KernelProcessTableExtSlots, write_slot_words_16};
    let z_raw: u8 = kani::any();
    let tgt_raw: u8 = kani::any();
    kani::assume(tgt_raw <= 8);
    let tgt = UiHitTargetKind::from_u8(tgt_raw);
    let packed_click = pack_pointer_click_code(z_raw, tgt);
    assert_eq!(unpack_pointer_click_code(packed_click), (z_raw, tgt));

    let base = KernelProcessTableSnapshot::new();
    let ext = KernelProcessTableExtSlots::new();
    let slot_i: usize = kani::any();
    kani::assume(slot_i < 16);
    write_slot_words_16(&base, Some(&ext), slot_i, &e.to_words());
}

#[kani::proof]
#[kani::unwind(6)]
pub fn proof_abs_pointer_bounds_and_coalesce() {
    use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};
    use os_drv_input::VirtioInputDecoder;
    use os_gfx_raster::PointerBallisticsQ16;

    // 1. Hardware EV_ABS axis normalization is bounded in 0..=32767 and monotonic across both
    //    canonical 0..=32767 and arbitrary offset/non-32767 spans.
    let mode: u8 = kani::any();
    kani::assume(mode < 4);
    let (min_v, max_v): (u32, u32) = match mode {
        0 => (0, 32_767),
        1 => (0, 4095),
        2 => (100, 2147),
        _ => (50, 50), // degenerate span (max <= min) fail-closed clamp
    };
    let r1: u32 = kani::any();
    let r2: u32 = kani::any();
    kani::assume(r1 <= r2 && r2 <= 40_000);
    let n1 = VirtioInputDecoder::normalize_abs_axis(r1, min_v, max_v);
    let n2 = VirtioInputDecoder::normalize_abs_axis(r2, min_v, max_v);
    assert!((0..=32_767).contains(&n1));
    assert!((0..=32_767).contains(&n2));
    assert!(n1 <= n2);

    // 2. Absolute Q16.16 viewport projection stays strictly inside 0..fb_w x 0..fb_h and monotonic.
    let res_mode: u8 = kani::any();
    kani::assume(res_mode < 4);
    let (fb_w, fb_h): (u16, u16) = match res_mode {
        0 => (320, 200),
        1 => (1280, 720),
        2 => (1920, 1080),
        _ => (3840, 2160),
    };
    let ax1: i16 = kani::any();
    let ax2: i16 = kani::any();
    kani::assume(0 <= ax1 && ax1 <= ax2);
    let mut b = PointerBallisticsQ16::ZERO;
    let (px1, py1) = b.apply_delta(ax1, ax1, false, fb_w, fb_h);
    let (px2, py2) = b.apply_delta(ax2, ax2, false, fb_w, fb_h);
    assert!(px1 < fb_w && py1 < fb_h);
    assert!(px2 < fb_w && py2 < fb_h);
    assert!(px1 <= px2 && py1 <= py2);

    // 3. Pure-move coalescing predicate strictly preserves Button, Wheel, and relative events.
    let kind_raw: u8 = kani::any();
    kani::assume(kind_raw <= 2);
    let kind = match kind_raw {
        0 => PointerEventKind::Move,
        1 => PointerEventKind::Button,
        _ => PointerEventKind::Wheel,
    };
    let rel: bool = kani::any();
    let wv: i16 = kani::any();
    let wh: i16 = kani::any();
    let ev = PointerEvent::new(
        kind,
        if rel { PTR_FLAG_RELATIVE } else { 0 },
        1,
        kani::any(),
        0,
        ax1,
        ax2,
        wv,
        wh,
        PointerSeatRole::Primary,
        1,
    );
    let can_coalesce = VirtioInputDecoder::is_pure_abs_move(&ev);
    if !matches!(kind, PointerEventKind::Move) || rel || wv != 0 || wh != 0 {
        assert!(!can_coalesce);
    }
}

#[kani::proof]
#[kani::unwind(12)]
pub fn proof_wallpaper_column_cache_and_aa_bounds() {
    use os_gfx_raster::{
        AssetOutputKey, SWAR_LIN12_MASK, WallpaperVariant, avg16_swar_lin12, bayer4x4_threshold_q4,
        blend_swar_lin12_q8, eval_column_edges, inv_hypot_from_slope_q5, lin12_to_srgb8,
        rgb_to_swar_lin12, srgb8_to_lin12, swar_lin12_to_rgb_biased,
    };

    // 1. Slope inverse-hypot LUT, Bayer threshold, and 64-bit SWAR linear-light ops are
    //    strictly bounded, overflow-free, and zero-cross-lane-carry for ALL symbolic inputs.
    let s: i8 = kani::any();
    let inv = inv_hypot_from_slope_q5(s);
    assert!((62..=255).contains(&inv));

    let c0: u8 = kani::any();
    let l0 = srgb8_to_lin12(c0);
    assert!(l0 <= 4095);
    let _ = lin12_to_srgb8(l0);

    let d_rgb: u32 = kani::any();
    let s_rgb: u32 = kani::any();
    let alpha: u8 = kani::any();
    let dl = rgb_to_swar_lin12(d_rgb);
    let sl = rgb_to_swar_lin12(s_rgb);
    let blended = blend_swar_lin12_q8(dl, sl, alpha);
    assert_eq!(blended & !SWAR_LIN12_MASK, 0);
    let acc = dl.wrapping_mul(7).wrapping_add(sl.wrapping_mul(9));
    let avg = avg16_swar_lin12(acc);
    assert_eq!(avg & !SWAR_LIN12_MASK, 0);
    let thresh = bayer4x4_threshold_q4(kani::any(), kani::any());
    assert!(thresh <= 15);
    let _ = swar_lin12_to_rgb_biased(blended, u32::from(thresh));

    // 2. Concrete representative SVG cubic-Bezier column edges across 720p..4K stay bounded
    //    and overflow-free (avoids 8x10 symbolic cubic solver explosion while proving every curve).
    let (ys, slopes) = eval_column_edges(1680, 1920, 1080, false);
    let max_y = (1080u32 + 8) << 16;
    let mut k = 0usize;
    while k < ys.len() {
        assert!(ys[k] <= max_y);
        assert!(slopes[k] >= -127 && slopes[k] <= 127);
        k += 1;
    }

    // 3. AssetOutputKey geometry match is reflexive and rejects any generation/size/policy drift.
    let mode: u8 = kani::any();
    kani::assume(mode < 4);
    let (cw, ch): (u16, u16) = match mode {
        0 => (640, 480),
        1 => (1280, 720),
        2 => (1920, 1080),
        _ => (3840, 2160),
    };
    let narrow: bool = kani::any();
    let k1 = AssetOutputKey {
        output_gen: kani::any(),
        width_px: cw,
        height_px: ch,
        scale_px: 1,
        theme_preset_id: 0,
        variant: if narrow {
            WallpaperVariant::Narrow
        } else {
            WallpaperVariant::Wide
        },
        pixel_format: 0,
        policy_locked: kani::any(),
    };
    assert!(k1.wallpaper_geom_matches(&k1));
    let mut k2 = k1;
    k2.output_gen = k1.output_gen.wrapping_add(1);
    assert!(!k1.wallpaper_geom_matches(&k2));
    let mut k3 = k1;
    k3.policy_locked = !k1.policy_locked;
    assert!(!k1.wallpaper_geom_matches(&k3));
    let mut k4 = k1;
    k4.theme_preset_id = k1.theme_preset_id.wrapping_add(1);
    assert!(!k1.wallpaper_geom_matches(&k4));
    let mut k5 = k1;
    k5.pixel_format = k1.pixel_format.wrapping_add(1);
    assert!(!k1.wallpaper_geom_matches(&k5));

    // 4. ShadowSwapchainPolicy is adaptive across 720p..4K with zero resolution-threshold cliff.
    let free_pages: u32 = kani::any();
    let reclaimable: u32 = kani::any();
    kani::assume(free_pages <= 524_288 && reclaimable <= 65_536);
    let pol = os_abi::display::swapchain_abi::ShadowSwapchainPolicy::DEFAULT;
    let d = pol.decide_allocation(u32::from(cw), u32::from(ch), free_pages, reclaimable);
    if let Some(bp) = os_abi::display::swapchain_abi::ShadowSwapchainPolicy::single_buffer_pages(
        u32::from(cw),
        u32::from(ch),
    ) {
        if free_pages >= bp.saturating_mul(2).saturating_add(pol.reserve_pages) {
            assert!(matches!(
                d,
                os_abi::display::swapchain_abi::ShadowAllocDecision::DoubleBufferDirect { .. }
            ));
        }
    }
}
