//! Contract tests for isolated Ring 1 Compositor & Animation Daemon (`os-compd-bin`):
//! single-writer generation gating, 5-state `FramePacer` commit failure dirty retention,
//! Layer 2 `TRUSTED_OVERLAY` escalation denial, lease export, and freeze/drain.

use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease,
};
use os_abi::constants::{KERN_DAEMON_PORTAL_PAYLOAD_BYTES, UI_PIXEL_FMT_BGRX8888};
use os_abi::daemon_portal::{
    COMPD_OP_COMMIT_FRAME, COMPD_OP_HIT_TEST, COMPD_OP_MOVE_CURSOR, COMPD_OP_PROBE_OVERLAY_DENIED,
    COMPD_OP_QUERY_DIGEST, COMPD_OP_REMOVE_PID, COMPD_OP_SET_SHELL_LAYER,
    COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_SYNC_MODAL_STATE, COMPD_OP_UPSERT_LAYER,
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_COMPD,
    DaemonCallFrame, SURFACE_LEASE_WIRE_BYTES, decode_surface_lease_64,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_compd_bin::CompositorDaemonService;

fn make_call(op: u16, write_gen: u32, seq: u32, args: [u64; 8]) -> DaemonCallFrame {
    let mut c = DaemonCallFrame::empty();
    c.service_kind = DAEMON_SERVICE_COMPD;
    c.op_code = op;
    c.write_gen = write_gen;
    c.req_seq = seq;
    c.args = args;
    c.seal()
}

#[test]
fn compd_service_manages_layers_leases_modal_exclusivity_and_animations() {
    let mut svc = Box::new(CompositorDaemonService::ZERO);
    svc.init_zeroed();

    let rect = DirtyRect {
        x: 100,
        y: 80,
        width: 800,
        height: 480,
    };
    let layer = SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorZTier::DesktopBackdrop as u8,
        visible: 1,
        surface_id: 2,
        owner_domain_id: 13,
        clip_rect: rect,
        shm_va_or_phys: 0x0010_0000,
        width: 800,
        height: 480,
        stride_pixels: 800,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: 0,
        generation: 1,
        sub_order: 0,
        owner_realm: 0,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(svc.register_client_layer(layer, 16, 3, true, 16).is_ok());
    assert!(svc.submit_animation(
        3,
        AnimIntentKind::WindowOpen,
        AnimEasingCurve::EaseOutCubic,
        200_000_000,
        100,
        rect,
        true
    ));

    let mut leases = [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS];
    assert!(svc.export_leases(&mut leases) >= 1);

    let epoch = svc.set_trusted_modal_exclusive(true, rect);
    assert!(epoch >= 1);
    let _ = svc.step_tick(150);
    let d1 = svc.health_digest();
    assert_eq!(d1.active_layers, 1);
    assert_eq!(d1.modal_exclusive, 1);
    assert_eq!(d1.service_ticks, 1);

    let (exposed, pages) = svc.remove_client_by_pid(16);
    assert!(exposed.is_some());
    assert_eq!(pages, 16);
    assert_eq!(svc.health_digest().active_layers, 0);
}

#[test]
fn compd_portal_enforces_single_writer_gen_5state_pacer_and_overlay_denial() {
    let mut svc = Box::new(CompositorDaemonService::ZERO);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut next_epoch = 1u64;
    let mut allow_overlay_bug = false;

    // 1. Ping preflight succeeds before activation.
    let rep = svc.handle_portal_call(
        &make_call(DAEMON_OP_PING, 0, 1, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        1,
    );
    assert!(rep.validate(DAEMON_SERVICE_COMPD).is_ok());
    assert_eq!(rep.status, 0);

    // 2. Activate write_gen=2; stale write_gen=1 MUST be rejected with InvalidGeneration.
    let act = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 2, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        2,
    );
    assert_eq!(act.status, 0);
    let stale = svc.handle_portal_call(
        &make_call(COMPD_OP_COMMIT_FRAME, 1, 3, [1, 10, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        3,
    );
    assert_eq!(stale.status, KernelErrorCode::InvalidGeneration.as_u16());

    // 3. Upsert layer + export leases into Page 3.
    let rect = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let packed_meta = 16u64 | (1u64 << 16) | (16u64 << 48);
    let up = svc.handle_portal_call(
        &make_call(
            COMPD_OP_UPSERT_LAYER,
            2,
            4,
            [
                1,
                packed_meta,
                pack_dirty_rect_u64(rect),
                0x2000,
                0,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        10,
    );
    assert_eq!(up.status, 0);
    assert_eq!(up.results[0], 1);

    let exp = svc.handle_portal_call(
        &make_call(COMPD_OP_STEP_TICK_EXPORT_LEASES, 2, 5, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        12,
    );
    assert_eq!(exp.status, 0);
    assert_eq!(exp.results[1], 1);
    assert_eq!(exp.payload_len, SURFACE_LEASE_WIRE_BYTES as u32);
    let Some(dec) = decode_surface_lease_64(&page3[..SURFACE_LEASE_WIRE_BYTES]) else {
        unreachable!("decode 64B lease");
    };
    assert_eq!(dec.surface_id, 1);
    assert_eq!(dec.owner_pid, 16);
    assert_eq!(dec.clip_rect, rect);

    // 4. Failed SurfaceCommitOp MUST retain dirty state (pending_commits > 0, no false presented).
    let cfail = svc.handle_portal_call(
        &make_call(COMPD_OP_COMMIT_FRAME, 2, 6, [1, 20, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| u64::MAX,
        &mut || true,
        20,
    );
    assert_eq!(cfail.status, KernelErrorCode::Busy.as_u16());
    assert_eq!(svc.frame_pacer.frames_submitted(), 1);
    assert_eq!(svc.frame_pacer.frames_presented(), 0);
    assert!(svc.frame_pacer.pending_commits() > 0);

    // 5. Subsequent commit succeeds -> advances display_epoch & all 5 FramePacer states.
    let cok = svc.handle_portal_call(
        &make_call(COMPD_OP_COMMIT_FRAME, 2, 7, [1, 30, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| {
            next_epoch += 1;
            next_epoch
        },
        &mut || true,
        30,
    );
    assert_eq!(cok.status, 0);
    assert_eq!(cok.results[0], 2);
    assert_eq!(cok.results[1], 2);
    assert_eq!(svc.frame_pacer.frames_submitted(), 2);
    assert_eq!(svc.frame_pacer.frames_flush_acked(), 1);
    assert_eq!(svc.frame_pacer.frames_presented(), 1);
    assert_eq!(svc.frame_pacer.buffers_released(), 1);
    assert_eq!(svc.frame_pacer.pending_commits(), 0);

    // 6. Layer 2 modal mirror & TRUSTED_OVERLAY negative denial probe.
    let mod_sync = svc.handle_portal_call(
        &make_call(
            COMPD_OP_SYNC_MODAL_STATE,
            2,
            8,
            [1, pack_dirty_rect_u64(rect), 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        31,
    );
    assert_eq!(mod_sync.status, 0);
    assert_eq!(mod_sync.results[1], 1);

    let ov_ok = svc.handle_portal_call(
        &make_call(COMPD_OP_PROBE_OVERLAY_DENIED, 2, 9, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || !allow_overlay_bug,
        32,
    );
    assert_eq!(ov_ok.status, 0);
    assert_eq!(ov_ok.results[0], 1);
    assert!(svc.overlay_escalation_blocked);

    allow_overlay_bug = true;
    let ov_bug = svc.handle_portal_call(
        &make_call(COMPD_OP_PROBE_OVERLAY_DENIED, 2, 10, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || !allow_overlay_bug,
        33,
    );
    assert_eq!(ov_bug.status, KernelErrorCode::PermissionDenied.as_u16());

    // 7. Remove PID + Freeze rejects subsequent mutations while allowing digest query.
    let rm = svc.handle_portal_call(
        &make_call(COMPD_OP_REMOVE_PID, 2, 11, [16, 0, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        34,
    );
    assert_eq!(rm.status, 0);
    assert_eq!(rm.results[2], 0);

    let fr = svc.handle_portal_call(
        &make_call(DAEMON_OP_FREEZE_AND_DRAIN, 2, 12, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        35,
    );
    assert_eq!(fr.status, 0);
    let blocked = svc.handle_portal_call(
        &make_call(COMPD_OP_COMMIT_FRAME, 2, 13, [1, 40, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| 3,
        &mut || true,
        40,
    );
    assert_eq!(blocked.status, KernelErrorCode::BackpressureFull.as_u16());
    let q = svc.handle_portal_call(
        &make_call(COMPD_OP_QUERY_DIGEST, 2, 14, [0; 8]),
        &mut page3,
        &mut |_| 3,
        &mut || true,
        41,
    );
    assert_eq!(q.status, 0);
    assert_eq!(q.results[3], 1);
}

#[test]
fn compd_cursor_plane_rpc_ballistics_coalescing_and_save_under_zero_ghosting() {
    use os_abi::pointer_abi::{
        PTR_BTN_LEFT, PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
    };
    use os_svc_compositor::{CursorPlaneState, CursorShape, coalesce_pointer_batch};

    // 1. Pointer motion coalescing preserves button boundaries while merging pure Moves.
    let evs = [
        PointerEvent::new(
            PointerEventKind::Move,
            PTR_FLAG_RELATIVE,
            1,
            0,
            0,
            3,
            -2,
            0,
            0,
            PointerSeatRole::Primary,
            1,
        ),
        PointerEvent::new(
            PointerEventKind::Move,
            PTR_FLAG_RELATIVE,
            1,
            0,
            0,
            5,
            4,
            0,
            0,
            PointerSeatRole::Primary,
            1,
        ),
        PointerEvent::new(
            PointerEventKind::Button,
            PTR_FLAG_RELATIVE,
            1,
            PTR_BTN_LEFT,
            0,
            0,
            0,
            0,
            0,
            PointerSeatRole::Primary,
            1,
        ),
        PointerEvent::new(
            PointerEventKind::Move,
            PTR_FLAG_RELATIVE,
            1,
            PTR_BTN_LEFT,
            0,
            2,
            1,
            0,
            0,
            PointerSeatRole::Primary,
            1,
        ),
    ];
    let mut coalesced = [PointerEvent::empty(); 4];
    let n = coalesce_pointer_batch(&evs, &mut coalesced);
    assert_eq!(n, 3);
    assert_eq!((coalesced[0].dx, coalesced[0].dy), (8, 2));
    assert_eq!(coalesced[1].event_kind, PointerEventKind::Button as u8);
    assert_eq!((coalesced[2].dx, coalesced[2].dy), (2, 1));

    // 2. COMPD_OP_MOVE_CURSOR RPC updates Q16.16 ballistics + polymorphic shape.
    let mut svc = Box::new(CompositorDaemonService::ZERO);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let act = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 1, 1, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        1,
    );
    assert_eq!(act.status, 0);

    // 4 micro-steps of dx=+1 at 0.75x SmoothEpp accumulate exact sub-pixel progress (3 px total).
    let pack_move = |dx: i16, dy: i16, rel: bool, shape: CursorShape, scale: u8| -> [u64; 8] {
        let a0 = (dx as u16 as u64)
            | ((dy as u16 as u64) << 16)
            | (u64::from(rel) << 32)
            | ((shape as u64) << 40)
            | (u64::from(scale) << 48);
        let a1 = 1280u64 | (720u64 << 16);
        [a0, a1, 0, 0, 0, 0, 0, 0]
    };
    let mut last_x = 0u16;
    for seq in 2..=5u32 {
        let rep = svc.handle_portal_call(
            &make_call(
                COMPD_OP_MOVE_CURSOR,
                1,
                seq,
                pack_move(1, 0, true, CursorShape::PointerHand, 2),
            ),
            &mut page3,
            &mut |_| 2,
            &mut || true,
            u64::from(seq),
        );
        assert_eq!(rep.status, 0);
        last_x = rep.results[2] as u16;
    }
    assert_eq!(
        last_x, 643,
        "4 micro-moves at 0.75x Q16.16 must preserve sub-pixel remainder -> +3 px"
    );
    assert_eq!(svc.cursor_plane.current_shape(), CursorShape::PointerHand);

    // 3. Save-Under zero-ghosting & pixel-bandwidth savings check on textured 128x128 surface.
    let (w, h) = (128u16, 128u16);
    let mut reference = vec![0u32; usize::from(w) * usize::from(h)];
    for y in 0..usize::from(h) {
        for x in 0..usize::from(w) {
            reference[y * usize::from(w) + x] =
                ((x as u32 * 2) << 16) | ((y as u32 * 2) << 8) | 0x3A;
        }
    }
    let mut fb = reference.clone();
    let mut plane = Box::new(CursorPlaneState::ZERO);
    let mut max_touched = 0u32;
    for i in 0..12i16 {
        let shape = CursorShape::from_u8((i as u8) % 5);
        let (_old_r, _new_r, touched) = plane.move_and_composite_save_under(
            &mut fb,
            usize::from(w),
            w,
            h,
            3,
            if i % 2 == 0 { 2 } else { -1 },
            true,
            shape,
            1,
            0x0008_0C14,
            0x00F8_FAFC,
        );
        max_touched = max_touched.max(touched);
        assert_ne!(
            fb, reference,
            "cursor AA/shadow composition must modify pixels under cursor"
        );
    }
    // Restoring Save-Under MUST recover 100% bit-identical background (zero ghosting).
    let restored = plane.restore_save_under(&mut fb, usize::from(w), w, h);
    assert!(restored > 0);
    assert_eq!(
        fb, reference,
        "Save-Under restore must leave ZERO ghosting pixels"
    );
    assert!(
        max_touched < 1200,
        "Save-Under move must touch <1200 px vs full 16384 px frame (got {max_touched})"
    );
}

#[test]
fn compd_m5c_shell_layer_tier5_occludes_app_hit_test_and_gen_reap() {
    use os_abi::operation_abi::ProcessRealm;

    let mut svc = Box::new(CompositorDaemonService::ZERO);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let act = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        1,
    );
    assert_eq!(act.status, 0);

    // 1. DesktopBackdrop (Tier 0, pid=2, gen=1) + AppNormalWindow (Tier 1, pid=3, gen=4).
    let bg = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let app = DirtyRect {
        x: 128,
        y: 72,
        width: 1024,
        height: 536,
    };
    let popup = DirtyRect {
        x: 8,
        y: 546,
        width: 240,
        height: 126,
    };
    let r_bg = svc.handle_portal_call(
        &make_call(
            COMPD_OP_UPSERT_LAYER,
            2,
            2,
            [
                1 | ((ProcessRealm::UserSession as u64) << 48),
                2 | (1 << 16) | (16 << 48),
                pack_dirty_rect_u64(bg),
                0x2000,
                1,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        2,
    );
    assert_eq!(r_bg.status, 0);
    let r_app = svc.handle_portal_call(
        &make_call(
            COMPD_OP_UPSERT_LAYER,
            2,
            3,
            [
                2 | ((CompositorZTier::AppNormalWindow as u64) << 32)
                    | ((ProcessRealm::UserApplication as u64) << 48),
                3 | (3 << 16) | (1 << 32) | (16 << 48),
                pack_dirty_rect_u64(app),
                0x4000,
                4,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        3,
    );
    assert_eq!(r_app.status, 0);

    // 2. Register Tier 5 SystemPopup overlapping app bottom-left (128..248, 546..608).
    let r_pop = svc.handle_portal_call(
        &make_call(
            COMPD_OP_SET_SHELL_LAYER,
            2,
            4,
            [
                201 | ((CompositorZTier::SystemPopup as u64) << 32) | (1 << 40),
                2 | (1 << 16) | (1 << 32),
                pack_dirty_rect_u64(popup),
                0x2000,
                0,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        4,
    );
    assert_eq!(r_pop.status, 0);

    // Negative security check: COMPD MUST reject T7 TrustedApprovalModal via both opcodes.
    let bad_t7 = svc.handle_portal_call(
        &make_call(
            COMPD_OP_SET_SHELL_LAYER,
            2,
            5,
            [
                202 | ((CompositorZTier::TrustedApprovalModal as u64) << 32) | (1 << 40),
                2 | (1 << 16) | (1 << 32),
                pack_dirty_rect_u64(popup),
                0x2000,
                0,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        5,
    );
    assert_eq!(bad_t7.status, KernelErrorCode::PermissionDenied.as_u16());

    // 3. Export 64 B leases and assert AppNormalWindow (pid=3, gen=4) carries SystemPopup occluder!
    let exp = svc.handle_portal_call(
        &make_call(COMPD_OP_STEP_TICK_EXPORT_LEASES, 2, 6, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        6,
    );
    assert_eq!(exp.status, 0);
    assert_eq!(exp.results[1], 3);
    assert_eq!(exp.payload_len, (3 * SURFACE_LEASE_WIRE_BYTES) as u32);
    let mut found_app = None;
    for i in 0..3 {
        let off = i * SURFACE_LEASE_WIRE_BYTES;
        let Some(l) = decode_surface_lease_64(&page3[off..off + SURFACE_LEASE_WIRE_BYTES]) else {
            unreachable!("decode lease");
        };
        if l.owner_pid == 3 {
            found_app = Some(l);
        }
    }
    let Some(app_lease) = found_app else {
        unreachable!("app lease present");
    };
    assert_eq!(app_lease.owner_gen, 4);
    assert_eq!(app_lease.z_tier, CompositorZTier::AppNormalWindow as u8);
    assert_eq!(app_lease.occluder_count, 1);
    assert_eq!(
        app_lease.occluders[0],
        DirtyRect {
            x: 128,
            y: 546,
            width: 120,
            height: 62
        }
    );

    // 4. Authoritative hit-test in overlap (150, 560) MUST hit Tier 5 SystemPopup (pid=2), not app!
    let ht_pop = svc.handle_portal_call(
        &make_call(
            COMPD_OP_HIT_TEST,
            2,
            7,
            [150 | (560 << 16), 0, 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        7,
    );
    assert_eq!(ht_pop.status, 0);
    assert_eq!(ht_pop.results[0], 201);
    assert_eq!(ht_pop.results[1] as u16, 2);
    assert_eq!(ht_pop.results[2] as u8, CompositorZTier::SystemPopup as u8);

    // Hit-test outside popup inside app (400, 300) MUST hit Tier 1 AppNormalWindow with local coords.
    let ht_app = svc.handle_portal_call(
        &make_call(
            COMPD_OP_HIT_TEST,
            2,
            8,
            [400 | (300 << 16), 0, 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        8,
    );
    assert_eq!(ht_app.status, 0);
    assert_eq!(ht_app.results[0], 2);
    assert_eq!(ht_app.results[1] as u16, 3);
    assert_eq!((ht_app.results[1] >> 32) as u32, 4);
    assert_eq!(
        ht_app.results[2] as u8,
        CompositorZTier::AppNormalWindow as u8
    );
    assert_eq!(ht_app.results[3] as u16, 400 - 128);
    assert_eq!((ht_app.results[3] >> 16) as u16, 300 - 72);

    // Modal sync activates T7 exclusive hit-test intercept even over SystemPopup!
    let _ = svc.handle_portal_call(
        &make_call(
            COMPD_OP_SYNC_MODAL_STATE,
            2,
            9,
            [1, pack_dirty_rect_u64(bg), 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        9,
    );
    let ht_t7 = svc.handle_portal_call(
        &make_call(
            COMPD_OP_HIT_TEST,
            2,
            10,
            [150 | (560 << 16), 0, 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        10,
    );
    assert_eq!(
        ht_t7.results[2] as u8,
        CompositorZTier::TrustedApprovalModal as u8
    );
    let _ = svc.handle_portal_call(
        &make_call(COMPD_OP_SYNC_MODAL_STATE, 2, 11, [0; 8]),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        11,
    );

    // 5. Hiding SystemPopup returns exact vacated popup rect and removes app occluder.
    let hide = svc.handle_portal_call(
        &make_call(
            COMPD_OP_SET_SHELL_LAYER,
            2,
            12,
            [
                201 | ((CompositorZTier::SystemPopup as u64) << 32),
                2 | (1 << 16) | (1 << 32),
                0,
                0x2000,
                0,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        12,
    );
    assert_eq!(hide.status, 0);
    assert_eq!(hide.results[0], pack_dirty_rect_u64(popup));

    // 6. Stale-gen PID removal MUST NOT remove pid=3 gen=4; matching gen=4 removes it.
    let stale_rm = svc.handle_portal_call(
        &make_call(
            COMPD_OP_REMOVE_PID,
            2,
            13,
            [3 | (3 << 32), 0, 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        13,
    );
    assert_eq!(stale_rm.results[2], 2, "wrong gen must not remove live app");
    let ok_rm = svc.handle_portal_call(
        &make_call(
            COMPD_OP_REMOVE_PID,
            2,
            14,
            [3 | (4 << 32), 0, 0, 0, 0, 0, 0, 0],
        ),
        &mut page3,
        &mut |_| 2,
        &mut || true,
        14,
    );
    assert_eq!(ok_rm.results[2], 1, "matching gen=4 must remove app layer");
}

#[test]
fn compd_damage_planner_enforces_whole_flips_and_zero_write_empty_skip() {
    use os_abi::daemon_portal::COMPD_OP_QUERY_DAMAGE_STATS;

    let mut svc = Box::new(CompositorDaemonService::ZERO);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut commits = 0u64;
    assert_eq!(
        svc.handle_portal_call(
            &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8]),
            &mut page3,
            &mut |_| 1,
            &mut || true,
            1,
        )
        .status,
        0
    );

    // First 4 commits consume COMPD_WHOLE_FLIPS=4 warmup flips with full-output resets.
    let mut tick = 20_000u64;
    for seq in 2..6u32 {
        let r = svc.handle_portal_call(
            &make_call(COMPD_OP_COMMIT_FRAME, 2, seq, [1, tick, 0, 0, 0, 0, 0, 0]),
            &mut page3,
            &mut |_| {
                commits += 1;
                commits
            },
            &mut || true,
            tick,
        );
        assert_eq!(r.status, 0);
        assert_eq!(r.results[0], 2);
        assert!(
            r.payload_len >= 8,
            "COMPD_OP_COMMIT_FRAME must export non-empty packed planned DirtyRects in payload"
        );
        let raw_rect = u64::from_le_bytes(page3[0..8].try_into().unwrap_or([0; 8]));
        let decoded = os_abi::syscall_abi::unpack_dirty_rect_u64(raw_rect);
        assert!(
            !decoded.is_empty(),
            "exported planned rect must be non-empty"
        );
        tick += 20_000;
    }
    assert_eq!(commits, 4);

    // Syncing an active Layer 2 modal calls omit_repair and queues modal rect without leaking Layer 2 authority.
    let modal_r = os_abi::display_abi::DirtyRect {
        x: 100,
        y: 100,
        width: 400,
        height: 240,
    };
    let modal_rep = svc.handle_portal_call(
        &make_call(
            os_abi::daemon_portal::COMPD_OP_SYNC_MODAL_STATE,
            2,
            9,
            [
                1,
                os_abi::syscall_abi::pack_dirty_rect_u64(modal_r),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        ),
        &mut page3,
        &mut |_| commits,
        &mut || true,
        tick,
    );
    assert_eq!(modal_rep.status, 0);
    assert!(!svc.pending_damage.is_empty());
    svc.pending_damage = os_svc_compositor::DamageRectList::EMPTY;
    let _ = svc.set_trusted_modal_exclusive(false, os_abi::display_abi::DirtyRect::ZERO);

    // Empty pending damage with force_due=0 after warmup -> zero-write skip (0 backend commits!).
    svc.frame_pacer.mark_surface_dirty(tick, false);
    tick += 20_000;
    let skip = svc.handle_portal_call(
        &make_call(COMPD_OP_COMMIT_FRAME, 2, 10, [0, tick, 0, 0, 0, 0, 0, 0]),
        &mut page3,
        &mut |_| {
            commits += 1;
            commits
        },
        &mut || true,
        tick,
    );
    assert_eq!(skip.status, 0);
    assert_eq!(skip.results[0], 0);
    assert_eq!(commits, 4, "empty damage must skip backend commit");

    let stats = svc.handle_portal_call(
        &make_call(COMPD_OP_QUERY_DAMAGE_STATS, 2, 11, [0; 8]),
        &mut page3,
        &mut |_| commits,
        &mut || true,
        tick,
    );
    assert_eq!(stats.status, 0);
    assert_eq!(stats.results[0], 4);
    assert_eq!(stats.results[1], 1);
    assert_eq!(stats.results[2], 4);
    assert_eq!(stats.results[3] & 0xFF, 0);
}
