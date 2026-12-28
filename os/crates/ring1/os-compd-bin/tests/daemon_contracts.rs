//! Contract tests for isolated Ring 1 Compositor & Animation Daemon (`os-compd-bin`):
//! single-writer generation gating, 5-state `FramePacer` commit failure dirty retention,
//! Layer 2 `TRUSTED_OVERLAY` escalation denial, lease export, and freeze/drain.

use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease,
};
use os_abi::constants::{KERN_DAEMON_PORTAL_PAYLOAD_BYTES, UI_PIXEL_FMT_BGRX8888};
use os_abi::daemon_portal::{
    COMPD_OP_COMMIT_FRAME, COMPD_OP_PROBE_OVERLAY_DENIED, COMPD_OP_QUERY_DIGEST,
    COMPD_OP_REMOVE_PID, COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_SYNC_MODAL_STATE,
    COMPD_OP_UPSERT_LAYER, DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING,
    DAEMON_SERVICE_COMPD, DaemonCallFrame,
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
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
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
    assert_eq!(exp.payload_len, 16);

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
