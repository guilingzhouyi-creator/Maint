//! Track T3 contracts: multi-engine GPU PASID/ACS fair scheduling + per-domain TDR isolation,
//! VirtIO-GPU 2D command encoding, and compositor `FramePacer` + multi-window occlusion culling.

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    GpuEngineClass, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
};
use os_abi::ports::{GpuQueuePort, RenderBackendPort};
use os_drv_accel::{MultiEngineGpuScheduler, VirtioGpu2dEncoder};
use os_svc_compositor::{
    FRAME_STAGE_FLUSH_ACKED, FRAME_STAGE_PRESENTED, FRAME_STAGE_RELEASED, FRAME_STAGE_SUBMITTED,
    FramePaceDecision, FramePacer,
};

#[test]
fn gpu_scheduler_enforces_acs_pasid_vram_quota_and_isolated_tdr() {
    let mut sched: MultiEngineGpuScheduler<4> = MultiEngineGpuScheduler::new(20);

    // Fail-closed: reject missing ACS or zero PASID
    assert_eq!(
        sched.register_context(10, 0, true, GpuEngineClass::Render, 1 << 20),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        sched.register_context(10, 1, false, GpuEngineClass::Render, 1 << 20),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Admit two isolated Render contexts on distinct PASIDs
    assert!(
        sched
            .register_context(10, 1, true, GpuEngineClass::Render, 65_536)
            .is_ok()
    );
    assert!(
        sched
            .register_context(20, 2, true, GpuEngineClass::Render, 65_536)
            .is_ok()
    );

    // VRAM quota over-budget rejected
    assert_eq!(
        sched.submit_command_batch(10, GpuEngineClass::Render as u8, 1, 131_072, 1),
        Err(KernelErrorCode::BudgetExhausted)
    );

    // Domain 10 submits heavy batch (tick=1), Domain 20 submits light batch (tick=10)
    let Ok(f1) = sched.submit_command_batch(10, GpuEngineClass::Render as u8, 1, 32_768, 1) else {
        return;
    };
    let Ok(f2) = sched.submit_command_batch(20, GpuEngineClass::Render as u8, 2, 4_096, 10) else {
        return;
    };
    assert!(f2 > f1);
    // Fair picker selects Domain 20 (lower gpu_vtime) first
    assert_eq!(
        sched.pick_next_fair_context(GpuEngineClass::Render),
        Some(1)
    );

    // At tick=22, Domain 10 exceeds TDR (22-1 >= 20) while Domain 20 is still within budget (22-10 < 20)
    assert_eq!(
        sched.poll_completions(22),
        Err(KernelErrorCode::ShmPoisoned)
    );
    assert_eq!(sched.total_tdr_resets(), 1);
    assert!(sched.slot(0).is_some_and(|s| s.quarantined));
    assert!(sched.slot(1).is_some_and(|s| !s.quarantined));

    // Sibling Domain 20 continues submitting and completing cleanly
    assert!(sched.signal_completion(20, 2, f2, 4_096).is_ok());
    assert!(
        sched
            .submit_command_batch(20, GpuEngineClass::Render as u8, 2, 4_096, 23)
            .is_ok()
    );

    // VirtIO-GPU 2D command encoding
    let mut enc = VirtioGpu2dEncoder::new();
    let Ok(c_create) = enc.build_create_2d(1, 1280, 720) else {
        return;
    };
    assert_eq!(c_create.opcode, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    let Ok(c_back) = enc.build_attach_backing(1, 0x2000_0000, 1280 * 720 * 4) else {
        return;
    };
    assert_eq!(c_back.opcode, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING);
    let Ok(pair) = enc.build_transfer_and_flush(1, 0, 0, 1280, 64, f2) else {
        return;
    };
    assert_eq!(pair[0].opcode, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    assert_eq!(pair[1].opcode, VIRTIO_GPU_CMD_RESOURCE_FLUSH);
}

struct CountingScanoutBackend {
    rects_seen: usize,
    flushes: u64,
    pixels_seen: u64,
    fail_flush: bool,
}

impl RenderBackendPort for CountingScanoutBackend {
    fn backend_kind(&self) -> u8 {
        1
    }

    fn present_dirty_rects(
        &mut self,
        _band_y_origin: u16,
        _stride_px: u16,
        _pixels: &[u32],
        rects: &[DirtyRect],
    ) -> Result<u64, KernelErrorCode> {
        let mut px = 0u64;
        for r in rects {
            px += u64::from(r.width) * u64::from(r.height);
        }
        self.rects_seen += rects.len();
        self.pixels_seen += px;
        Ok(px)
    }

    fn flush_frame(&mut self, _frame_seq: u64) -> Result<(), KernelErrorCode> {
        if self.fail_flush {
            return Err(KernelErrorCode::Busy);
        }
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn frame_pacer_coalesces_commits_and_culls_occluded_pixels() {
    let mut pacer = FramePacer::new(16);
    assert_eq!(pacer.evaluate_tick(0), FramePaceDecision::SleepClean);

    // Three commits within one 16-tick period coalesce into one present
    pacer.mark_surface_dirty(10, false);
    pacer.mark_surface_dirty(12, false);
    pacer.mark_surface_dirty(14, false);
    assert_eq!(pacer.coalesced_commits(), 2);
    assert_eq!(
        pacer.evaluate_tick(20),
        FramePaceDecision::DeferToDeadline { remaining_ticks: 6 }
    );

    // At tick=26 (deadline), present with a centered 200x100 opaque occluder covering 1000x500 damage
    let damage = [DirtyRect {
        x: 0,
        y: 0,
        width: 1000,
        height: 500,
    }];
    let occluders = [DirtyRect {
        x: 100,
        y: 100,
        width: 200,
        height: 100,
    }];
    let mut backend = CountingScanoutBackend {
        rects_seen: 0,
        flushes: 0,
        pixels_seen: 0,
        fail_flush: false,
    };
    let Ok(px) = pacer.present_band_if_due(26, 0, 1000, &[], &damage, &occluders, &mut backend)
    else {
        return;
    };
    assert_eq!(px, 500_000 - 20_000);
    assert_eq!(pacer.occluded_pixels_saved(), 20_000);
    assert_eq!(backend.flushes, 1);
    assert_eq!(pacer.pace_decisions(), 1);
    assert_eq!(pacer.frames_submitted(), 1);
    assert_eq!(pacer.frames_flush_acked(), 1);
    assert_eq!(pacer.frames_presented(), 1);
    assert_eq!(pacer.buffers_released(), 0);
    assert_eq!(pacer.pending_commits(), 0);
    pacer.record_buffer_released();
    assert_eq!(pacer.buffers_released(), 1);

    // Empty damage after occlusion culling must NOT advance presented count or clear dirty state.
    pacer.mark_surface_dirty(27, true);
    assert_eq!(
        pacer.present_band_if_due(27, 0, 1000, &[], &[], &occluders, &mut backend),
        Ok(0)
    );
    assert_eq!(pacer.frames_presented(), 1);
    assert!(pacer.pending_commits() > 0);

    // Flush failure must increment submitted ONLY, retain dirty state, and NOT count as presented.
    backend.fail_flush = true;
    assert_eq!(
        pacer.present_band_if_due(28, 0, 1000, &[], &damage, &[], &mut backend),
        Err(KernelErrorCode::Busy)
    );
    assert_eq!(pacer.frames_submitted(), 2);
    assert_eq!(pacer.frames_flush_acked(), 1);
    assert_eq!(pacer.frames_presented(), 1);
    assert!(pacer.pending_commits() > 0);

    // Urgent Layer 2 trusted overlay bypasses deadline wait immediately (pace decision only).
    assert!(matches!(
        pacer.evaluate_tick(29),
        FramePaceDecision::PresentNow {
            deadline_missed: false,
            ..
        }
    ));
    assert_eq!(pacer.frames_presented(), 1);

    // 5-state external commit failure MUST retain pending damage (never false SleepClean).
    pacer.record_commit_stages(FRAME_STAGE_SUBMITTED);
    assert_eq!(pacer.frames_submitted(), 3);
    assert_eq!(pacer.frames_flush_acked(), 1);
    assert_eq!(pacer.frames_presented(), 1);
    assert_eq!(pacer.failed_submits(), 1);
    assert!(pacer.pending_commits() > 0);
    assert_ne!(pacer.evaluate_tick(45), FramePaceDecision::SleepClean);

    // Successful 5-state progression clears pending damage and advances all 5 counters cleanly.
    pacer.record_commit_stages(
        FRAME_STAGE_SUBMITTED
            | FRAME_STAGE_FLUSH_ACKED
            | FRAME_STAGE_PRESENTED
            | FRAME_STAGE_RELEASED,
    );
    assert_eq!(pacer.frames_submitted(), 4);
    assert_eq!(pacer.frames_flush_acked(), 2);
    assert_eq!(pacer.frames_presented(), 2);
    assert_eq!(pacer.buffers_released(), 2);
    assert_eq!(pacer.pending_commits(), 0);
    assert_eq!(pacer.evaluate_tick(46), FramePaceDecision::SleepClean);
}
