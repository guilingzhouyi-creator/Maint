//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use os_abi::color_abi::{PAL_BG, dim_pixel_half};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, CompositorLayerKind,
    SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2,
};
use os_abi::console_shm::ConsoleIpcReplyV2;
use os_abi::constants::{DOMAIN_GOV, SVC_APPROVAL_DECISION_APPROVE, UI_CONSOLE_APPROVAL_HINT};
use os_abi::crypto::Sha256;
use os_abi::display_abi::{DirtyRectV2, encode_pixel_v2};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_svc_bus::{ApprovedActionBinding, ServiceDispatchOutcome, T2ActionExecutorPort};
use os_svc_compositor::{
    ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView, rasterize_approval_card_band,
    rasterize_approval_card_overlay,
};
use os_svc_governance::StageApprovalSpec;
use os_user_rt::{
    Ring1PortalView, sys_input_focus_bump, sys_power_halt_request, sys_surface_commit_batch,
    sys_wait_notify, user_monotonic_ticks,
};

use crate::SysdRuntimeState;
use crate::dispatch::{finalize_reply_eof, push_reply_line};
use crate::services::PowerHaltT2Executor;

impl SysdRuntimeState {
    /// Construct `SysdRuntimeState` directly on caller's stack without a 2x MIR return-slot copy.
    #[inline(always)]
    pub fn with_empty<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        let mut this = Self {
            registry: os_svc_bus::IdlSchemaRegistry::new(),
            query_routes: os_svc_bus::QueryProviderRegistry::new(),
            handler_routes: os_svc_bus::ServiceHandlerRegistry::new(),
            t2_routes: os_svc_bus::T2ActionExecutorRegistry::new(),
            proc_loop: os_svc_procmgr::ProcMgrLoop::new(),
            dev_loop: os_svc_devmgr::DevMgrLoop::new(),
            gov_loop: os_svc_governance::GovAuditLoop::new(),
            compositor: os_svc_compositor::CompositorEngine::new(),
            color_pipeline: os_svc_compositor::TrustedColorPipeline::from_preset(
                os_abi::color_abi::ConsoleThemePreset::SlateDark,
            ),
            overlay: os_svc_compositor::ApprovalCardOverlay::new(),
            approvals: os_svc_governance::Ring1ApprovalChannel::new(),
            watchdog: os_svc_governance::RenderLivenessWatchdog::new(
                os_svc_governance::RenderWatchdogConfig {
                    l1_stall_ticks: 500_000_000,
                    l2_stall_ticks: 1_500_000_000,
                    l3_stall_ticks: 5_000_000_000,
                    max_consecutive_l2: 2,
                },
            ),
            volumes: os_svc_storage::MemoryVolumeTable::new(),
            receipts: os_svc_bus::OperationReceiptLedger::new(),
            stream_ring: os_svc_bus::OutputStreamRing::new(
                os_abi::stream_abi::StreamBackpressureMode::DropOldestWithGapMarker,
            ),
            focus_gen: 1,
            frame_seq: 0,
            nonce_counter: 1,
            upcalls_drained: 0,
            observed_l0_frames: 0,
            discovered_disk_blocks: 0,
        };
        f(&mut this)
    }

    fn derive_hw_nonce(&mut self, lo: u32, hi: u32, tick: u64) -> [u8; 16] {
        self.nonce_counter = self.nonce_counter.saturating_add(1);
        let mut h = Sha256::new();
        h.update(b"OS-RING1-NONCE-V2");
        h.update(&lo.to_le_bytes());
        h.update(&hi.to_le_bytes());
        h.update(&tick.to_le_bytes());
        h.update(&self.nonce_counter.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    // ALLOW_REASON: bare-metal Ring 1 modal passes scalar IPC args without heap struct overhead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_t2_approval_modal(
        &mut self,
        portal: &mut Ring1PortalView,
        peer: AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        wire_args: &[u8],
        policy_epoch: u64,
    ) -> Option<u64> {
        let hdr = *portal.header();
        let now_tick = user_monotonic_ticks();
        let nonce = self.derive_hw_nonce(hdr.session_entropy_lo, hdr.session_entropy_hi, now_tick);

        let mut uh = Sha256::new();
        uh.update(b"OS-URI-V2");
        uh.update(&domain_id.to_le_bytes());
        uh.update(&operation_id.to_le_bytes());
        let uri_sha = uh.finalize();

        let mut ah = Sha256::new();
        ah.update(b"OS-ARGS-V2");
        ah.update(wire_args);
        let args_sha = ah.finalize();

        let mut ph = Sha256::new();
        ph.update(b"OS-PROFILE-V2");
        ph.update(&policy_epoch.to_le_bytes());
        ph.update(&peer.session_id.to_le_bytes());
        let profile_sha = ph.finalize();

        let Ok(intent) = self.approvals.stage_t2_plan(StageApprovalSpec {
            peer,
            domain_id,
            operation_id,
            policy_epoch,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            hw_nonce: nonce,
            now_tick,
            ttl_ticks: 10_000_000_000,
        }) else {
            return None;
        };

        let Ok(prompt) = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
            approval_id: intent.approval_id,
            policy_epoch,
            session_badge: u64::from(peer.session_id.max(1)),
            domain_id,
            operation_id,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            nonce,
        }) else {
            return None;
        };

        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = sys_input_focus_bump(self.focus_gen);
        if self.overlay.open(prompt, self.focus_gen, now_tick).is_err() {
            return None;
        }

        let fb_w = hdr.fb_width as u16;
        let fb_h = hdr.fb_height as u16;
        let card = DirtyRectV2 {
            x: fb_w.saturating_sub(520) / 2,
            y: fb_h.saturating_sub(112) / 2,
            width: 520.min(fb_w),
            height: 112.min(fb_h),
        };
        let l2 = SurfaceLayerDescV2 {
            magic: 0,
            abi_version: 0,
            z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
            visible: 1,
            surface_id: 2,
            owner_domain_id: u32::from(DOMAIN_GOV),
            clip_rect: card,
            shm_va_or_phys: hdr.portal_user_va,
            width: hdr.fb_width,
            height: hdr.fb_height,
            stride_pixels: hdr.fb_stride_pixels,
            pixel_format: hdr.pixel_format,
            flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
            generation: intent.approval_id,
            reserved0: 0,
            crc32c: 0,
        }
        .seal();
        let _ = self.compositor.scene_mut().upsert_layer(l2);

        if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
            let summary = self
                .registry
                .lookup_by_id(domain_id, operation_id)
                .map_or(UI_CONSOLE_APPROVAL_HINT, |c| c.summary_str());
            let trusted = self.color_pipeline.trusted_palette();
            let stride = hdr.fb_stride_pixels as usize;
            if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_BAND_STAGING) != 0 {
                // Band-staged mode (256 KiB = 64 px L2-hot surface): composite dim veil +
                // centered 520x112 approval card seamlessly in one single top-to-bottom band pass!
                let band_h = hdr.surface_band_height_px().max(16).min(fb_h);
                let veil_px = dim_pixel_half(encode_pixel_v2(
                    self.color_pipeline.client_palette().color(PAL_BG),
                    hdr.pixel_format,
                ));
                self.frame_seq = self.frame_seq.saturating_add(1);
                let mut y = 0u16;
                while y < fb_h {
                    let cur_h = band_h.min(fb_h - y);
                    let fill_len = usize::from(cur_h).saturating_mul(stride);
                    portal.with_regions(|r| {
                        let lim = fill_len.min(r.surface.len());
                        r.surface[..lim].fill(veil_px);
                        let _ = rasterize_approval_card_band(
                            r.surface,
                            stride,
                            card,
                            y,
                            cur_h,
                            hdr.pixel_format,
                            trusted,
                            summary,
                        );
                    });
                    let n = portal.stage_band_dirty_rects(
                        &[DirtyRectV2 {
                            x: 0,
                            y,
                            width: fb_w,
                            height: cur_h,
                        }],
                        y,
                        self.frame_seq,
                    );
                    let _ = sys_surface_commit_batch(n, self.frame_seq);
                    y = y.saturating_add(cur_h);
                }
            } else {
                portal.with_regions(|r| {
                    let _ = self
                        .color_pipeline
                        .apply_l0_half_dim_veil(r.surface, stride, fb_w, fb_h, card);
                    let _ = rasterize_approval_card_overlay(
                        r.surface,
                        stride,
                        card,
                        hdr.pixel_format,
                        trusted,
                        summary,
                    );
                });
                self.frame_seq = self.frame_seq.saturating_add(1);
                let n = portal.stage_dirty_rects(
                    &[DirtyRectV2 {
                        x: 0,
                        y: 0,
                        width: fb_w,
                        height: fb_h,
                    }],
                    self.frame_seq,
                );
                let _ = sys_surface_commit_batch(n, self.frame_seq);
            }
        }

        // Isolated Ring 1 modal decision loop: Ring 2 NEVER receives [A]/[D] keystrokes.
        let mut decided_permit_id = None;
        let mut modal_tick = now_tick;
        loop {
            while let Some(key) = portal.poll_key_event() {
                modal_tick = user_monotonic_ticks().max(modal_tick.saturating_add(10));
                if let ApprovalKeyOutcome::Decided(resp) = self.overlay.handle_key_event(
                    key,
                    modal_tick,
                    ApprovalAuthority::HumanSupervisor,
                ) {
                    let verified = self.approvals.verify_and_consume(
                        &resp,
                        domain_id,
                        operation_id,
                        policy_epoch,
                        modal_tick,
                    );
                    let mut reply_buf = [0u8; 128];
                    let reply_len: usize;
                    if let Ok(permit) = verified
                        && resp.decision == SVC_APPROVAL_DECISION_APPROVE
                    {
                        decided_permit_id = Some(permit.approval_id);
                        let binding = ApprovedActionBinding {
                            approval_id: permit.approval_id,
                            session_id: permit.session_id,
                            domain_id: permit.domain_id,
                            operation_id: permit.operation_id,
                            policy_epoch: permit.policy_epoch,
                            caller_realm: ProcessRealm::GovernanceControl,
                            wire_args,
                        };
                        let mut halt_exec = PowerHaltT2Executor {
                            volumes: &mut self.volumes,
                            approvals: &mut self.approvals,
                            on_halt: |aid| {
                                let _ = sys_power_halt_request(aid);
                            },
                        };
                        let mut execs: [&mut dyn T2ActionExecutorPort; 1] = [&mut halt_exec];
                        match self.t2_routes.dispatch(&binding, &mut execs) {
                            Ok(ServiceDispatchOutcome::Message { buf, len }) => {
                                reply_len = usize::from(len).min(reply_buf.len());
                                reply_buf[..reply_len].copy_from_slice(&buf[..reply_len]);
                            }
                            Ok(ServiceDispatchOutcome::TableWritten) => {
                                let s = b"RING1 T2 APPROVED AND EXECUTED";
                                reply_len = s.len();
                                reply_buf[..reply_len].copy_from_slice(s);
                            }
                            Err(_) => {
                                let s = b"RING1 T2 APPROVED (NO REGISTERED EXECUTOR)";
                                reply_len = s.len();
                                reply_buf[..reply_len].copy_from_slice(s);
                            }
                        }
                    } else {
                        let s = b"RING1 T2 DENIED BY HUMAN SUPERVISOR";
                        reply_len = s.len();
                        reply_buf[..reply_len].copy_from_slice(s);
                    }
                    self.focus_gen = self.focus_gen.saturating_add(1);
                    let _ = sys_input_focus_bump(self.focus_gen);
                    let _ = self
                        .compositor
                        .scene_mut()
                        .remove_layer(2, u32::from(DOMAIN_GOV));
                    let render_ep = self.stream_ring.render_epoch();
                    portal.with_regions(|r| {
                        *r.ipc_reply = ConsoleIpcReplyV2::empty();
                        r.ipc_reply.req_seq = req_seq;
                        r.ipc_reply.approval_applied = 1;
                        r.ipc_reply.render_epoch = render_ep;
                        push_reply_line(
                            r.ipc_reply,
                            req_seq,
                            domain_id,
                            DataFreshness::Live,
                            render_ep,
                            modal_tick,
                            &reply_buf[..reply_len],
                        );
                        finalize_reply_eof(r.ipc_reply);
                    });
                    return decided_permit_id;
                }
            }
            let _ = sys_wait_notify(0);
        }
    }
}
