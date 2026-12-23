//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::color_abi::{PAL_BG, dim_pixel_half};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, CompositorLayerKind,
    SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDesc,
};
use os_abi::constants::{
    ABI_DOM_RING1_ARGS_V2, ABI_DOM_RING1_NONCE_V2, ABI_DOM_RING1_PROFILE_V2, ABI_DOM_RING1_URI_V2,
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, OP_CONSOLE_POWER_HALT, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_MOUNT, SVC_APPROVAL_DECISION_APPROVE, SVC_MODAL_APPROVAL_TTL_TICKS,
    UI_APPROVAL_CARD_HEIGHT_PX, UI_APPROVAL_CARD_WIDTH_PX, UI_CONSOLE_APPROVAL_HINT,
};
use os_abi::crypto::{Sha256, sha256_one_block};
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort,
    T2ActionExecutorPort,
};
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
use crate::boot::services::{PowerHaltT2Executor, StorageMountHandler};
use crate::dispatch::dispatcher::{seal_notice_table_reply, seal_typed_table_reply};
use crate::providers::storage_query::DiskFormatT2Executor;

const fn t2_uri_sha256(domain_id: u16, operation_id: u32) -> [u8; 32] {
    let d = domain_id.to_le_bytes();
    let o = operation_id.to_le_bytes();
    let t = ABI_DOM_RING1_URI_V2;
    sha256_one_block(&[
        t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], t[8], d[0], d[1], o[0], o[1], o[2], o[3],
    ])
}

const URI_SHA_POWER_HALT: [u8; 32] = t2_uri_sha256(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT);
const URI_SHA_DISK_FORMAT: [u8; 32] = t2_uri_sha256(DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT);
const URI_SHA_STORAGE_MOUNT: [u8; 32] = t2_uri_sha256(DOMAIN_STORAGE, OP_STORAGE_MOUNT);

impl SysdRuntimeState {
    fn derive_hw_nonce(&mut self, lo: u32, hi: u32, tick: u64) -> [u8; 16] {
        self.nonce_counter = self.nonce_counter.saturating_add(1);
        let mut pre = [0u8; 41];
        pre[0..17].copy_from_slice(ABI_DOM_RING1_NONCE_V2);
        pre[17..21].copy_from_slice(&lo.to_le_bytes());
        pre[21..25].copy_from_slice(&hi.to_le_bytes());
        pre[25..33].copy_from_slice(&tick.to_le_bytes());
        pre[33..41].copy_from_slice(&self.nonce_counter.to_le_bytes());
        let d = sha256_one_block(&pre);
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    // ALLOW_REASON: bare-metal sibling stage helper keeps T2 modal stack frames shallow & non-overlapping.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn stage_t2_approval_intent(
        &mut self,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        peer: AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        wire_args: &[u8],
        policy_epoch: u64,
        now_tick: u64,
    ) -> Option<DirtyRect> {
        let nonce = self.derive_hw_nonce(hdr.session_entropy_lo, hdr.session_entropy_hi, now_tick);
        let uri_sha = match (domain_id, operation_id) {
            (DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT) => URI_SHA_POWER_HALT,
            (DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT) => URI_SHA_DISK_FORMAT,
            (DOMAIN_STORAGE, OP_STORAGE_MOUNT) => URI_SHA_STORAGE_MOUNT,
            _ => t2_uri_sha256(domain_id, operation_id),
        };
        let args_sha = if wire_args.len() <= 45 {
            let mut pre = [0u8; 55];
            pre[0..10].copy_from_slice(ABI_DOM_RING1_ARGS_V2);
            pre[10..10 + wire_args.len()].copy_from_slice(wire_args);
            sha256_one_block(&pre[..10 + wire_args.len()])
        } else {
            let mut ah = Sha256::new();
            ah.update(ABI_DOM_RING1_ARGS_V2);
            ah.update(wire_args);
            ah.finalize()
        };
        let mut ppre = [0u8; 25];
        ppre[0..13].copy_from_slice(ABI_DOM_RING1_PROFILE_V2);
        ppre[13..21].copy_from_slice(&policy_epoch.to_le_bytes());
        ppre[21..25].copy_from_slice(&peer.session_id.to_le_bytes());
        let profile_sha = sha256_one_block(&ppre);

        let intent = self
            .approvals
            .stage_t2_plan(StageApprovalSpec {
                peer,
                domain_id,
                operation_id,
                policy_epoch,
                bound_uri_sha256: uri_sha,
                bound_args_sha256: args_sha,
                bound_profile_sha256: profile_sha,
                hw_nonce: nonce,
                now_tick,
                ttl_ticks: SVC_MODAL_APPROVAL_TTL_TICKS,
            })
            .ok()?;

        let prompt = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
            approval_id: intent.approval_id,
            policy_epoch,
            session_badge: u64::from(peer.session_id.max(1)),
            domain_id,
            operation_id,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            nonce,
        })
        .ok()?;

        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = sys_input_focus_bump(self.focus_gen);
        self.overlay.open(prompt, self.focus_gen, now_tick).ok()?;

        let fb_w = hdr.fb_width as u16;
        let fb_h = hdr.fb_height as u16;
        let card = DirtyRect {
            x: fb_w.saturating_sub(UI_APPROVAL_CARD_WIDTH_PX) / 2,
            y: fb_h.saturating_sub(UI_APPROVAL_CARD_HEIGHT_PX) / 2,
            width: UI_APPROVAL_CARD_WIDTH_PX.min(fb_w),
            height: UI_APPROVAL_CARD_HEIGHT_PX.min(fb_h),
        };
        let l2 = SurfaceLayerDesc {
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
        self.compositor.record_l2_approval_occlusion();
        Some(card)
    }

    #[inline(never)]
    fn render_t2_modal_overlay(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        domain_id: u16,
        operation_id: u32,
        card: DirtyRect,
    ) {
        if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
            return;
        }
        let fb_w = hdr.fb_width as u16;
        let fb_h = hdr.fb_height as u16;
        let summary = self
            .registry
            .lookup_by_id(domain_id, operation_id)
            .map_or(UI_CONSOLE_APPROVAL_HINT, |c| c.summary_str());
        let trusted = self.color_pipeline.trusted_palette();
        let stride = hdr.fb_stride_pixels as usize;
        if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_BAND_STAGING) != 0 {
            let band_h = hdr.surface_band_height_px().max(16).min(fb_h);
            let veil_px = dim_pixel_half(encode_pixel(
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
                    &[DirtyRect {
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
                &[DirtyRect {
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

    // ALLOW_REASON: bare-metal sibling stage helper keeps T2 modal decision frame shallow & non-overlapping.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn commit_t2_modal_decision(
        &mut self,
        portal: &mut Ring1PortalView,
        peer: AuthenticatedPeer,
        resp: &os_abi::bus_payload::ElicitationRespondPayload,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        schema_fingerprint: u64,
        wire_args: &[u8],
        policy_epoch: u64,
        modal_tick: u64,
    ) -> Option<u64> {
        let verified = self.approvals.verify_and_consume(
            resp,
            domain_id,
            operation_id,
            policy_epoch,
            modal_tick,
        );
        let mut decided_permit_id = None;
        let mut reply_buf = [0u8; 128];
        let reply_len: usize;
        let mut reply_status = 0u16;
        let mut table_written = false;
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
            let exec_res = if domain_id == DOMAIN_STORAGE && operation_id == OP_STORAGE_MOUNT {
                let hctx = HandlerContext {
                    domain_id,
                    operation_id,
                    req_seq,
                    request_flags: 0,
                    peer,
                    now_tick: modal_tick,
                    policy_epoch,
                    wire_args,
                };
                portal.with_regions(|r| {
                    r.typed_table.table.reset_with_title_bytes(b"");
                    let mut mh = StorageMountHandler {
                        volumes: &mut self.volumes,
                        approvals: &self.approvals,
                        pending_blk_op: &mut self.storage.pending_op,
                        schema_fingerprint,
                        approved_rw_override: Some(permit.approval_id),
                    };
                    mh.handle(&hctx, &mut r.typed_table.table)
                        .and_then(|o| o.ok_or(os_abi::error::KernelErrorCode::ToolNotFound))
                })
            } else if domain_id == DOMAIN_STORAGE && operation_id == OP_STORAGE_DISK_FORMAT {
                DiskFormatT2Executor {
                    storage: &mut self.storage,
                    volumes: &mut self.volumes,
                    portal: Some(portal),
                }
                .execute_approved(&binding)
            } else {
                let mut halt_exec = PowerHaltT2Executor {
                    volumes: &mut self.volumes,
                    approvals: &mut self.approvals,
                    on_halt: |aid| {
                        let _ = sys_power_halt_request(aid);
                    },
                };
                let mut execs: [&mut dyn T2ActionExecutorPort; 1] = [&mut halt_exec];
                self.t2_routes.dispatch(&binding, &mut execs)
            };
            match exec_res {
                Ok(ServiceDispatchOutcome::Message { buf, len })
                | Ok(ServiceDispatchOutcome::CommittedMessage { buf, len }) => {
                    reply_len = usize::from(len).min(reply_buf.len());
                    reply_buf[..reply_len].copy_from_slice(&buf[..reply_len]);
                }
                Ok(ServiceDispatchOutcome::TableWritten) => {
                    table_written = true;
                    reply_len = copy_ascii_at(&mut reply_buf, 0, "RING1 T2 APPROVED AND EXECUTED");
                }
                Err(err) => {
                    reply_status = err.as_u16();
                    reply_len = copy_ascii_at(&mut reply_buf, 0, err.default_hint());
                }
            }
        } else {
            reply_status = os_abi::error::KernelErrorCode::PermissionDenied.as_u16();
            reply_len = copy_ascii_at(&mut reply_buf, 0, "RING1 T2 DENIED BY HUMAN SUPERVISOR");
        }
        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = sys_input_focus_bump(self.focus_gen);
        let _ = self
            .compositor
            .scene_mut()
            .remove_layer(2, u32::from(DOMAIN_GOV));
        self.publish_compositor_leases(portal, false);
        let render_ep = self.stream_ring.render_epoch();
        let pid = decided_permit_id.unwrap_or(0);
        portal.with_regions(|r| {
            r.ipc_reply.reset_header();
            if table_written && r.typed_table.table.col_count > 0 {
                seal_typed_table_reply(
                    r.ipc_reply,
                    r.typed_table,
                    req_seq,
                    domain_id,
                    DataFreshness::Live,
                    render_ep,
                    0,
                    pid,
                );
            } else {
                seal_notice_table_reply(
                    r.ipc_reply,
                    r.typed_table,
                    reply_status,
                    req_seq,
                    domain_id,
                    DataFreshness::Live,
                    render_ep,
                    &reply_buf[..reply_len],
                    pid,
                );
            }
            r.ipc_reply.approval_applied = 1;
        });
        decided_permit_id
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
        schema_fingerprint: u64,
        wire_args: &[u8],
        policy_epoch: u64,
    ) -> Option<u64> {
        let hdr = *portal.header();
        let now_tick = user_monotonic_ticks();
        let card = self.stage_t2_approval_intent(
            &hdr,
            peer,
            domain_id,
            operation_id,
            wire_args,
            policy_epoch,
            now_tick,
        )?;
        self.publish_compositor_leases(portal, true);
        self.render_t2_modal_overlay(portal, &hdr, domain_id, operation_id, card);

        // Isolated Ring 1 modal decision loop: Ring 2 NEVER receives [A]/[D] keystrokes.
        let mut modal_tick = now_tick;
        loop {
            while let Some(key) = portal.poll_key_event() {
                modal_tick = user_monotonic_ticks().max(modal_tick.saturating_add(10));
                if let ApprovalKeyOutcome::Decided(resp) = self.overlay.handle_key_event(
                    key,
                    modal_tick,
                    ApprovalAuthority::HumanSupervisor,
                ) {
                    return self.commit_t2_modal_decision(
                        portal,
                        peer,
                        &resp,
                        domain_id,
                        operation_id,
                        req_seq,
                        schema_fingerprint,
                        wire_args,
                        policy_epoch,
                        modal_tick,
                    );
                }
            }
            let _ = sys_wait_notify(0);
        }
    }
}
