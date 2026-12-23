//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
    SurfaceLayerDesc,
};
use os_abi::constants::{
    ABI_DOM_RING1_ARGS_V2, ABI_DOM_RING1_NONCE_V2, ABI_DOM_RING1_PROFILE_V2, ABI_DOM_RING1_URI_V2,
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, OP_CONSOLE_POWER_HALT, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_MOUNT, SVC_APPROVAL_DECISION_APPROVE, SVC_MODAL_APPROVAL_TTL_TICKS,
    UI_APPROVAL_CARD_HEIGHT_PX, UI_APPROVAL_CARD_WIDTH_PX,
};
use os_abi::crypto::{Sha256, sha256_one_block};
use os_abi::display_abi::DirtyRect;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort,
    T2ActionExecutorPort,
};
use os_svc_compositor::{ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView};
use os_svc_governance::StageApprovalSpec;
use os_user_rt::{
    Ring1PortalView, sys_input_focus_bump, sys_power_halt_request, user_monotonic_ticks,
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
        self.release_t2_modal_layer(portal);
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

    /// Release Layer 2 modal occlusion, bump focus generation, and restore Ring 0 lease table.
    pub(crate) fn release_t2_modal_layer(&mut self, portal: &mut Ring1PortalView) {
        self.overlay.dismiss();
        self.pending_modal.clear();
        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = sys_input_focus_bump(self.focus_gen);
        let _ = self
            .compositor
            .scene_mut()
            .remove_layer(2, u32::from(DOMAIN_GOV));
        self.publish_compositor_leases(portal, false);
    }

    // ALLOW_REASON: bare-metal Ring 1 modal stages scalar IPC args without heap struct overhead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_t2_approval_modal(
        &mut self,
        portal: &mut Ring1PortalView,
        peer: AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        schema_fingerprint: u64,
        wire_args: &[u8],
        policy_epoch: u64,
    ) -> bool {
        let hdr = *portal.header();
        let now_tick = user_monotonic_ticks();
        let Some(card) = self.stage_t2_approval_intent(
            &hdr,
            peer,
            domain_id,
            operation_id,
            wire_args,
            policy_epoch,
            now_tick,
        ) else {
            return false;
        };
        self.publish_compositor_leases(portal, true);
        self.render_t2_modal_overlay(portal, &hdr, domain_id, operation_id, card);
        self.pending_modal.arm(
            peer,
            domain_id,
            operation_id,
            req_seq,
            schema_fingerprint,
            wire_args,
            policy_epoch,
            now_tick,
            SVC_MODAL_APPROVAL_TTL_TICKS,
        );
        true
    }

    /// Non-blocking single-pump poll for an active Layer 2 T2 modal (drains keys or auto-denies on TTL).
    pub(crate) fn step_pending_t2_modal(
        &mut self,
        portal: &mut Ring1PortalView,
        now_tick: u64,
    ) -> bool {
        if !self.pending_modal.active {
            return false;
        }
        while let Some(key) = portal.poll_key_event() {
            let tick = now_tick.max(self.pending_modal.last_tick.saturating_add(10));
            self.pending_modal.last_tick = tick;
            if let ApprovalKeyOutcome::Decided(resp) =
                self.overlay
                    .handle_key_event(key, tick, ApprovalAuthority::HumanSupervisor)
            {
                let snap = self.pending_modal;
                self.pending_modal.clear();
                let wlen = usize::from(snap.wire_len).min(snap.wire_args.len());
                let _ = self.commit_t2_modal_decision(
                    portal,
                    snap.peer,
                    &resp,
                    snap.domain_id,
                    snap.operation_id,
                    snap.req_seq,
                    snap.schema_fingerprint,
                    &snap.wire_args[..wlen],
                    snap.policy_epoch,
                    tick,
                );
                self.storage.flush_pending_watch(portal);
                return true;
            }
        }
        if now_tick >= self.pending_modal.deadline_tick {
            let req_seq = self.pending_modal.req_seq;
            let domain_id = self.pending_modal.domain_id;
            self.release_t2_modal_layer(portal);
            let render_ep = self.stream_ring.render_epoch();
            portal.with_regions(|r| {
                r.ipc_reply.reset_header();
                seal_notice_table_reply(
                    r.ipc_reply,
                    r.typed_table,
                    os_abi::error::KernelErrorCode::PermissionDenied.as_u16(),
                    req_seq,
                    domain_id,
                    DataFreshness::Live,
                    render_ep,
                    b"RING1 T2 APPROVAL TIMED OUT",
                    0,
                );
                r.ipc_reply.approval_applied = 1;
            });
            return true;
        }
        false
    }
}
