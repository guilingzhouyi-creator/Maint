//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use crate::dispatch::reply_fmt::sha256_tagged;
use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
};
use os_abi::constants::{
    ABI_DOM_RING1_ARGS_V2, ABI_DOM_RING1_NONCE_V2, ABI_DOM_RING1_PROFILE_V2, ABI_DOM_RING1_URI_V2,
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, OP_CONSOLE_POWER_HALT, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_MOUNT, SVC_APPROVAL_DECISION_APPROVE, UI_APPROVAL_CARD_HEIGHT_PX,
    UI_APPROVAL_CARD_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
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
use crate::providers::storage_query::DiskFormatT2Executor;

impl SysdRuntimeState {
    fn derive_hw_nonce(&mut self, lo: u32, hi: u32, tick: u64) -> [u8; 16] {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let a = (u64::from(lo) | (u64::from(hi) << 32)).to_le_bytes();
        let b = os_abi::codec::pack_u64_pair(tick, self.nonce_counter);
        let d = sha256_tagged(ABI_DOM_RING1_NONCE_V2, &a, &b);
        let mut out = [0u8; 16];
        os_abi::codec::write_bytes(&mut out, 0, &d[..16]);
        out
    }

    // ALLOW_REASON: bare-metal sibling stage helper keeps T2 modal stack frames shallow & non-overlapping.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn stage_t2_approval_intent(
        &mut self,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        peer: &AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        wire_args: &[u8],
        policy_epoch: u64,
        now_tick: u64,
        ttl_ticks: u64,
    ) -> Option<DirtyRect> {
        let nonce = self.derive_hw_nonce(hdr.session_entropy_lo, hdr.session_entropy_hi, now_tick);
        let uri_sha = sha256_tagged(
            ABI_DOM_RING1_URI_V2,
            &domain_id.to_le_bytes(),
            &operation_id.to_le_bytes(),
        );
        let args_sha = sha256_tagged(ABI_DOM_RING1_ARGS_V2, wire_args, &[]);
        let profile_sha = sha256_tagged(
            ABI_DOM_RING1_PROFILE_V2,
            &policy_epoch.to_le_bytes(),
            &peer.session_id.to_le_bytes(),
        );

        let intent_ttl = if ttl_ticks == 0 {
            u64::MAX / 4
        } else {
            ttl_ticks
        };
        let intent = self
            .approvals
            .stage_t2_plan(StageApprovalSpec {
                peer: *peer,
                domain_id,
                operation_id,
                policy_epoch,
                bound_uri_sha256: uri_sha,
                bound_args_sha256: args_sha,
                bound_profile_sha256: profile_sha,
                hw_nonce: nonce,
                now_tick,
                ttl_ticks: intent_ttl,
            })
            .ok()?;

        let prompt = ApprovalPromptView::from_spec(ApprovalPromptSpec {
            approval_id: intent.approval_id,
            policy_epoch,
            session_badge: u64::from(peer.session_id.max(1)),
            domain_id,
            operation_id,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            nonce,
        });

        self.focus_gen = self.focus_gen.wrapping_add(1);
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
        let l2 = Self::make_layer_desc(
            hdr,
            2,
            u32::from(DOMAIN_GOV),
            CompositorZTier::TrustedApprovalModal,
            card,
            (hdr.fb_width, hdr.fb_height),
            SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
            intent.approval_id,
            ProcessRealm::GovernanceControl as u8,
        );
        let _ = self.compositor.scene_mut().upsert_layer_ref(&l2);
        self.compositor.record_l2_approval_occlusion();
        Some(card)
    }

    #[inline(never)]
    fn commit_t2_modal_decision(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        snap: &crate::ui::pending_modal::PendingT2Modal,
        resp: &os_abi::bus_payload::ElicitationRespondPayload,
        modal_tick: u64,
    ) -> Option<u64> {
        let (domain_id, operation_id, req_seq, policy_epoch, peer) = (
            snap.domain_id,
            snap.operation_id,
            snap.req_seq,
            snap.policy_epoch,
            snap.peer,
        );
        let wlen = usize::from(snap.wire_len).min(snap.wire_args.len());
        let wire_args = snap.wire_args.get(..wlen).unwrap_or(&[]);
        let verified = self.approvals.verify_and_consume(
            resp,
            domain_id,
            operation_id,
            policy_epoch,
            modal_tick,
        );
        let mut decided_permit_id = None;
        let mut msg_outcome = None;
        let mut reply_status = 0u16;
        let mut table_written = false;
        let mut static_notice: &[u8] = b"RING1 T2 DENIED BY HUMAN SUPERVISOR";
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
            let exec_res = match (domain_id, operation_id) {
                (DOMAIN_STORAGE, OP_STORAGE_MOUNT) => {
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
                            approved_rw_override: Some(permit.approval_id),
                        };
                        mh.handle(&hctx, &mut r.typed_table.table)
                            .and_then(|o| o.ok_or(os_abi::error::KernelErrorCode::ToolNotFound))
                    })
                }
                (DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT) => DiskFormatT2Executor {
                    storage: &mut self.storage,
                    volumes: &mut self.volumes,
                    portal: Some(portal),
                }
                .execute_approved(&binding),
                (DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT) => PowerHaltT2Executor {
                    volumes: &mut self.volumes,
                    approvals: &mut self.approvals,
                    on_halt: |aid| {
                        let _ = sys_power_halt_request(aid);
                    },
                }
                .execute_approved(&binding),
                _ => Err(os_abi::error::KernelErrorCode::ToolNotFound),
            };
            match exec_res {
                Ok(ServiceDispatchOutcome::Message { buf, len })
                | Ok(ServiceDispatchOutcome::CommittedMessage { buf, len }) => {
                    msg_outcome = Some((buf, len));
                }
                Ok(ServiceDispatchOutcome::TableWritten) => {
                    table_written = true;
                    static_notice = b"RING1 T2 APPROVED AND EXECUTED";
                }
                Err(err) => {
                    reply_status = err.as_u16();
                    static_notice = err.default_hint().as_bytes();
                }
            }
        } else {
            reply_status = os_abi::error::KernelErrorCode::PermissionDenied.as_u16();
        }
        let notice: &[u8] = match &msg_outcome {
            Some((buf, len)) => &buf[..usize::from(*len).min(buf.len())],
            None => static_notice,
        };
        self.finalize_t2_reply(
            portal,
            hdr,
            snap.caller_slot,
            snap.caller_generation,
            peer.caller_pid,
            reply_status,
            req_seq,
            domain_id,
            table_written,
            notice,
            decided_permit_id.unwrap_or(0),
        );
        decided_permit_id
    }

    // ALLOW_REASON: bare-metal Ring 1 modal passes borrowed portal/header/req without copying 128 B header.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_t2_approval_modal(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        caller_slot: u16,
        caller_gen: u32,
        peer: &AuthenticatedPeer,
        req: &os_abi::console_shm::ConsoleIpcRequest,
        wire_len: usize,
        policy_epoch: u64,
    ) -> bool {
        let now_tick = user_monotonic_ticks();
        // Conservative upper-bound fallback until runtime TSC frequency calibration is wired.
        const FALLBACK_TSC_TICKS_PER_SEC: u64 = 4_000_000_000;
        let ttl_ticks = u64::from(self.config.platform.t2_modal_ttl_secs)
            .wrapping_mul(FALLBACK_TSC_TICKS_PER_SEC);
        let wire_args = req.wire_args.get(..wire_len).unwrap_or(&[]);
        let Some(card) = self.stage_t2_approval_intent(
            hdr,
            peer,
            req.domain_id,
            req.operation_id,
            wire_args,
            policy_epoch,
            now_tick,
            ttl_ticks,
        ) else {
            return false;
        };
        let full = DirtyRect {
            x: 0,
            y: 0,
            width: hdr.fb_width as u16,
            height: hdr.fb_height as u16,
        };
        let _ = os_abi::ports::CompositorPartitionPort::set_trusted_modal_exclusive(
            &mut self.partitions,
            true,
            full,
        );
        self.broadcast_appearance_to_clients(portal, hdr);
        self.publish_compositor_leases(portal, true);
        self.render_t2_modal_overlay(portal, hdr, req.domain_id, req.operation_id, card);
        self.pending_modal.arm_ref(
            caller_slot,
            caller_gen,
            peer,
            req.domain_id,
            req.operation_id,
            req.req_seq,
            req.schema_fingerprint,
            wire_args,
            policy_epoch,
            now_tick,
            ttl_ticks,
        );
        true
    }

    /// Non-blocking single-pump poll for an active Layer 2 T2 modal (drains keys; honors `OSCFG1` TTL).
    pub(crate) fn step_pending_t2_modal(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        now_tick: u64,
    ) -> bool {
        if !self.pending_modal.active {
            return false;
        }
        if self.pending_modal.deadline_tick != u64::MAX
            && now_tick >= self.pending_modal.deadline_tick
        {
            let (slot, gen_id, pid, rseq, dom) = (
                self.pending_modal.caller_slot,
                self.pending_modal.caller_generation,
                self.pending_modal.peer.caller_pid,
                self.pending_modal.req_seq,
                self.pending_modal.domain_id,
            );
            self.finalize_t2_reply(
                portal,
                hdr,
                slot,
                gen_id,
                pid,
                os_abi::error::KernelErrorCode::PermissionDenied.as_u16(),
                rseq,
                dom,
                false,
                b"RING1 T2 APPROVAL TIMED OUT",
                0,
            );
            return true;
        }
        while let Some(key) = portal.poll_key_event() {
            self.pending_modal.last_tick = self.pending_modal.last_tick.max(now_tick);
            if let ApprovalKeyOutcome::Decided(resp) =
                self.overlay
                    .handle_key_event(key, now_tick, ApprovalAuthority::HumanSupervisor)
            {
                let snap = self.pending_modal;
                self.pending_modal.clear();
                let _ = self.commit_t2_modal_decision(portal, hdr, &snap, &resp, now_tick);
                self.storage.flush_pending_watch(portal);
                return true;
            }
        }
        false
    }
}
