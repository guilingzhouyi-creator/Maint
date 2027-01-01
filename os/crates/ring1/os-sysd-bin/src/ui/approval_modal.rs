//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use crate::dispatch::reply_fmt::sha256_tagged;
use os_abi::constants::{
    ABI_DOM_RING1_ARGS_V2, ABI_DOM_RING1_NONCE_V2, ABI_DOM_RING1_PROFILE_V2, ABI_DOM_RING1_URI_V2,
    DOMAIN_CONSOLE, DOMAIN_STORAGE, OP_CONSOLE_POWER_HALT, OP_STORAGE_DISK_FORMAT,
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
        let args_sha = if domain_id == DOMAIN_STORAGE && operation_id == OP_STORAGE_MOUNT {
            crate::boot::services::mount_args_plan_sha256(wire_args)
        } else {
            sha256_tagged(ABI_DOM_RING1_ARGS_V2, wire_args, &[])
        };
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
        self.emit_t2_decision_telemetry(snap, resp.decision, decided_permit_id, reply_status);

        decided_permit_id
    }

    #[cold]
    #[inline(never)]
    fn emit_t2_decision_telemetry(
        &mut self,
        snap: &crate::ui::pending_modal::PendingT2Modal,
        decision: u8,
        permit_id: Option<u64>,
        reply_status: u16,
    ) {
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::T2ModalDecide,
                if reply_status == 0 {
                    os_abi::ports::LogSeverity::Info
                } else {
                    os_abi::ports::LogSeverity::Warn
                },
                snap.caller_slot as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(snap.peer.caller_pid, reply_status),
            crate::storage::trace_sink::trace_u64_pair(
                u32::from(snap.domain_id) | (snap.operation_id << 16),
                u32::from(decision),
            ),
            u64::from(snap.caller_generation),
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1T2ModalDecide,
            ),
        );

        let w = [
            u64::from(self.trace_seq_monotonic)
                | (u64::from(decision) << 40)
                | (u64::from(u16::from(permit_id.is_some())) << 48),
            u64::from(snap.req_seq),
            u64::from(snap.peer.caller_pid)
                | (u64::from((snap.operation_id & 0xFFFF) as u16) << 16)
                | (u64::from(snap.policy_epoch as u32) << 32),
            u64::from(permit_id.unwrap_or(0) as u32) | (u64::from(u32::from(snap.domain_id)) << 32),
            u64::from(snap.schema_fingerprint as u32) | (u64::from(u32::from(reply_status)) << 32),
        ];
        self.emit_gos1_audit_words(w);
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
        let ttl_ticks = portal
            .read_clock_snapshot()
            .ms_to_ticks(u64::from(self.config.platform.t2_modal_ttl_secs).saturating_mul(1_000));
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
        if self.session.quick_menu_open {
            let _ = self.set_quick_menu_open(
                portal,
                hdr,
                false,
                os_abi::diag_site::MenuSyncSource::ModalPreempt,
                0,
                false,
            );
        }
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
        self.dispatch_session_hsm(portal, hdr, os_svc_procmgr::SESS_EV_BEGIN_T2_MODAL, 0);
        self.compd_sync_modal_state(true, full);
        self.broadcast_appearance_to_clients(portal, hdr);
        self.publish_compositor_leases(portal, true);
        self.render_t2_modal_overlay(portal, hdr, req.domain_id, req.operation_id, card);
        // Stage pending modal state and emit `T2ModalOpen` GOS1 trace event.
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

        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::T2ModalOpen,
                os_abi::ports::LogSeverity::Info,
                caller_slot as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(peer.caller_pid, req.domain_id),
            crate::storage::trace_sink::trace_u64_pair(req.operation_id, req.req_seq),
            u64::from(caller_gen),
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1T2ModalOpen,
            ),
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
            let snap = self.pending_modal;
            let deny_code = os_abi::error::KernelErrorCode::PermissionDenied.as_u16();
            self.finalize_t2_reply(
                portal,
                hdr,
                snap.caller_slot,
                snap.caller_generation,
                snap.peer.caller_pid,
                deny_code,
                snap.req_seq,
                snap.domain_id,
                false,
                b"RING1 T2 APPROVAL TIMED OUT",
                0,
            );
            self.emit_t2_decision_telemetry(&snap, 0, None, deny_code);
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
