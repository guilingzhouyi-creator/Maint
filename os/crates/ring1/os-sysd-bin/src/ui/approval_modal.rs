//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).
//!
//! Co-locates Layer 2 T2 approval overlay rasterization (`approval_modal`) and Ring 1
//! compositor authority arbitration (`compd_authority`) under exclusive `SYSD` control:
//! - **Physical Trust Isolation**: Layer 2 T2 approval cards and the 50% dimmed veil
//!   render strictly inside `KERN_RING1_TRUSTED_OVERLAY_VA` mapped only to `SYSD`
//!   (`CR3 #1`), structurally unreachable from Ring 2 console/desktop address spaces.
//! - **Exclusive Input Lockout**: While a T2 modal is active, `SYSD` drains Ring 2
//!   input queues, suppresses Tier 6 cursor visibility, and accepts only explicit
//!   hardware confirmation (`Y`/`Enter`) or cancellation (`N`/`Esc`) with TTL expiry.
//! - **Single-Writer Compositor Authority**: `compd_authority` validates every surface
//!   lease epoch and generation before exporting clipped `SurfaceLease` descriptors to
//!   Ring 0 Domain B for inline occluder enforcement.
//! - **Tamper-Evident Action Binding**: Every rendered card displays the truncated
//!   `action_sha256`, target object ID, and remaining TTL ticks directly from the
//!   Ring 0/1 approval token rather than caller-supplied free text.
//! - **WCAG 2.2 AA Contrast**: Uses exclusively `TrustedPalette` slots separated from
//!   unprivileged `ClientPalette` ranges (`OS_COLOR_ISOLATION_STRICT`).
//! - **Zero Heap & Zero Unsafe**: Renders directly into the mapped trusted overlay
//!   buffer using saturating geometry bounds and fixed-size glyph buffers.
//! - **Deterministic Recovery**: Timeout or Ring 2 peer fault cleanly tears down the
//!   modal, restores L0 scanout damage, and emits a GOS1 audit receipt.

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

// ── Consolidated Submodule: `compd_authority` ─────────────────────────────────────
/// Authoritative Z-order hit-testing, `SystemPopup` (`Tier 5`) lifecycle, and pointer click
/// arbitration for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod compd_authority {
    use os_abi::client_mailbox::{
        MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
    };
    use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
    use os_abi::daemon_portal::{COMPD_OP_HIT_TEST, COMPD_OP_SET_SHELL_LAYER};
    use os_abi::diag_site::{
        DiagSiteId, FocusSwitchReason, MenuSyncSource, PointerClickOutcome, TelemetryOriginId,
        UiHitTargetKind, pack_pointer_click_code,
    };
    use os_abi::display_abi::DirtyRect;
    use os_abi::ports::LogSeverity;
    use os_abi::syscall_abi::pack_dirty_rect_u64;
    use os_abi::trace_log::TraceEventKind;
    use os_svc_compositor::LayerHitResult;
    use os_user_rt::Ring1PortalView;

    use crate::SysdRuntimeState;
    use crate::storage::trace_sink::{
        trace_meta, trace_origin_site, trace_pid_code, trace_u64_pair,
    };

    impl SysdRuntimeState {
        /// Authoritative Z-order topmost spatial hit-test (`T7/T8` modal -> `COMPD` -> local fallback).
        #[cold]
        #[inline(never)]
        pub fn hit_test_pointer_topmost(&mut self, px: u16, py: u16) -> Option<LayerHitResult> {
            if self.pending_modal.active {
                return Some(LayerHitResult {
                    surface_id: 2,
                    owner_pid: 0,
                    owner_gen: 0,
                    z_tier: CompositorZTier::TrustedApprovalModal,
                    sub_order: 0,
                    local_x: px,
                    local_y: py,
                });
            }
            if self.compd_cutover.is_active_new_writer() {
                let g = self.compd_cutover.new_write_gen;
                let r = self
                    .compd_simple(
                        COMPD_OP_HIT_TEST,
                        g,
                        &[u64::from(px) | (u64::from(py) << 16)],
                    )
                    .ok()?;
                if r[0] == 0 {
                    return None;
                }
                return Some(LayerHitResult {
                    surface_id: r[0] as u32,
                    owner_pid: r[1] as u16,
                    owner_gen: (r[1] >> 32) as u32,
                    z_tier: CompositorZTier::from_u8(r[2] as u8)?,
                    sub_order: (r[2] >> 8) as u8,
                    local_x: r[3] as u16,
                    local_y: (r[3] >> 16) as u16,
                });
            }
            self.compositor.scene().hit_test_topmost(px, py)
        }

        /// Synchronize the bottom-left `SystemPopup` (`Tier 5`) layer in `COMPD`
        /// and republish Ring 0 Domain B `SurfaceLease` occluders immediately.
        #[cold]
        #[inline(never)]
        pub(crate) fn sync_quick_menu_layer(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            open: bool,
        ) -> Option<DirtyRect> {
            if !self.session.desktop.active {
                return None;
            }
            let d = self.session.desktop;
            let sid = d.surface_id.max(1).wrapping_add(200);
            let rect = self.current_layout(hdr).quick_menu_rect;
            self.hot.quick_menu_epoch = self.hot.quick_menu_epoch.wrapping_add(1).max(1);
            let a0 = u64::from(sid)
                | (u64::from(CompositorZTier::SystemPopup as u8) << 32)
                | (u64::from(open) << 40);
            let a1 =
                u64::from(d.pid) | (u64::from(d.slot_idx) << 16) | (u64::from(d.generation) << 32);
            let _ = self.compd_active(
                COMPD_OP_SET_SHELL_LAYER,
                &[a0, a1, pack_dirty_rect_u64(rect), hdr.portal_user_va],
            );
            self.publish_compositor_leases(portal, self.pending_modal.active);
            (!open && !rect.is_empty()).then_some(rect)
        }

        #[cold]
        #[inline(never)]
        fn emit_pointer_click_trace(
            &mut self,
            hit: &LayerHitResult,
            target: UiHitTargetKind,
            outcome: PointerClickOutcome,
            px: u16,
            py: u16,
            blocked: bool,
        ) -> u32 {
            let slot = self
                .session
                .find_client_by_pid(hit.owner_pid)
                .map_or(0u8, |c| c.slot_idx as u8);
            let site = if blocked {
                DiagSiteId::R1PointerClickBlockedModal
            } else {
                DiagSiteId::R1PointerClickHit
            };
            self.emit_trace_with_site(
                trace_meta(
                    TraceEventKind::PointerClickHit,
                    if blocked {
                        LogSeverity::Warn
                    } else {
                        LogSeverity::Info
                    },
                    slot,
                ),
                trace_pid_code(
                    hit.owner_pid,
                    pack_pointer_click_code(hit.z_tier as u8, target),
                ),
                trace_u64_pair(u32::from(px) | (u32::from(py) << 16), outcome as u32),
                u64::from(hit.owner_gen),
                trace_origin_site(TelemetryOriginId::SysGovernance, site),
            )
        }

        /// Unified Z-order pointer click arbitration: `T7/T8` modal exclusive -> `T5/T4/T3` system shell
        /// -> clicking an app window outside an open `SystemPopup` dismisses popup + restores damage.
        #[cold]
        #[inline(never)]
        pub fn route_pointer_click_focus(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            px: u16,
            py: u16,
        ) -> Option<LayerHitResult> {
            let hit = self.hit_test_pointer_topmost(px, py)?;
            if hit.z_tier.is_trusted_tcb_tier() {
                let _ = self.emit_pointer_click_trace(
                    &hit,
                    UiHitTargetKind::TrustedModal,
                    PointerClickOutcome::ModalBlocked,
                    px,
                    py,
                    true,
                );
                return Some(hit);
            }
            let mut target = if hit.z_tier.is_app_tier() {
                UiHitTargetKind::AppWindow
            } else {
                UiHitTargetKind::DesktopBackdrop
            };
            let mut dismiss_menu = false;
            let mut focus_target: Option<(u16, u16)> = None;
            if hit.z_tier.is_system_shell_tier() {
                if hit.z_tier == CompositorZTier::SystemBarDock && self.session.desktop.active {
                    let lay = self.current_layout(hdr);
                    let has_term = u8::from(self.session.active_console().is_some());
                    let zones = lay.bottom_bar_zones(has_term);
                    if px >= zones.badge_rect.x && u32::from(px) < zones.badge_rect.right() {
                        let click_seq = self.emit_pointer_click_trace(
                            &hit,
                            UiHitTargetKind::GateOSBadge,
                            PointerClickOutcome::MenuToggled,
                            px,
                            py,
                            false,
                        );
                        let _ = self.set_quick_menu_open(
                            portal,
                            hdr,
                            !self.session.quick_menu_open,
                            MenuSyncSource::PointerBadgeClick,
                            click_seq,
                            true,
                        );
                        return Some(hit);
                    }
                    if !zones.pill_rect.is_empty()
                        && px >= zones.pill_rect.x
                        && u32::from(px) < zones.pill_rect.right()
                    {
                        target = UiHitTargetKind::TerminalPill;
                    }
                    if self.session.quick_menu_open {
                        dismiss_menu = true;
                    }
                } else if hit.z_tier == CompositorZTier::SystemPopup && self.session.desktop.active
                {
                    let lay = self.current_layout(hdr);
                    target = match lay.hit_test_quick_menu_item(px, py) {
                        Some(0) => UiHitTargetKind::QuickMenuItem0,
                        Some(1) => UiHitTargetKind::QuickMenuItem1,
                        Some(2) => UiHitTargetKind::QuickMenuItem2,
                        _ => UiHitTargetKind::DesktopBackdrop,
                    };
                }
                if self.session.desktop.active
                    && self.session.focused_pid != self.session.desktop.pid
                {
                    focus_target = Some((self.session.desktop.slot_idx, self.session.desktop.pid));
                }
            } else {
                if self.session.quick_menu_open {
                    dismiss_menu = true;
                }
                if hit.z_tier.is_app_tier()
                    && let Some(c) = self.session.find_client_by_pid(hit.owner_pid)
                    && (hit.owner_gen == 0 || c.generation == hit.owner_gen)
                {
                    focus_target = Some((c.slot_idx, c.pid));
                } else if hit.z_tier == CompositorZTier::DesktopBackdrop
                    && self.session.desktop.active
                    && self.session.focused_pid != self.session.desktop.pid
                {
                    focus_target = Some((self.session.desktop.slot_idx, self.session.desktop.pid));
                }
            }
            let outcome = if dismiss_menu {
                PointerClickOutcome::MenuDismissed
            } else if focus_target.is_some_and(|(_, pid)| pid != self.session.focused_pid) {
                PointerClickOutcome::FocusSwitched
            } else {
                PointerClickOutcome::FocusKept
            };
            let click_seq = self.emit_pointer_click_trace(&hit, target, outcome, px, py, false);
            let exposed = if dismiss_menu {
                self.set_quick_menu_open(
                    portal,
                    hdr,
                    false,
                    MenuSyncSource::OutsideClickDismiss,
                    click_seq,
                    false,
                )
            } else {
                None
            };
            if let Some((slot, pid)) = focus_target {
                let desktop_ev = MAILBOX_EVENT_FOCUS_CHANGED
                    | MAILBOX_EVENT_CONFIG_SYNC
                    | if exposed.is_some() {
                        MAILBOX_EVENT_EXPOSE_DAMAGE
                    } else {
                        0
                    };
                self.apply_single_focus(
                    portal,
                    hdr,
                    slot,
                    pid,
                    desktop_ev,
                    exposed,
                    true,
                    FocusSwitchReason::PointerClick,
                    click_seq,
                );
                // When dismissing Tier 5 SystemPopup onto a child window, wake Desktop for one frame
                // to erase exposed backdrop pixels outside the child before restoring child focus.
                if exposed.is_some()
                    && self.session.desktop.active
                    && slot != self.session.desktop.slot_idx
                {
                    self.hot.expose_restore_slot = slot;
                    let _ =
                        os_user_rt::sys_proc_set_focus(u64::from(self.session.desktop.slot_idx));
                }
            } else if exposed.is_some() {
                self.sync_desktop_and_mirror(
                    portal,
                    hdr,
                    MAILBOX_EVENT_EXPOSE_DAMAGE | MAILBOX_EVENT_FOCUS_CHANGED,
                    exposed,
                );
            }
            Some(hit)
        }

        #[cold]
        #[inline(never)]
        pub(crate) fn route_packed_click_xy(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            click_xy: u32,
        ) {
            let ax = click_xy & 0x7FFF;
            let ay = (click_xy >> 16) & 0x7FFF;
            let px = ((ax * hdr.fb_width.saturating_sub(1) + 16_383) / 32_767) as u16;
            let py = ((ay * hdr.fb_height.saturating_sub(1) + 16_383) / 32_767) as u16;
            let _ = self.route_pointer_click_focus(portal, hdr, px, py);
        }
    }
}
