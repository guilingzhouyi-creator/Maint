//! Pauseable Layer 2 T2 human approval modal state machine (`os-sysd-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, all-zero `.bss` compatible).
//!
//! Decouples modal input & timeout progression from blocking `sys_wait_notify(0)` loops so the
//! single Ring 1 `sysd` event pump continues processing upcalls, watchdog ticks, driver faults,
//! and Ring 2 lifecycle events while a Layer 2 modal is visible.

//! # Consolidated Domain Module (`pending_modal`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `compd_cutover`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`pending_modal`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `compd_cutover`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::color_abi::dim_pixel_half;
use os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP;
use os_abi::constants::{KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES, UI_CONSOLE_APPROVAL_HINT};
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::input_abi::KeyEvent;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::AuthenticatedPeer;
use os_svc_compositor::{ApprovalCardOverlay, ApprovalKeyOutcome, rasterize_approval_card_band};
use os_user_rt::{Ring1PortalView, sys_trusted_overlay_commit_batch};

use crate::SysdRuntimeState;

/// Outcome of one non-blocking modal poll step (compact 16 B, zero large enum copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingModalOutcome {
    Inactive,
    StillWaiting,
    Decided { approval_id: u64, decision: u8 },
    TimedOut,
}

/// Zero-heap, all-zero `.bss` state for an active Layer 2 T2 human approval modal.
#[derive(Debug, Clone, Copy)]
pub struct PendingT2Modal {
    pub active: bool,
    pub caller_slot: u16,
    pub caller_generation: u32,
    pub peer: AuthenticatedPeer,
    pub domain_id: u16,
    pub operation_id: u32,
    pub req_seq: u32,
    pub schema_fingerprint: u64,
    pub wire_args: [u8; 256],
    pub wire_len: u16,
    pub policy_epoch: u64,
    pub opened_tick: u64,
    /// `u64::MAX` when `OSCFG1.t2_modal_ttl_secs == 0` (strictly waits for human `A`/`D`/`Esc`).
    pub deadline_tick: u64,
    pub last_tick: u64,
}

impl PendingT2Modal {
    pub const ZERO: Self = Self {
        active: false,
        caller_slot: 0,
        caller_generation: 0,
        peer: AuthenticatedPeer {
            caller_pid: 0,
            caller_domain_id: 0,
            caller_realm: 0,
            principal_kind: 0,
            session_max_tier: 0,
            reserved0: 0,
            caller_proc_gen: 0,
            session_id: 0,
            session_rights_mask: 0,
            channel_id: 0,
            focus_generation: 0,
        },
        domain_id: 0,
        operation_id: 0,
        req_seq: 0,
        schema_fingerprint: 0,
        wire_args: [0u8; 256],
        wire_len: 0,
        policy_epoch: 0,
        opened_tick: 0,
        deadline_tick: 0,
        last_tick: 0,
    };

    /// Arm a pauseable modal state bound to `(caller_slot, caller_generation, req_seq)`.
    /// When `ttl_ticks == 0`, `deadline_tick = u64::MAX` (no silent auto-dismiss).
    // ALLOW_REASON: zero-alloc scalar staging keeps Ring 1 stack frame flat without extra wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn arm(
        &mut self,
        caller_slot: u16,
        caller_generation: u32,
        peer: AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        schema_fingerprint: u64,
        wire_args: &[u8],
        policy_epoch: u64,
        now_tick: u64,
        ttl_ticks: u64,
    ) {
        self.arm_ref(
            caller_slot,
            caller_generation,
            &peer,
            domain_id,
            operation_id,
            req_seq,
            schema_fingerprint,
            wire_args,
            policy_epoch,
            now_tick,
            ttl_ticks,
        );
    }

    // ALLOW_REASON: zero-alloc scalar staging avoids copying 48 B peer across call boundary.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn arm_ref(
        &mut self,
        caller_slot: u16,
        caller_generation: u32,
        peer: &AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        schema_fingerprint: u64,
        wire_args: &[u8],
        policy_epoch: u64,
        now_tick: u64,
        ttl_ticks: u64,
    ) {
        let len = wire_args.len().min(self.wire_args.len());
        os_abi::codec::write_bytes(&mut self.wire_args, 0, &wire_args[..len]);
        self.active = true;
        self.caller_slot = caller_slot;
        self.caller_generation = caller_generation;
        self.peer = *peer;
        self.domain_id = domain_id;
        self.operation_id = operation_id;
        self.req_seq = req_seq;
        self.schema_fingerprint = schema_fingerprint;
        self.wire_len = len as u16;
        self.policy_epoch = policy_epoch;
        self.opened_tick = now_tick;
        self.deadline_tick = if ttl_ticks == 0 {
            u64::MAX
        } else {
            now_tick.saturating_add(ttl_ticks)
        };
        self.last_tick = now_tick;
    }

    /// Clear active flag without touching unrelated fields.
    #[inline]
    pub fn clear(&mut self) {
        self.active = false;
        self.caller_slot = 0;
        self.caller_generation = 0;
        self.wire_len = 0;
    }

    /// Pure non-blocking step over `keys` at `now_tick` (only times out if `deadline_tick != u64::MAX`).
    pub fn poll_step(
        &mut self,
        overlay: &mut ApprovalCardOverlay,
        keys: &[KeyEvent],
        now_tick: u64,
    ) -> PendingModalOutcome {
        if !self.active {
            return PendingModalOutcome::Inactive;
        }
        if self.deadline_tick != u64::MAX && now_tick >= self.deadline_tick {
            overlay.dismiss();
            self.active = false;
            return PendingModalOutcome::TimedOut;
        }
        for &key in keys {
            self.last_tick = self.last_tick.max(now_tick);
            if let ApprovalKeyOutcome::Decided(resp) =
                overlay.handle_key_event(key, now_tick, ApprovalAuthority::HumanSupervisor)
            {
                self.active = false;
                return PendingModalOutcome::Decided {
                    approval_id: resp.approval_id,
                    decision: resp.decision,
                };
            }
        }
        PendingModalOutcome::StillWaiting
    }
}

impl os_abi::ports::SystemConfigSourcePort for SysdRuntimeState {
    fn platform_config(&self) -> &os_abi::sys_config::OsSystemConfigBlob {
        &self.config.platform
    }

    fn user_settings(&self) -> &os_abi::system_settings::SystemSettingsBlob {
        &self.config.settings
    }

    fn effective_epoch(&self) -> u32 {
        self.config.effective_epoch()
    }

    fn is_dev_profile_active(&self) -> bool {
        self.config.settings.dev_profile_active()
    }

    fn t2_modal_ttl_secs(&self) -> u16 {
        self.config.platform.t2_modal_ttl_secs
    }
}

impl SysdRuntimeState {
    /// Finalize a T2 approval decision/timeout strictly into the caller's isolated portal (after
    /// verifying `(caller_slot, caller_generation)` is still alive) and release L2 occlusion.
    // ALLOW_REASON: compact T2 reply finalizer shared between decision and timeout paths.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn finalize_t2_reply(
        &mut self,
        primary_portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        caller_slot: u16,
        caller_gen: u32,
        caller_pid: u16,
        status: u16,
        req_seq: u32,
        domain_id: u16,
        table_written: bool,
        notice: &[u8],
        permit_id: u64,
    ) {
        self.release_t2_modal_layer(primary_portal, hdr);
        let caller_still_valid = caller_gen != 0
            && self
                .session
                .find_client_by_pid(caller_pid)
                .is_some_and(|c| c.slot_idx == caller_slot && c.generation == caller_gen);
        if !caller_still_valid {
            return;
        }
        // Schedule Layer 0 Desktop first to restore dimmed backdrop before returning dispatch
        // focus to a Layer 1 windowed caller (deterministic painter's Z-order).
        if self.session.desktop.active && caller_slot != self.session.desktop.slot_idx {
            self.hot.expose_restore_slot = caller_slot;
            let _ = os_user_rt::sys_proc_set_focus(u64::from(self.session.desktop.slot_idx));
        }
        let render_ep = self.render_epoch;
        let mut dyn_view = None;
        let Some(target) = self.open_client_portal(primary_portal, caller_slot, &mut dyn_view)
        else {
            return;
        };
        target.with_regions(|r| {
            r.ipc_reply.reset_header();
            let as_tbl = table_written && r.typed_table.table.col_count > 0;
            crate::dispatch::reply_fmt::seal_reply_common(
                r.ipc_reply,
                r.typed_table,
                if as_tbl { 0 } else { status },
                req_seq,
                domain_id,
                os_abi::operation_abi::DataFreshness::Live,
                render_ep,
                0,
                (!as_tbl).then_some(notice),
                permit_id,
            );
            r.ipc_reply.approval_applied = 1;
        });
    }

    /// Release Layer 2 modal occlusion, bump focus generation, restore Ring 0 leases, and
    /// atomically broadcast `MAILBOX_EVENT_EXPOSE_DAMAGE` to all occluded underlying partitions.
    #[inline(never)]
    pub(crate) fn release_t2_modal_layer(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
    ) {
        let was_modal = self.pending_modal.active || self.partitions.is_trusted_modal_exclusive();
        self.overlay.dismiss();
        self.pending_modal.clear();
        self.hot.expose_restore_slot = 0;
        if !was_modal {
            return;
        }
        let guards =
            u8::from(self.session.desktop.active) * os_svc_procmgr::SESS_GUARD_DESKTOP_ALIVE;
        self.dispatch_session_hsm(portal, hdr, os_svc_procmgr::SESS_EV_END_T2_MODAL, guards);
        self.focus_gen = self.focus_gen.wrapping_add(1);
        let _ = os_user_rt::sys_input_focus_bump(self.focus_gen);
        let _ = os_abi::ports::CompositorPartitionPort::set_trusted_modal_exclusive(
            &mut self.partitions,
            false,
            DirtyRect::ZERO,
        );
        self.compd_sync_modal_state(false, DirtyRect::ZERO);
        self.publish_compositor_leases(portal, false);
        let full = DirtyRect {
            x: 0,
            y: 0,
            width: hdr.fb_width as u16,
            height: hdr.fb_height as u16,
        };
        self.broadcast_clients_mailbox(
            portal,
            true,
            true,
            os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE
                | os_abi::client_mailbox::MAILBOX_EVENT_APPEARANCE_SYNC,
            Some(full),
        );
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::T2ExposeHandoff,
                os_abi::ports::LogSeverity::Info,
                self.session.desktop.slot_idx as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(
                self.session.focused_pid,
                u16::from(self.session.desktop.active),
            ),
            crate::storage::trace_sink::trace_u64_pair(
                u32::from(full.width),
                u32::from(full.height),
            ),
            self.focus_gen,
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1T2ExposeHandoff,
            ),
        );
    }

    #[inline(never)]
    pub(crate) fn broadcast_clients_mailbox(
        &self,
        portal: &mut Ring1PortalView,
        include_desktop: bool,
        sync_appearance: bool,
        ev_bits: u32,
        rect: Option<DirtyRect>,
    ) {
        let mut idx = 0usize;
        let total = self.session.consoles.len() + 1;
        while idx < total {
            let slot_opt = if idx == 0 {
                (include_desktop && self.session.desktop.active)
                    .then_some(self.session.desktop.slot_idx)
            } else {
                let c = self.session.consoles[idx - 1];
                c.active.then_some(c.slot_idx)
            };
            if let Some(slot_idx) = slot_opt {
                let mut dv = None;
                if let Some(v) = self.open_client_portal(portal, slot_idx, &mut dv) {
                    v.with_regions(|r| {
                        if sync_appearance {
                            self.publish_appearance_to_mailbox(r.mailbox);
                        }
                        r.mailbox.post_event(ev_bits, rect);
                    });
                }
            }
            idx += 1;
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn broadcast_appearance_to_clients(
        &self,
        portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
    ) {
        self.broadcast_clients_mailbox(
            portal,
            false,
            true,
            os_abi::client_mailbox::MAILBOX_EVENT_APPEARANCE_SYNC,
            None,
        );
        self.sync_desktop_and_mirror(
            portal,
            hdr,
            os_abi::client_mailbox::MAILBOX_EVENT_CONFIG_SYNC
                | os_abi::client_mailbox::MAILBOX_EVENT_APPEARANCE_SYNC,
            None,
        );
    }
    #[inline(never)]
    pub(crate) fn render_t2_modal_overlay(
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
        let stride = hdr.fb_stride_pixels.max(1) as usize;
        let ov_rows = (KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES / (stride * 4)).max(8);
        let band_h = (ov_rows as u16).min(fb_h).max(1);
        let veil_px = dim_pixel_half(encode_pixel(
            trusted.color(os_abi::color_abi::TrustedColorSlot::RecoveryBackdropBg),
            hdr.pixel_format,
        ));
        self.frame_seq = self.frame_seq.wrapping_add(1);
        let mut y = 0u16;
        while y < fb_h {
            let cur_h = band_h.min(fb_h - y);
            let fill_len = usize::from(cur_h) * stride;
            let rect = [DirtyRect {
                x: 0,
                y,
                width: fb_w,
                height: cur_h,
            }];
            let seq = self.frame_seq;
            let n = portal.with_regions(|r| {
                let batch = if let Some((b, dst)) = r.trusted_overlay {
                    let lim = fill_len.min(dst.len());
                    dst[..lim].fill(veil_px);
                    let _ = rasterize_approval_card_band(
                        dst,
                        stride,
                        card,
                        y,
                        cur_h,
                        hdr.pixel_format,
                        trusted,
                        summary,
                    );
                    b
                } else {
                    r.dirty_batch
                };
                batch.stage_band_rects(&rect, y, seq)
            });
            let _ = sys_trusted_overlay_commit_batch(n, seq);
            y = y.wrapping_add(cur_h);
        }
    }
}

// ── Consolidated Submodule: `compd_cutover` ─────────────────────────────────────
/// Ring 1 `SYSD.ELF` -> isolated `COMPD.ELF` 5-step single-writer compositor runtime cutover
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`).
///
/// Layer 2 T2 human-approval modal (`TrustedOverlaySurface`) remains permanently exclusive to
/// `SYSD.ELF`; `COMPD.ELF` crash transitions to `ForwardRecovery` without blocking rescue or halt.
pub mod compd_cutover {
    use os_abi::boot_image_catalog::BOOT_IMAGE_ID_COMPD;
    use os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE;
    use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
    use os_abi::daemon_portal::{
        COMPD_OP_COMMIT_FRAME, COMPD_OP_MOVE_CURSOR, COMPD_OP_PROBE_OVERLAY_DENIED,
        COMPD_OP_QUERY_DIGEST, COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_SYNC_MODAL_STATE,
        COMPD_OP_UPSERT_LAYER, DAEMON_SERVICE_COMPD,
    };
    use os_abi::display_abi::DirtyRect;
    use os_abi::operation_abi::ProcessRealm;
    use os_abi::syscall_abi::pack_dirty_rect_u64;
    use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_COMPD};
    use os_user_rt::Ring1PortalView;

    use crate::storage::trace_sink::trace_u64_pair;
    use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState};
    #[cfg(feature = "dev-mode")]
    use os_user_rt::sys_proc_terminate_slot_gen;

    /// Canonical `GOS1` trace code emitted upon verified 5-step `COMPD.ELF` single-writer cutover.
    pub(crate) const TRACE_CODE_COMPD_CUTOVER_OK: u16 = 0xD00A;
    /// Canonical `GOS1` trace code proving Ring 0 blocked `COMPD.ELF` from `TRUSTED_OVERLAY` flag.
    pub(crate) const TRACE_CODE_COMPD_OVERLAY_DENIED_OK: u16 = 0xD00B;
    #[cfg(feature = "dev-mode")]
    const TRACE_CODE_COMPD_FAULT_NONBLOCK_OK: u16 = 0xD00C;

    impl SysdRuntimeState {
        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn compd_simple(
            &mut self,
            op: u16,
            wg: u32,
            args: &[u64],
        ) -> Result<[u64; 4], u16> {
            self.rpc_daemon_simple(DAEMON_SERVICE_COMPD, op, wg, args)
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn compd_active(&mut self, op: u16, args: &[u64]) -> Option<[u64; 4]> {
            if !self.compd_cutover.is_active_new_writer() {
                return None;
            }
            let g = self.compd_cutover.new_write_gen;
            self.compd_simple(op, g, args).ok()
        }

        #[inline]
        pub(crate) fn compd_sync_modal_state(&mut self, active: bool, rect: DirtyRect) {
            let _ = self.compd_active(
                COMPD_OP_SYNC_MODAL_STATE,
                &[u64::from(active), pack_dirty_rect_u64(rect)],
            );
        }

        /// Attempt 5-step single-writer runtime cutover to isolated `COMPD.ELF` if staged in `GEX2`.
        #[cold]
        #[inline(never)]
        pub(crate) fn try_cutover_compd_boot(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            verify_fault_nonblock: bool,
        ) -> bool {
            const CUR_A0: u64 = 4 | (2 << 16) | (1 << 32) | (2 << 40) | (2 << 48);
            let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
                BOOT_IMAGE_ID_COMPD,
                CutoverServiceKind::Compd,
                DAEMON_SERVICE_COMPD,
            ) else {
                return false;
            };
            let lay = self.current_layout(hdr);
            let rect = lay.canvas_rect;
            let surf_pages = (hdr.surface_bytes >> 12) as u16;
            let a0_bg = 1u64 | (u64::from(ProcessRealm::UserSession as u8) << 48);
            let meta =
                u64::from(RING2_CONSOLE_CLIENT_PID) | (1u64 << 16) | (u64::from(surf_pages) << 48);
            let commit_args = [1u64, portal.monotonic_us()];
            let cur_a1 = u64::from(hdr.fb_width as u16) | (u64::from(hdr.fb_height as u16) << 16);
            let up_args = [
                a0_bg,
                meta,
                pack_dirty_rect_u64(rect),
                hdr.portal_user_va,
                1,
            ];
            let cur_args = [CUR_A0, cur_a1];
            let finished = self
                .run_daemon_cutover_steps(
                    DAEMON_SERVICE_COMPD,
                    self.compd_req_seq,
                    REVOKE_MASK_COMPD,
                    COMPD_OP_COMMIT_FRAME,
                    &commit_args,
                )
                .and_then(|new_gen| {
                    let steps: [(u16, &[u64]); 6] = [
                        (COMPD_OP_UPSERT_LAYER, &up_args),
                        (COMPD_OP_STEP_TICK_EXPORT_LEASES, &[]),
                        (COMPD_OP_COMMIT_FRAME, &commit_args),
                        (COMPD_OP_PROBE_OVERLAY_DENIED, &[]),
                        (COMPD_OP_MOVE_CURSOR, &cur_args),
                        (COMPD_OP_QUERY_DIGEST, &[]),
                    ];
                    let mut r = [[0u64; 4]; 6];
                    let mut i = 0usize;
                    while i < 6 {
                        r[i] = self.compd_simple(steps[i].0, new_gen, steps[i].1).ok()?;
                        i += 1;
                    }
                    let (ep, pres, stale) = (r[2][1] as u32, r[2][2] as u32, r[5][3] as u32);
                    if r[1][1] < 1
                        || r[2][0] != 2
                        || ep < 2
                        || pres < 1
                        || r[3][0] != 1
                        || r[4][3] < 1
                        || stale < 1
                    {
                        return None;
                    }
                    self.finish_daemon_publish(DAEMON_SERVICE_COMPD, new_gen)
                        .map(|g| (g, ep, pres, stale))
                });
            let Some((new_gen, display_epoch, presented, rejected_stale)) = finished else {
                return self.fail_daemon_cutover(DAEMON_SERVICE_COMPD, slot, dgen);
            };
            if self.session.desktop.active
                && self.session.config.bottom_bar_visible
                && !lay.bottom_bar_rect.is_empty()
            {
                self.register_one_layer(
                    hdr,
                    101,
                    CompositorZTier::SystemBarDock,
                    lay.bottom_bar_rect,
                    u64::from(RING2_CONSOLE_CLIENT_PID) | (1u64 << 16) | (1u64 << 32),
                    ProcessRealm::UserSession as u8,
                    0,
                );
            }
            self.publish_compositor_leases(portal, self.pending_modal.active);
            self.broadcast_clients_mailbox(
                portal,
                true,
                false,
                MAILBOX_EVENT_EXPOSE_DAMAGE,
                Some(rect),
            );
            self.emit_daemon_trace_packed(
                pid,
                slot,
                dgen,
                TRACE_CODE_COMPD_CUTOVER_OK,
                new_gen,
                display_epoch,
                rejected_stale,
            );
            self.emit_daemon_trace_packed(
                pid,
                slot,
                dgen,
                TRACE_CODE_COMPD_OVERLAY_DENIED_OK,
                new_gen,
                1,
                presented,
            );
            self.last_compd_presents_seen = u64::from(presented);
            let _ = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta(
                    os_abi::trace_log::TraceEventKind::CompositorFenceEvent,
                    os_abi::ports::LogSeverity::Info,
                    slot as u8,
                ),
                crate::storage::trace_sink::trace_pid_code(pid, display_epoch as u16),
                trace_u64_pair(presented, display_epoch),
                u64::from(dgen),
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SvcCompd,
                    os_abi::diag_site::DiagSiteId::R1CompdFenceSubmit,
                ),
            );
            #[cfg(feature = "dev-mode")]
            if verify_fault_nonblock {
                let _ = sys_proc_terminate_slot_gen(slot, 0, dgen);
                if self
                    .compd_simple(COMPD_OP_QUERY_DIGEST, new_gen, &[])
                    .is_err()
                    && !self.compd_cutover.can_old_writer_commit()
                    && !self.compd_cutover.can_new_writer_commit()
                {
                    self.emit_daemon_trace_packed(
                        pid,
                        slot,
                        dgen,
                        TRACE_CODE_COMPD_FAULT_NONBLOCK_OK,
                        new_gen,
                        1,
                        1,
                    );
                }
            }
            let _ = verify_fault_nonblock;
            true
        }
    }
}
