//! Pauseable Layer 2 T2 human approval modal state machine (`os-sysd-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, all-zero `.bss` compatible).
//!
//! Decouples modal input & timeout progression from blocking `sys_wait_notify(0)` loops so the
//! single Ring 1 `sysd` event pump continues processing upcalls, watchdog ticks, driver faults,
//! and Ring 2 lifecycle events while a Layer 2 modal is visible.

use os_abi::color_abi::{PAL_BG, dim_pixel_half};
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
        let len = wire_args.len().min(self.wire_args.len());
        self.wire_args[..len].copy_from_slice(&wire_args[..len]);
        self.active = true;
        self.caller_slot = caller_slot;
        self.caller_generation = caller_generation;
        self.peer = peer;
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
        for &key in keys {
            let tick = now_tick.max(self.last_tick.saturating_add(10));
            self.last_tick = tick;
            if let ApprovalKeyOutcome::Decided(resp) =
                overlay.handle_key_event(key, tick, ApprovalAuthority::HumanSupervisor)
            {
                self.active = false;
                return PendingModalOutcome::Decided {
                    approval_id: resp.approval_id,
                    decision: resp.decision,
                };
            }
        }
        if self.deadline_tick != u64::MAX && now_tick >= self.deadline_tick {
            overlay.dismiss();
            self.active = false;
            return PendingModalOutcome::TimedOut;
        }
        PendingModalOutcome::StillWaiting
    }
}

impl os_abi::ports::SystemConfigSourcePort for SysdRuntimeState {
    fn platform_config(&self) -> &os_abi::sys_config::OsSystemConfigBlob {
        &self.platform_config
    }
    fn user_settings(&self) -> &os_abi::system_settings::SystemSettingsBlob {
        &self.settings
    }
    fn effective_epoch(&self) -> u32 {
        self.platform_config
            .config_epoch
            .saturating_add(u32::from(self.settings.settings_epoch))
    }
    fn is_dev_profile_active(&self) -> bool {
        self.settings.dev_profile_active()
    }
    fn t2_modal_ttl_secs(&self) -> u16 {
        self.platform_config.t2_modal_ttl_secs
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
        hdr: os_abi::compositor_abi::ConsoleShmPortalHeader,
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
        let caller_still_valid = caller_slot == 1
            || self
                .session
                .find_client_by_pid(caller_pid)
                .is_some_and(|c| {
                    c.slot_idx == caller_slot && (caller_gen == 0 || c.generation == caller_gen)
                });
        if !caller_still_valid {
            return;
        }
        let render_ep = self.stream_ring.render_epoch();
        let mut dyn_view = None;
        let Some(target) = self.open_client_portal(
            primary_portal,
            caller_slot,
            hdr.portal_user_va,
            &mut dyn_view,
        ) else {
            return;
        };
        target.with_regions(|r| {
            r.ipc_reply.reset_header();
            if table_written && r.typed_table.table.col_count > 0 {
                crate::dispatch::dispatcher::seal_typed_table_reply(
                    r.ipc_reply,
                    r.typed_table,
                    req_seq,
                    domain_id,
                    os_abi::operation_abi::DataFreshness::Live,
                    render_ep,
                    0,
                    permit_id,
                );
            } else {
                crate::dispatch::dispatcher::seal_notice_table_reply(
                    r.ipc_reply,
                    r.typed_table,
                    status,
                    req_seq,
                    domain_id,
                    os_abi::operation_abi::DataFreshness::Live,
                    render_ep,
                    notice,
                    permit_id,
                );
            }
            r.ipc_reply.approval_applied = 1;
        });
    }

    /// Release Layer 2 modal occlusion, bump focus generation, restore Ring 0 leases, and
    /// atomically broadcast `MAILBOX_EVENT_EXPOSE_DAMAGE` to all occluded underlying partitions.
    #[inline(never)]
    pub(crate) fn release_t2_modal_layer(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: os_abi::compositor_abi::ConsoleShmPortalHeader,
    ) {
        let was_modal = self.pending_modal.active || self.partitions.is_trusted_modal_exclusive();
        self.overlay.dismiss();
        self.pending_modal.clear();
        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = os_user_rt::sys_input_focus_bump(self.focus_gen);
        let _ = self
            .compositor
            .scene_mut()
            .remove_layer(2, u32::from(os_abi::constants::DOMAIN_GOV));
        let _ = os_abi::ports::CompositorPartitionPort::set_trusted_modal_exclusive(
            &mut self.partitions,
            false,
            DirtyRect::ZERO,
        );
        self.publish_compositor_leases(portal, false);
        if was_modal {
            let full = DirtyRect {
                x: 0,
                y: 0,
                width: hdr.fb_width as u16,
                height: hdr.fb_height as u16,
            };
            self.broadcast_expose_damage_to_all_clients(portal, &hdr, full, 2);
        }
    }

    #[inline(never)]
    fn post_expose_slot(
        &self,
        primary_portal: &mut Ring1PortalView,
        primary_va: u64,
        notified_mask: &mut u16,
        slot_idx: u16,
        rect: DirtyRect,
    ) {
        let bit = 1u16.checked_shl(u32::from(slot_idx)).unwrap_or(0);
        if (*notified_mask & bit) != 0 {
            return;
        }
        *notified_mask |= bit;
        let mut dv = None;
        let Some(target) = self.open_client_portal(primary_portal, slot_idx, primary_va, &mut dv)
        else {
            return;
        };
        target.with_regions(|r| {
            r.mailbox.post_event(
                os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE,
                Some(rect),
            );
        });
    }

    /// Broadcast `MAILBOX_EVENT_EXPOSE_DAMAGE` to EVERY exposed underlying client partition (Desktop
    /// Layer 0 + all active Windowed Consoles Layer 1) when an upper layer such as L2 closes.
    #[inline(never)]
    pub(crate) fn broadcast_expose_damage_to_all_clients(
        &self,
        primary_portal: &mut Ring1PortalView,
        hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
        removed_rect: DirtyRect,
        removed_z: u8,
    ) {
        let mut exposed = [os_abi::ports::ExposedPartitionDamage::ZERO; 8];
        let n = os_abi::ports::CompositorPartitionPort::compute_expose_damage_on_removal(
            &self.partitions,
            removed_rect,
            removed_z,
            &mut exposed,
        );
        let mut notified_mask = 0u16;
        for item in exposed.iter().take(n) {
            self.post_expose_slot(
                primary_portal,
                hdr.portal_user_va,
                &mut notified_mask,
                item.slot_idx,
                item.exposed_rect,
            );
        }
        if self.session.desktop.active {
            self.post_expose_slot(
                primary_portal,
                hdr.portal_user_va,
                &mut notified_mask,
                self.session.desktop.slot_idx,
                removed_rect,
            );
        }
        let mut p_idx = 0usize;
        let slots = &self.session.consoles;
        while p_idx < slots.len() {
            if slots[p_idx].active {
                self.post_expose_slot(
                    primary_portal,
                    hdr.portal_user_va,
                    &mut notified_mask,
                    slots[p_idx].slot_idx,
                    removed_rect,
                );
            }
            p_idx += 1;
        }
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
            self.color_pipeline.client_palette().color(PAL_BG),
            hdr.pixel_format,
        ));
        self.frame_seq = self.frame_seq.saturating_add(1);
        let mut y = 0u16;
        while y < fb_h {
            let cur_h = band_h.min(fb_h - y);
            let fill_len = usize::from(cur_h).saturating_mul(stride);
            portal.with_regions(|r| {
                let Some((_, dst)) = r.trusted_overlay else {
                    return;
                };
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
            });
            let rect = [DirtyRect {
                x: 0,
                y,
                width: fb_w,
                height: cur_h,
            }];
            let n = portal.stage_trusted_overlay_band_rects(&rect, y, self.frame_seq);
            let _ = sys_trusted_overlay_commit_batch(n, self.frame_seq);
            y = y.saturating_add(cur_h);
        }
    }
}
