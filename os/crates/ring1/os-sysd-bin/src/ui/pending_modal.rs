//! Pauseable Layer 2 T2 human approval modal state machine (`os-sysd-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, all-zero `.bss` compatible).
//!
//! Decouples modal input & timeout progression from blocking `sys_wait_notify(0)` loops so the
//! single Ring 1 `sysd` event pump continues processing upcalls, watchdog ticks, driver faults,
//! and Ring 2 lifecycle events while a Layer 2 modal is visible.

use os_abi::color_abi::{PAL_BG, dim_pixel_half};
use os_abi::compositor_abi::{CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP};
use os_abi::constants::UI_CONSOLE_APPROVAL_HINT;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::input_abi::KeyEvent;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::AuthenticatedPeer;
use os_svc_compositor::{
    ApprovalCardOverlay, ApprovalKeyOutcome, rasterize_approval_card_band,
    rasterize_approval_card_overlay,
};
use os_user_rt::{Ring1PortalView, sys_surface_commit_batch};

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
    pub peer: AuthenticatedPeer,
    pub domain_id: u16,
    pub operation_id: u32,
    pub req_seq: u32,
    pub schema_fingerprint: u64,
    pub wire_args: [u8; 256],
    pub wire_len: u16,
    pub policy_epoch: u64,
    pub opened_tick: u64,
    pub deadline_tick: u64,
    pub last_tick: u64,
}

impl PendingT2Modal {
    pub const ZERO: Self = Self {
        active: false,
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

    /// Arm a pauseable modal state bound to `[now_tick, now_tick + ttl_ticks)`.
    // ALLOW_REASON: zero-alloc scalar staging keeps Ring 1 stack frame flat without extra wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn arm(
        &mut self,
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
        self.peer = peer;
        self.domain_id = domain_id;
        self.operation_id = operation_id;
        self.req_seq = req_seq;
        self.schema_fingerprint = schema_fingerprint;
        self.wire_len = len as u16;
        self.policy_epoch = policy_epoch;
        self.opened_tick = now_tick;
        self.deadline_tick = now_tick.saturating_add(ttl_ticks);
        self.last_tick = now_tick;
    }

    /// Clear active flag without touching unrelated fields.
    #[inline]
    pub fn clear(&mut self) {
        self.active = false;
        self.wire_len = 0;
    }

    /// Pure non-blocking step over `keys` at `now_tick` (also drives timeout auto-deny).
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
        if now_tick >= self.deadline_tick {
            overlay.dismiss();
            self.active = false;
            return PendingModalOutcome::TimedOut;
        }
        PendingModalOutcome::StillWaiting
    }
}

impl SysdRuntimeState {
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
}
