//! Non-focus-stealing bottom-right public asynchronous system notification toast & declarative
//! animation intent helper for `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, client palette only).

use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::{DesktopViewportLayout, DisplayScaleMetrics};
use os_abi::public_notify::SystemNotificationRecord;
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_user_rt::app::{FrameBandContext, Ring2LoopHost};

use crate::DesktopShellApp;
use crate::render::{fill_ctx, stroke_ctx, text_ctx};

pub(crate) fn compute_toast_rect(fb_w: u16, fb_h: u16, s: u16, bar_h: u16) -> DirtyRect {
    let tw = 280u16.saturating_mul(s).min(fb_w.saturating_sub(24));
    let th = 30u16.saturating_mul(s);
    DirtyRect {
        x: fb_w.saturating_sub(tw.saturating_add(16)),
        y: fb_h.saturating_sub(bar_h.saturating_add(th).saturating_add(12)),
        width: tw,
        height: th,
    }
}

impl DesktopShellApp {
    /// Construct an initialized desktop shell for unit tests on arbitrary resolutions.
    #[must_use]
    pub fn new_for_resolution(fb_w: u16, fb_h: u16) -> Self {
        let mut this = Self::ZERO;
        this.metrics = DisplayScaleMetrics::new(fb_w, fb_h);
        this.bottom_bar_visible = true;
        this.focused = true;
        this.recompute_layout();
        this
    }

    #[must_use]
    pub const fn bottom_bar_visible(&self) -> bool {
        self.bottom_bar_visible
    }
    #[must_use]
    pub const fn quick_menu_open(&self) -> bool {
        self.quick_menu_open
    }
    #[must_use]
    pub const fn selected_menu_index(&self) -> u8 {
        self.menu_selected
    }
    #[must_use]
    pub const fn layout(&self) -> DesktopViewportLayout {
        self.layout
    }
    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }
    #[must_use]
    pub const fn cursor_visible(&self) -> bool {
        self.focused && self.pointer.visible
    }

    #[must_use]
    pub const fn layout_epoch(&self) -> os_abi::UiLayoutEpoch {
        self.layout_epoch
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn recompute_layout(&mut self) {
        self.layout = self.metrics.compute_layout(self.bottom_bar_visible);
        self.layout_epoch = self.layout_epoch.next();
    }

    pub(crate) fn toast_rect(&self) -> DirtyRect {
        let s = self.layout.scale_factor.clamp(1, 2);
        let bar_h = if self.bottom_bar_visible {
            self.layout.bottom_bar_rect.height
        } else {
            0
        };
        compute_toast_rect(self.metrics.fb_width, self.metrics.fb_height, s, bar_h)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn show_local_toast(&mut self, msg: &str) {
        let n = msg.len().min(self.toast_msg.len());
        self.toast_msg[..n].copy_from_slice(&msg.as_bytes()[..n]);
        self.toast_len = n as u8;
        self.toast_expire_tick = 1; // armed; stamped to now_tick + TTL on next idle tick
        self.union_dirty(self.toast_rect());
    }

    pub(crate) fn tick_local_toast(&mut self, now_tick: u64) -> bool {
        if self.toast_len == 0 || self.toast_expire_tick == 0 {
            return false;
        }
        if self.toast_expire_tick == 1 {
            self.toast_expire_tick = now_tick.saturating_add(180);
            return false;
        }
        if now_tick >= self.toast_expire_tick {
            self.toast_len = 0;
            self.toast_expire_tick = 0;
            self.union_dirty(self.toast_rect());
            return true;
        }
        false
    }

    pub(crate) fn finish_dispatch_outcome(&mut self, status: u16, app_ok: bool) {
        self.launch_inflight = false;
        if status == os_abi::error::KernelErrorCode::QuotaExceeded.as_u16() {
            self.show_local_toast("Terminal quota full");
        } else if status != 0 {
            self.show_local_toast("Action rejected");
        }
        if app_ok {
            self.needs_backdrop_flush = true;
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn union_dirty(&mut self, r: DirtyRect) {
        if r.is_empty() {
            return;
        }
        if self.dirty_rect.is_empty() {
            self.dirty_rect = r;
            return;
        }
        let x0 = self.dirty_rect.x.min(r.x);
        let y0 = self.dirty_rect.y.min(r.y);
        let x1 = self.dirty_rect.right().max(r.right());
        let y1 = self.dirty_rect.bottom().max(r.bottom());
        self.dirty_rect = DirtyRect {
            x: x0,
            y: y0,
            width: x1.saturating_sub(u32::from(x0)) as u16,
            height: y1.saturating_sub(u32::from(y0)) as u16,
        };
    }
}

/// Submit a declarative animation intent into Domain C2 `ClientAnimStateSlot` (0 syscalls).
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn submit_desktop_anim(
    host: &mut Ring2LoopHost<'_>,
    kind: AnimIntentKind,
    curve: AnimEasingCurve,
    duration_ms: u16,
) {
    host.portal_mut()
        .with_regions(|r| r.anim_state.submit_intent(kind, curve, duration_ms));
}

/// Poll Domain D read-only `PublicNotificationRing` and update cached toast state if `seq` advanced.
pub(crate) fn poll_public_toast(
    host: &mut Ring2LoopHost<'_>,
    last_seq: &mut u32,
    toast_len: &mut u8,
    toast_msg: &mut [u8; 32],
) -> bool {
    let mut nbuf = [SystemNotificationRecord::EMPTY; 1];
    let (ncnt, nseq) = host
        .portal_mut()
        .with_regions(|r| r.public_notify.snapshot_active(&mut nbuf));
    if nseq == *last_seq {
        return false;
    }
    *last_seq = nseq;
    *toast_len = if ncnt > 0 { nbuf[0].msg_len } else { 0 };
    *toast_msg = if ncnt > 0 { nbuf[0].msg } else { [0; 32] };
    true
}

/// Draw a compact bottom-right public notification toast pill using strictly client palette colors.
// ALLOW_REASON: zero-heap bare-metal band rasterizer passes encoded palette pixels directly.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn draw_public_toast_band(
    toast_msg: &[u8; 32],
    toast_len: u8,
    rect: DirtyRect,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    bg_px: u32,
    border_px: u32,
    accent_px: u32,
    fg_px: u32,
) {
    fill_ctx(ctx, rect, bg_px);
    stroke_ctx(ctx, rect, 1, border_px);
    fill_ctx(
        ctx,
        DirtyRect {
            x: rect.x,
            y: rect.y,
            width: 3u16.saturating_mul(s),
            height: rect.height,
        },
        accent_px,
    );
    let n = usize::from(toast_len).min(toast_msg.len());
    text_ctx(
        ctx,
        rect.x.saturating_add(10u16.saturating_mul(s)),
        rect.y
            .saturating_add(rect.height.saturating_sub(16u16.saturating_mul(s)) / 2),
        rect.x.saturating_add(rect.width),
        &toast_msg[..n],
        fg_px,
        bg_px,
        s,
    );
}
