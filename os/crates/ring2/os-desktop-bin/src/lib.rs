//! Lean Win11-style zero-telemetry Ring 2 Resident Desktop Shell (`os-desktop-bin`).
//!
//! Strictly unprivileged (`ProcessRealm::UserSession`, `#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, `.data == 0 B`):
//! - Empty fullscreen proportional gradient canvas (`720p`/`1080p`/`2K`/`4K+`, configurable ratio).
//! - Single configurable zero-telemetry bottom bar (only `[GateOS]` badge + active console pill).
//! - Keyboard-first `Win+X` quick-link menu with strictly 3 items:
//!   1. `Terminal [I]` -> Ring 1 `session.launch-console`
//!   2. `Exit Desktop [E]` -> Ring 1 `session.leave-desktop` (transitions to fullscreen System Console)
//!   3. `Shut Down [U]` -> Ring 1 `power.halt` (enters Ring 1 Layer 2 T2 approval modal)

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use dirty::bar;
use render::actions;
pub mod dirty;
use dirty::menu;
use dirty::pointer;
mod render;

// ── Consolidated Submodule: `toast` ─────────────────────────────────────
/// Non-focus-stealing bottom-right public asynchronous system notification toast & declarative
/// animation intent helper for `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, client palette only).
mod toast {
    use os_abi::display_abi::DirtyRect;
    use os_abi::display_scale::{DesktopViewportLayout, DisplayScaleMetrics};
    use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
    use os_user_rt::app::Ring2LoopHost;

    use crate::DesktopShellApp;
    use crate::render::{DrawEnv, PX_ACCENT, PX_BORDER, PX_FG, PX_MENU};

    pub(crate) fn compute_toast_rect(fb_w: u16, fb_h: u16, s: u16, bar_h: u16) -> DirtyRect {
        let tw = (280 * s).min(fb_w.saturating_sub(24));
        let th = 30 * s;
        DirtyRect {
            x: fb_w.saturating_sub(tw + 16),
            y: fb_h.saturating_sub(bar_h + th + 12),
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
            self.pointer.visible && !self.hw_cursor_active
        }

        #[must_use]
        pub const fn hw_cursor_active(&self) -> bool {
            self.hw_cursor_active
        }

        pub fn set_hw_cursor_active(&mut self, active: bool) {
            if active && !self.hw_cursor_active && self.pointer.visible {
                let old_r = self.pointer.cursor_rect(self.metrics.pointer_scale_px());
                self.union_dirty(old_r);
            }
            self.hw_cursor_active = active;
        }

        #[must_use]
        pub const fn dirty_rect_count(&self) -> usize {
            self.dirty_set.count()
        }

        #[must_use]
        pub const fn layout_epoch(&self) -> os_abi::UiLayoutEpoch {
            self.layout_epoch
        }

        #[must_use]
        pub const fn visual_gen(&self) -> u32 {
            self.visual_gen
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn recompute_layout(&mut self) {
            self.layout = self.metrics.compute_layout(self.bottom_bar_visible);
            self.layout_epoch = self.layout_epoch.next();
            self.visual_gen = self.visual_gen.wrapping_add(1).max(1);
        }

        #[cfg_attr(target_os = "none", inline(never))]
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
            let n = os_abi::codec::write_bytes(&mut self.toast_msg, 0, msg.as_bytes());
            self.toast_len = n as u8;
            self.toast_expire_tick = 1; // armed; stamped to now_tick + TTL on next idle tick
            self.union_dirty(self.toast_rect());
        }

        pub(crate) fn tick_local_toast(&mut self, now_tick: u64) -> bool {
            if self.toast_len == 0 || self.toast_expire_tick == 0 {
                return false;
            }
            if self.toast_expire_tick == 1 {
                let ttl = if self.toast_ttl_ticks > 0 {
                    self.toast_ttl_ticks
                } else {
                    180
                };
                self.toast_expire_tick = now_tick.saturating_add(ttl);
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

        #[inline]
        pub(crate) fn union_dirty(&mut self, r: DirtyRect) {
            self.dirty_set.insert(r);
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
        if let Some(len) = host
            .portal_mut()
            .with_regions(|r| r.public_notify.poll_latest_msg(last_seq, toast_msg))
        {
            *toast_len = len;
            return true;
        }
        false
    }

    /// Draw a compact bottom-right public notification toast pill using strictly client palette colors.
    pub(crate) fn draw_public_toast_band(view: &DesktopShellApp, env: &mut DrawEnv<'_, '_>) {
        let rect = view.toast_rect();
        let s = env.s;
        env.box_rect(rect, PX_MENU, PX_BORDER);
        env.fill_xywh(rect.x, rect.y, 3 * s, rect.height, PX_ACCENT);
        let n = usize::from(view.toast_len).min(view.toast_msg.len());
        env.text(
            rect.x + 10 * s,
            rect.y + 7 * s,
            rect.x + rect.width,
            &view.toast_msg[..n],
            PX_FG,
            PX_MENU,
        );
    }
}

pub use actions::{
    QuickMenuAction, WIRE_ARGS_MENU_CLOSE, WIRE_ARGS_MENU_TOGGLE, WIRE_ARGS_MODE_FOCUS,
    WIRE_ARGS_MODE_REPLACE, wire_args_for_action,
};
pub use dirty::{DirtyRectSet, PendingActionQueue};

use os_abi::client_mailbox::{
    ClientShellState, ClientViewportSnapshot, MAILBOX_EVENT_CONFIG_SYNC,
    MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_EVENT_TOGGLE_QUICK_MENU,
    MAILBOX_WIN_FLAG_BAR_VISIBLE, MAILBOX_WIN_FLAG_FOCUSED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_PROCMGR, KERN_CONSOLE_SHM_LOCALE_BYTES,
    OP_COMPOSITOR_DESKTOP_MENU, OP_CONSOLE_POWER_HALT, OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
    OP_PROCMGR_SESSION_LEAVE_DESKTOP, UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::{DesktopViewportLayout, DisplayScaleMetrics};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
use os_abi::{UiActionIntent, UiLayoutEpoch};
use os_user_rt::app::{FrameBandContext, Ring2AppCore, Ring2LoopHost, run_ring2_app_loop};
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
#[cfg(feature = "dev-mode")]
use os_user_rt::selftest::verify_ring2_escalation_denied;
use os_user_rt::sys::sys_exit_console;

use crate::pointer::{DesktopPointerState, MenuKeyEffect, decode_menu_key, menu_idx_to_action};

/// Strictly 3 items in the `Win+X` quick-link menu.
pub const QUICK_MENU_ITEM_COUNT: usize = 3;

/// Event-driven Win11-style empty desktop shell state (hosted in `.bss`, `< 256 B`, zero telemetry).
pub struct DesktopShellApp {
    pub(crate) metrics: DisplayScaleMetrics,
    pub(crate) layout: DesktopViewportLayout,
    pub(crate) theme_preset_id: u16,
    pub(crate) bottom_bar_visible: bool,
    pub(crate) focused: bool,
    pub(crate) quick_menu_open: bool,
    pub(crate) menu_selected: u8,
    pub(crate) active_console_count: u8,
    pub(crate) launch_inflight: bool,
    pub(crate) pointer: DesktopPointerState,
    pub(crate) layout_epoch: UiLayoutEpoch,
    pub(crate) visual_gen: u32,
    pub(crate) pending_intent: UiActionIntent,
    pub(crate) pending_actions: PendingActionQueue<4>,
    pub(crate) hw_cursor_active: bool,
    pub(crate) shell_menu_epoch: u32,
    pub(crate) needs_backdrop_flush: bool,
    pub(crate) dirty_set: DirtyRectSet<4>,
    pub(crate) next_req_seq: u32,
    pub(crate) fp_launch_console: u64,
    pub(crate) fp_leave_desktop: u64,
    pub(crate) fp_power_halt: u64,
    pub(crate) fp_desktop_menu: u64,
    pub(crate) last_notify_seq: u32,
    pub(crate) toast_ttl_ticks: u64,
    pub(crate) toast_expire_tick: u64,
    pub(crate) toast_len: u8,
    pub(crate) toast_msg: [u8; 32],
}

impl DesktopShellApp {
    /// Zero-initialized `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        metrics: DisplayScaleMetrics::ZERO,
        layout: DesktopViewportLayout::ZERO,
        theme_preset_id: 0,
        bottom_bar_visible: false,
        focused: false,
        quick_menu_open: false,
        menu_selected: 0,
        active_console_count: 0,
        launch_inflight: false,
        pointer: DesktopPointerState::ZERO,
        layout_epoch: UiLayoutEpoch::ZERO,
        visual_gen: 0,
        pending_intent: UiActionIntent::ZERO,
        pending_actions: PendingActionQueue::ZERO,
        hw_cursor_active: false,
        shell_menu_epoch: 0,
        needs_backdrop_flush: false,
        dirty_set: DirtyRectSet::ZERO,
        next_req_seq: 0,
        fp_launch_console: 0,
        fp_leave_desktop: 0,
        fp_power_halt: 0,
        fp_desktop_menu: 0,
        last_notify_seq: 0,
        toast_ttl_ticks: 0,
        toast_expire_tick: 0,
        toast_len: 0,
        toast_msg: [0u8; 32],
    };

    fn dirty_menu_and_bar(&mut self) {
        self.union_dirty(self.layout.quick_menu_rect);
        if self.bottom_bar_visible {
            self.union_dirty(self.layout.bottom_bar_rect);
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn set_menu_open(&mut self, open: bool, reset_capture: bool) {
        if reset_capture {
            self.pointer
                .cancel_capture(os_gfx_raster::CaptureCancelReason::LayoutChanged);
            self.pending_intent = UiActionIntent::ZERO;
            self.layout_epoch = self.layout_epoch.next();
        }
        self.quick_menu_open = open;
        if open {
            self.menu_selected = 0;
        }
        self.dirty_menu_and_bar();
    }

    pub(crate) fn close_menu_dirty(&mut self) {
        self.set_menu_open(false, false);
    }

    /// Toggle the 3-item `Win+X` quick-link menu and mark affected screen rects dirty.
    pub fn toggle_quick_menu(&mut self) {
        self.set_menu_open(!self.quick_menu_open, true);
    }

    /// Pure keyboard handler for the 3-item `Win+X` / `Alt+X` quick-link menu.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn handle_menu_key(&mut self, ev: KeyEvent) -> QuickMenuAction {
        match decode_menu_key(self.quick_menu_open, self.menu_selected, ev) {
            MenuKeyEffect::None => QuickMenuAction::None,
            MenuKeyEffect::CloseMenu => {
                if self.fp_desktop_menu != 0 {
                    QuickMenuAction::CloseMenu
                } else {
                    self.close_menu_dirty();
                    QuickMenuAction::None
                }
            }
            MenuKeyEffect::ToggleMenu => {
                if self.fp_desktop_menu != 0 {
                    QuickMenuAction::ToggleMenu
                } else {
                    self.toggle_quick_menu();
                    QuickMenuAction::None
                }
            }
            MenuKeyEffect::Select(next) => {
                self.menu_selected = next;
                self.union_dirty(self.layout.quick_menu_rect);
                QuickMenuAction::None
            }
            MenuKeyEffect::Activate(idx) => {
                self.close_menu_dirty();
                menu_idx_to_action(idx)
            }
        }
    }

    /// Rasterize desktop gradient canvas + optional zero-telemetry bottom bar + optional 3-item menu.
    pub fn rasterize_desktop_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        render::rasterize_desktop_band(self, ctx)
    }

    /// Rasterize one desktop band backed by a caller-owned [`os_gfx_raster::LocalVisualAssetPool`].
    pub fn rasterize_desktop_band_with_pool(
        &self,
        ctx: &mut FrameBandContext<'_>,
        pool: &mut os_gfx_raster::LocalVisualAssetPool,
    ) -> usize {
        render::rasterize_desktop_band_with_pool(self, ctx, pool)
    }
}

impl Ring2AppCore for DesktopShellApp {
    #[cfg_attr(target_os = "none", inline(never))]
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        *self = Self::ZERO;
        let fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        let vp = regions
            .mailbox
            .read_viewport_checked()
            .map(|(v, _)| v)
            .unwrap_or_else(|| regions.mailbox.read_viewport());
        self.metrics = DisplayScaleMetrics::new(fb_w, fb_h);
        self.theme_preset_id = hdr.theme_preset_id;
        self.bottom_bar_visible = true;
        self.focused = vp.win_flags == 0 || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
        let sh = regions.mailbox.read_shell_state();
        self.hw_cursor_active = sh.hw_cursor_active;
        self.shell_menu_epoch = sh.menu_state_epoch;
        self.toast_ttl_ticks = regions
            .clock_state
            .read_consistent()
            .unwrap_or_else(os_abi::clock_abi::AuthoritativeClockSnapshot::fallback)
            .ms_to_ticks(3_000);
        let cat = regions.catalog;
        self.fp_launch_console = cat
            .lookup_by_id(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE)
            .map_or(0, |e| e.schema_fingerprint);
        self.fp_leave_desktop = cat
            .lookup_by_id(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP)
            .map_or(0, |e| e.schema_fingerprint);
        self.fp_power_halt = cat
            .lookup_by_id(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT)
            .map_or(0, |e| e.schema_fingerprint);
        self.fp_desktop_menu = cat
            .lookup_by_id(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU)
            .map_or(0, |e| e.schema_fingerprint);
        self.recompute_layout();
        Ok(())
    }

    fn on_fast_status(
        &mut self,
        _seq: u32,
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        let mut changed = false;
        if snap.active_console_count != self.active_console_count {
            self.active_console_count = snap.active_console_count;
            if self.bottom_bar_visible {
                self.union_dirty(self.layout.bottom_bar_rect);
            }
        }
        let next_bar = snap.bottom_bar_visible();
        if snap.session_mode != 0 && next_bar != self.bottom_bar_visible {
            self.bottom_bar_visible = next_bar;
            changed = true;
        }
        if snap.canvas_ratio_permille >= 500
            && snap.canvas_ratio_permille != self.metrics.canvas_ratio_permille
        {
            self.metrics.canvas_ratio_permille = snap.canvas_ratio_permille;
            changed = true;
        }
        if snap.ui_scale_x100 != self.metrics.ui_scale_x100 {
            self.metrics.ui_scale_x100 = snap.ui_scale_x100;
            changed = true;
        }
        if snap.theme_preset_id != self.theme_preset_id && snap.theme_preset_id <= 4 {
            self.pointer
                .cancel_capture(os_gfx_raster::CaptureCancelReason::ThemeChanged);
            self.theme_preset_id = snap.theme_preset_id;
            changed = true;
        }
        if changed {
            self.recompute_layout();
            self.needs_backdrop_flush = true;
        }
    }

    fn on_key_event(&mut self, ev: KeyEvent, _now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        let action = self.handle_menu_key(ev);
        if action != QuickMenuAction::None {
            self.dispatch_action(action, host);
        }
    }

    fn on_pointer_event(&mut self, ev: PointerEvent, _now_tick: u64) {
        let action = self.handle_pointer_event(ev);
        if action != QuickMenuAction::None {
            let _ = self.pending_actions.push(action, self.layout_epoch);
        }
    }

    fn on_post_input_batch(&mut self, host: &mut Ring2LoopHost<'_>) {
        while let Some((action, _epoch)) = self.pending_actions.pop() {
            self.dispatch_action(action, host);
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn on_shell_state_changed(&mut self, state: ClientShellState, _host: &mut Ring2LoopHost<'_>) {
        self.set_hw_cursor_active(state.hw_cursor_active);
        if state.menu_state_epoch != 0 && state.menu_state_epoch != self.shell_menu_epoch {
            self.shell_menu_epoch = state.menu_state_epoch;
            if state.quick_menu_open != self.quick_menu_open {
                self.set_menu_open(state.quick_menu_open, true);
            }
        }
    }

    fn on_mailbox_events(
        &mut self,
        events: u32,
        expose_rect: DirtyRect,
        vp: ClientViewportSnapshot,
        host: &mut Ring2LoopHost<'_>,
    ) {
        if (events & MAILBOX_EVENT_TOGGLE_QUICK_MENU) != 0 {
            if self.shell_menu_epoch == 0 {
                self.toggle_quick_menu();
            }
            toast::submit_desktop_anim(
                host,
                if self.quick_menu_open {
                    os_abi::render_partition::AnimIntentKind::QuickMenuReveal
                } else {
                    os_abi::render_partition::AnimIntentKind::QuickMenuHide
                },
                os_abi::render_partition::AnimEasingCurve::EaseOutCubic,
                140,
            );
        }
        if (events & MAILBOX_EVENT_EXPOSE_DAMAGE) != 0 {
            if expose_rect.is_empty()
                || (expose_rect.width >= self.metrics.fb_width
                    && expose_rect.height >= self.metrics.fb_height)
            {
                self.needs_backdrop_flush = true;
            } else {
                self.union_dirty(expose_rect);
            }
        }
        if (events & (MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_FOCUS_CHANGED)) != 0 {
            let next_foc = (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
            if next_foc != self.focused {
                self.focused = next_foc;
                if !self.focused {
                    self.pointer
                        .cancel_capture(os_gfx_raster::CaptureCancelReason::FocusLost);
                }
            }
            let next_bar = (vp.win_flags & MAILBOX_WIN_FLAG_BAR_VISIBLE) != 0;
            // Mailbox only conveys presence (0/1); preserve exact >=2 count from fast status.
            let next_consoles = if vp.active_child_pid == 0 {
                0
            } else {
                self.active_console_count.max(1)
            };
            if next_consoles != self.active_console_count {
                self.active_console_count = next_consoles;
                toast::submit_desktop_anim(
                    host,
                    if next_consoles > 0 {
                        os_abi::render_partition::AnimIntentKind::TaskbarPillEnter
                    } else {
                        os_abi::render_partition::AnimIntentKind::TaskbarPillExit
                    },
                    os_abi::render_partition::AnimEasingCurve::SpringDamped,
                    160,
                );
                if self.bottom_bar_visible {
                    self.union_dirty(self.layout.bottom_bar_rect);
                }
            }
            if (events & MAILBOX_EVENT_CONFIG_SYNC) != 0 && next_bar != self.bottom_bar_visible {
                self.bottom_bar_visible = next_bar;
                self.recompute_layout();
                self.needs_backdrop_flush = true;
            }
        }
        if toast::poll_public_toast(
            host,
            &mut self.last_notify_seq,
            &mut self.toast_len,
            &mut self.toast_msg,
        ) {
            self.needs_backdrop_flush = true;
        }
    }

    fn on_idle_tick(&mut self, now_tick: u64) -> bool {
        self.tick_local_toast(now_tick)
    }

    #[cfg(feature = "dev-mode")]
    fn run_selfcheck(&mut self, _host: &mut Ring2LoopHost<'_>) -> bool {
        verify_ring2_escalation_denied()
    }
}

static DESKTOP_APP: StaticBssSlot<DesktopShellApp> = StaticBssSlot::new(DesktopShellApp::ZERO);

/// Safe Ring 2 CPL3 entrypoint executed by `_start(portal_va)`.
pub fn run_desktop_shell(portal_va: u64) -> ! {
    let _ = DESKTOP_APP.with_exclusive(|app| run_ring2_app_loop(portal_va, app));
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
