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

mod pointer;
mod render;
mod toast;

use os_abi::client_mailbox::{
    ClientViewportSnapshot, MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE,
    MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_EVENT_TOGGLE_QUICK_MENU, MAILBOX_WIN_FLAG_BAR_VISIBLE,
    MAILBOX_WIN_FLAG_FOCUSED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_PROCMGR, KERN_CONSOLE_SHM_LOCALE_BYTES, OP_CONSOLE_POWER_HALT,
    OP_PROCMGR_SESSION_LAUNCH_CONSOLE, OP_PROCMGR_SESSION_LEAVE_DESKTOP, UI_FB_MIN_HEIGHT_PX,
    UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::{DesktopViewportLayout, DisplayScaleMetrics};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::pointer_abi::PointerEvent;
use os_user_rt::app::{FrameBandContext, Ring2AppCore, Ring2LoopHost, run_ring2_app_loop};
use os_user_rt::idl::IdlCallSpec;
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
#[cfg(feature = "dev-mode")]
use os_user_rt::selftest::verify_ring2_escalation_denied;
use os_user_rt::sys::sys_exit_console;

use crate::pointer::{DesktopPointerState, MenuKeyEffect, decode_menu_key, menu_idx_to_action};

/// Strictly 3 items in the `Win+X` quick-link menu.
pub const QUICK_MENU_ITEM_COUNT: usize = 3;

/// High-level action produced by keyboard/pointer interaction on the 3-item `Win+X` menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickMenuAction {
    None,
    LaunchConsole,
    LeaveDesktop,
    PowerHalt,
}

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
    launch_inflight: bool,
    pub(crate) pointer: DesktopPointerState,
    pending_click_action: QuickMenuAction,
    pub(crate) needs_backdrop_flush: bool,
    pub(crate) dirty_rect: DirtyRect,
    next_req_seq: u32,
    fp_launch_console: u64,
    fp_leave_desktop: u64,
    fp_power_halt: u64,
    pub(crate) last_notify_seq: u32,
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
        pending_click_action: QuickMenuAction::None,
        needs_backdrop_flush: false,
        dirty_rect: DirtyRect::ZERO,
        next_req_seq: 0,
        fp_launch_console: 0,
        fp_leave_desktop: 0,
        fp_power_halt: 0,
        last_notify_seq: 0,
        toast_expire_tick: 0,
        toast_len: 0,
        toast_msg: [0u8; 32],
    };

    #[cfg_attr(target_os = "none", inline(never))]
    fn dirty_menu_and_bar(&mut self) {
        self.union_dirty(self.layout.quick_menu_rect);
        if self.bottom_bar_visible {
            self.union_dirty(self.layout.bottom_bar_rect);
        }
    }

    /// Toggle the 3-item `Win+X` quick-link menu and mark affected screen rects dirty.
    pub fn toggle_quick_menu(&mut self) {
        self.pointer
            .cancel_capture(os_gfx_raster::CaptureCancelReason::LayoutChanged);
        self.quick_menu_open = !self.quick_menu_open;
        if self.quick_menu_open {
            self.menu_selected = 0;
        }
        self.dirty_menu_and_bar();
    }

    /// Pure keyboard handler for the 3-item `Win+X` / `Alt+X` quick-link menu.
    pub fn handle_menu_key(&mut self, ev: KeyEvent) -> QuickMenuAction {
        match decode_menu_key(self.quick_menu_open, self.menu_selected, ev) {
            MenuKeyEffect::None => QuickMenuAction::None,
            MenuKeyEffect::ToggleMenu => {
                self.toggle_quick_menu();
                QuickMenuAction::None
            }
            MenuKeyEffect::Select(next) => {
                self.menu_selected = next;
                self.union_dirty(self.layout.quick_menu_rect);
                QuickMenuAction::None
            }
            MenuKeyEffect::Activate(idx) => self.activate_menu_item(idx),
        }
    }

    fn activate_menu_item(&mut self, idx: u8) -> QuickMenuAction {
        self.quick_menu_open = false;
        self.dirty_menu_and_bar();
        menu_idx_to_action(idx)
    }

    /// Process one pointer event (software cursor motion, menu hover, and capture-safe click).
    pub fn handle_pointer_event(&mut self, ev: PointerEvent) -> QuickMenuAction {
        if !self.focused {
            self.pointer
                .cancel_capture(os_gfx_raster::CaptureCancelReason::FocusLost);
            return QuickMenuAction::None;
        }
        let scale = self.metrics.pointer_scale_px();
        let ptr_flags = u8::from(self.quick_menu_open)
            | (u8::from(self.bottom_bar_visible) << 1)
            | (u8::from(self.focused) << 2)
            | (u8::from(!self.launch_inflight) << 3);
        let (old_r, new_r, hover, toggle, action) = self.pointer.step_pointer_fsm(
            ev,
            self.layout,
            self.metrics.fb_width,
            self.metrics.fb_height,
            scale,
            self.active_console_count,
            ptr_flags,
        );
        self.union_dirty(old_r);
        self.union_dirty(new_r);
        if let Some(idx) = hover
            && idx != self.menu_selected
        {
            self.menu_selected = idx;
            self.union_dirty(self.layout.quick_menu_rect);
        }
        if toggle {
            self.toggle_quick_menu();
        }
        if matches!(
            action,
            QuickMenuAction::LeaveDesktop | QuickMenuAction::PowerHalt
        ) || (self.quick_menu_open && action == QuickMenuAction::LaunchConsole)
        {
            self.quick_menu_open = false;
            self.dirty_menu_and_bar();
        }
        action
    }

    fn dispatch_action(&mut self, action: QuickMenuAction, host: &mut Ring2LoopHost<'_>) {
        let (domain_id, operation_id, schema_fingerprint) = match action {
            QuickMenuAction::None => return,
            QuickMenuAction::LaunchConsole => {
                if self.launch_inflight {
                    return;
                }
                self.launch_inflight = true;
                (
                    DOMAIN_PROCMGR,
                    OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
                    self.fp_launch_console,
                )
            }
            QuickMenuAction::LeaveDesktop => (
                DOMAIN_PROCMGR,
                OP_PROCMGR_SESSION_LEAVE_DESKTOP,
                self.fp_leave_desktop,
            ),
            QuickMenuAction::PowerHalt => {
                (DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, self.fp_power_halt)
            }
        };
        if let Some(tid) = self.next_req_seq.checked_add(1) {
            self.next_req_seq = tid;
        } else {
            if action == QuickMenuAction::LaunchConsole {
                self.launch_inflight = false;
            }
            self.show_local_toast("Session seq exhausted");
            return;
        }
        host.flush_dirty_now(self, false);
        let spec = IdlCallSpec {
            domain_id,
            operation_id,
            req_seq: self.next_req_seq,
            request_flags: 0,
            schema_fingerprint,
            pipe_stages: PipeStageList::new(),
            wire_args: &[],
        };
        let (status, approval_applied) = match host.try_call_ring1_idl(&spec, |reply, _, _| {
            (reply.status, reply.approval_applied != 0)
        }) {
            Ok(pair) => pair,
            Err(err) => (err.as_u16(), false),
        };
        self.finish_dispatch_outcome(action, status, approval_applied);
    }

    /// Rasterize desktop gradient canvas + optional zero-telemetry bottom bar + optional 3-item menu.
    pub fn rasterize_desktop_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        render::rasterize_desktop_band(self, ctx)
    }
}

impl Ring2AppCore for DesktopShellApp {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        let fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        let vp = regions.mailbox.read_viewport();
        self.metrics = DisplayScaleMetrics::new(fb_w, fb_h);
        self.theme_preset_id = hdr.theme_preset_id;
        self.bottom_bar_visible = true;
        self.focused = vp.win_flags == 0 || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
        self.quick_menu_open = false;
        self.menu_selected = 0;
        self.active_console_count = 0;
        self.needs_backdrop_flush = false;
        self.dirty_rect = DirtyRect::default();
        self.next_req_seq = 0;
        let cat = regions.catalog;
        let lookup = |n| cat.lookup_by_name(n).map_or(0, |e| e.schema_fingerprint);
        self.fp_launch_console = lookup("session.launch-console");
        self.fp_leave_desktop = lookup("session.leave-desktop");
        self.fp_power_halt = lookup("power.halt");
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
            self.pending_click_action = action;
        }
    }

    fn on_post_input_batch(&mut self, host: &mut Ring2LoopHost<'_>) {
        let action = core::mem::replace(&mut self.pending_click_action, QuickMenuAction::None);
        if action != QuickMenuAction::None {
            self.dispatch_action(action, host);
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
            self.toggle_quick_menu();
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
                if !self.focused && self.pointer.visible {
                    let old_r = self.pointer.cursor_rect(self.metrics.pointer_scale_px());
                    self.pointer.visible = false;
                    self.union_dirty(old_r);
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
