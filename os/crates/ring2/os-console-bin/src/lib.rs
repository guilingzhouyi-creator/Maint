//! Zero-unsafe Ring 2 CPL3 unprivileged fullscreen interactive console (`os-console-bin`).
//!
//! Strictly isolated in hardware address space `CR3 #2 / ASID=2` (`ProcessRealm::UserSession`):
//! - Hosted in `.bss` (`SHT_NOBITS`) via [`os_user_rt::StaticBssSlot`] (`0` ELF `.data` bytes,
//!   `< 12 KiB` peak CPL3 stack inside 12-page `48 KiB` stack).
//! - Implements [`os_user_rt::Ring2AppCore`] + [`os_user_rt::Ring2RenderSurface`] and delegates
//!   event loop, band flushing, theme sync, and IDL channel calls to `os-user-rt`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod ipc_sync;
mod render;

use os_abi::client_mailbox::{
    ClientViewportSnapshot, MAILBOX_EVENT_APPEARANCE_SYNC, MAILBOX_EVENT_CONFIG_SYNC,
    MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_EVENT_MEM_TRIM,
    MAILBOX_EVENT_WINDOW_RESIZED, MAILBOX_WIN_FLAG_FOCUSED, MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_RING2_TERMINATED};
use os_abi::constants::{
    DOMAIN_STORAGE, IDL_CONTRACT_LOCAL_RING2, IDL_CONTRACT_REQUIRES_APPROVAL,
    KERN_CONSOLE_SHM_LOCALE_BYTES, OP_STORAGE_MOUNT, UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX,
    UI_GRID_DEFAULT_CELLS, UI_GRID_DEFAULT_COLS, UI_GRID_DEFAULT_ROWS,
};
use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp, ScrollbarMetrics};
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::KeyEvent;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_console::{ConsoleLoopEvent, InteractiveConsole};
use os_user_rt::app::{Ring2AppCore, Ring2LoopHost, run_ring2_app_loop};
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
#[cfg(feature = "dev-mode")]
use os_user_rt::selftest::verify_ring2_escalation_denied;
use os_user_rt::sys::{sys_exit_console, user_monotonic_ticks};

pub(crate) struct ConsoleApp {
    pub(crate) console:
        InteractiveConsole<UI_GRID_DEFAULT_COLS, UI_GRID_DEFAULT_ROWS, UI_GRID_DEFAULT_CELLS>,
    pub(crate) frame_sb: ScrollbarMetrics,
    pub(crate) frame_sb_op: ScrollbarDrawOp,
    pub(crate) last_fb_w: u16,
    pub(crate) last_fb_h: u16,
    pub(crate) windowed: bool,
    pub(crate) focused: bool,
    pub(crate) ui_scale: u16,
    pub(crate) last_ui_scale_x100: u16,
    pub(crate) force_window_repaint: bool,
}

impl ConsoleApp {
    const ZERO: Self = Self {
        console: InteractiveConsole::ZERO,
        frame_sb: ScrollbarMetrics::EMPTY,
        frame_sb_op: ScrollbarDrawOp::None,
        last_fb_w: 0,
        last_fb_h: 0,
        windowed: false,
        focused: false,
        ui_scale: 0,
        last_ui_scale_x100: 0,
        force_window_repaint: false,
    };
}

impl Ring2AppCore for ConsoleApp {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        let preset = ConsoleThemePreset::from_u16(hdr.theme_preset_id)
            .unwrap_or(ConsoleThemePreset::SlateDark);
        let vp = regions
            .mailbox
            .read_viewport_checked()
            .map(|(v, _)| v)
            .unwrap_or_else(|| regions.mailbox.read_viewport());
        self.windowed = (vp.win_flags & MAILBOX_WIN_FLAG_WINDOWED) != 0 && !vp.rect.is_empty();
        self.focused = !self.windowed || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
        let phys_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let phys_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        self.ui_scale = DisplayScaleMetrics::new(phys_w, phys_h).effective_scale_factor();
        let (fb_w, fb_h) = if self.windowed {
            (vp.rect.width.max(320), vp.rect.height.max(200))
        } else {
            (phys_w, phys_h)
        };
        self.last_fb_w = fb_w;
        self.last_fb_h = fb_h;
        self.last_ui_scale_x100 = 0;
        let scope = UserSessionScope {
            principal_kind: hdr.principal_kind,
            max_tier: hdr.session_max_tier,
            session_id: hdr.session_id.max(1),
            max_rights_mask: hdr.session_rights_mask,
            session_badge: u64::from(hdr.session_id.max(1)),
            ns_epoch: 1,
            max_mem_pages: 1024,
            max_concurrent_jobs: 8,
            focus_window_id: 1,
            ..UserSessionScope::empty()
        }
        .seal();
        self.console
            .init_in_place_ref(fb_w, fb_h, preset, scope, regions.catalog)?;
        let (aw, am) = regions.mailbox.read_appearance_raw();
        let _ = self.sync_appearance_raw(aw, am);
        self.console.set_windowed(self.windowed);
        let clk = regions
            .clock_state
            .read_consistent()
            .unwrap_or_else(os_abi::clock_abi::AuthoritativeClockSnapshot::fallback);
        self.console.calibrate_scrollbar_autohide_from_clock(&clk);
        if self.windowed {
            self.apply_viewport_geometry(fb_w, fb_h, 0);
            self.console.reset_fullscreen_header();
        } else {
            let ticks = clk.ms_to_ticks(self.console.appearance.status_bar_anim_ms());
            self.console
                .start_status_bar_assembly_with_duration(user_monotonic_ticks(), ticks);
        }
        Ok(())
    }

    fn on_fast_status(
        &mut self,
        seq: u32,
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        self.console.update_fast_status(seq, snap);
        if snap.ui_scale_x100 != self.last_ui_scale_x100 && self.last_fb_w > 0 && self.last_fb_h > 0
        {
            self.last_ui_scale_x100 = snap.ui_scale_x100;
            self.apply_viewport_geometry(self.last_fb_w, self.last_fb_h, snap.ui_scale_x100);
            self.force_window_repaint = true;
        }
    }

    fn begin_input_batch(&mut self) {
        self.console.begin_input_batch();
    }

    fn end_input_batch(&mut self) {
        self.console.end_input_batch();
    }

    fn on_key_event(&mut self, ev: KeyEvent, now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        match self.console.feed_key_event(ev, now_tick) {
            ConsoleLoopEvent::IdlDispatched(inv) => {
                self.console.end_input_batch();
                let needs_pre_modal_flush = (inv.contract_flags & IDL_CONTRACT_LOCAL_RING2) == 0
                    && !inv.is_preview()
                    && ((inv.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0
                        || (inv.header.domain_id == DOMAIN_STORAGE
                            && inv.header.operation_id == OP_STORAGE_MOUNT));
                if needs_pre_modal_flush {
                    host.flush_dirty_now(self, false);
                }
                self.dispatch_to_ring1(&inv, host);
                self.console.begin_input_batch();
            }
            ConsoleLoopEvent::CancelDispatched => {
                self.console.end_input_batch();
                self.dispatch_remote_cancel(host);
                self.console.begin_input_batch();
            }
            ConsoleLoopEvent::ExitRequested => {
                self.console.end_input_batch();
                host.flush_dirty_now(self, false);
                host.commit_pending_dirty();
                sys_exit_console(KERN_USER_EXIT_RING2_TERMINATED);
            }
            _ => {}
        }
    }

    fn on_mailbox_events(
        &mut self,
        events: u32,
        _expose_rect: DirtyRect,
        vp: ClientViewportSnapshot,
        host: &mut Ring2LoopHost<'_>,
    ) {
        if (events & (MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_APPEARANCE_SYNC)) != 0 {
            let (aw, am) = host
                .portal_mut()
                .with_regions(|r| r.mailbox.read_appearance_raw());
            if self.sync_appearance_raw(aw, am) {
                self.apply_viewport_geometry(
                    self.last_fb_w,
                    self.last_fb_h,
                    self.last_ui_scale_x100,
                );
                self.force_window_repaint = true;
            }
        }
        if (events
            & (MAILBOX_EVENT_CONFIG_SYNC
                | MAILBOX_EVENT_FOCUS_CHANGED
                | MAILBOX_EVENT_WINDOW_RESIZED))
            != 0
        {
            let next_win = (vp.win_flags & MAILBOX_WIN_FLAG_WINDOWED) != 0 && !vp.rect.is_empty();
            let next_foc = !next_win || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
            if next_win != self.windowed
                || next_foc != self.focused
                || (next_win
                    && (vp.rect.width != self.last_fb_w || vp.rect.height != self.last_fb_h))
            {
                self.windowed = next_win;
                self.focused = next_foc;
                self.console.set_windowed(next_win);
                if next_win {
                    self.apply_viewport_geometry(
                        vp.rect.width,
                        vp.rect.height,
                        self.last_ui_scale_x100,
                    );
                }
                self.force_window_repaint = true;
            }
        }
        if (events & MAILBOX_EVENT_MEM_TRIM) != 0 {
            self.console.cold_history.clear();
            self.console.clamp_scroll_offset();
        }
        if (events & (MAILBOX_EVENT_EXPOSE_DAMAGE | MAILBOX_EVENT_APPEARANCE_SYNC)) != 0 {
            self.console.grid.mark_all_dirty();
            self.force_window_repaint = true;
        }
    }

    fn on_pointer_event(&mut self, ev: PointerEvent, now_tick: u64) {
        let _ = self.console.feed_pointer_event_at(ev, now_tick);
    }

    fn on_idle_tick(&mut self, now_tick: u64) -> bool {
        let anim_dirty = self.console.tick_status_bar_assembly(now_tick);
        let sb_dirty = self.console.tick_scrollbar_autohide(now_tick);
        anim_dirty || sb_dirty
    }

    fn check_watchdog_rerender(&mut self, hb: &StreamRenderHeartbeat) -> Option<u32> {
        self.console.stream_consumer.check_watchdog_epoch(hb)
    }

    #[cfg(feature = "dev-mode")]
    #[inline(always)]
    fn run_selfcheck(&mut self, host: &mut Ring2LoopHost<'_>) -> bool {
        if !verify_ring2_escalation_denied() {
            return false;
        }
        for &b in b"sys.status\n" {
            let tick = user_monotonic_ticks();
            if let ConsoleLoopEvent::IdlDispatched(inv) = self.console.feed_serial_byte(b, tick) {
                self.dispatch_to_ring1(&inv, host);
            }
        }
        host.flush_dirty_now(self, false);
        let before_wd = host
            .portal_mut()
            .with_regions(|r| r.heartbeat.requested_rerender_epoch());
        while host
            .portal_mut()
            .with_regions(|r| r.heartbeat.requested_rerender_epoch())
            == before_wd
        {
            core::hint::spin_loop();
        }
        true
    }
}

static CONSOLE_APP: StaticBssSlot<ConsoleApp> = StaticBssSlot::new(ConsoleApp::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside Ring 2 CPL3 (`CR3 #2 / ASID=2`).
pub fn run_user_console(portal_va: u64) -> ! {
    let _ = CONSOLE_APP.with_exclusive(|app| run_ring2_app_loop(portal_va, app));
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
