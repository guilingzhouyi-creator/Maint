//! Second concurrent CPL3 Ring 2 application (`os-explorer-bin`, `\EFI\OS\EXPLORER.ELF`).
//!
//! Strictly unprivileged (`ProcessRealm::UserSession`, `CR3 #4 / ASID=4`, PID=4):
//! - Zero `os-svc-*`, zero `os-console`, zero `os-alloc`, zero `unsafe` (`#![forbid(unsafe_code)]`).
//! - Hosted entirely in `.bss` via [`StaticBssSlot`] (`0 B` ELF `.data`, `< 24 KiB` release ELF).
//! - Renders live `storage.list` entries fetched over the Ring 2 -> Ring 1 IDL channel and
//!   tracks live `StorageWatchRing` updates via [`Ring2AppCore`] + [`Ring2RenderSurface`].

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod catalog_client;
mod render;

use os_abi::client_mailbox::{
    ClientViewportSnapshot, MAILBOX_EVENT_APPEARANCE_SYNC, MAILBOX_EVENT_CONFIG_SYNC,
    MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_WIN_FLAG_FOCUSED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK};
use os_abi::constants::{
    KERN_CONSOLE_SHM_LOCALE_BYTES, KEY_DOWN, KEY_ESC, KEY_UP, UI_FB_MIN_HEIGHT_PX,
    UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pointer_abi::PointerEvent;
use os_user_rt::app::{Ring2AppCore, Ring2LoopHost, run_ring2_app_loop};
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
use os_user_rt::sys::sys_exit_console;

pub(crate) const MAX_ROWS: usize = 24;
pub(crate) const ROW_STR_CAP: usize = 72;
pub(crate) const ROW_H_PX: u16 = 20;

/// Compact zero-alloc Ring 2 Storage Catalog Explorer application state.
pub struct ExplorerApp {
    pub(crate) rows: [[u8; ROW_STR_CAP]; MAX_ROWS],
    pub(crate) row_lens: [u8; MAX_ROWS],
    pub(crate) row_count: u8,
    pub(crate) selected: u8,
    pub(crate) dirty: bool,
    pub(crate) needs_backdrop: bool,
    pub(crate) focused: bool,
    pub(crate) ui_scale: u16,
    pub(crate) theme_id: u16,
    pub(crate) req_seq: u32,
    pub(crate) list_schema_fp: u64,
    pub(crate) last_snap: KernelFastStatusSnapshot,
    pub(crate) fb_w: u16,
    pub(crate) fb_h: u16,
}

impl ExplorerApp {
    pub const ZERO: Self = Self {
        rows: [[0u8; ROW_STR_CAP]; MAX_ROWS],
        row_lens: [0u8; MAX_ROWS],
        row_count: 0,
        selected: 0,
        dirty: false,
        needs_backdrop: false,
        focused: false,
        ui_scale: 0,
        theme_id: 0,
        req_seq: 0,
        list_schema_fp: 0,
        last_snap: KernelFastStatusSnapshot::ZERO,
        fb_w: 0,
        fb_h: 0,
    };

    #[must_use]
    pub const fn new_zero() -> Self {
        Self::ZERO
    }

    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.row_count as usize
    }
}

impl Ring2AppCore for ExplorerApp {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        self.theme_id = hdr.theme_preset_id;
        self.req_seq = 1;
        self.fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        self.fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        self.ui_scale = DisplayScaleMetrics::new(self.fb_w, self.fb_h).effective_scale_factor();
        let vp = regions.mailbox.read_viewport();
        self.focused = vp.win_flags == 0 || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
        self.list_schema_fp = regions
            .catalog
            .lookup_by_name("storage.list")
            .map_or(0, |e| e.schema_fingerprint);
        self.dirty = true;
        self.needs_backdrop = true;
        Ok(())
    }

    fn on_fast_status(
        &mut self,
        _seq: u32,
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        self.last_snap = snap;
        if snap.theme_preset_id <= 4 && snap.theme_preset_id != self.theme_id {
            self.theme_id = snap.theme_preset_id;
            self.needs_backdrop = true;
        }
        self.dirty = true;
    }

    fn on_mailbox_events(
        &mut self,
        events: u32,
        _expose_rect: DirtyRect,
        vp: ClientViewportSnapshot,
        _host: &mut Ring2LoopHost<'_>,
    ) {
        if (events & MAILBOX_EVENT_FOCUS_CHANGED) != 0 {
            self.focused = vp.win_flags == 0 || (vp.win_flags & MAILBOX_WIN_FLAG_FOCUSED) != 0;
            self.dirty = true;
        }
        if (events
            & (MAILBOX_EVENT_APPEARANCE_SYNC
                | MAILBOX_EVENT_CONFIG_SYNC
                | MAILBOX_EVENT_EXPOSE_DAMAGE))
            != 0
        {
            self.dirty = true;
            self.needs_backdrop = true;
        }
    }

    fn on_key_event(&mut self, ev: KeyEvent, _now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        if ev.action != KeyAction::Press as u8 {
            return;
        }
        match ev.keycode {
            KEY_UP if self.selected > 0 => {
                self.selected -= 1;
                self.dirty = true;
            }
            KEY_DOWN if self.selected + 1 < self.row_count => {
                self.selected += 1;
                self.dirty = true;
            }
            KEY_ESC => sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK),
            _ if ev.utf8_scalar == u32::from(b'r') || ev.utf8_scalar == u32::from(b'R') => {
                self.refresh_catalog(host);
            }
            _ if ev.utf8_scalar == u32::from(b'q') => {
                sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
            }
            _ => {}
        }
    }

    fn on_pointer_event(&mut self, _ev: PointerEvent, _now_tick: u64) {}

    fn run_selfcheck(&mut self, host: &mut Ring2LoopHost<'_>) -> bool {
        self.refresh_catalog(host);
        true
    }
}

static EXPLORER_APP: StaticBssSlot<ExplorerApp> = StaticBssSlot::new(ExplorerApp::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside Ring 2 CPL3 (`CR3 #4 / ASID=4`).
pub fn run_explorer(portal_va: u64) -> ! {
    if EXPLORER_APP
        .with_exclusive(|app| run_ring2_app_loop(portal_va, app))
        .is_none()
    {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
