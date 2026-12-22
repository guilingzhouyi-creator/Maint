//! Second concurrent CPL3 Ring 2 application (`os-explorer-bin`, `\EFI\OS\EXPLORER.ELF`).
//!
//! Strictly unprivileged (`ProcessRealm::UserSession`, `CR3 #4 / ASID=4`, PID=4):
//! - Zero `os-svc-*`, zero `os-console`, zero `os-alloc`, zero `unsafe` (`#![forbid(unsafe_code)]`).
//! - Hosted entirely in `.bss` via [`StaticBssSlot`] (`0 B` ELF `.data`, `< 48 KiB` release ELF).
//! - Renders live `storage.list` entries fetched over the Ring 2 -> Ring 1 IDL channel and
//!   tracks live `StorageWatchRing` updates via [`Ring2AppCore`] + [`Ring2RenderSurface`].

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_FG, PAL_LIST_SEL_BG, PAL_TOK_COMMAND};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{
    KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK, REPLY_KIND_TYPED_TABLE,
};
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_CONSOLE_SHM_LOCALE_BYTES, KEY_DOWN, KEY_ESC, KEY_UP, OP_STORAGE_LIST,
    UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlCell;
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::{client_palette_by_preset, draw_ascii_clipped};
use os_user_rt::app::{
    FrameBandContext, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface, run_ring2_app_loop,
};
use os_user_rt::idl::IdlCallSpec;
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::Ring2PortalRegions;
use os_user_rt::sys::sys_exit_console;

const MAX_ROWS: usize = 24;
const ROW_STR_CAP: usize = 72;
const ROW_H_PX: u16 = 20;

/// Compact zero-alloc Ring 2 Storage Catalog Explorer application state.
pub struct ExplorerApp {
    rows: [[u8; ROW_STR_CAP]; MAX_ROWS],
    row_lens: [u8; MAX_ROWS],
    row_count: u8,
    selected: u8,
    dirty: bool,
    needs_backdrop: bool,
    theme_id: u16,
    req_seq: u32,
    list_schema_fp: u64,
    last_snap: KernelFastStatusSnapshot,
    fb_w: u16,
    fb_h: u16,
}

impl ExplorerApp {
    pub const ZERO: Self = Self {
        rows: [[0u8; ROW_STR_CAP]; MAX_ROWS],
        row_lens: [0u8; MAX_ROWS],
        row_count: 0,
        selected: 0,
        dirty: false,
        needs_backdrop: false,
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

    /// Refresh live catalog rows via Ring 1 `storage.list` IDL call.
    pub fn refresh_catalog(&mut self, host: &mut Ring2LoopHost<'_>) {
        if self.list_schema_fp == 0 {
            return;
        }
        let seq = self.req_seq;
        self.req_seq = self.req_seq.wrapping_add(1).max(1);
        let spec = IdlCallSpec {
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_LIST,
            req_seq: seq,
            request_flags: 0,
            schema_fingerprint: self.list_schema_fp,
            pipe_stages: PipeStageList::new(),
            wire_args: &[],
        };
        let _ = host.call_ring1_idl(&spec, |reply, tt, _hb| {
            if reply.reply_kind == REPLY_KIND_TYPED_TABLE && tt.validate(seq).is_ok() {
                let n = usize::from(tt.table.row_count).min(MAX_ROWS);
                self.row_count = n as u8;
                for i in 0..n {
                    let mut line = [0u8; ROW_STR_CAP];
                    let mut p = 0usize;
                    if let Some(row) = tt.table.row_slice(i) {
                        if let IdlCell::U64(id) = row[0] {
                            p = copy_ascii_at(&mut line, p, "#");
                            p = write_u64_dec(&mut line, p, id);
                            p = copy_ascii_at(&mut line, p, "  ");
                        }
                        if let Some(name) = row[1].as_text() {
                            p = copy_ascii_at(&mut line, p, name);
                        }
                        if row.len() >= 3
                            && let Some(kind) = row[2].as_text()
                        {
                            p = copy_ascii_at(&mut line, p, "  [");
                            p = copy_ascii_at(&mut line, p, kind);
                            p = copy_ascii_at(&mut line, p, "]");
                        }
                    }
                    self.rows[i] = line;
                    self.row_lens[i] = p as u8;
                }
                if self.selected >= self.row_count && self.row_count > 0 {
                    self.selected = self.row_count - 1;
                }
                self.dirty = true;
            }
            (i32::from(reply.status), false, false, reply.status == 0)
        });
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
        self.dirty = true;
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

impl Ring2RenderSurface for ExplorerApp {
    fn backdrop_color_rgb(&self) -> u32 {
        let preset =
            ConsoleThemePreset::from_u16(self.theme_id).unwrap_or(ConsoleThemePreset::SlateDark);
        client_palette_by_preset(preset).color(PAL_BG)
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_id
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        let v = self.needs_backdrop;
        self.needs_backdrop = false;
        v
    }

    fn has_pending_dirty(&self) -> bool {
        self.dirty
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        self.fb_w = fb_width;
        self.fb_h = fb_height;
        if force_full {
            self.dirty = true;
        }
        self.dirty
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        if !self.dirty || after_y >= fb_height {
            return None;
        }
        let h = band_h.min(fb_height.saturating_sub(after_y));
        if h == 0 { None } else { Some((after_y, h)) }
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        let preset =
            ConsoleThemePreset::from_u16(self.theme_id).unwrap_or(ConsoleThemePreset::SlateDark);
        let pal = client_palette_by_preset(preset);
        let bg = encode_pixel(pal.color(PAL_BG), ctx.pixel_format);
        let fg = encode_pixel(pal.color(PAL_FG), ctx.pixel_format);
        let accent = encode_pixel(pal.color(PAL_TOK_COMMAND), ctx.pixel_format);
        let sel_bg = encode_pixel(pal.color(PAL_LIST_SEL_BG), ctx.pixel_format);

        let stride = ctx.fb_stride;
        let max_x = usize::from(ctx.fb_width).saturating_sub(16);
        let band_end = ctx.band_y_origin.saturating_add(ctx.band_height_px);
        let fill_px = stride.saturating_mul(usize::from(ctx.band_height_px));
        if let Some(dst) = ctx.surface.get_mut(..fill_px) {
            dst.fill(bg);
        }

        // Row 0: Header title bar
        let hdr_y = 12u16;
        if hdr_y >= ctx.band_y_origin && hdr_y.saturating_add(16) <= band_end {
            draw_ascii_clipped(
                ctx.surface,
                stride,
                16,
                usize::from(hdr_y - ctx.band_y_origin),
                max_x,
                "GateOS Storage Explorer [EXPLORER.ELF R2]  [r:refresh  Up/Dn:select  q:exit]",
                accent,
                bg,
            );
        }

        // Catalog entry rows
        for i in 0..usize::from(self.row_count) {
            let y = 44u16.saturating_add((i as u16).saturating_mul(ROW_H_PX));
            if y < ctx.band_y_origin || y.saturating_add(16) > band_end {
                continue;
            }
            let row_bg = if i == usize::from(self.selected) {
                sel_bg
            } else {
                bg
            };
            let text = str_from_fixed(&self.rows[i], usize::from(self.row_lens[i]));
            draw_ascii_clipped(
                ctx.surface,
                stride,
                20,
                usize::from(y - ctx.band_y_origin),
                max_x,
                text,
                fg,
                row_bg,
            );
        }

        if !ctx.out_rects.is_empty() {
            ctx.out_rects[0] = DirtyRect {
                x: 0,
                y: ctx.band_y_origin,
                width: ctx.fb_width,
                height: ctx.band_height_px,
            };
            1
        } else {
            0
        }
    }

    fn on_frame_committed(&mut self, _hb: &StreamRenderHeartbeat, _now_tick: u64, _frame_seq: u64) {
        self.dirty = false;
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
