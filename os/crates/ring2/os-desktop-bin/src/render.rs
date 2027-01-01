//! Zero-telemetry band-staged rasterizer orchestrator for `DesktopShellApp` (analytical AA SVG
//! wallpaper via `.bss` `LocalVisualAssetPool`, partial dirty rects, and modular bar/menu/toast).

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_gfx_raster::{
    AssetOutputKey, DESKTOP_COOL_CHROME_RGB, LocalVisualAssetPool, OpticalIconKind, THEME_TOKENS,
    WallpaperVariant, ascii_glyph_8x16_ref, blend_argb32_row_solid_swar, blend_argb32_scalar,
    theme_tokens_by_id, wcag_contrast_ratio_x10,
};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};
use os_user_rt::mem::StaticBssSlot;

use crate::DesktopShellApp;
use crate::bar::draw_bottom_bar_band;
use crate::menu::draw_quick_menu_band;

/// Domain-local `.bss` visual asset reuse pool for the resident Desktop Shell (`0 B` `.data`).
static DESKTOP_ASSET_POOL: StaticBssSlot<LocalVisualAssetPool> =
    StaticBssSlot::new(LocalVisualAssetPool::ZERO);

pub(crate) const PX_BAR: usize = 0;
pub(crate) const PX_MENU: usize = 1;
pub(crate) const PX_MENU_BOT: usize = 2;
pub(crate) const PX_SEL: usize = 3;
pub(crate) const PX_BORDER: usize = 4;
pub(crate) const PX_ACCENT: usize = 5;
pub(crate) const PX_CAP_BG: usize = 6;
pub(crate) const PX_CAP_BORDER: usize = 7;
pub(crate) const PX_FG: usize = 8;
pub(crate) const PX_NO_BORDER: u8 = 0xFF;

// Compile-time WCAG 2.2 AA (`>= 4.5:1`) proof across all built-in desktop chrome surfaces & presets.
const _: () = {
    let mut i = 0usize;
    while i < THEME_TOKENS.len() {
        let t = THEME_TOKENS[i];
        assert!(wcag_contrast_ratio_x10(t.fg_primary, t.surface0) >= 45);
        assert!(wcag_contrast_ratio_x10(t.fg_primary, t.surface2) >= 45);
        assert!(wcag_contrast_ratio_x10(t.fg_primary, t.surface3) >= 45);
        assert!(wcag_contrast_ratio_x10(t.fg_primary, DESKTOP_COOL_CHROME_RGB[1]) >= 45);
        assert!(wcag_contrast_ratio_x10(t.fg_primary, DESKTOP_COOL_CHROME_RGB[3]) >= 45);
        assert!(wcag_contrast_ratio_x10(t.fg_primary, DESKTOP_COOL_CHROME_RGB[6]) >= 45);
        i += 1;
    }
};

#[derive(Clone, Copy)]
pub(crate) struct DesktopPx {
    pub(crate) px: [u32; 16],
    pub(crate) is_hc: bool,
}

impl DesktopPx {
    #[inline(always)]
    pub(crate) const fn c(&self, idx: usize) -> u32 {
        self.px[idx & 15]
    }
}

/// Compact 1-register drawing bundle unifying solid fills, vertical gradients, translucent panels,
/// and 1px borders into a single scanline kernel (`DrawEnv::rect_xywh`).
pub(crate) struct DrawEnv<'a, 'b> {
    pub(crate) ctx: &'a mut FrameBandContext<'b>,
    pub(crate) pool: &'a mut LocalVisualAssetPool,
    pub(crate) p: &'a DesktopPx,
    pub(crate) s: u16,
    pub(crate) alpha_q8: u8,
}

#[inline(always)]
const fn pack_rect_style(top: usize, bot: usize, translucent: bool, bd: u8) -> u32 {
    (top as u32) | ((bot as u32) << 8) | ((translucent as u32) << 16) | ((bd as u32) << 24)
}

impl DrawEnv<'_, '_> {
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn rect_xywh(&mut self, x: u16, y: u16, w: u16, h: u16, style: u32) {
        let top_px = self.p.c((style & 0xFF) as usize);
        let bot_px = self.p.c(((style >> 8) & 0xFF) as usize);
        let alpha_q8 = if ((style >> 16) & 1) != 0 {
            self.alpha_q8
        } else {
            255
        };
        let solid = self.p.is_hc || top_px == bot_px;
        let stride = self.ctx.fb_stride;
        let b0 = usize::from(self.ctx.band_y_origin);
        let ry0 = usize::from(y);
        let ry1 = ry0 + usize::from(h);
        let y0 = ry0.max(b0);
        let y1 = ry1.min(b0 + usize::from(self.ctx.band_height_px));
        let rx0 = usize::from(x);
        let rx1 = rx0 + usize::from(w);
        let x0 = rx0.min(stride);
        let x1 = rx1.min(stride);
        if y0 >= y1 || x0 >= x1 {
            return;
        }
        let rh = usize::from(h);
        let bd_u8 = (style >> 24) as u8;
        let has_bd = bd_u8 < 16;
        let bd_px = self.p.c(usize::from(bd_u8));
        let mut off = (y0 - b0) * stride;
        for py in y0..y1 {
            if let Some(row) = self.ctx.surface.get_mut(off + x0..off + x1) {
                if has_bd && (py == ry0 || py + 1 == ry1) {
                    os_arch_x86_64::simd::fill_u32_row_simd(row, bd_px);
                } else {
                    let row_px = if solid {
                        top_px
                    } else {
                        blend_argb32_scalar(top_px, bot_px, (((py - ry0) * 255) / rh) as u8)
                    };
                    if alpha_q8 == 255 {
                        os_arch_x86_64::simd::fill_u32_row_simd(row, row_px & 0x00FF_FFFF);
                    } else {
                        blend_argb32_row_solid_swar(row, row_px, alpha_q8);
                    }
                    if has_bd {
                        if x0 == rx0
                            && let Some(first) = row.first_mut()
                        {
                            *first = bd_px;
                        }
                        if x1 == rx1
                            && let Some(last) = row.last_mut()
                        {
                            *last = bd_px;
                        }
                    }
                }
            }
            off += stride;
        }
    }

    #[inline(always)]
    pub(crate) fn fill(&mut self, r: DirtyRect, ci: usize) {
        self.rect_xywh(
            r.x,
            r.y,
            r.width,
            r.height,
            pack_rect_style(ci, ci, false, PX_NO_BORDER),
        );
    }

    #[inline(always)]
    pub(crate) fn fill_xywh(&mut self, x: u16, y: u16, width: u16, height: u16, ci: usize) {
        self.rect_xywh(
            x,
            y,
            width,
            height,
            pack_rect_style(ci, ci, false, PX_NO_BORDER),
        );
    }

    #[inline(always)]
    pub(crate) fn box_rect(&mut self, r: DirtyRect, bg: usize, bd: usize) {
        self.rect_xywh(
            r.x,
            r.y,
            r.width,
            r.height,
            pack_rect_style(bg, bg, false, bd as u8),
        );
    }

    #[inline(always)]
    pub(crate) fn box_xywh(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        bg: usize,
        bd: usize,
    ) {
        self.rect_xywh(
            x,
            y,
            width,
            height,
            pack_rect_style(bg, bg, false, bd as u8),
        );
    }

    #[inline(always)]
    pub(crate) fn panel(&mut self, r: DirtyRect, top: usize, bot: usize, bd: u8) {
        self.rect_xywh(
            r.x,
            r.y,
            r.width,
            r.height,
            pack_rect_style(top, bot, true, bd),
        );
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn text_raw(&mut self, x: u16, y: u16, max_x: u16, fg_bg: u8, text: &[u8]) {
        let shift = usize::from(self.s > 1);
        let (gw, gh) = (8usize << shift, 16usize << shift);
        let b0 = usize::from(self.ctx.band_y_origin);
        let gy0 = usize::from(y);
        let y0 = gy0.max(b0);
        let y1 = (gy0 + gh).min(b0 + usize::from(self.ctx.band_height_px));
        if y0 >= y1 {
            return;
        }
        let stride = self.ctx.fb_stride;
        let lim = usize::from(max_x).min(stride);
        let fg_px = self.p.c(usize::from(fg_bg & 0xF));
        let bg_px = self.p.c(usize::from(fg_bg >> 4));
        let mut cx = usize::from(x);
        for &ch in text {
            if cx + gw > lim {
                break;
            }
            let glyph = ascii_glyph_8x16_ref(ch);
            let mut off = (y0 - b0) * stride + cx;
            for py in y0..y1 {
                let bits = glyph[((py - gy0) >> shift) & 15];
                for bx in 0..gw {
                    if let Some(px) = self.ctx.surface.get_mut(off + bx) {
                        *px = if (bits & (0x80u8 >> (bx >> shift))) != 0 {
                            fg_px
                        } else {
                            bg_px
                        };
                    }
                }
                off += stride;
            }
            cx += gw;
        }
    }

    #[inline(always)]
    pub(crate) fn text(&mut self, x: u16, y: u16, max_x: u16, s: &[u8], fg: usize, bg: usize) {
        self.text_raw(x, y, max_x, (fg as u8) | ((bg as u8) << 4), s);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn icon(&mut self, x: u16, y: u16, sz: u16, kind: OpticalIconKind, active: bool) {
        self.pool.draw_optical_icon_band(
            self.ctx.surface,
            self.ctx.fb_stride,
            self.ctx.band_y_origin,
            self.ctx.band_height_px,
            x,
            y,
            sz,
            kind,
            active,
            self.p.c(PX_FG),
            self.p.c(PX_ACCENT),
        );
    }
}

fn build_desktop_px(tid: u16, is_hc: bool, pf: u16) -> DesktopPx {
    let tok = theme_tokens_by_id(tid);
    let is_cool = !is_hc && tid != ConsoleThemePreset::ClaudeDark as u16;
    let theme_rgb = [
        tok.surface0,
        tok.surface2,
        tok.surface0,
        tok.surface3,
        tok.border_blur,
        tok.accent,
        tok.surface1,
        tok.border_blur,
    ];
    let src = if is_cool {
        &DESKTOP_COOL_CHROME_RGB
    } else {
        &theme_rgb
    };
    let mut px = [0u32; 16];
    for (dst, &rgb) in px[..8].iter_mut().zip(src.iter()) {
        *dst = encode_pixel(rgb, pf);
    }
    px[PX_FG] = encode_pixel(tok.fg_primary, pf);
    DesktopPx { px, is_hc }
}

/// Rasterize empty proportional silk-arc canvas + optional zero-telemetry bottom bar + 3-item `Win+X` menu.
pub(crate) fn rasterize_desktop_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
) -> usize {
    loop {
        if let Some(n) = DESKTOP_ASSET_POOL
            .with_exclusive(|pool| rasterize_desktop_band_with_pool(view, ctx, pool))
        {
            return n;
        }
        core::hint::spin_loop();
    }
}

/// Rasterize one desktop band backed by a caller-owned [`LocalVisualAssetPool`].
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn rasterize_desktop_band_with_pool(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
    pool: &mut LocalVisualAssetPool,
) -> usize {
    let s = view.layout.scale_factor.clamp(1, 2);
    let app = ctx.appearance();
    let tid = u16::from(app.theme_preset_id);
    let is_locked = matches!(
        app.provenance,
        os_abi::appearance_abi::ConfigProvenance::PolicyLocked
    );
    let is_hc = tid == ConsoleThemePreset::HighContrast as u16;
    let variant = WallpaperVariant::resolve(ctx.fb_width, tid, is_locked, false);
    let (partial, band_clip) = view.dirty_set.collect_band_rects_with_clip(
        ctx.band_y_origin,
        ctx.band_height_px,
        ctx.fb_width,
        ctx.out_rects,
    );
    let asset_key = AssetOutputKey {
        output_gen: view.visual_gen,
        width_px: view.layout.canvas_rect.width,
        height_px: view.layout.canvas_rect.height,
        scale_px: s,
        theme_preset_id: tid,
        variant,
        pixel_format: ctx.pixel_format,
        policy_locked: is_locked,
    };
    if partial > 0 {
        for &rect in ctx.out_rects.iter().take(partial) {
            pool.draw_wallpaper_band_clipped(
                ctx.surface,
                ctx.fb_stride,
                ctx.band_y_origin,
                ctx.band_height_px,
                view.layout.canvas_rect,
                rect,
                asset_key,
            );
        }
    } else {
        pool.draw_wallpaper_band_clipped(
            ctx.surface,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            view.layout.canvas_rect,
            band_clip,
            asset_key,
        );
    }
    let pf = ctx.pixel_format;
    let mat = app.effective_material(!ctx.surface.is_empty() && !is_hc, false);
    let alpha_q8 = if mat == BackdropMaterial::Solid {
        255
    } else {
        ((u32::from(app.spec.opacity_permille) * 261) >> 10) as u8
    };
    let p = build_desktop_px(tid, is_hc, pf);
    let mut env = DrawEnv {
        ctx,
        pool,
        p: &p,
        s,
        alpha_q8,
    };
    if view.bottom_bar_visible && !view.layout.bottom_bar_rect.is_empty() {
        draw_bottom_bar_band(view, &mut env);
    }
    if view.quick_menu_open && !view.layout.quick_menu_rect.is_empty() {
        draw_quick_menu_band(view, &mut env);
    }
    if view.toast_len > 0 {
        crate::toast::draw_public_toast_band(view, &mut env);
    }
    if view.pointer.visible && !view.hw_cursor_active {
        let (cx, cy) = view.pointer.ballistics.pixel_pos();
        os_gfx_raster::draw_cursor_aa_band(
            view.pointer.shape,
            cx,
            cy,
            env.ctx.surface,
            env.ctx.fb_width,
            env.ctx.fb_stride,
            env.ctx.band_y_origin,
            env.ctx.band_height_px,
            view.metrics.pointer_scale_px(),
            encode_pixel(0x050810, pf),
            p.c(PX_FG),
        );
    }
    if env.ctx.out_rects.is_empty() {
        return 0;
    }
    if partial > 0 {
        return partial;
    }
    env.ctx.out_rects[0] = band_clip;
    1
}

impl Ring2RenderSurface for DesktopShellApp {
    fn backdrop_color_rgb(&self) -> u32 {
        theme_tokens_by_id(self.theme_preset_id).surface0
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_preset_id
    }

    fn covers_full_band(&self) -> bool {
        let c = self.layout.canvas_rect;
        c.x == 0
            && c.y == 0
            && c.width >= self.metrics.fb_width
            && c.height >= self.metrics.fb_height
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        core::mem::replace(&mut self.needs_backdrop_flush, false)
    }

    fn has_pending_dirty(&self) -> bool {
        !self.dirty_set.is_empty()
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        if fb_width != self.metrics.fb_width || fb_height != self.metrics.fb_height {
            self.metrics.fb_width = fb_width;
            self.metrics.fb_height = fb_height;
            self.recompute_layout();
        }
        if force_full {
            self.dirty_set.set_full(fb_width, fb_height);
            return true;
        }
        !self.dirty_set.is_empty()
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        self.dirty_set.next_dirty_band(after_y, band_h, fb_height)
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        self.rasterize_desktop_band(ctx)
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.dirty_set.clear();
        hb.record_commit(now_tick, frame_seq, 0, 0);
    }
}

// ── Consolidated Submodule: `actions` ─────────────────────────────────────
/// Desktop shell action dispatch & strict IDL wire encoding (`os-desktop-bin`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap).
///
/// Separates explicit `Win+X -> [I]` (`LaunchConsole` -> `--mode replace`) from bottom-bar
/// `[Terminal]` pill activation (`FocusConsole` -> `--mode focus`) so clicking the taskbar pill
/// focuses the active terminal without tearing down its process or state.
pub(super) mod actions {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_PROCMGR, OP_COMPOSITOR_DESKTOP_MENU,
        OP_CONSOLE_POWER_HALT, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, OP_PROCMGR_SESSION_LEAVE_DESKTOP,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::pipe_stage_abi::PipeStageList;
    use os_user_rt::app::Ring2LoopHost;
    use os_user_rt::idl::IdlCallSpec;

    use crate::DesktopShellApp;

    /// High-level action produced by keyboard/pointer interaction on the 3-item `Win+X` menu
    /// or the zero-telemetry bottom bar.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum QuickMenuAction {
        None,
        /// `Win+X -> [I]` / Enter on Terminal: atomic in-place replace (`--mode replace`).
        LaunchConsole,
        /// Taskbar `[Terminal]` pill click: focus existing terminal or launch (`--mode focus`).
        FocusConsole,
        /// `Win+X -> [E]`: leave Desktop Shell and return to fullscreen System Console.
        LeaveDesktop,
        /// `Win+X -> [U]`: enter Ring 1 Layer 2 T2 human-approval shutdown modal.
        PowerHalt,
        /// `Esc` or outside click while menu open: request Ring 1 single-writer `desktop.menu close`.
        CloseMenu,
        /// Explicit keyboard menu-key toggle via Ring 1 single-writer `desktop.menu toggle`.
        ToggleMenu,
    }

    /// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"replace"`, 8-byte aligned).
    pub const WIRE_ARGS_MODE_REPLACE: [u8; 16] = [
        1, 0, 10, 0, 7, 0, 0, 0, b'r', b'e', b'p', b'l', b'a', b'c', b'e', 0,
    ];

    /// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"focus"`, 8-byte aligned).
    pub const WIRE_ARGS_MODE_FOCUS: [u8; 16] = [
        1, 0, 10, 0, 5, 0, 0, 0, b'f', b'o', b'c', b'u', b's', 0, 0, 0,
    ];

    /// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"close"`, 8-byte aligned).
    pub const WIRE_ARGS_MENU_CLOSE: [u8; 16] = [
        1, 0, 10, 0, 5, 0, 0, 0, b'c', b'l', b'o', b's', b'e', 0, 0, 0,
    ];

    /// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"toggle"`, 8-byte aligned).
    pub const WIRE_ARGS_MENU_TOGGLE: [u8; 16] = [
        1, 0, 10, 0, 6, 0, 0, 0, b't', b'o', b'g', b'g', b'l', b'e', 0, 0,
    ];

    /// Return canonical Ring 1 IDL wire arguments for `action`.
    #[inline]
    #[must_use]
    pub const fn wire_args_for_action(action: QuickMenuAction) -> &'static [u8] {
        match action {
            QuickMenuAction::LaunchConsole => &WIRE_ARGS_MODE_REPLACE,
            QuickMenuAction::FocusConsole => &WIRE_ARGS_MODE_FOCUS,
            QuickMenuAction::CloseMenu => &WIRE_ARGS_MENU_CLOSE,
            QuickMenuAction::ToggleMenu => &WIRE_ARGS_MENU_TOGGLE,
            QuickMenuAction::None | QuickMenuAction::LeaveDesktop | QuickMenuAction::PowerHalt => {
                &[]
            }
        }
    }

    impl DesktopShellApp {
        /// Dispatch a desktop shell quick-menu or taskbar pill action to Ring 1 over IDL.
        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn dispatch_action(
            &mut self,
            action: QuickMenuAction,
            host: &mut Ring2LoopHost<'_>,
        ) {
            let (domain_id, operation_id, schema_fingerprint, wire_args): (u16, u32, u64, &[u8]) =
                match action {
                    QuickMenuAction::None => return,
                    QuickMenuAction::LaunchConsole | QuickMenuAction::FocusConsole => {
                        if self.launch_inflight {
                            return;
                        }
                        self.launch_inflight = true;
                        (
                            DOMAIN_PROCMGR,
                            OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
                            self.fp_launch_console,
                            if action == QuickMenuAction::FocusConsole {
                                &WIRE_ARGS_MODE_FOCUS
                            } else {
                                &WIRE_ARGS_MODE_REPLACE
                            },
                        )
                    }
                    QuickMenuAction::LeaveDesktop => (
                        DOMAIN_PROCMGR,
                        OP_PROCMGR_SESSION_LEAVE_DESKTOP,
                        self.fp_leave_desktop,
                        &[],
                    ),
                    QuickMenuAction::PowerHalt => (
                        DOMAIN_CONSOLE,
                        OP_CONSOLE_POWER_HALT,
                        self.fp_power_halt,
                        &[],
                    ),
                    QuickMenuAction::CloseMenu | QuickMenuAction::ToggleMenu => (
                        DOMAIN_COMPOSITOR,
                        OP_COMPOSITOR_DESKTOP_MENU,
                        self.fp_desktop_menu,
                        if action == QuickMenuAction::CloseMenu {
                            &WIRE_ARGS_MENU_CLOSE
                        } else {
                            &WIRE_ARGS_MENU_TOGGLE
                        },
                    ),
                };
            let Some(tid) = (schema_fingerprint != 0)
                .then(|| self.next_req_seq.checked_add(1))
                .flatten()
            else {
                self.finish_dispatch_outcome(KernelErrorCode::ToolNotFound.as_u16(), false);
                return;
            };
            self.next_req_seq = tid;
            host.flush_dirty_now(self, false);
            let spec = IdlCallSpec {
                domain_id,
                operation_id,
                req_seq: tid,
                request_flags: 0,
                schema_fingerprint,
                pipe_stages: PipeStageList::new(),
                wire_args,
            };
            let (status, approval_applied) = match host.try_call_ring1_idl(&spec, |reply, _, _| {
                (reply.status, reply.approval_applied != 0)
            }) {
                Ok(pair) => pair,
                Err(err) => (err.as_u16(), false),
            };
            self.finish_dispatch_outcome(status, approval_applied);
        }
    }
}
