//! Zero-telemetry band-staged rasterizer orchestrator for `DesktopShellApp` (gradient canvas,
//! partial dirty rect emission, hardware cursor auto-exit, and modular bar/menu/toast bands).

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_gfx_raster::{
    OpticalIconKind, WallpaperVariant, blend_argb32_row_solid_swar, draw_ascii_bytes_scaled_band,
    draw_optical_icon_band, draw_silk_wallpaper_band, fill_rect_band, stroke_rect_band,
    theme_tokens_by_id,
};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

use crate::DesktopShellApp;
use crate::bar::draw_bottom_bar_band;
use crate::menu::draw_quick_menu_band;

#[derive(Clone, Copy)]
pub(crate) struct DesktopPx {
    pub(crate) bar: u32,
    pub(crate) menu: u32,
    pub(crate) sel: u32,
    pub(crate) border: u32,
    pub(crate) accent: u32,
    pub(crate) fg: u32,
    pub(crate) alpha_q8: u8,
}

#[inline]
pub(crate) fn fill_xywh(
    ctx: &mut FrameBandContext<'_>,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
    px: u32,
) {
    fill_ctx(
        ctx,
        DirtyRect {
            x,
            y,
            width,
            height,
        },
        px,
    );
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn fill_ctx(ctx: &mut FrameBandContext<'_>, r: DirtyRect, px: u32) {
    fill_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        r,
        px,
    );
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn stroke_ctx(ctx: &mut FrameBandContext<'_>, r: DirtyRect, w: u16, px: u32) {
    stroke_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        r,
        w,
        px,
    );
}

// ALLOW_REASON: zero-heap bare-metal band text helper forwards scalar glyph origin/color/scale.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn text_ctx(
    ctx: &mut FrameBandContext<'_>,
    x: u16,
    y: u16,
    max_x: u16,
    s: &[u8],
    fg: u32,
    bg: u32,
    sc: u16,
) {
    draw_ascii_bytes_scaled_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        x,
        y,
        max_x,
        s,
        fg,
        bg,
        sc,
    );
}

pub(crate) fn icon_ctx(
    ctx: &mut FrameBandContext<'_>,
    x: u16,
    y: u16,
    sz: u16,
    kind: OpticalIconKind,
    active: bool,
    p: &DesktopPx,
) {
    draw_optical_icon_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        x,
        y,
        sz,
        kind,
        active,
        p.fg,
        p.accent,
    );
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn blend_ctx(ctx: &mut FrameBandContext<'_>, r: DirtyRect, px: u32, p: &DesktopPx) {
    if p.alpha_q8 == 255 {
        fill_ctx(ctx, r, px);
        return;
    }
    let b0 = usize::from(ctx.band_y_origin);
    let y0 = usize::from(r.y).max(b0);
    let y1 = (r.bottom() as usize).min(b0.saturating_add(usize::from(ctx.band_height_px)));
    let x0 = usize::from(r.x).min(ctx.fb_stride);
    let x1 = (r.right() as usize).min(ctx.fb_stride);
    for y in y0..y1 {
        let off = (y - b0).saturating_mul(ctx.fb_stride);
        if x0 < x1
            && let Some(row) = ctx.surface.get_mut(off + x0..off + x1)
        {
            blend_argb32_row_solid_swar(row, px, p.alpha_q8);
        }
    }
}

/// Rasterize empty proportional silk-arc canvas + optional zero-telemetry bottom bar + 3-item `Win+X` menu.
pub(crate) fn rasterize_desktop_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
) -> usize {
    let s = view.layout.scale_factor.clamp(1, 2);
    let app = ctx.appearance();
    let tid = u16::from(app.theme_preset_id);
    let is_locked = matches!(
        app.provenance,
        os_abi::appearance_abi::ConfigProvenance::PolicyLocked
    );
    let is_hc = tid == ConsoleThemePreset::HighContrast as u16;
    let tok = theme_tokens_by_id(tid);
    draw_silk_wallpaper_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        view.layout.canvas_rect,
        tid,
        WallpaperVariant::resolve(ctx.fb_width, tid, is_locked, false),
        ctx.pixel_format,
    );
    let pf = ctx.pixel_format;
    let mat = app.effective_material(!ctx.surface.is_empty() && !is_hc, false);
    let alpha_q8 = if mat == BackdropMaterial::Solid || app.spec.opacity_permille >= 1000 {
        255
    } else {
        ((u32::from(app.spec.opacity_permille.clamp(500, 1000)) * 261) >> 10).min(255) as u8
    };
    let p = DesktopPx {
        bar: encode_pixel(tok.surface0, pf),
        menu: encode_pixel(tok.surface2, pf),
        sel: encode_pixel(tok.surface3, pf),
        border: encode_pixel(tok.border_blur, pf),
        accent: encode_pixel(tok.accent, pf),
        fg: encode_pixel(tok.fg_primary, pf),
        alpha_q8,
    };
    let cursor_outline = encode_pixel(0x050810, pf);

    if view.bottom_bar_visible && !view.layout.bottom_bar_rect.is_empty() {
        draw_bottom_bar_band(view, ctx, s, &p);
    }
    if view.quick_menu_open && !view.layout.quick_menu_rect.is_empty() {
        draw_quick_menu_band(view, ctx, s, &p);
    }
    if view.toast_len > 0 {
        let bh = if view.bottom_bar_visible {
            view.layout.bottom_bar_rect.height
        } else {
            0
        };
        let rect = crate::toast::compute_toast_rect(ctx.fb_width, ctx.fb_height, s, bh);
        crate::toast::draw_public_toast_band(
            &view.toast_msg,
            view.toast_len,
            rect,
            ctx,
            s,
            p.menu,
            p.border,
            p.accent,
            p.fg,
        );
    }
    if view.focused && view.pointer.visible && !view.hw_cursor_active {
        let (cx, cy) = view.pointer.ballistics.pixel_pos();
        os_gfx_raster::draw_cursor_aa_band(
            view.pointer.shape,
            cx,
            cy,
            ctx.surface,
            ctx.fb_width,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            view.metrics.pointer_scale_px().clamp(1, 3),
            cursor_outline,
            p.fg,
        );
    }
    if ctx.out_rects.is_empty() {
        return 0;
    }
    let partial = view.dirty_set.collect_band_rects(
        ctx.band_y_origin,
        ctx.band_height_px,
        ctx.fb_width,
        ctx.out_rects,
    );
    if partial > 0 {
        return partial;
    }
    ctx.out_rects[0] = DirtyRect {
        x: 0,
        y: ctx.band_y_origin,
        width: ctx.fb_width,
        height: ctx.band_height_px,
    };
    1
}

impl Ring2RenderSurface for DesktopShellApp {
    fn backdrop_color_rgb(&self) -> u32 {
        theme_tokens_by_id(self.theme_preset_id).surface0
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_preset_id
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
