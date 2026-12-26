//! Zero-telemetry band-staged rasterizer for `DesktopShellApp` (gradient canvas, optional
//! centered bottom bar, and 3-item keyboard-first `Win+X` quick-link menu).

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG};
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::{
    OpticalIconKind, WallpaperVariant, blend_argb32_row_solid_swar, client_palette_by_preset,
    draw_ascii_scaled_band, draw_optical_icon_band, draw_silk_wallpaper_band, fill_rect_band,
    stroke_rect_band, theme_tokens_by_id,
};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

use crate::pointer::compute_bottom_bar_zones;
use crate::{DesktopShellApp, QUICK_MENU_ITEM_COUNT};

const MENU_LABELS: [&str; QUICK_MENU_ITEM_COUNT] = [
    "Terminal          [I]",
    "Exit Desktop      [E]",
    "Shut Down         [U]",
];

#[derive(Clone, Copy)]
struct DesktopPx {
    bar: u32,
    menu: u32,
    sel: u32,
    border: u32,
    accent: u32,
    fg: u32,
    alpha_q8: u8,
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
    s: &str,
    fg: u32,
    bg: u32,
    sc: u16,
) {
    draw_ascii_scaled_band(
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

#[cfg_attr(target_os = "none", inline(never))]
fn icon_ctx(
    ctx: &mut FrameBandContext<'_>,
    x: u16,
    y: u16,
    sz: u16,
    kind: OpticalIconKind,
    active: bool,
    p: DesktopPx,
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
fn blend_ctx(ctx: &mut FrameBandContext<'_>, r: DirtyRect, px: u32, p: DesktopPx) {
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
    let raw = [
        tok.surface0,
        tok.surface2,
        tok.surface3,
        tok.border_blur,
        tok.accent,
        tok.fg_primary,
        0x050810,
    ];
    let mut enc = [0u32; 7];
    for (d, &c) in enc.iter_mut().zip(&raw) {
        *d = encode_pixel(c, ctx.pixel_format);
    }
    let mat = app.effective_material(!ctx.surface.is_empty() && !is_hc, false);
    let alpha_q8 = if mat == BackdropMaterial::Solid || app.spec.opacity_permille >= 1000 {
        255
    } else {
        ((u32::from(app.spec.opacity_permille.clamp(500, 1000)) * 261) >> 10).min(255) as u8
    };
    let p = DesktopPx {
        bar: enc[0],
        menu: enc[1],
        sel: enc[2],
        border: enc[3],
        accent: enc[4],
        fg: enc[5],
        alpha_q8,
    };

    if view.bottom_bar_visible && !view.layout.bottom_bar_rect.is_empty() {
        draw_bottom_bar_band(view, ctx, s, p);
    }
    if view.quick_menu_open && !view.layout.quick_menu_rect.is_empty() {
        draw_quick_menu_band(view, ctx, s, p);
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
    if view.focused && view.pointer.visible {
        crate::pointer::draw_pointer_cursor_band(
            view.pointer.x,
            view.pointer.y,
            ctx.surface,
            ctx.fb_width,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            view.metrics.pointer_scale_px().clamp(1, 3),
            enc[6],
            p.fg,
        );
    }
    if ctx.out_rects.is_empty() {
        return 0;
    }
    ctx.out_rects[0] = DirtyRect {
        x: 0,
        y: ctx.band_y_origin,
        width: ctx.fb_width,
        height: ctx.band_height_px,
    };
    1
}

#[cfg_attr(target_os = "none", inline(never))]
fn draw_bottom_bar_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    p: DesktopPx,
) {
    let br = view.layout.bottom_bar_rect;
    blend_ctx(ctx, br, p.bar, p);
    fill_ctx(
        ctx,
        DirtyRect {
            x: br.x,
            y: br.y,
            width: br.width,
            height: 1,
        },
        p.border,
    );
    let zones = compute_bottom_bar_zones(view.layout, view.active_console_count);
    let badge_rect = zones.badge_rect;
    let badge_bg = if view.quick_menu_open { p.sel } else { p.bar };
    fill_ctx(ctx, badge_rect, badge_bg);
    stroke_ctx(
        ctx,
        badge_rect,
        1,
        if view.quick_menu_open {
            p.accent
        } else {
            p.border
        },
    );
    let icon_sz = os_gfx_raster::snap_optical_icon_size(20u16.saturating_mul(s));
    let badge_y = badge_rect
        .y
        .saturating_add(badge_rect.height.saturating_sub(icon_sz) / 2);
    icon_ctx(
        ctx,
        badge_rect.x.saturating_add(8u16.saturating_mul(s)),
        badge_y,
        icon_sz,
        OpticalIconKind::DesktopBadge,
        view.quick_menu_open,
        p,
    );
    text_ctx(
        ctx,
        badge_rect.x.saturating_add(32u16.saturating_mul(s)),
        zones.text_y,
        badge_rect.x.saturating_add(badge_rect.width),
        "GateOS",
        if view.quick_menu_open { p.accent } else { p.fg },
        badge_bg,
        s,
    );

    if !zones.pill_rect.is_empty() {
        let pr = zones.pill_rect;
        fill_ctx(ctx, pr, p.sel);
        fill_ctx(
            ctx,
            DirtyRect {
                x: pr.x.saturating_add(pr.width / 4),
                y: pr
                    .y
                    .saturating_add(pr.height.saturating_sub(2u16.saturating_mul(s))),
                width: pr.width / 2,
                height: 2u16.saturating_mul(s),
            },
            p.accent,
        );
        let mut tbuf = [0u8; 16];
        let mut tp = copy_ascii_at(&mut tbuf, 0, "Terminal");
        if view.active_console_count > 1 {
            tp = copy_ascii_at(&mut tbuf, tp, " x");
            tp = write_u64_dec(&mut tbuf, tp, u64::from(view.active_console_count));
        }
        icon_ctx(
            ctx,
            pr.x.saturating_add(8u16.saturating_mul(s)),
            badge_y,
            icon_sz,
            OpticalIconKind::Terminal,
            false,
            p,
        );
        text_ctx(
            ctx,
            pr.x.saturating_add(32u16.saturating_mul(s)),
            zones.text_y,
            pr.x.saturating_add(pr.width),
            str_from_fixed(&tbuf, tp),
            p.fg,
            p.sel,
            s,
        );
    }
}

#[cfg_attr(target_os = "none", inline(never))]
fn draw_quick_menu_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    p: DesktopPx,
) {
    let mr = view.layout.quick_menu_rect;
    blend_ctx(ctx, mr, p.menu, p);
    stroke_ctx(ctx, mr, s, p.border);
    let pad = 8u16.saturating_mul(s);
    let row_h = (mr.height.saturating_sub(pad.saturating_mul(2))) / (QUICK_MENU_ITEM_COUNT as u16);
    for (i, label) in MENU_LABELS.iter().enumerate() {
        let ry =
            mr.y.saturating_add(pad)
                .saturating_add(row_h.saturating_mul(i as u16));
        let ir = DirtyRect {
            x: mr.x.saturating_add(pad / 2),
            y: ry,
            width: mr.width.saturating_sub(pad),
            height: row_h.saturating_sub(2),
        };
        let is_sel = usize::from(view.menu_selected) == i;
        let row_bg = if is_sel { p.sel } else { p.menu };
        if is_sel {
            fill_ctx(ctx, ir, row_bg);
            fill_ctx(
                ctx,
                DirtyRect {
                    x: ir.x,
                    y: ir.y + 4,
                    width: 3u16.saturating_mul(s),
                    height: ir.height.saturating_sub(8),
                },
                p.accent,
            );
        }
        text_ctx(
            ctx,
            ir.x.saturating_add(12u16.saturating_mul(s)),
            ry.saturating_add(ir.height.saturating_sub(16u16.saturating_mul(s)) / 2),
            ir.x.saturating_add(ir.width),
            label,
            if is_sel { p.accent } else { p.fg },
            row_bg,
            s,
        );
    }
}

impl Ring2RenderSurface for DesktopShellApp {
    fn backdrop_color_rgb(&self) -> u32 {
        let p = ConsoleThemePreset::from_u16(self.theme_preset_id)
            .unwrap_or(ConsoleThemePreset::SlateDark);
        client_palette_by_preset(p).color(PAL_BG)
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_preset_id
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        core::mem::replace(&mut self.needs_backdrop_flush, false)
    }

    fn has_pending_dirty(&self) -> bool {
        !self.dirty_rect.is_empty()
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        if fb_width != self.metrics.fb_width || fb_height != self.metrics.fb_height {
            self.metrics.fb_width = fb_width;
            self.metrics.fb_height = fb_height;
            self.recompute_layout();
        }
        if force_full {
            self.dirty_rect = DirtyRect {
                x: 0,
                y: 0,
                width: fb_width,
                height: fb_height,
            };
            return true;
        }
        !self.dirty_rect.is_empty()
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        if self.dirty_rect.is_empty() || band_h == 0 {
            return None;
        }
        let y0 = self.dirty_rect.y.max(after_y);
        let y1 = (self.dirty_rect.bottom() as u16).min(fb_height);
        (y0 < y1).then(|| (y0, band_h.min(y1 - y0)))
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        self.rasterize_desktop_band(ctx)
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.dirty_rect = DirtyRect::default();
        hb.record_commit(now_tick, frame_seq, 0, 0);
    }
}
