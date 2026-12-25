//! Zero-telemetry band-staged rasterizer for `DesktopShellApp` (gradient canvas, optional
//! centered bottom bar, and 3-item keyboard-first `Win+X` quick-link menu).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::display_scale::DesktopViewportLayout;
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::{
    draw_ascii_scaled_band, draw_desktop_gradient_band, fill_rect_band, stroke_rect_band,
};
use os_user_rt::app::FrameBandContext;

use crate::pointer::compute_bottom_bar_zones;
use crate::{DesktopShellApp, QUICK_MENU_ITEM_COUNT};
use os_abi::color_abi::PAL_BG;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_gfx_raster::client_palette_by_preset;
use os_user_rt::app::Ring2RenderSurface;

const MENU_LABELS: [&str; QUICK_MENU_ITEM_COUNT] = [
    "Terminal          [I]",
    "Exit Desktop      [E]",
    "Shut Down         [U]",
];

#[derive(Clone, Copy)]
pub(crate) struct DesktopRenderView {
    pub layout: DesktopViewportLayout,
    pub theme_preset_id: u16,
    pub bottom_bar_visible: bool,
    pub quick_menu_open: bool,
    pub menu_selected: u8,
    pub active_console_count: u8,
    pub cursor_x: u16,
    pub cursor_y: u16,
    pub cursor_visible: bool,
    pub pointer_scale: u16,
    pub toast_len: u8,
    pub toast_msg: [u8; 32],
}

const CURSOR_OUTLINE: [u16; 14] = [
    0x001, 0x003, 0x007, 0x00F, 0x01F, 0x03F, 0x07F, 0x0FF, 0x1FF, 0x03F, 0x06B, 0x0C3, 0x180,
    0x180,
];
const CURSOR_FILL: [u16; 14] = [
    0x000, 0x000, 0x002, 0x006, 0x00E, 0x01E, 0x03E, 0x07E, 0x0FE, 0x01E, 0x022, 0x040, 0x000,
    0x000,
];

fn theme_palette_rgb(preset_id: u16) -> (u32, u32, u32, u32, u32, u32, u32, u32) {
    match ConsoleThemePreset::from_u16(preset_id).unwrap_or(ConsoleThemePreset::SlateDark) {
        ConsoleThemePreset::HighContrast => (
            0x0A1020, 0x040710, 0x101420, 0x121622, 0x243456, 0x7090C8, 0x4CC2FF, 0xFFFFFF,
        ),
        ConsoleThemePreset::MidnightBlue => (
            0x0B1528, 0x050914, 0x10141F, 0x161A26, 0x26324B, 0x3A445C, 0x56B6F7, 0xE6EDF3,
        ),
        ConsoleThemePreset::ObsidianGlass => (
            0x0D1322, 0x060912, 0x111622, 0x151B29, 0x23304A, 0x364460, 0x7DCFFF, 0xE2E8F0,
        ),
        ConsoleThemePreset::ClaudeDark => (
            0x261E19, 0x14100D, 0x1E1916, 0x251F1B, 0x3B2E26, 0x524237, 0xDA7756, 0xECE5DC,
        ),
        ConsoleThemePreset::SlateDark => (
            0x0E1F3D, 0x071022, 0x161B26, 0x1E222D, 0x2D3852, 0x3E4659, 0x4CC2FF, 0xECEFF4,
        ),
    }
}

/// Rasterize empty proportional gradient canvas + optional zero-telemetry bottom bar + 3-item `Win+X` menu.
pub(crate) fn rasterize_desktop_band(
    view: DesktopRenderView,
    ctx: &mut FrameBandContext<'_>,
) -> usize {
    let s = view.layout.scale_factor.clamp(1, 2);
    let (top_rgb, bot_rgb, bar_rgb, menu_bg_rgb, menu_sel_rgb, border_rgb, accent_rgb, fg_rgb) =
        theme_palette_rgb(view.theme_preset_id);

    draw_desktop_gradient_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        view.layout.canvas_rect,
        top_rgb,
        bot_rgb,
        ctx.pixel_format,
    );

    let bar_px = encode_pixel(bar_rgb, ctx.pixel_format);
    let border_px = encode_pixel(border_rgb, ctx.pixel_format);
    let accent_px = encode_pixel(accent_rgb, ctx.pixel_format);
    let fg_px = encode_pixel(fg_rgb, ctx.pixel_format);
    let sel_px = encode_pixel(menu_sel_rgb, ctx.pixel_format);

    if view.bottom_bar_visible && !view.layout.bottom_bar_rect.is_empty() {
        draw_bottom_bar_band(view, ctx, s, bar_px, border_px, accent_px, fg_px, sel_px);
    }
    if view.quick_menu_open && !view.layout.quick_menu_rect.is_empty() {
        let menu_bg_px = encode_pixel(menu_bg_rgb, ctx.pixel_format);
        draw_quick_menu_band(
            view, ctx, s, menu_bg_px, sel_px, border_px, accent_px, fg_px,
        );
    }
    if view.toast_len > 0 {
        let menu_bg_px = encode_pixel(menu_bg_rgb, ctx.pixel_format);
        let bh = if view.bottom_bar_visible {
            view.layout.bottom_bar_rect.height
        } else {
            0
        };
        crate::toast::draw_public_toast_band(
            &view.toast_msg,
            view.toast_len,
            bh,
            ctx,
            s,
            menu_bg_px,
            border_px,
            accent_px,
            fg_px,
        );
    }
    if view.cursor_visible {
        let outline_px = encode_pixel(0x050810, ctx.pixel_format);
        draw_pointer_cursor_band(view, ctx, view.pointer_scale.clamp(1, 3), outline_px, fg_px);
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

// ALLOW_REASON: zero-alloc band rasterizer accepts encoded pixel values directly.
#[allow(clippy::too_many_arguments)]
fn draw_bottom_bar_band(
    view: DesktopRenderView,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    bar_px: u32,
    border_px: u32,
    accent_px: u32,
    fg_px: u32,
    sel_px: u32,
) {
    let br = view.layout.bottom_bar_rect;
    fill_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        br,
        bar_px,
    );
    fill_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        DirtyRect {
            x: br.x,
            y: br.y,
            width: br.width,
            height: 1,
        },
        border_px,
    );
    let zones = compute_bottom_bar_zones(view.layout, view.active_console_count);
    let badge_rect = zones.badge_rect;
    let text_y = zones.text_y;
    let badge_bg = if view.quick_menu_open { sel_px } else { bar_px };
    fill_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        badge_rect,
        badge_bg,
    );
    stroke_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        badge_rect,
        1,
        if view.quick_menu_open {
            accent_px
        } else {
            border_px
        },
    );
    draw_ascii_scaled_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        badge_rect.x.saturating_add(12u16.saturating_mul(s)),
        text_y,
        badge_rect.x.saturating_add(badge_rect.width),
        "GateOS",
        if view.quick_menu_open {
            accent_px
        } else {
            fg_px
        },
        badge_bg,
        s,
    );

    if !zones.pill_rect.is_empty() {
        let pill_rect = zones.pill_rect;
        fill_rect_band(
            ctx.surface,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            pill_rect,
            sel_px,
        );
        fill_rect_band(
            ctx.surface,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            DirtyRect {
                x: pill_rect.x.saturating_add(pill_rect.width / 4),
                y: pill_rect
                    .y
                    .saturating_add(pill_rect.height.saturating_sub(2u16.saturating_mul(s))),
                width: pill_rect.width / 2,
                height: 2u16.saturating_mul(s),
            },
            accent_px,
        );
        let mut tbuf = [0u8; 16];
        let mut tp = copy_ascii_at(&mut tbuf, 0, "Terminal");
        if view.active_console_count > 1 {
            tp = copy_ascii_at(&mut tbuf, tp, " x");
            tp = write_u64_dec(&mut tbuf, tp, u64::from(view.active_console_count));
        }
        draw_ascii_scaled_band(
            ctx.surface,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            pill_rect.x.saturating_add(10u16.saturating_mul(s)),
            text_y,
            pill_rect.x.saturating_add(pill_rect.width),
            str_from_fixed(&tbuf, tp),
            fg_px,
            sel_px,
            s,
        );
    }
}

// ALLOW_REASON: zero-alloc band rasterizer accepts encoded pixel values directly.
#[allow(clippy::too_many_arguments)]
fn draw_quick_menu_band(
    view: DesktopRenderView,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    menu_bg_px: u32,
    sel_px: u32,
    border_px: u32,
    accent_px: u32,
    fg_px: u32,
) {
    let mr = view.layout.quick_menu_rect;
    fill_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        mr,
        menu_bg_px,
    );
    stroke_rect_band(
        ctx.surface,
        ctx.fb_stride,
        ctx.band_y_origin,
        ctx.band_height_px,
        mr,
        s,
        border_px,
    );
    let pad = 8u16.saturating_mul(s);
    let row_h = (mr.height.saturating_sub(pad.saturating_mul(2))) / (QUICK_MENU_ITEM_COUNT as u16);
    for (i, label) in MENU_LABELS.iter().enumerate() {
        let ry =
            mr.y.saturating_add(pad)
                .saturating_add(row_h.saturating_mul(i as u16));
        let item_rect = DirtyRect {
            x: mr.x.saturating_add(pad / 2),
            y: ry,
            width: mr.width.saturating_sub(pad),
            height: row_h.saturating_sub(2),
        };
        let is_sel = usize::from(view.menu_selected) == i;
        let row_bg = if is_sel { sel_px } else { menu_bg_px };
        if is_sel {
            fill_rect_band(
                ctx.surface,
                ctx.fb_stride,
                ctx.band_y_origin,
                ctx.band_height_px,
                item_rect,
                row_bg,
            );
            fill_rect_band(
                ctx.surface,
                ctx.fb_stride,
                ctx.band_y_origin,
                ctx.band_height_px,
                DirtyRect {
                    x: item_rect.x,
                    y: item_rect.y + 4,
                    width: 3u16.saturating_mul(s),
                    height: item_rect.height.saturating_sub(8),
                },
                accent_px,
            );
        }
        let ty = ry.saturating_add(item_rect.height.saturating_sub(16u16.saturating_mul(s)) / 2);
        draw_ascii_scaled_band(
            ctx.surface,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            item_rect.x.saturating_add(12u16.saturating_mul(s)),
            ty,
            item_rect.x.saturating_add(item_rect.width),
            label,
            if is_sel { accent_px } else { fg_px },
            row_bg,
            s,
        );
    }
}

fn draw_pointer_cursor_band(
    view: DesktopRenderView,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    outline_px: u32,
    fill_px: u32,
) {
    let band_y0 = usize::from(ctx.band_y_origin);
    let band_y1 = band_y0.saturating_add(usize::from(ctx.band_height_px));
    let cy = usize::from(view.cursor_y);
    let scale = usize::from(s);
    if cy >= band_y1 || cy.saturating_add(14 * scale) <= band_y0 {
        return;
    }
    let cx = usize::from(view.cursor_x);
    let fb_w = usize::from(ctx.fb_width);
    for (row, (&omask, &fmask)) in CURSOR_OUTLINE.iter().zip(CURSOR_FILL.iter()).enumerate() {
        for sy in 0..scale {
            let py = cy.saturating_add(row * scale + sy);
            if py < band_y0 || py >= band_y1 {
                continue;
            }
            let row_off = (py - band_y0).saturating_mul(ctx.fb_stride);
            for col in 0..10usize {
                let bit = 1u16 << col;
                let px_val = if (fmask & bit) != 0 {
                    fill_px
                } else if (omask & bit) != 0 {
                    outline_px
                } else {
                    continue;
                };
                for sx in 0..scale {
                    let px = cx.saturating_add(col * scale + sx);
                    if px < fb_w
                        && let Some(dst) = ctx.surface.get_mut(row_off + px)
                    {
                        *dst = px_val;
                    }
                }
            }
        }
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
