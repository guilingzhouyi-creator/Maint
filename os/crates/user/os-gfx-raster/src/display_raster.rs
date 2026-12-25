//! Canonical 8x16 glyph scanline & SoA terminal grid rasterizer SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, shared by `os-drv-display`, `os-svc-compositor`,
//! and `os-console`).

use os_abi::color_abi::{
    ClientPalette, PAL_BG, PAL_CURSOR, PAL_FG, PAL_LIST_SEL_BG, PAL_TOK_COMMAND, PAL_TOK_MUTED,
};
use os_abi::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use os_abi::display_abi::{RasterGridParams, ScrollbarMetrics};
use os_abi::display_geom::{DirtyRect, encode_pixel};

use crate::display_packed_raster::BandPaletteCache;
use crate::glyph_font::{ascii_glyph_8x16_ref, glyph_8x16_ref};

/// Write one 8-pixel monochrome glyph row into `dst` (fast blank-row skip + branchless
/// sign-mask arithmetic for inked scanlines; auto-vectorizes cleanly on x86_64).
#[inline(always)]
pub fn write_glyph_row_8px(dst: &mut [u32], mask: u8, bg: u32, fg: u32) {
    let Some(out) = dst.first_chunk_mut::<8>() else {
        return;
    };
    if mask == 0 {
        out.fill(bg);
        return;
    }
    let diff = fg ^ bg;
    let m = i32::from(mask) << 24;
    *out = [
        bg ^ (diff & ((m >> 31) as u32)),
        bg ^ (diff & (((m << 1) >> 31) as u32)),
        bg ^ (diff & (((m << 2) >> 31) as u32)),
        bg ^ (diff & (((m << 3) >> 31) as u32)),
        bg ^ (diff & (((m << 4) >> 31) as u32)),
        bg ^ (diff & (((m << 5) >> 31) as u32)),
        bg ^ (diff & (((m << 6) >> 31) as u32)),
        bg ^ (diff & (((m << 7) >> 31) as u32)),
    ];
}

#[inline(never)]
fn write_glyph_row_8px_outlined(dst: &mut [u32], mask: u8, bg: u32, fg: u32) {
    write_glyph_row_8px(dst, mask, bg, fg);
}

#[cold]
#[inline(never)]
fn rasterize_glyph_clipped(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    py: usize,
    bits: &[u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for (r, &row_mask) in bits.iter().enumerate() {
        let off = (py + r) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            write_glyph_row_8px_outlined(dst, row_mask, bg, fg);
            drawn += 8;
        }
    }
    drawn
}

/// Band-clipped 8x16 ASCII text rasterizer into WB-RAM pixels (shared by approval card bands
/// and Ring 1 watchdog banners; compact `.text`, zero unsafe, zero heap).
// ALLOW_REASON: bare-metal raster helper passes pixel slice + coordinates without wrapper allocation.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_ascii_clipped_band(
    pixels: &mut [u32],
    fb_stride: usize,
    mut px: usize,
    py: usize,
    band_y0: usize,
    band_y1: usize,
    max_x: usize,
    text: &str,
    fg: u32,
    bg: u32,
) {
    let gw = usize::from(UI_GLYPH_WIDTH_PX);
    for &b in text.as_bytes() {
        if px + gw > max_x {
            break;
        }
        let bits = ascii_glyph_8x16_ref(b);
        for (r, &mask) in bits.iter().enumerate() {
            let abs_y = py + r;
            if abs_y < band_y0 || abs_y >= band_y1 {
                continue;
            }
            let off = (abs_y - band_y0) * fb_stride + px;
            if let Some(dst) = pixels.get_mut(off..off + gw) {
                write_glyph_row_8px_outlined(dst, mask, bg, fg);
            }
        }
        px += gw;
    }
}

/// Canonical clipped 8x16 ASCII text rasterizer into WB-RAM pixels (shared by approval card
/// overlays and Ring 1 watchdog banners; compact `.text`, zero unsafe, zero heap).
// ALLOW_REASON: bare-metal raster helper passes pixel slice + coordinates without wrapper allocation.
#[allow(clippy::too_many_arguments)]
pub fn draw_ascii_clipped(
    pixels: &mut [u32],
    fb_stride: usize,
    px: usize,
    py: usize,
    max_x: usize,
    text: &str,
    fg: u32,
    bg: u32,
) {
    draw_ascii_clipped_band(
        pixels,
        fb_stride,
        px,
        py,
        0,
        usize::MAX,
        max_x,
        text,
        fg,
        bg,
    );
}

/// Lossless exact dirty-rectangle coalescer for ephemeral band-staged surfaces:
/// merges ONLY vertically touching rectangles with identical `(x, width)` so ZERO unrasterized
/// pixels from previous bands can ever be included in a blit rectangle.
/// Returns `(rects_written, src_items_consumed)` and NEVER unions across gaps when `out` fills.
pub fn coalesce_dirty_rects_exact(src: &[DirtyRect], out: &mut [DirtyRect]) -> (usize, usize) {
    let mut w = 0usize;
    for (idx, &r) in src.iter().enumerate() {
        if r.is_empty() {
            continue;
        }
        if w > 0 {
            let prev = &mut out[w - 1];
            if prev.x == r.x && prev.width == r.width && prev.y.saturating_add(prev.height) == r.y {
                prev.height = prev.height.saturating_add(r.height);
                continue;
            }
        }
        if w < out.len() {
            out[w] = r;
            w += 1;
        } else {
            return (w, idx);
        }
    }
    (w, src.len())
}

/// Coalesce dirty row rectangles into a bounded set of frame blits (merges adjacent matching or
/// near-matching horizontal spans and falls back to union merging if `out` nears capacity).
pub fn coalesce_dirty_rects(src: &[DirtyRect], out: &mut [DirtyRect]) -> usize {
    let mut w = 0usize;
    for &r in src {
        if r.is_empty() {
            continue;
        }
        if w > 0 {
            let prev = &mut out[w - 1];
            let touches_v = prev.y.saturating_add(prev.height) == r.y;
            let same_h = prev.x == r.x && prev.width == r.width;
            let close_h =
                touches_v && prev.x.abs_diff(r.x) <= 16 && prev.right().abs_diff(r.right()) <= 16;
            if touches_v && (same_h || close_h) {
                *prev = prev.union(r);
                continue;
            }
        }
        if w < out.len() {
            out[w] = r;
            w += 1;
        } else if w > 0 {
            out[w - 1] = out[w - 1].union(r);
        }
    }
    w
}

/// Canonical incremental SoA 8x16 cell-grid rasterizer (SSOT for Ring 1 compositor & Ring 2 L0).
pub fn rasterize_soa_grid_diff_raw(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    if params.cols == 0 || params.rows == 0 || params.dirty_rows == 0 {
        return (0, 0);
    }
    let pad_x = usize::from(params.theme.pad_x_px);
    let pad_y = usize::from(params.theme.pad_y_px);
    let gw = usize::from(UI_GLYPH_WIDTH_PX);
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let fb_w = usize::from(params.fb_width);
    let fb_h = usize::from(params.fb_height);
    let stride = params.fb_stride;
    let bar_w = usize::from(params.theme.cursor_bar_width_px).clamp(1, 3);
    let pal_cache = BandPaletteCache::build(params.theme, params.pixel_format);
    let cur_px = pal_cache.pal_lut[PAL_CURSOR as usize];

    let mut last_fg_slot = u8::MAX;
    let mut last_bg_slot = u8::MAX;
    let mut fg = 0u32;
    let mut bg = 0u32;

    let mut rects_written = 0usize;
    let mut px_count = 0u64;
    let mut row_bits = params.dirty_rows;
    while row_bits != 0 {
        let vis_row = row_bits.trailing_zeros() as usize;
        row_bits &= row_bits - 1;
        if vis_row >= params.rows || vis_row >= params.dirty_spans.len() {
            continue;
        }
        let (c0_u8, c1_u8) = params.dirty_spans[vis_row];
        let c0 = usize::from(c0_u8).min(params.cols.saturating_sub(1));
        let c1 = usize::from(c1_u8).min(params.cols.saturating_sub(1));
        if c0 > c1 {
            continue;
        }
        let py = pad_y + vis_row * gh;
        if py + gh > fb_h {
            continue;
        }
        let phys_row = (params.ring_top + vis_row) % params.rows;
        let row_base = phys_row * params.cols;
        let cursor_on_row = params.cursor_visible && vis_row == params.cursor_row;

        for col in c0..=c1 {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let idx = row_base + col;
            let cp = params.cells_glyph.get(idx).copied().unwrap_or(0x20);
            let fg_slot = params.cells_fg.get(idx).copied().unwrap_or(PAL_FG);
            let bg_slot = params.cells_bg.get(idx).copied().unwrap_or(PAL_BG);
            if fg_slot != last_fg_slot || bg_slot != last_bg_slot {
                let (r_fg, r_bg) = pal_cache.resolve_pair(fg_slot, bg_slot);
                fg = r_fg;
                bg = r_bg;
                last_fg_slot = fg_slot;
                last_bg_slot = bg_slot;
            }
            let fast_end = (py + 15)
                .checked_mul(stride)
                .and_then(|o| o.checked_add(px + gw));
            if cp == 0x20 && fast_end.is_some_and(|e| e <= pixels.len()) {
                let mut off = py * stride + px;
                for _ in 0..16 {
                    pixels[off..off + 8].fill(bg);
                    off += stride;
                }
                px_count = px_count.saturating_add(128);
            } else {
                let bits = glyph_8x16_ref(cp);
                if fast_end.is_some_and(|e| e <= pixels.len()) {
                    let mut off = py * stride + px;
                    for &row_mask in bits {
                        write_glyph_row_8px(&mut pixels[off..off + 8], row_mask, bg, fg);
                        off += stride;
                    }
                    px_count = px_count.saturating_add(128);
                } else {
                    px_count = px_count.saturating_add(rasterize_glyph_clipped(
                        pixels, stride, px, py, bits, bg, fg,
                    ));
                }
            }
            if cursor_on_row && col == params.cursor_col {
                let mut cur_off = (py + 1) * stride + px;
                for _ in 1..14 {
                    if let Some(dst) = pixels.get_mut(cur_off..cur_off + bar_w) {
                        dst.fill(cur_px);
                    }
                    cur_off += stride;
                }
            }
        }

        let rect_x = (pad_x + c0 * gw).min(fb_w) as u16;
        let rect_w = ((c1 - c0 + 1) * gw).min(fb_w.saturating_sub(usize::from(rect_x))) as u16;
        if rect_w > 0 && rects_written < out_rects.len() {
            out_rects[rects_written] = DirtyRect {
                x: rect_x,
                y: py as u16,
                width: rect_w,
                height: UI_GLYPH_HEIGHT_PX,
            };
            rects_written += 1;
        }
    }
    (rects_written, px_count)
}

/// Rasterize the pixel-exact right-margin scrollbar track & thumb clipped to the active band.
// ALLOW_REASON: bare-metal scrollbar rasterizer passes scalar band geometry without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_scrollbar_band(
    sb: ScrollbarMetrics,
    band_y_origin: u16,
    band_height_px: u16,
    fb_width: u16,
    fb_height: u16,
    fb_stride: usize,
    pixel_format: u16,
    theme: ClientPalette,
    pixels: &mut [u32],
) -> Option<DirtyRect> {
    if !sb.visible || sb.track_w == 0 || sb.track_h == 0 || band_height_px == 0 {
        return None;
    }
    let tx = usize::from(sb.track_x);
    let tw = usize::from(sb.track_w);
    let fb_w = usize::from(fb_width);
    let fb_h = usize::from(fb_height);
    if tx + tw > fb_w {
        return None;
    }
    let band_y0 = usize::from(band_y_origin);
    let band_y1 = band_y0
        .saturating_add(usize::from(band_height_px))
        .min(fb_h);
    let ty0 = usize::from(sb.track_y);
    let ty1 = ty0.saturating_add(usize::from(sb.track_h)).min(fb_h);
    let y0 = ty0.max(band_y0);
    let y1 = ty1.min(band_y1);
    if y0 >= y1 {
        return None;
    }
    let track_px = encode_pixel(theme.colors[PAL_LIST_SEL_BG as usize], pixel_format);
    let thumb_slot = if sb.active_scroll {
        PAL_TOK_COMMAND
    } else {
        PAL_TOK_MUTED
    };
    let thumb_px = encode_pixel(theme.colors[thumb_slot as usize], pixel_format);
    let th0 = usize::from(sb.thumb_y);
    let th1 = th0.saturating_add(usize::from(sb.thumb_h));
    for y in y0..y1 {
        let color = if y >= th0 && y < th1 {
            thumb_px
        } else {
            track_px
        };
        let off = (y - band_y0) * fb_stride + tx;
        if let Some(dst) = pixels.get_mut(off..off + tw) {
            dst.fill(color);
        }
    }
    Some(DirtyRect {
        x: sb.track_x,
        y: y0 as u16,
        width: sb.track_w,
        height: (y1 - y0) as u16,
    })
}

/// Fill an erased UI region (e.g., previously visible scrollbar track) with `PAL_BG` inside the band.
// ALLOW_REASON: bare-metal band eraser passes scalar geometry without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn erase_rect_band(
    rect: DirtyRect,
    band_y_origin: u16,
    band_height_px: u16,
    fb_width: u16,
    fb_height: u16,
    fb_stride: usize,
    pixel_format: u16,
    theme: ClientPalette,
    pixels: &mut [u32],
) -> Option<DirtyRect> {
    let c = rect.clip(fb_width, fb_height);
    if c.is_empty() || band_height_px == 0 {
        return None;
    }
    let band_y0 = usize::from(band_y_origin);
    let band_y1 = band_y0
        .saturating_add(usize::from(band_height_px))
        .min(usize::from(fb_height));
    let y0 = usize::from(c.y).max(band_y0);
    let y1 = (usize::from(c.y) + usize::from(c.height)).min(band_y1);
    if y0 >= y1 {
        return None;
    }
    let rx = usize::from(c.x);
    let rw = usize::from(c.width);
    let bg_px = encode_pixel(theme.colors[PAL_BG as usize], pixel_format);
    for y in y0..y1 {
        let off = (y - band_y0) * fb_stride + rx;
        if let Some(dst) = pixels.get_mut(off..off + rw) {
            dst.fill(bg_px);
        }
    }
    Some(DirtyRect {
        x: c.x,
        y: y0 as u16,
        width: c.width,
        height: (y1 - y0) as u16,
    })
}
