//! Packed-cell band-staged 8x16 rasterizer & pixel-exact right-margin scrollbar renderer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, pre-encoded 21-color LUT, space fast-path).

use crate::color_abi::{
    CLIENT_COLOR_COUNT, ClientPaletteV2, MIN_FG_BG_CONTRAST, PAL_BG, PAL_CONTEXT_FG, PAL_CURSOR,
    PAL_FG, PAL_LIST_SEL_BG, PAL_TOK_COMMAND, PAL_TOK_MUTED, rgb_manhattan_distance,
};
use crate::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use crate::display_abi::{PackedCell, PackedGridBandParams, ScrollbarMetrics};
use crate::display_geom::{DirtyRectV2, encode_pixel_v2};
use crate::display_raster::write_glyph_row_8px;
use crate::glyph_font::glyph_8x16;

/// Pre-encode all 21 [`ClientPaletteV2`] entries into native framebuffer pixels once per frame.
#[inline]
#[must_use]
pub const fn encode_palette_lut(
    theme: ClientPaletteV2,
    pixel_format: u16,
) -> [u32; CLIENT_COLOR_COUNT] {
    let mut lut = [0u32; CLIENT_COLOR_COUNT];
    let mut i = 0usize;
    while i < CLIENT_COLOR_COUNT {
        lut[i] = encode_pixel_v2(theme.colors[i], pixel_format);
        i += 1;
    }
    lut
}

/// Resolve a `(fg_slot, bg_slot)` pair against `theme` using pre-encoded `pal_lut` while
/// preserving exact [`ClientColorResolver::resolve_pair`] contrast enforcement.
#[inline(always)]
#[must_use]
pub(crate) const fn resolve_pair_from_lut(
    theme: ClientPaletteV2,
    pal_lut: &[u32; CLIENT_COLOR_COUNT],
    fg_slot: u8,
    bg_slot: u8,
) -> (u32, u32) {
    let f_idx = if (fg_slot as usize) < CLIENT_COLOR_COUNT {
        fg_slot as usize
    } else {
        PAL_FG as usize
    };
    let b_idx = if (bg_slot as usize) < CLIENT_COLOR_COUNT {
        bg_slot as usize
    } else {
        PAL_BG as usize
    };
    if rgb_manhattan_distance(theme.colors[f_idx], theme.colors[b_idx]) < MIN_FG_BG_CONTRAST {
        (pal_lut[PAL_FG as usize], pal_lut[PAL_BG as usize])
    } else {
        (pal_lut[f_idx], pal_lut[b_idx])
    }
}

#[inline(always)]
fn fill_blank_cell_clipped(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    bg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for r in y_start..y_end {
        let off = (rel_y + r) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            dst.fill(bg);
            drawn += 8;
        }
    }
    drawn
}

// ALLOW_REASON: bare-metal rasterizer passes scalar slice geometry without heap wrapper structs.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn raster_glyph_clipped_band(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    bits: [u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for (r, row_mask) in bits.into_iter().enumerate().take(y_end).skip(y_start) {
        let off = (rel_y + r) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            write_glyph_row_8px(dst, row_mask, bg, fg);
            drawn += 8;
        }
    }
    drawn
}

/// Band-aware incremental packed-cell grid rasterizer writing strictly to Ring 2's WB-RAM
/// band staging surface (`[band_y_origin, band_y_origin + band_height_px)`).
///
/// Supports:
/// - `PackedCell(u32)` single-load reads + 21-color pre-encoded LUT + `0x20` blank fast-path
/// - Independent pinned bottom status bar row (`status_bar`) + subtle 1px top hairline divider
/// - Exact band-relative Y clipping so arbitrary resolution renders in a compact 512 KiB band
pub fn rasterize_packed_grid_band(
    params: &PackedGridBandParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    if params.cols == 0
        || params.visible_cols == 0
        || params.visible_rows == 0
        || params.dirty_rows == 0
        || params.band_height_px == 0
    {
        return (0, 0);
    }
    let pad_x = usize::from(params.theme.pad_x_px);
    let pad_y = usize::from(params.theme.pad_y_px);
    let gw = usize::from(UI_GLYPH_WIDTH_PX);
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let fb_w = usize::from(params.fb_width);
    let fb_h = usize::from(params.fb_height);
    let band_y0 = usize::from(params.band_y_origin);
    let band_h = usize::from(params.band_height_px);
    let band_y1 = band_y0.saturating_add(band_h).min(fb_h);
    if band_y0 >= band_y1 {
        return (0, 0);
    }
    let stride = params.fb_stride;
    let bar_w = usize::from(params.theme.cursor_bar_width_px).clamp(1, 3);
    let pal_lut = encode_palette_lut(params.theme, params.pixel_format);
    let cur_px = pal_lut[PAL_CURSOR as usize];
    let divider_px = pal_lut[PAL_CONTEXT_FG as usize];
    let status_vis_row = params.visible_rows.saturating_sub(1);
    let has_status_bar = !params.status_bar.is_empty() && params.scroll_rows < params.visible_rows;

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
        if vis_row >= params.visible_rows || vis_row >= params.dirty_spans.len() {
            continue;
        }
        let (c0_u8, c1_u8) = params.dirty_spans[vis_row];
        let c0 = usize::from(c0_u8).min(params.visible_cols.saturating_sub(1));
        let c1 = usize::from(c1_u8).min(params.visible_cols.saturating_sub(1));
        if c0 > c1 {
            continue;
        }
        let py = pad_y + vis_row * gh;
        let py_end = py + gh;
        if py_end <= band_y0 || py >= band_y1 || py_end > fb_h {
            continue;
        }
        let clip_y0 = py.max(band_y0);
        let clip_y1 = py_end.min(band_y1);
        let y_start = clip_y0 - py;
        let y_end = clip_y1 - py;
        let rel_base = clip_y0 - band_y0;
        let is_status = has_status_bar && vis_row == status_vis_row;
        let is_breathing_gap =
            has_status_bar && vis_row >= params.scroll_rows && vis_row < status_vis_row;
        let cursor_on_row = !is_status
            && !is_breathing_gap
            && params.cursor_visible
            && vis_row == params.cursor_row;
        let row_base = if is_status || is_breathing_gap || params.ring_rows == 0 {
            0
        } else {
            ((params.ring_top + vis_row) % params.ring_rows) * params.cols
        };

        for col in c0..=c1 {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let cell = if is_status {
                params
                    .status_bar
                    .get(col)
                    .copied()
                    .unwrap_or(PackedCell::new(0x20, PAL_FG, PAL_LIST_SEL_BG, 0))
            } else if is_breathing_gap {
                PackedCell::SPACE_DEFAULT
            } else {
                params
                    .cells
                    .get(row_base + col)
                    .copied()
                    .unwrap_or(PackedCell::SPACE_DEFAULT)
            };
            let cp = cell.glyph();
            let fg_slot = cell.fg();
            let bg_slot = cell.bg();
            if fg_slot != last_fg_slot || bg_slot != last_bg_slot {
                let (r_fg, r_bg) = resolve_pair_from_lut(params.theme, &pal_lut, fg_slot, bg_slot);
                fg = r_fg;
                bg = r_bg;
                last_fg_slot = fg_slot;
                last_bg_slot = bg_slot;
            }
            if cp == 0x20 {
                if y_start == 0 && y_end == 16 {
                    let fast_end = (rel_base + 15)
                        .checked_mul(stride)
                        .and_then(|o| o.checked_add(px + gw));
                    if fast_end.is_some_and(|e| e <= pixels.len()) {
                        let mut off = rel_base * stride + px;
                        for _ in 0..16 {
                            pixels[off..off + 8].fill(bg);
                            off += stride;
                        }
                        px_count = px_count.saturating_add(128);
                    } else {
                        px_count = px_count.saturating_add(fill_blank_cell_clipped(
                            pixels, stride, px, rel_base, 0, 16, bg,
                        ));
                    }
                } else {
                    px_count = px_count.saturating_add(fill_blank_cell_clipped(
                        pixels,
                        stride,
                        px,
                        rel_base.saturating_sub(y_start),
                        y_start,
                        y_end,
                        bg,
                    ));
                }
            } else {
                let bits = glyph_8x16(cp);
                if y_start == 0 && y_end == 16 {
                    let fast_end = (rel_base + 15)
                        .checked_mul(stride)
                        .and_then(|o| o.checked_add(px + gw));
                    if fast_end.is_some_and(|e| e <= pixels.len()) {
                        let mut off = rel_base * stride + px;
                        for row_mask in bits {
                            write_glyph_row_8px(&mut pixels[off..off + 8], row_mask, bg, fg);
                            off += stride;
                        }
                        px_count = px_count.saturating_add(128);
                    } else {
                        px_count = px_count.saturating_add(raster_glyph_clipped_band(
                            pixels, stride, px, rel_base, 0, 16, bits, bg, fg,
                        ));
                    }
                } else {
                    px_count = px_count.saturating_add(raster_glyph_clipped_band(
                        pixels,
                        stride,
                        px,
                        rel_base.saturating_sub(y_start),
                        y_start,
                        y_end,
                        bits,
                        bg,
                        fg,
                    ));
                }
            }
            if is_status && params.divider_above_status && y_start == 0 {
                let off = rel_base * stride + px;
                if let Some(dst) = pixels.get_mut(off..off + gw) {
                    dst.fill(divider_px);
                }
            }
            if cursor_on_row && col == params.cursor_col {
                let c_lo = y_start.max(1);
                let c_hi = y_end.min(14);
                for r in c_lo..c_hi {
                    let cur_off = (rel_base + (r - y_start)) * stride + px;
                    if let Some(dst) = pixels.get_mut(cur_off..cur_off + bar_w) {
                        dst.fill(cur_px);
                    }
                }
            }
        }

        let rect_x = (pad_x + c0 * gw).min(fb_w) as u16;
        let rect_w = ((c1 - c0 + 1) * gw).min(fb_w.saturating_sub(usize::from(rect_x))) as u16;
        let rect_h = (clip_y1 - clip_y0) as u16;
        if rect_w > 0 && rect_h > 0 && rects_written < out_rects.len() {
            out_rects[rects_written] = DirtyRectV2 {
                x: rect_x,
                y: clip_y0 as u16,
                width: rect_w,
                height: rect_h,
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
    theme: ClientPaletteV2,
    pixels: &mut [u32],
) -> Option<DirtyRectV2> {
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
    let track_px = encode_pixel_v2(theme.colors[PAL_LIST_SEL_BG as usize], pixel_format);
    let thumb_slot = if sb.active_scroll {
        PAL_TOK_COMMAND
    } else {
        PAL_TOK_MUTED
    };
    let thumb_px = encode_pixel_v2(theme.colors[thumb_slot as usize], pixel_format);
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
    Some(DirtyRectV2 {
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
    rect: DirtyRectV2,
    band_y_origin: u16,
    band_height_px: u16,
    fb_width: u16,
    fb_height: u16,
    fb_stride: usize,
    pixel_format: u16,
    theme: ClientPaletteV2,
    pixels: &mut [u32],
) -> Option<DirtyRectV2> {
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
    let bg_px = encode_pixel_v2(theme.colors[PAL_BG as usize], pixel_format);
    for y in y0..y1 {
        let off = (y - band_y0) * fb_stride + rx;
        if let Some(dst) = pixels.get_mut(off..off + rw) {
            dst.fill(bg_px);
        }
    }
    Some(DirtyRectV2 {
        x: c.x,
        y: y0 as u16,
        width: c.width,
        height: (y1 - y0) as u16,
    })
}
