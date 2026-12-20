//! Canonical 8x16 glyph scanline & SoA terminal grid rasterizer SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, shared by `os-drv-display`, `os-svc-compositor`,
//! and `os-console`).

use crate::color_abi::{ClientColorResolver, PAL_BG, PAL_CURSOR, PAL_FG};
use crate::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use crate::display_abi::RasterGridParams;
use crate::display_geom::{DirtyRectV2, encode_pixel_v2};
use crate::glyph_font::glyph_8x16;

/// Write one 8-pixel monochrome glyph row into `dst` using a 4-entry 2-pixel pair LUT
/// with fast paths for empty (`0x00`) and solid (`0xFF`) scanlines.
#[inline(always)]
pub fn write_glyph_row_8px(dst: &mut [u32], mask: u8, bg: u32, fg: u32) {
    let Some(out) = dst.first_chunk_mut::<8>() else {
        return;
    };
    if mask == 0 {
        out.fill(bg);
        return;
    }
    if mask == 0xFF {
        out.fill(fg);
        return;
    }
    let pairs = [[bg, bg], [bg, fg], [fg, bg], [fg, fg]];
    let p0 = pairs[usize::from(mask >> 6)];
    let p1 = pairs[usize::from((mask >> 4) & 0x03)];
    let p2 = pairs[usize::from((mask >> 2) & 0x03)];
    let p3 = pairs[usize::from(mask & 0x03)];
    *out = [p0[0], p0[1], p1[0], p1[1], p2[0], p2[1], p3[0], p3[1]];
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
    bits: [u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for (r, row_mask) in bits.into_iter().enumerate() {
        let off = (py + r) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            write_glyph_row_8px_outlined(dst, row_mask, bg, fg);
            drawn += 8;
        }
    }
    drawn
}

/// Canonical clipped 8x16 ASCII text rasterizer into WB-RAM pixels (shared by approval card
/// overlays and Ring 1 watchdog banners; compact `.text`, zero unsafe, zero heap).
// ALLOW_REASON: bare-metal raster helper passes pixel slice + coordinates without wrapper allocation.
#[allow(clippy::too_many_arguments)]
pub fn draw_ascii_clipped(
    pixels: &mut [u32],
    fb_stride: usize,
    mut px: usize,
    py: usize,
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
        let bits = glyph_8x16(u16::from(b));
        for (r, mask) in bits.into_iter().enumerate() {
            let off = (py + r) * fb_stride + px;
            if let Some(dst) = pixels.get_mut(off..off + gw) {
                write_glyph_row_8px_outlined(dst, mask, bg, fg);
            }
        }
        px += gw;
    }
}

/// Coalesce dirty row rectangles into a bounded set of frame blits (merges adjacent matching spans).
pub fn coalesce_dirty_rects(src: &[DirtyRectV2], out: &mut [DirtyRectV2]) -> usize {
    let mut w = 0usize;
    for &r in src {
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
        }
    }
    w
}

/// Canonical incremental SoA 8x16 cell-grid rasterizer (SSOT for Ring 1 compositor & Ring 2 L0).
pub fn rasterize_soa_grid_diff_raw(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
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
    let cur_px = encode_pixel_v2(params.theme.color(PAL_CURSOR), params.pixel_format);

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
                let (fg_rgb, bg_rgb) =
                    ClientColorResolver::resolve_pair(params.theme, fg_slot, bg_slot);
                fg = encode_pixel_v2(fg_rgb, params.pixel_format);
                bg = encode_pixel_v2(bg_rgb, params.pixel_format);
                last_fg_slot = fg_slot;
                last_bg_slot = bg_slot;
            }
            let bits = glyph_8x16(cp);
            let fast_end = (py + 15)
                .checked_mul(stride)
                .and_then(|o| o.checked_add(px + gw));
            if fast_end.is_some_and(|e| e <= pixels.len()) {
                let mut off = py * stride + px;
                for row_mask in bits {
                    write_glyph_row_8px(&mut pixels[off..off + 8], row_mask, bg, fg);
                    off += stride;
                }
                px_count = px_count.saturating_add(128);
            } else {
                px_count = px_count.saturating_add(rasterize_glyph_clipped(
                    pixels, stride, px, py, bits, bg, fg,
                ));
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
            out_rects[rects_written] = DirtyRectV2 {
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
