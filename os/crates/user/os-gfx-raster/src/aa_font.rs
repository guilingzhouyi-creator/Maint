//! Smooth A8 linear-light anti-aliased multi-size glyph rasterizer (`10x20`, `12x24`, `16x32`,
//! `24x48`) synthesized zero-heap & zero-extra-`.rodata` from the canonical 8x16 glyph atlas
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 FPU).
//!
//! Uses 4x4 subpixel area-box integration combined with EPX/Scale2x-style continuous diagonal
//! corner beveling so angled strokes (`/`, `\`, `A`, `V`, `W`, `X`, `>`, `0`, `8`) render
//! smoothly without staircase artifacts while vertical/horizontal stems remain razor-sharp.

use crate::linear_color::{blend_swar_lin12_q8, rgb_to_swar_lin12, swar_lin12_to_rgb_biased};
use crate::scaled_raster::BG_TRANSPARENT;

/// Read bit `(sx, sy)` from an 8x16 MSB-first glyph bitmap (out-of-bounds returns `false`).
#[inline(always)]
const fn glyph_bit(bits: &[u8; 16], sx: i32, sy: i32) -> bool {
    if sx < 0 || sx >= 8 || sy < 0 || sy >= 16 {
        return false;
    }
    (bits[sy as usize] & (0x80u8 >> (sx as u32))) != 0
}

/// Evaluate one continuous subpixel sample at Q8 coordinates `(ux, uy)` in `[0..8*256) x [0..16*256)`
/// with EPX/Scale2x diagonal-corner beveling (preserves straight H/V stems while smoothing diagonals).
#[inline(always)]
const fn sample_glyph_subpixel(bits: &[u8; 16], ux: i32, uy: i32) -> bool {
    let sx = ux >> 8;
    let sy = uy >> 8;
    let fx = ux & 255;
    let fy = uy & 255;
    let c = glyph_bit(bits, sx, sy);

    // Quadrant-directed orthogonal neighbors `(nx_dir, ny_dir)` in {-1, +1}.
    let (dx_dir, qx) = if fx < 128 { (-1, fx) } else { (1, 255 - fx) };
    let (dy_dir, qy) = if fy < 128 { (-1, fy) } else { (1, 255 - fy) };
    // Inside inner core of the source texel (away from diagonal corner triangle): exact center bit.
    if qx + qy >= 128 {
        return c;
    }
    let nh = glyph_bit(bits, sx + dx_dir, sy);
    let nv = glyph_bit(bits, sx, sy + dy_dir);
    let opp_h = glyph_bit(bits, sx - dx_dir, sy);
    let opp_v = glyph_bit(bits, sx, sy - dy_dir);
    if !c {
        // Fill inner diagonal valley when BOTH adjacent orthogonal neighbors are ON and they
        // form a clean 45-degree step (not a solid 3-neighbor corner block).
        nh && nv && (!opp_h || !opp_v)
    } else {
        // Chamfer protruding outer diagonal staircase tip ONLY when both quadrant orthogonal
        // neighbors are OFF and the opposite diagonal continues the slanted stroke.
        !(!nh && !nv && (opp_h ^ opp_v))
    }
}

/// Compute smooth A8 anti-aliased coverage (`0..=255`) for destination pixel `(dx, dy)` in a
/// `cell_w x cell_h` glyph cell via 4x4 stratified subpixel integration (`0` FPU, `0` heap).
#[inline]
#[must_use]
pub const fn sample_glyph_a8(
    bits: &[u8; 16],
    cell_w: usize,
    cell_h: usize,
    dx: usize,
    dy: usize,
) -> u8 {
    if cell_w == 0 || cell_h == 0 || dx >= cell_w || dy >= cell_h {
        return 0;
    }
    // Stratified 4x4 subpixel offsets inside `[0, 1)` scaled by 8: {1, 3, 5, 7} / 8.
    const SUB: [usize; 4] = [1, 3, 5, 7];
    let cw8 = cell_w * 8;
    let ch8 = cell_h * 8;
    let mut hits = 0u32;
    let mut sy_i = 0usize;
    while sy_i < 4 {
        let uy = (((dy * 8 + SUB[sy_i]) * (16 * 256)) / ch8) as i32;
        let mut sx_i = 0usize;
        while sx_i < 4 {
            let ux = (((dx * 8 + SUB[sx_i]) * (8 * 256)) / cw8) as i32;
            if sample_glyph_subpixel(bits, ux, uy) {
                hits += 1;
            }
            sx_i += 1;
        }
        sy_i += 1;
    }
    if hits == 0 {
        0
    } else if hits >= 16 {
        255
    } else {
        // Gentle stem-preserving contrast curve: keeps thin 1px stems crisp on dark & light themes.
        ((hits * 255 + 8) >> 4) as u8
    }
}

/// Bake a full `cell_w x cell_h` smooth A8 coverage mask for `bits` into `out_a8` (row-major).
/// Shared SSOT by both Ring 2 `os-gfx-raster` and Ring 1 `FONTD.ELF` (`svc.font`).
#[cfg_attr(target_os = "none", inline(never))]
pub fn rasterize_glyph_a8_mask(
    bits: &[u8; 16],
    cell_w: usize,
    cell_h: usize,
    out_a8: &mut [u8],
) -> usize {
    let total = cell_w.saturating_mul(cell_h);
    if total == 0 || out_a8.len() < total {
        return 0;
    }
    let mut dy = 0usize;
    while dy < cell_h {
        let row_off = dy * cell_w;
        let mut dx = 0usize;
        while dx < cell_w {
            out_a8[row_off + dx] = sample_glyph_a8(bits, cell_w, cell_h, dx, dy);
            dx += 1;
        }
        dy += 1;
    }
    total
}

/// Rasterize one smooth A8 anti-aliased glyph band `[y_start..y_end)` of size `cell_w x cell_h`
/// blended in 12-bit linear light (`0` heap, `0` FPU, pixel-format agnostic BGRX/RGBX).
#[cfg_attr(target_os = "none", inline(never))]
// ALLOW_REASON: bare-metal scaled AA glyph band rasterizer takes scalar geometry without heap structs.
#[allow(clippy::too_many_arguments)]
pub fn raster_glyph_aa_band(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    cell_w: usize,
    cell_h: usize,
    bits: &[u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let transparent = bg == BG_TRANSPARENT;
    let fg_lin = rgb_to_swar_lin12(fg);
    let bg_lin = if transparent {
        0
    } else {
        rgb_to_swar_lin12(bg)
    };
    let mut drawn = 0u64;
    let mut r = y_start;
    while r < y_end {
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + cell_w) {
            let mut dx = 0usize;
            while dx < cell_w {
                let alpha = sample_glyph_a8(bits, cell_w, cell_h, dx, r);
                if alpha == 0 {
                    if !transparent {
                        dst[dx] = bg;
                    }
                } else if alpha == 255 {
                    dst[dx] = fg;
                } else {
                    let dl = if transparent {
                        rgb_to_swar_lin12(dst[dx])
                    } else {
                        bg_lin
                    };
                    dst[dx] = swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, fg_lin, alpha), 8);
                }
                dx += 1;
            }
            drawn += cell_w as u64;
        }
        r += 1;
    }
    drawn
}
