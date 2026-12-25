//! Zero-rodata scaled glyph helpers (`1x` `8x16`, `1.5x` `12x24`, `2.0x` `16x32`, `3.0x` `24x48`)
//! reusing the single 1,520 B 8x16 ROM glyph atlas (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use crate::display_raster::write_glyph_row_8px;

/// Write one glyph scanline expanded horizontally by `scale_x2` (`2`=8px, `3`=12px, `4`=16px, `6`=24px).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
pub fn write_glyph_row_scaled(dst: &mut [u32], mask: u8, scale_x2: u8, bg: u32, fg: u32) {
    match scale_x2 {
        3 => {
            if dst.len() < 12 {
                return;
            }
            // Symmetric 3:2 expansion [1, 2, 1, 2, 2, 1, 2, 1] = 12 px for crisp balanced stems.
            const REPS: [u8; 8] = [1, 2, 1, 2, 2, 1, 2, 1];
            let mut x = 0usize;
            for (i, &rep) in REPS.iter().enumerate() {
                let px = if (mask & (0x80u8 >> i)) != 0 { fg } else { bg };
                let end = x + usize::from(rep);
                dst[x..end].fill(px);
                x = end;
            }
        }
        4 | 6 => {
            let rep = usize::from(scale_x2 / 2);
            if dst.len() < rep * 8 {
                return;
            }
            for i in 0..8usize {
                let px = if (mask & (0x80u8 >> i)) != 0 { fg } else { bg };
                let base = i * rep;
                dst[base..base + rep].fill(px);
            }
        }
        _ => write_glyph_row_8px(dst, mask, bg, fg),
    }
}

/// Fill a clipped or scaled blank cell `[y_start..y_end)` of width `cell_w` pixels.
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
// ALLOW_REASON: bare-metal scaled rasterizer accepts scalar geometry without heap wrapper structs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fill_blank_cell_scaled(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    cell_w: usize,
    bg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for r in y_start..y_end {
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + cell_w) {
            dst.fill(bg);
            drawn += cell_w as u64;
        }
    }
    drawn
}

/// Rasterize one clipped or scaled glyph `[y_start..y_end)` of size `cell_w x cell_h`.
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
// ALLOW_REASON: bare-metal scaled rasterizer accepts scalar geometry without heap wrapper structs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn raster_glyph_scaled_band(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    cell_w: usize,
    cell_h: usize,
    scale_x2: u8,
    bits: &[u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for r in y_start..y_end {
        let src_r = if cell_h == 16 {
            r.min(15)
        } else {
            ((r * 16) / cell_h).min(15)
        };
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + cell_w) {
            write_glyph_row_scaled(dst, bits[src_r], scale_x2, bg, fg);
            drawn += cell_w as u64;
        }
    }
    drawn
}
