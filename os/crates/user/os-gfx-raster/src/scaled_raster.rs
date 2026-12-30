//! Zero-rodata scaled glyph helpers (`1x` `8x16`, `1.5x` `12x24`, `2.0x` `16x32`, `3.0x` `24x48`)
//! reusing the single 1,520 B 8x16 ROM glyph atlas (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use crate::display_raster::write_glyph_row_8px;

/// Sentinel `bg` value instructing [`write_glyph_row_scaled`] to skip background writes so
/// foreground glyph strokes overlay seamlessly onto an existing gradient scanline.
pub const BG_TRANSPARENT: u32 = u32::MAX;

/// Write one glyph scanline expanded horizontally by `scale_x2` (`2`=8px, `3`=12px, `4`=16px, `6`=24px).
/// Passing `bg == BG_TRANSPARENT` leaves non-glyph pixels untouched (seamless gradient overlay).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
pub fn write_glyph_row_scaled(dst: &mut [u32], mask: u8, scale_x2: u8, bg: u32, fg: u32) {
    let transparent = bg == BG_TRANSPARENT;
    if transparent && mask == 0 {
        return;
    }
    #[cfg(not(target_os = "none"))]
    if scale_x2 <= 2 && !transparent {
        write_glyph_row_8px(dst, mask, bg, fg);
        return;
    }
    #[cfg(target_os = "none")]
    let _ = write_glyph_row_8px;
    // Symmetric 3:2 expansion [1, 2, 1, 2, 2, 1, 2, 1] = 12 px for crisp balanced 1.5x stems.
    const REPS_1X: [u8; 8] = [1, 1, 1, 1, 1, 1, 1, 1];
    const REPS_15X: [u8; 8] = [1, 2, 1, 2, 2, 1, 2, 1];
    const REPS_2X: [u8; 8] = [2, 2, 2, 2, 2, 2, 2, 2];
    const REPS_3X: [u8; 8] = [3, 3, 3, 3, 3, 3, 3, 3];
    let (need, reps) = match scale_x2 {
        3 => (12usize, &REPS_15X),
        4 => (16, &REPS_2X),
        6 => (24, &REPS_3X),
        _ => (8, &REPS_1X),
    };
    if dst.len() < need {
        return;
    }
    let mut x = 0usize;
    let mut i = 0usize;
    while i < 8 {
        let rep = usize::from(reps[i]);
        let on = (mask & (0x80u8 >> i)) != 0;
        if on || !transparent {
            let px = if on { fg } else { bg };
            let mut k = 0usize;
            while k < rep {
                dst[x + k] = px;
                k += 1;
            }
        }
        x += rep;
        i += 1;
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
/// Uses exact 1:1 bit-accurate monochrome rows at `1x` (`8x16`) and smooth linear-light A8
/// anti-aliased supersampling at `>= 1.25x` (`10x20`, `12x24`, `16x32`, `24x48`).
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
    if scale_x2 >= 3 && cell_w > 8 && cell_h > 16 {
        return crate::aa_font::raster_glyph_aa_band(
            pixels, stride, px, rel_y, y_start, y_end, cell_w, cell_h, bits, bg, fg,
        );
    }
    let mut drawn = 0u64;
    for r in y_start..y_end {
        let src_r = r.min(15);
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + cell_w) {
            write_glyph_row_scaled(dst, bits[src_r], scale_x2, bg, fg);
            drawn += cell_w as u64;
        }
    }
    drawn
}
