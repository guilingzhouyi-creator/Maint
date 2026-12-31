//! Zero-dependency Tier 6 `SystemCursorPlane` AA sprite, Q16.16 pointer integrator, and
//! row/tile rasterization primitives (`os-abi`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Shared as the single source of truth across:
//! - Ring 0 `ShadowScanout` Tier 6 post-composite GOP fallback (`Tier 5 < Cursor < Tier 7`)
//! - Isolated CPL3 `GPUDRV.ELF` `64x64` BGRA8888 hardware cursor (`VirtIO-GPU CursorQ #1`)
//! - Ring 2 / `os-gfx-raster` polymorphic cursor renderer (zero duplicated sprite tables).

use crate::display_geom::DirtyRect;

/// 4x4 supersampled `16x20` 4-bit-per-pixel anti-aliased + 2px soft drop-shadow Arrow sprite.
/// Nibble tones: `0`=transparent, `1..=3`=shadow, `4..=6`=dark outline, `7..=10`=outline->fill AA.
pub const CURSOR_ARROW_SPRITE: [u8; 160] = [
    0x65, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x96, 0x68, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x96, 0x8A, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x96, 0xAA, 0x58, 0x02, 0x00, 0x00, 0x00, 0x00, 0x96, 0xAA, 0x8A, 0x25, 0x00, 0x00, 0x00, 0x00,
    0x96, 0xAA, 0xAA, 0x58, 0x01, 0x00, 0x00, 0x00, 0x96, 0xAA, 0xAA, 0x8A, 0x15, 0x00, 0x00, 0x00,
    0x96, 0xAA, 0xAA, 0xAA, 0x57, 0x01, 0x00, 0x00, 0x96, 0xAA, 0xAA, 0xAA, 0x7A, 0x15, 0x00, 0x00,
    0x96, 0xAA, 0xAA, 0xAA, 0xAA, 0x57, 0x01, 0x00, 0x96, 0xAA, 0xAA, 0xAA, 0xAA, 0x7A, 0x15, 0x00,
    0x96, 0xAA, 0xA9, 0x69, 0x66, 0x66, 0x25, 0x01, 0x96, 0x8A, 0xA6, 0x6A, 0x45, 0x44, 0x33, 0x02,
    0x96, 0x68, 0x96, 0x9A, 0x36, 0x33, 0x33, 0x02, 0x76, 0x35, 0x75, 0xAA, 0x46, 0x22, 0x22, 0x00,
    0x54, 0x33, 0x63, 0xA9, 0x58, 0x12, 0x00, 0x00, 0x32, 0x33, 0x52, 0xA7, 0x6A, 0x23, 0x00, 0x00,
    0x31, 0x23, 0x21, 0x86, 0x68, 0x23, 0x00, 0x00, 0x10, 0x11, 0x10, 0x54, 0x45, 0x23, 0x01, 0x00,
];

/// Per-tone alpha (`0..=255`) for 4-bit nibble tones `0..=15` (16-entry power-of-2 LUT).
pub const CURSOR_TONE_ALPHA: [u8; 16] = [
    0, 32, 66, 108, 76, 166, 255, 64, 128, 192, 255, 0, 0, 0, 0, 0,
];

/// Reciprocal scale table (`256 / scale`) for `scale in 1..=3`.
pub const CURSOR_SCALE_INV: [u32; 4] = [0, 256, 128, 86];

/// Exact 0..=32767 absolute or Q8-gain relative axis integration in Q16.16 viewport coordinates.
#[inline]
#[must_use]
pub fn integrate_pointer_axis_q16(
    q: i32,
    delta: i16,
    dim: u16,
    gain_q8: i32,
    relative: bool,
) -> i32 {
    let max_px = u64::from(dim.saturating_sub(1).min(32_767));
    let hi = (max_px as i64) << 16;
    let next = if relative {
        i64::from(q).saturating_add((i64::from(delta) * i64::from(gain_q8)) << 8)
    } else {
        let clamped = u64::from(delta.max(0) as u16);
        ((((clamped * max_px) << 16) + (32_767u64 << 15)) / 32_767) as i64
    };
    next.clamp(0, hi) as i32
}

/// Piecewise SmoothEpp Q8 gain (`256 = 1.0x`) for relative mouse motion.
#[inline]
#[must_use]
pub const fn smooth_epp_gain_q8(dx: i16, dy: i16) -> i32 {
    let adx = dx.unsigned_abs();
    let ady = dy.unsigned_abs();
    let speed = if adx > ady { adx as i32 } else { ady as i32 };
    if speed <= 1 {
        192
    } else if speed <= 4 {
        256
    } else {
        let g = 256 + (speed - 4) * 16;
        if g > 576 { 576 } else { g }
    }
}

/// Screen-space bounding [`DirtyRect`] for the canonical Arrow cursor (`hotspot = (1, 1)`).
#[inline]
#[must_use]
pub const fn cursor_arrow_bounds(px: u16, py: u16, scale: u16) -> DirtyRect {
    let s = if scale == 0 {
        1
    } else if scale > 3 {
        3
    } else {
        scale
    };
    DirtyRect {
        x: px.saturating_sub(s),
        y: py.saturating_sub(s),
        width: 16u16.saturating_mul(s),
        height: 20u16.saturating_mul(s),
    }
}

/// Compact integer 24-bit channel linear blend (`dst * (255 - a) + src * a`).
#[inline(always)]
#[must_use]
pub const fn blend_rgb24_u8(dst: u32, src: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        return dst;
    }
    if alpha == 255 {
        return src;
    }
    let a = alpha as u32;
    let inv = 255 - a;
    let rb =
        (((dst & 0x00FF_00FF) * inv + (src & 0x00FF_00FF) * a + 0x0080_0080) >> 8) & 0x00FF_00FF;
    let g =
        (((dst & 0x0000_FF00) * inv + (src & 0x0000_FF00) * a + 0x0000_8000) >> 8) & 0x0000_FF00;
    rb | g
}

/// Evaluate one `BGRA8888` pixel of the `64x64` hardware Arrow cursor tile at `(px, py)` for `scale`.
#[inline]
#[must_use]
pub const fn sample_arrow_cursor_bgra(
    px: u32,
    py: u32,
    scale: u16,
    outline_bgrx: u32,
    fill_bgrx: u32,
) -> u32 {
    let s = if scale == 0 {
        1u32
    } else if scale > 3 {
        3u32
    } else {
        scale as u32
    };
    if px >= 16 * s || py >= 20 * s {
        return 0;
    }
    let inv = CURSOR_SCALE_INV[s as usize];
    let row = ((py * inv) >> 8) as usize;
    let row = if row > 19 { 19 } else { row };
    let col = ((px * inv) >> 8) as usize;
    let col = if col > 15 { 15 } else { col };
    let tone = ((CURSOR_ARROW_SPRITE[row * 8 + (col >> 1)] >> ((col & 1) << 2)) & 0xF) as usize;
    let a = CURSOR_TONE_ALPHA[tone];
    if a == 0 {
        return 0;
    }
    let rgb = if tone > 6 {
        blend_rgb24_u8(outline_bgrx, fill_bgrx, a)
    } else if tone > 3 {
        outline_bgrx
    } else {
        0
    };
    let alpha_out = if tone > 6 { 0xFFu32 } else { a as u32 };
    (alpha_out << 24) | (rgb & 0x00FF_FFFF)
}

/// Composite one clipped scanline of the Tier 6 Arrow cursor over `bg_row` into `out_row`.
/// Zero heap, zero VRAM reads, zero `ShadowScanout` mutation.
// ALLOW_REASON: bare-metal Tier 6 row compositor takes flat scalar coords and colors without heap wrappers.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn composite_arrow_cursor_row(
    y_rel: u32,
    x0_rel: u32,
    scale: u16,
    outline_px: u32,
    fill_px: u32,
    bg_row: &[u32],
    out_row: &mut [u32],
) {
    let s = scale.clamp(1, 3) as u32;
    let inv = CURSOR_SCALE_INV[(s as usize) & 3];
    let row = ((y_rel * inv) >> 8).min(19) as usize;
    let row_base = row * 8;
    for (i, (&bg, dst)) in bg_row.iter().zip(out_row.iter_mut()).enumerate() {
        let col = (((x0_rel + i as u32) * inv) >> 8).min(15) as usize;
        let byte = CURSOR_ARROW_SPRITE
            .get(row_base + (col >> 1))
            .copied()
            .unwrap_or(0);
        let tone = usize::from((byte >> ((col & 1) << 2)) & 0xF);
        let a = CURSOR_TONE_ALPHA[tone & 15];
        *dst = if a == 0 {
            bg
        } else {
            let d = if tone > 6 { outline_px } else { bg };
            let over = if tone > 6 {
                fill_px
            } else if tone > 3 {
                outline_px
            } else {
                0
            };
            blend_rgb24_u8(d, over, a)
        };
    }
}
