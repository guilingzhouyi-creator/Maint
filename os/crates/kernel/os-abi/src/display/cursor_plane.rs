//! Zero-dependency Tier 6 `SystemCursorPlane` AA sprite, Q16.16 pointer integrator, and
//! row/tile rasterization primitives (`os-abi`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Shared as the single source of truth across:
//! - Ring 0 `ShadowScanout` Tier 6 post-composite GOP fallback (`Tier 5 < Cursor < Tier 7`)
//! - Isolated CPL3 `GPUDRV.ELF` `64x64` BGRA8888 hardware cursor (`VirtIO-GPU CursorQ #1`)
//! - Ring 2 / `os-gfx-raster` polymorphic cursor renderer (zero duplicated sprite tables).

use crate::cursor_config::{
    CURSOR_COMP_ACCENT_RING, CURSOR_COMP_BODY, CURSOR_COMP_DEFAULT, CURSOR_COMP_HOTSPOT_PIP,
    CURSOR_COMP_OUTLINE, CURSOR_COMP_SHADOW, CURSOR_SIZE_PCT_DEFAULT, CURSOR_SIZE_PCT_MAX,
    CURSOR_SIZE_PCT_MIN,
};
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

/// Compute effective `(width_px, height_px, hot_x, hot_y)` for `base_scale` and `size_pct`
/// (`size_pct = 70` yields exact `-30%`: `11x14` @ 720p, `22x28` @ 1080p, `34x42` @ 4K; clamped <= 64).
#[inline]
#[must_use]
pub const fn cursor_effective_dims(
    base_scale: u16,
    size_pct: u16,
    hot_x_16: u8,
    hot_y_16: u8,
) -> (u16, u16, u16, u16) {
    let s = if base_scale == 0 {
        1u32
    } else if base_scale > 3 {
        3u32
    } else {
        base_scale as u32
    };
    let pct = if size_pct == 0 {
        CURSOR_SIZE_PCT_DEFAULT as u32
    } else if size_pct < CURSOR_SIZE_PCT_MIN {
        CURSOR_SIZE_PCT_MIN as u32
    } else if size_pct > CURSOR_SIZE_PCT_MAX {
        CURSOR_SIZE_PCT_MAX as u32
    } else {
        size_pct as u32
    };
    let raw_w = (16 * s * pct + 50) / 100;
    let raw_h = (20 * s * pct + 50) / 100;
    let w = if raw_w < 8 {
        8
    } else if raw_w > 64 {
        64
    } else {
        raw_w
    };
    let h = if raw_h < 10 {
        10
    } else if raw_h > 64 {
        64
    } else {
        raw_h
    };
    let hx = ((hot_x_16 as u32) * w) / 16;
    let hy = ((hot_y_16 as u32) * h) / 20;
    (w as u16, h as u16, hx as u16, hy as u16)
}

/// Screen-space bounding [`DirtyRect`] for a custom-sized virtual cursor (`size_pct` in `40..=200`).
#[inline]
#[must_use]
pub const fn cursor_bounds_sized(
    px: u16,
    py: u16,
    base_scale: u16,
    size_pct: u16,
    hot_x_16: u8,
    hot_y_16: u8,
) -> DirtyRect {
    let (w, h, hx, hy) = cursor_effective_dims(base_scale, size_pct, hot_x_16, hot_y_16);
    DirtyRect {
        x: px.saturating_sub(hx),
        y: py.saturating_sub(hy),
        width: w,
        height: h,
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

/// Styled component parameters passed to both Ring 0 GOP fallback and `GPUDRV.ELF` hardware cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorRenderStyle {
    pub base_scale: u16,
    pub size_pct: u16,
    pub component_mask: u16,
    pub fill_px: u32,
    pub outline_px: u32,
    pub accent_px: u32,
    pub shadow_alpha: u8,
    pub opacity: u8,
    pub hot_x_16: u8,
    pub hot_y_16: u8,
}

impl CursorRenderStyle {
    pub const NATIVE_DEFAULT: Self = Self {
        base_scale: 2,
        size_pct: CURSOR_SIZE_PCT_DEFAULT,
        component_mask: CURSOR_COMP_DEFAULT,
        fill_px: 0x00F4_F6FA,
        outline_px: 0x0005_0810,
        accent_px: 0x00E8_9A3C,
        shadow_alpha: 108,
        opacity: 255,
        hot_x_16: 1,
        hot_y_16: 1,
    };
}

#[inline(always)]
const fn scale_alpha_u8(a: u8, factor: u8) -> u8 {
    (((a as u32) * (factor as u32) + 127) / 255) as u8
}

/// Evaluate one pixel `(px, py)` of a custom-sized, component-configurable virtual cursor.
/// Returns `(rgb24_encoded, alpha_u8)` with zero heap, zero FPU, and zero XMM.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn eval_custom_cursor_pixel(px: u32, py: u32, style: &CursorRenderStyle) -> (u32, u8) {
    let (w, h, hx, hy) = cursor_effective_dims(
        style.base_scale,
        style.size_pct,
        style.hot_x_16,
        style.hot_y_16,
    );
    let (wu, hu) = (w as u32, h as u32);
    if px >= wu || py >= hu {
        return (0, 0);
    }
    let m = style.component_mask;
    if (m & CURSOR_COMP_HOTSPOT_PIP) != 0 && px == hx as u32 && py == hy as u32 {
        return (style.accent_px, style.opacity);
    }
    let col = ((px * 16) / wu) as usize;
    let row = ((py * 20) / hu) as usize;
    let col = if col > 15 { 15 } else { col };
    let row = if row > 19 { 19 } else { row };
    let tone = ((CURSOR_ARROW_SPRITE[row * 8 + (col >> 1)] >> ((col & 1) << 2)) & 0xF) as usize;
    let base_a = CURSOR_TONE_ALPHA[tone];
    let (rgb, raw_a) = if base_a == 0 {
        if (m & CURSOR_COMP_ACCENT_RING) != 0 {
            let cx = (wu / 2) as i32;
            let cy = (hu / 2) as i32;
            let dx = px as i32 - cx;
            let dy = py as i32 - cy;
            let d2 = dx * dx + dy * dy;
            let r_raw = ((wu / 2) as i32) - 1;
            let r = if r_raw < 3 { 3 } else { r_raw };
            if d2 >= (r - 1) * (r - 1) && d2 <= r * r {
                (style.accent_px, 168u8)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        }
    } else if tone > 6 {
        let hb = (m & CURSOR_COMP_BODY) != 0;
        let ho = (m & CURSOR_COMP_OUTLINE) != 0;
        if hb && ho {
            (blend_rgb24_u8(style.outline_px, style.fill_px, base_a), 255)
        } else if hb {
            (style.fill_px, 255)
        } else if ho {
            (style.outline_px, base_a)
        } else {
            (0, 0)
        }
    } else if tone > 3 {
        if (m & CURSOR_COMP_OUTLINE) != 0 {
            (style.outline_px, base_a)
        } else {
            (0, 0)
        }
    } else if (m & CURSOR_COMP_SHADOW) != 0 {
        (0, scale_alpha_u8(base_a, style.shadow_alpha))
    } else {
        (0, 0)
    };
    if raw_a == 0 {
        (0, 0)
    } else {
        (rgb, scale_alpha_u8(raw_a, style.opacity))
    }
}

/// Evaluate one `BGRA8888` pixel of the `64x64` hardware cursor tile with custom size & components.
#[inline]
#[must_use]
pub const fn sample_custom_cursor_bgra(px: u32, py: u32, style: &CursorRenderStyle) -> u32 {
    let (rgb, a) = eval_custom_cursor_pixel(px, py, style);
    if a == 0 {
        0
    } else {
        ((a as u32) << 24) | (rgb & 0x00FF_FFFF)
    }
}

/// Evaluate one composited pixel of a custom-sized virtual cursor over `bg` (compact, branchless blend).
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn composite_sized_cursor_px(
    row_base: usize,
    col: usize,
    comp_mask: u16,
    outline_px: u32,
    fill_px: u32,
    bg: u32,
) -> u32 {
    let c = if col > 15 { 15 } else { col };
    let idx = row_base + (c >> 1);
    let byte = if idx < CURSOR_ARROW_SPRITE.len() {
        CURSOR_ARROW_SPRITE[idx]
    } else {
        0
    };
    let tone = ((byte >> ((c & 1) << 2)) & 0xF) as usize;
    let a = CURSOR_TONE_ALPHA[tone & 15];
    let (bit, d, s) = if tone > 6 {
        (CURSOR_COMP_BODY, outline_px, fill_px)
    } else if tone > 3 {
        (CURSOR_COMP_OUTLINE, bg, outline_px)
    } else {
        (CURSOR_COMP_SHADOW, bg, 0)
    };
    if a == 0 || (comp_mask & bit) == 0 {
        return bg;
    }
    let au = (a as u32) + ((a as u32) >> 7);
    let inv = 256 - au;
    let rb = (((d & 0x00FF_00FF) * inv + (s & 0x00FF_00FF) * au) >> 8) & 0x00FF_00FF;
    let g = (((d & 0x0000_FF00) * inv + (s & 0x0000_FF00) * au) >> 8) & 0x0000_FF00;
    rb | g
}

/// Compact Ring 0 GOP fallback row compositor (custom `-30%` / `40..=200%` size + body/outline/shadow).
/// `xy_rel = x0_rel | (y_rel << 16)`; `dims_mask = w_px | (h_px << 8) | (comp_mask << 16)`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn composite_sized_cursor_row_fast(
    xy_rel: u32,
    dims_mask: u32,
    outline_px: u32,
    fill_px: u32,
    bg_row: &[u32],
    out_row: &mut [u32],
) {
    let wu = (dims_mask & 0xFF).max(1);
    let hu = ((dims_mask >> 8) & 0xFF).max(1);
    let mask = (dims_mask >> 16) as u16;
    let x0_rel = xy_rel & 0xFFFF;
    let row_base = ((((xy_rel >> 16) * 20) / hu).min(19) as usize) * 8;
    let inv_x_q8 = (16u32 << 8) / wu;
    for (i, (&bg, dst)) in bg_row.iter().zip(out_row.iter_mut()).enumerate() {
        let col = (((x0_rel + i as u32) * inv_x_q8) >> 8) as usize;
        *dst = composite_sized_cursor_px(row_base, col, mask, outline_px, fill_px, bg);
    }
}

/// Composite one clipped scanline of a custom-sized, component-styled virtual cursor onto `out_row`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn composite_custom_cursor_row(
    y_rel: u32,
    x0_rel: u32,
    style: &CursorRenderStyle,
    bg_row: &[u32],
    out_row: &mut [u32],
) {
    for (i, (&bg, dst)) in bg_row.iter().zip(out_row.iter_mut()).enumerate() {
        let (rgb, a) = eval_custom_cursor_pixel(x0_rel + i as u32, y_rel, style);
        *dst = if a == 0 {
            bg
        } else {
            blend_rgb24_u8(bg, rgb, a)
        };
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
