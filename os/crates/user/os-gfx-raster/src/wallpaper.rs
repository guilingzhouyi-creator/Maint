//! Zero-heap, zero-FPU 4-layer overlapping silk-arc desktop wallpaper rasterizer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`), aligned strictly with `gateos-visual-spec.html`:
//! - `sky`:   `#171B38 -> #354372 -> #6B60A2`
//! - `wave`:  `#242459 -> #5065A8 -> #AABAFF`
//! - `ridge`: `#1C2044 -> #343673 -> #A186D7`
//! - `silk`:  `#CAB0FD -> #796CBB -> #30365F`
//!
//! Main sculpted arcs sit right/bottom while top-left and behind the bottom bar stay calm & dark.
//! Forces solid color fill on `HighContrast`, rescue mode, or sensitive/policy-locked surfaces.

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::{DirtyRect, encode_pixel};

use crate::swar_pixel::{blend_argb32_row_solid_swar, blend_argb32_scalar};
use crate::tokens::theme_tokens_by_id;

/// Canonical 3-stop gradients for the 4 layered silk arcs (`gateos-visual-spec.html`).
pub const WALLPAPER_SKY_STOPS: [u32; 3] = [0x0017_1B38, 0x0035_4372, 0x006B_60A2];
pub const WALLPAPER_WAVE_STOPS: [u32; 3] = [0x0024_2459, 0x0050_65A8, 0x00AA_BAFF];
pub const WALLPAPER_RIDGE_STOPS: [u32; 3] = [0x001C_2044, 0x0034_3673, 0x00A1_86D7];
pub const WALLPAPER_SILK_STOPS: [u32; 3] = [0x00CA_B0FD, 0x0079_6CBB, 0x0030_365F];

/// Responsive / accessibility wallpaper variant.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperVariant {
    /// Wide desktop (`>= 1008px`): full 4-layer overlapping arcs swept right/bottom.
    Wide = 0,
    /// Narrow viewport (`<= 640px` or portrait): steeper compact arcs preserving dark left lane.
    Narrow = 1,
    /// Quantized low-color fallback (no smooth interpolation gradients).
    LowColor = 2,
    /// Forced flat solid color (`HighContrast`, rescue mode, policy-locked, sensitive share).
    SolidOnly = 3,
}

impl WallpaperVariant {
    #[inline]
    #[must_use]
    pub const fn resolve(
        width_px: u16,
        theme_preset_id: u16,
        policy_locked: bool,
        low_color_mode: bool,
    ) -> Self {
        if policy_locked || theme_preset_id == ConsoleThemePreset::HighContrast as u16 {
            Self::SolidOnly
        } else if low_color_mode {
            Self::LowColor
        } else if width_px <= 640 {
            Self::Narrow
        } else {
            Self::Wide
        }
    }
}

const WALLPAPER_DEFAULT_LAYERS: [[u32; 3]; 4] = [
    WALLPAPER_SKY_STOPS,
    WALLPAPER_WAVE_STOPS,
    WALLPAPER_RIDGE_STOPS,
    WALLPAPER_SILK_STOPS,
];

const WALLPAPER_CLAUDE_LAYERS: [[u32; 3]; 4] = {
    let tok = theme_tokens_by_id(ConsoleThemePreset::ClaudeDark as u16);
    [
        [tok.bg_bot, tok.bg_top, tok.surface3],
        [tok.bg_bot, tok.surface2, tok.border_blur],
        [tok.bg_bot, tok.surface3, tok.border_focus],
        [tok.border_focus, tok.surface3, tok.bg_bot],
    ]
};
const RECIP_500_Q16: u32 = 33_554; // sky half = 500
const RECIP_190_Q16: u32 = 88_301; // wave half = 190
const RECIP_160_Q16: u32 = 104_858; // ridge half = 160
const RECIP_55_Q16: u32 = 305_040; // silk half = 55
const RECIP_360_Q16: u32 = 46_603; // dock calm fade den = 360

#[cfg_attr(target_os = "none", inline(never))]
const fn lerp3_q8(
    stops: &[u32; 3],
    num: u32,
    half: u32,
    recip_half_q16: u32,
    low_color: bool,
) -> u32 {
    if low_color {
        return stops[if half == 500 && num < 500 { 0 } else { 1 }];
    }
    let (c0, c1, t) = if num <= half {
        (stops[0], stops[1], num)
    } else {
        (stops[1], stops[2], num - half)
    };
    let raw = (t.saturating_mul(recip_half_q16)) >> 16;
    let a = if raw > 255 { 255 } else { raw as u8 };
    blend_argb32_scalar(c0, c1, a)
}

#[cfg_attr(target_os = "none", inline(never))]
fn enc_wp_px(rgb: u32, pf: u16) -> u32 {
    encode_pixel(rgb, pf)
}

/// Rasterize the 4-layer silk-arc wallpaper clipped strictly to `[band_y, band_y + band_h)`.
/// Guaranteed pixel-identical whether rendered in 16px/64px bands or as one full-frame call.
// ALLOW_REASON: zero-alloc bare-metal scanline rasterizer takes explicit bounds and palette IDs.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn draw_silk_wallpaper_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    canvas: DirtyRect,
    theme_preset_id: u16,
    variant: WallpaperVariant,
    pixel_format: u16,
) {
    draw_silk_wallpaper_band_clipped(
        surface,
        stride,
        band_y,
        band_h,
        canvas,
        canvas,
        theme_preset_id,
        variant,
        pixel_format,
    );
}

/// Rasterize the 4-layer silk-arc wallpaper evaluated in `canvas` phase space, writing ONLY
/// pixels inside `clip ∩ canvas ∩ [band_y, band_y + band_h)` (100% bit-identical to full-frame).
// ALLOW_REASON: zero-alloc bare-metal scanline rasterizer takes explicit canvas/clip bounds and palette IDs.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_silk_wallpaper_band_clipped(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    canvas: DirtyRect,
    clip: DirtyRect,
    theme_preset_id: u16,
    variant: WallpaperVariant,
    pixel_format: u16,
) {
    if canvas.is_empty() || stride == 0 {
        return;
    }
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let y0 = usize::from(canvas.y.max(clip.y)).max(b0);
    let y1 = (canvas.bottom().min(clip.bottom()) as usize).min(b1);
    let x0 = usize::from(canvas.x.max(clip.x)).min(stride);
    let x1 = (canvas.right().min(clip.right()) as usize).min(stride);
    if y0 >= y1 || x0 >= x1 {
        return;
    }
    let tok = theme_tokens_by_id(theme_preset_id);
    if variant == WallpaperVariant::SolidOnly {
        let solid = enc_wp_px(tok.surface1, pixel_format);
        for y in y0..y1 {
            let off = (y - b0).saturating_mul(stride);
            if let Some(row) = surface.get_mut(off + x0..off + x1) {
                row.fill(solid);
            }
        }
        return;
    }
    let cw = usize::from(canvas.width).max(1) as u32;
    let ch = usize::from(canvas.height).max(1) as u32;
    let x_shift = if variant == WallpaperVariant::Narrow {
        40u32
    } else {
        0u32
    };
    let low_color = variant == WallpaperVariant::LowColor;
    let raw_layers: &[[u32; 3]; 4] = if theme_preset_id != ConsoleThemePreset::ClaudeDark as u16 {
        &WALLPAPER_DEFAULT_LAYERS
    } else {
        &WALLPAPER_CLAUDE_LAYERS
    };
    let mut layers = [[0u32; 3]; 4];
    let mut li = 0usize;
    while li < 4 {
        let mut sj = 0usize;
        while sj < 3 {
            layers[li][sj] = enc_wp_px(raw_layers[li][sj], pixel_format);
            sj += 1;
        }
        li += 1;
    }
    let calm_px = enc_wp_px(tok.bg_bot, pixel_format);
    // Zero-division Q16 incremental x stepping + Q22 reciprocal curve evaluation (0 divs/pixel).
    let step_x_q16 = (1000u32 << 16) / cw;
    let start_nx_q16 = ((x0 - usize::from(canvas.x)) as u32).saturating_mul(step_x_q16);
    for y in y0..y1 {
        let ny = (((y - usize::from(canvas.y)) as u32).saturating_mul(1000)) / ch;
        let off = (y - b0).saturating_mul(stride);
        let Some(row) = surface.get_mut(off + x0..off + x1) else {
            continue;
        };
        let sky_px = lerp3_q8(&layers[0], ny, 500, RECIP_500_Q16, low_color);
        if ny < 300 {
            row.fill(sky_px);
            continue;
        }
        let mut nx_q16 = start_nx_q16;
        for dst in row.iter_mut() {
            let nx = (nx_q16 >> 16).min(1000);
            nx_q16 = nx_q16.wrapping_add(step_x_q16);
            let inv = 1000 - nx;
            let q = (inv * inv * 4_195) >> 22;
            let d = nx.abs_diff(760);
            let s_y = 560 + ((d * d * 1_398) >> 22);
            let r_y = 460 + ((q * 31_457) >> 16) + (x_shift >> 1);
            let w_y = 300 + ((q * 35_389) >> 16) + x_shift;
            *dst = if ny >= s_y && ny - s_y < 110 {
                lerp3_q8(&layers[3], ny - s_y, 55, RECIP_55_Q16, low_color)
            } else if ny >= r_y {
                lerp3_q8(
                    &layers[2],
                    (ny - r_y).min(320),
                    160,
                    RECIP_160_Q16,
                    low_color,
                )
            } else if ny >= w_y {
                let t = ((ny - w_y).min(380) + ((nx * 13_108) >> 16)).min(380);
                lerp3_q8(&layers[1], t, 190, RECIP_190_Q16, low_color)
            } else {
                sky_px
            };
        }
        if ny >= 880 {
            let fade_a =
                (((120 + (ny - 880).min(120)).saturating_mul(RECIP_360_Q16)) >> 16).min(255) as u8;
            blend_argb32_row_solid_swar(row, calm_px, fade_a);
        }
    }
}
