//! Pure-integer `4x4` supersampled quarter-circle SDF rounded corners & focused/blurred
//! Specular Rim rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
//!
//! Strictly single-window (no tabs): honors `SurfaceAppearanceSpec::corner_radius_px` (`0|4|8|12`).

use os_abi::display_abi::DirtyRect;

use crate::swar_pixel::blend_argb32_scalar;

/// Compute exact 4x4 supersampled quarter-circle coverage (`0..=255` Q8) at corner pixel `(dx, dy)`
/// measured inward from the rectangle corner (`0 <= dx, dy < r`).
const fn sdf_corner_cov_q8(dx: usize, dy: usize, r: usize) -> u8 {
    if r == 0 || dx >= r || dy >= r {
        return 255;
    }
    // Scale by 8 so subpixel centers (sx, sy in 0..4) sit at 8*d + 2*s + 1 and center is 8*r.
    let c = (r * 8) as i32;
    let r2 = c * c;
    let mut hits = 0u32;
    let mut sy = 0usize;
    while sy < 4 {
        let py = (dy * 8 + sy * 2 + 1) as i32 - c;
        let py2 = py * py;
        let mut sx = 0usize;
        while sx < 4 {
            let px = (dx * 8 + sx * 2 + 1) as i32 - c;
            if px * px + py2 <= r2 {
                hits += 1;
            }
            sx += 1;
        }
        sy += 1;
    }
    ((hits * 255 + 8) / 16) as u8
}

const fn build_lut<const R: usize, const N: usize>() -> [u8; N] {
    let mut out = [255u8; N];
    let mut dy = 0usize;
    while dy < R {
        let mut dx = 0usize;
        while dx < R {
            out[dy * R + dx] = sdf_corner_cov_q8(dx, dy, R);
            dx += 1;
        }
        dy += 1;
    }
    out
}

/// Precomputed `4x4` integer SDF alpha LUTs for supported `corner_radius_px` values (`4|8|12`).
pub const CORNER_SDF_R4: [u8; 16] = build_lut::<4, 16>();
pub const CORNER_SDF_R8: [u8; 64] = build_lut::<8, 64>();
pub const CORNER_SDF_R12: [u8; 144] = build_lut::<12, 144>();

/// Look up integer SDF interior coverage (`0` = outside, `255` = inside) for `radius` (`0|4|8|12`).
#[inline]
#[must_use]
pub const fn corner_alpha_q8(dx: usize, dy: usize, radius: u8) -> u8 {
    match radius {
        4 if dx < 4 && dy < 4 => CORNER_SDF_R4[dy * 4 + dx],
        8 if dx < 8 && dy < 8 => CORNER_SDF_R8[dy * 8 + dx],
        12 if dx < 12 && dy < 12 => CORNER_SDF_R12[dy * 12 + dx],
        _ => 255,
    }
}

/// Normalize arbitrary radius into the canonical `{0, 4, 8, 12}` envelope.
#[inline]
#[must_use]
pub const fn normalize_corner_radius(radius: u8) -> u8 {
    let step = radius >> 2;
    if step > 3 { 12 } else { step << 2 }
}

/// Apply integer SDF anti-aliased rounded corners to `rect` inside `[band_y, band_y + band_h)`,
/// blending corner exterior pixels smoothly toward `outer_bg_px` (0 work when `radius == 0`).
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn apply_rounded_corners_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    rect: DirtyRect,
    radius_px: u8,
    outer_bg_px: u32,
) {
    let r = usize::from(normalize_corner_radius(radius_px));
    if r == 0
        || rect.is_empty()
        || stride == 0
        || usize::from(rect.width) < r * 2
        || usize::from(rect.height) < r * 2
    {
        return;
    }
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let rx0 = usize::from(rect.x);
    let rx1 = (rect.right() as usize).min(stride);
    let ry0 = usize::from(rect.y);
    let ry1 = rect.bottom() as usize;
    if rx1 <= rx0 + r * 2 || ry1 <= ry0 + r * 2 {
        return;
    }
    let y0 = ry0.max(b0);
    let y1 = ry1.min(b1);
    for y in y0..y1 {
        let dy = if y < ry0 + r {
            y - ry0
        } else if y + r >= ry1 {
            ry1 - 1 - y
        } else {
            continue;
        };
        let off = (y - b0).saturating_mul(stride);
        if off + rx1 > surface.len() {
            continue;
        }
        for dx in 0..r {
            let cov = corner_alpha_q8(dx, dy, r as u8);
            if cov == 255 {
                break;
            }
            for x in [off + rx0 + dx, off + rx1 - 1 - dx] {
                surface[x] = if cov == 0 {
                    outer_bg_px
                } else {
                    blend_argb32_scalar(outer_bg_px, surface[x], cov)
                };
            }
        }
    }
}

/// Draw a focused/blurred differentiated 1px inner Specular Rim along the top edge of `rect`,
/// inset cleanly by `corner_radius_px` so it never bleeds past rounded corners.
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_specular_rim_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    rect: DirtyRect,
    radius_px: u8,
    border_px: u16,
    rim_px: u32,
    focused: bool,
) {
    if rect.is_empty() || stride == 0 {
        return;
    }
    let inset_x = usize::from(normalize_corner_radius(radius_px)).max(usize::from(border_px));
    let rim_y = usize::from(rect.y).saturating_add(usize::from(border_px.max(1)));
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    if rim_y < b0 || rim_y >= b1 || rim_y >= rect.bottom() as usize {
        return;
    }
    let x0 = usize::from(rect.x).saturating_add(inset_x).min(stride);
    let x1 = (rect.right() as usize).saturating_sub(inset_x).min(stride);
    if x0 >= x1 {
        return;
    }
    let alpha_q8 = if focused { 72 } else { 26 };
    let off = (rim_y - b0).saturating_mul(stride);
    if let Some(row) = surface.get_mut(off + x0..off + x1) {
        crate::swar_pixel::blend_argb32_row_solid_swar(row, rim_px, alpha_q8);
    }
}
