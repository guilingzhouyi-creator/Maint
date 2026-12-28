//! Resolution-independent band-staged chrome, gradient canvas, and scaled glyph rasterizer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Shared by `os-desktop-bin` (empty gradient canvas, zero-telemetry bottom bar, `Win+X` 3-item
//! dark menu) and windowed `os-console-bin` (window border + title bar).

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::display_abi::{DirtyRect, encode_pixel};

use crate::glyph_font::ascii_glyph_8x16_ref;
use crate::swar_pixel::{blend_argb32_row_solid_swar, box_blur_horizontal_u32};

/// Intra-window glass/tint/solid rect fill over pixels ALREADY present in `surface`.
///
/// Strictly honors `material` (caller must derive it via `EffectiveAppearanceSnapshot::effective_material(true, false)`
/// so Layer 2 `PolicyLocked` or `Solid` always renders opaque with zero fake transparency).
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates and material directly.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn blend_or_fill_rect_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    rect: DirtyRect,
    px: u32,
    material: BackdropMaterial,
    opacity_permille: u16,
    blur_radius_step: u8,
) {
    if rect.is_empty() || stride == 0 {
        return;
    }
    if material == BackdropMaterial::Solid || opacity_permille >= 1000 {
        fill_rect_band(surface, stride, band_y, band_h, rect, px);
        return;
    }
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let y0 = usize::from(rect.y).max(b0);
    let y1 = (rect.bottom() as usize).min(b1);
    if y0 >= y1 {
        return;
    }
    let x0 = usize::from(rect.x).min(stride);
    let x1 = (rect.right() as usize).min(stride);
    if x0 >= x1 {
        return;
    }
    let alpha_q8 = ((u32::from(opacity_permille.clamp(500, 1000)) * 255) / 1000) as u8;
    let do_blur = matches!(
        material,
        BackdropMaterial::Acrylic | BackdropMaterial::LiquidGlass
    ) && blur_radius_step > 0;
    let blur_r = blur_radius_step.min(4);
    let mut tmp = [0u32; 512];
    for y in y0..y1 {
        let off = (y - b0).saturating_mul(stride);
        if let Some(row) = surface.get_mut(off + x0..off + x1) {
            if do_blur && row.len() <= 512 {
                let n = row.len();
                tmp[..n].copy_from_slice(row);
                box_blur_horizontal_u32(&tmp[..n], row, blur_r);
            }
            blend_argb32_row_solid_swar(row, px, alpha_q8);
        }
    }
}

/// Fill the intersection of `rect` with the active scanline band `[band_y, band_y + band_h)`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn fill_rect_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    rect: DirtyRect,
    px: u32,
) {
    if rect.is_empty() || stride == 0 {
        return;
    }
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let y0 = usize::from(rect.y).max(b0);
    let y1 = (rect.bottom() as usize).min(b1);
    if y0 >= y1 {
        return;
    }
    let x0 = usize::from(rect.x).min(stride);
    let x1 = (rect.right() as usize).min(stride);
    if x0 >= x1 {
        return;
    }
    for y in y0..y1 {
        let off = (y - b0).saturating_mul(stride);
        if let Some(row) = surface.get_mut(off + x0..off + x1) {
            row.fill(px);
        }
    }
}

/// Draw a 1..=4 px rectangular border around `rect` clipped to the active band.
pub fn stroke_rect_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    rect: DirtyRect,
    thickness: u16,
    px: u32,
) {
    let t = thickness.max(1);
    if rect.width < t.saturating_mul(2) || rect.height < t.saturating_mul(2) {
        fill_rect_band(surface, stride, band_y, band_h, rect, px);
        return;
    }
    // Top, bottom, left, right borders
    fill_rect_band(
        surface,
        stride,
        band_y,
        band_h,
        DirtyRect {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: t,
        },
        px,
    );
    fill_rect_band(
        surface,
        stride,
        band_y,
        band_h,
        DirtyRect {
            x: rect.x,
            y: rect.y + rect.height - t,
            width: rect.width,
            height: t,
        },
        px,
    );
    fill_rect_band(
        surface,
        stride,
        band_y,
        band_h,
        DirtyRect {
            x: rect.x,
            y: rect.y + t,
            width: t,
            height: rect.height - t * 2,
        },
        px,
    );
    fill_rect_band(
        surface,
        stride,
        band_y,
        band_h,
        DirtyRect {
            x: rect.x + rect.width - t,
            y: rect.y + t,
            width: t,
            height: rect.height - t * 2,
        },
        px,
    );
}

/// Draw ASCII bytes at `(x, y)` with integer scale (`1` or `2`, crisp pixel-doubling for 4K)
/// clipped safely to `[band_y, band_y + band_h)` and `max_x`.
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
#[allow(clippy::too_many_arguments)]
pub fn draw_ascii_bytes_scaled_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    x: u16,
    y: u16,
    max_x: u16,
    text: &[u8],
    fg_px: u32,
    bg_px: u32,
    scale: u16,
) {
    let s = usize::from(scale.clamp(1, 2));
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let gy0 = usize::from(y);
    let glyph_h = 16 * s;
    let glyph_w = 8 * s;
    if gy0 >= b1 || gy0.saturating_add(glyph_h) <= b0 {
        return;
    }
    let limit_x = usize::from(max_x).min(stride);
    let y0 = gy0.max(b0);
    let y1 = gy0.saturating_add(glyph_h).min(b1);
    let (y_start, y_end, rel_y) = (y0 - gy0, y1 - gy0, y0 - b0);
    let mut cx = usize::from(x);
    for &ch in text {
        if cx.saturating_add(glyph_w) > limit_x {
            break;
        }
        let _ = crate::scaled_raster::raster_glyph_scaled_band(
            surface,
            stride,
            cx,
            rel_y,
            y_start,
            y_end,
            glyph_w,
            glyph_h,
            (s * 2) as u8,
            ascii_glyph_8x16_ref(ch),
            bg_px,
            fg_px,
        );
        cx += glyph_w;
    }
}

/// Draw an ASCII string at `(x, y)` with integer scale (`1` or `2`, crisp pixel-doubling for 4K)
/// clipped safely to `[band_y, band_y + band_h)` and `max_x`.
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
#[allow(clippy::too_many_arguments)]
pub fn draw_ascii_scaled_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    x: u16,
    y: u16,
    max_x: u16,
    text: &str,
    fg_px: u32,
    bg_px: u32,
    scale: u16,
) {
    draw_ascii_bytes_scaled_band(
        surface,
        stride,
        band_y,
        band_h,
        x,
        y,
        max_x,
        text.as_bytes(),
        fg_px,
        bg_px,
        scale,
    );
}

/// Pure mathematical per-scanline vertical gradient for the empty Win11-style desktop canvas
/// (zero bitmap RAM/ELF bloat, supports arbitrary 720p/1080p/2K/4K+ resolutions).
// ALLOW_REASON: zero-alloc band rasterizer takes explicit geometry and RGB endpoints.
#[allow(clippy::too_many_arguments)]
pub fn draw_desktop_gradient_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    canvas: DirtyRect,
    top_rgb: u32,
    bot_rgb: u32,
    pixel_format: u16,
) {
    if canvas.is_empty() || stride == 0 {
        return;
    }
    let b0 = usize::from(band_y);
    let b1 = b0.saturating_add(usize::from(band_h));
    let y0 = usize::from(canvas.y).max(b0);
    let y1 = (canvas.bottom() as usize).min(b1);
    let x0 = usize::from(canvas.x).min(stride);
    let x1 = (canvas.right() as usize).min(stride);
    if y0 >= y1 || x0 >= x1 {
        return;
    }
    let ch = usize::from(canvas.height).max(1);
    let (r0, g0, b_0) = (
        (top_rgb >> 16) & 0xFF,
        (top_rgb >> 8) & 0xFF,
        top_rgb & 0xFF,
    );
    let (r1, g1, b_1) = (
        (bot_rgb >> 16) & 0xFF,
        (bot_rgb >> 8) & 0xFF,
        bot_rgb & 0xFF,
    );
    for y in y0..y1 {
        let t = (y - usize::from(canvas.y)) as u32;
        let denom = ch as u32;
        let r = (r0 * (denom - t) + r1 * t) / denom;
        let g = (g0 * (denom - t) + g1 * t) / denom;
        let b = (b_0 * (denom - t) + b_1 * t) / denom;
        let px = encode_pixel((r << 16) | (g << 8) | b, pixel_format);
        let off = (y - b0).saturating_mul(stride);
        if let Some(row) = surface.get_mut(off + x0..off + x1) {
            row.fill(px);
        }
    }
}

/// Draw crisp scaled window chrome (1..=2 px focus border + scaled title bar) inside a
/// window-local `[0..win_w, 0..win_h)` client surface band.
// ALLOW_REASON: zero-alloc band rasterizer accepts scalar geometry and encoded palette pixels.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_window_chrome_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    win_w: u16,
    win_h: u16,
    title: &str,
    scale: u16,
    bar_px: u32,
    border_px: u32,
    fg_px: u32,
) -> u16 {
    let s = scale.clamp(1, 2);
    let title_h = crate::layout_geom::ChromeSizeMetrics::for_scale(
        s,
        crate::layout_geom::WindowEdgeMode::Floating,
        false,
    )
    .title_bar_h
    .min(win_h / 4);
    let bar_rect = DirtyRect {
        x: 0,
        y: 0,
        width: win_w,
        height: title_h,
    };
    fill_rect_band(surface, stride, band_y, band_h, bar_rect, bar_px);
    let pad_x = 10u16.saturating_mul(s);
    let text_y = title_h.saturating_sub(16u16.saturating_mul(s)) / 2;
    draw_ascii_scaled_band(
        surface,
        stride,
        band_y,
        band_h,
        pad_x,
        text_y,
        win_w.saturating_sub(pad_x),
        title,
        fg_px,
        bar_px,
        s,
    );
    stroke_rect_band(
        surface,
        stride,
        band_y,
        band_h,
        DirtyRect {
            x: 0,
            y: 0,
            width: win_w,
            height: win_h,
        },
        s,
        border_px,
    );
    title_h
}
