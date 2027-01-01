//! Anti-aliased, soft drop-shadowed polymorphic cursor rasterizer (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
//!
//! Replaces the legacy 1-bit `10x14` bitmap cursor with analytical Q8 sub-pixel signed-distance
//! coverage + 2px soft translucent shadow + crisp high-contrast outline across `1x/2x/3x` DPI.

use os_abi::cursor_plane::{
    CURSOR_ARROW_SPRITE, CURSOR_SCALE_INV, CURSOR_TONE_ALPHA, integrate_pointer_axis_q16,
    smooth_epp_gain_q8,
};
use os_abi::display_abi::DirtyRect;

use crate::swar_pixel::blend_argb32_scalar;

/// Pointer velocity response curve (zero-FPU Q16.16).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PointerBallisticsProfile {
    /// Strict 1:1 linear mapping with sub-pixel remainder preservation.
    Raw1To1 = 0,
    /// Precision micro-move (`0.75x`), natural mid-speed (`1.0x`), smooth fast flick (`1.5x..2.25x`).
    #[default]
    SmoothEpp = 1,
}

/// Zero-heap Q16.16 sub-pixel pointer ballistics integrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerBallisticsQ16 {
    pub x_q16: i32,
    pub y_q16: i32,
    pub profile: u8,
    /// Sensitivity numerator in Q8 (`256 = 1.0x`, clamped `64..=1024`).
    pub sensitivity_q8: u16,
    pub initialized: bool,
}

impl PointerBallisticsQ16 {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data`.
    pub const ZERO: Self = Self {
        x_q16: 0,
        y_q16: 0,
        profile: 0,
        sensitivity_q8: 0,
        initialized: false,
    };

    #[inline]
    pub fn ensure_init(&mut self, fb_w: u16, fb_h: u16) {
        if !self.initialized {
            self.x_q16 = i32::from(fb_w / 2) << 16;
            self.y_q16 = i32::from(fb_h / 2) << 16;
            self.profile = PointerBallisticsProfile::SmoothEpp as u8;
            self.sensitivity_q8 = 256;
            self.initialized = true;
        }
    }

    #[inline]
    #[must_use]
    pub const fn pixel_pos(&self) -> (u16, u16) {
        let rx = self.x_q16 >> 16;
        let ry = self.y_q16 >> 16;
        let x = if rx < 0 { 0 } else { rx as u16 };
        let y = if ry < 0 { 0 } else { ry as u16 };
        (x, y)
    }

    /// Piecewise smooth Q8 gain multiplier (`256 = 1.0x`) derived from integer speed.
    #[inline]
    #[must_use]
    pub fn gain_q8(&self, dx: i16, dy: i16) -> i32 {
        let base = if self.sensitivity_q8 == 0 {
            256
        } else {
            i32::from(self.sensitivity_q8.clamp(64, 1024))
        };
        if self.profile == PointerBallisticsProfile::Raw1To1 as u8 {
            return base;
        }
        let curve = smooth_epp_gain_q8(dx, dy);
        (curve * base) >> 8
    }

    /// Integrate one relative or absolute pointer delta into Q16.16 viewport coordinates.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn apply_delta(
        &mut self,
        dx: i16,
        dy: i16,
        relative: bool,
        fb_w: u16,
        fb_h: u16,
    ) -> (u16, u16) {
        self.ensure_init(fb_w, fb_h);
        let g = if relative { self.gain_q8(dx, dy) } else { 0 };
        self.x_q16 = integrate_pointer_axis_q16(self.x_q16, dx, fb_w, g, relative);
        self.y_q16 = integrate_pointer_axis_q16(self.y_q16, dy, fb_h, g, relative);
        self.pixel_pos()
    }
}

/// Canonical polymorphic desktop/compositor cursor shapes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorShape {
    #[default]
    Arrow = 0,
    TextIBeam = 1,
    PointerHand = 2,
    ResizeNs = 3,
    Busy = 4,
}

impl CursorShape {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::TextIBeam,
            2 => Self::PointerHand,
            3 => Self::ResizeNs,
            4 => Self::Busy,
            _ => Self::Arrow,
        }
    }

    /// Logical unscaled bounding box `(w, h)` including soft drop shadow margin.
    #[inline]
    #[must_use]
    pub const fn logical_size(self) -> (u16, u16) {
        let _ = self;
        (16, 20)
    }

    /// Exact logical hotspot offset `(hx, hy)` inside `logical_size()`.
    #[inline]
    #[must_use]
    pub const fn hotspot(self) -> (u16, u16) {
        const HOT: [(u8, u8); 5] = [(1, 1), (7, 10), (5, 2), (7, 10), (7, 9)];
        let (hx, hy) = HOT[self as usize];
        (hx as u16, hy as u16)
    }

    /// Screen-space bounding [`DirtyRect`] anchored at pointer hotspot `(px, py)` at `scale`.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn bounds_rect(self, px: u16, py: u16, scale: u16) -> DirtyRect {
        let s = if scale == 0 {
            1
        } else if scale > 3 {
            3
        } else {
            scale
        };
        let (lw, lh) = self.logical_size();
        let (hx, hy) = self.hotspot();
        DirtyRect {
            x: px.saturating_sub(hx.saturating_mul(s)),
            y: py.saturating_sub(hy.saturating_mul(s)),
            width: lw.saturating_mul(s),
            height: lh.saturating_mul(s),
        }
    }
}

// 4x4 supersampled 16x20 4-bit-per-pixel anti-aliased + 2px soft drop-shadow cursor sprites.
// Tone table (nibble 0..=10):
//   0 = transparent
//   1..=3 = soft shadow (12%, 26%, 42% black)
//   4..=6 = anti-aliased dark outline (30%, 65%, 100%)
//   7..=10 = anti-aliased outline-to-fill edge (25%, 50%, 75%, 100% fill)
const CURSOR_SPRITES: [[u8; 160]; 5] = [
    // Arrow (SSOT from `os_abi::cursor_plane::CURSOR_ARROW_SPRITE`)
    CURSOR_ARROW_SPRITE,
    // TextIBeam
    [
        0x00, 0x00, 0x44, 0x44, 0x44, 0x04, 0x00, 0x00, 0x00, 0x50, 0x66, 0x66, 0x66, 0x56, 0x01,
        0x00, 0x00, 0x64, 0xAA, 0xAA, 0xAA, 0x6A, 0x14, 0x00, 0x00, 0x60, 0x77, 0xA8, 0x78, 0x67,
        0x23, 0x01, 0x00, 0x20, 0x44, 0xA7, 0x47, 0x34, 0x33, 0x01, 0x00, 0x20, 0x43, 0xA7, 0x47,
        0x33, 0x23, 0x00, 0x00, 0x10, 0x42, 0xA7, 0x47, 0x23, 0x12, 0x00, 0x00, 0x00, 0x40, 0xA7,
        0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40,
        0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00,
        0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00,
        0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00,
        0x00, 0x50, 0x55, 0xA7, 0x57, 0x55, 0x00, 0x00, 0x00, 0x64, 0x99, 0xA9, 0x99, 0x69, 0x14,
        0x00, 0x00, 0x60, 0x88, 0x88, 0x88, 0x68, 0x23, 0x00, 0x00, 0x40, 0x55, 0x55, 0x55, 0x45,
        0x33, 0x01, 0x00, 0x20, 0x33, 0x33, 0x33, 0x33, 0x23, 0x01,
    ],
    // PointerHand
    [
        0x00, 0x40, 0x66, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA7, 0x57, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x50, 0xA9, 0x59, 0x13, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x59, 0x23, 0x00,
        0x00, 0x00, 0x00, 0x50, 0xA9, 0x69, 0x24, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x69, 0x67,
        0x45, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x99, 0x7A, 0x67, 0x14, 0x00, 0x00, 0x64, 0xA9, 0x99,
        0x9A, 0x8A, 0x25, 0x01, 0x50, 0x66, 0xA9, 0x9A, 0x9A, 0x8A, 0x35, 0x02, 0x64, 0xAA, 0xA9,
        0xAA, 0x9A, 0x8A, 0x35, 0x02, 0x60, 0xA9, 0xAA, 0xAA, 0xAA, 0x8A, 0x35, 0x02, 0x50, 0xA6,
        0xAA, 0xAA, 0xAA, 0x8A, 0x35, 0x02, 0x20, 0x85, 0xAA, 0xAA, 0xAA, 0x7A, 0x35, 0x02, 0x10,
        0x64, 0xA9, 0xAA, 0xAA, 0x9A, 0x36, 0x02, 0x00, 0x42, 0x96, 0xAA, 0xAA, 0xAA, 0x46, 0x02,
        0x00, 0x21, 0x64, 0xA9, 0xAA, 0x9A, 0x36, 0x13, 0x00, 0x10, 0x42, 0x96, 0xAA, 0x7A, 0x35,
        0x13, 0x00, 0x00, 0x21, 0x65, 0x87, 0x56, 0x33, 0x12, 0x00, 0x00, 0x10, 0x33, 0x55, 0x34,
        0x33, 0x02, 0x00, 0x00, 0x00, 0x31, 0x33, 0x33, 0x23, 0x01,
    ],
    // ResizeNs
    [
        0x00, 0x00, 0x00, 0x65, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x97, 0x57, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x64, 0xA9, 0x69, 0x14, 0x00, 0x00, 0x00, 0x40, 0x96, 0xAA, 0x9A, 0x46,
        0x01, 0x00, 0x00, 0x60, 0xA9, 0xA9, 0xA9, 0x69, 0x02, 0x00, 0x00, 0x74, 0x8A, 0xA7, 0x87,
        0x7A, 0x24, 0x00, 0x00, 0x61, 0x67, 0xA7, 0x67, 0x67, 0x33, 0x01, 0x00, 0x31, 0x54, 0xA7,
        0x57, 0x34, 0x33, 0x01, 0x00, 0x20, 0x53, 0xA7, 0x57, 0x33, 0x23, 0x01, 0x00, 0x10, 0x52,
        0xA7, 0x57, 0x23, 0x12, 0x00, 0x00, 0x00, 0x50, 0xA7, 0x57, 0x13, 0x00, 0x00, 0x00, 0x00,
        0x50, 0xA7, 0x57, 0x13, 0x00, 0x00, 0x00, 0x50, 0x66, 0xA7, 0x67, 0x56, 0x00, 0x00, 0x00,
        0x64, 0x79, 0xA7, 0x77, 0x69, 0x14, 0x00, 0x00, 0x64, 0x9A, 0xA7, 0x97, 0x6A, 0x24, 0x01,
        0x00, 0x51, 0xA7, 0xAA, 0xAA, 0x57, 0x33, 0x01, 0x00, 0x21, 0x85, 0xAA, 0x8A, 0x35, 0x33,
        0x01, 0x00, 0x20, 0x63, 0xA8, 0x68, 0x33, 0x23, 0x00, 0x00, 0x00, 0x42, 0x76, 0x46, 0x33,
        0x12, 0x00, 0x00, 0x00, 0x20, 0x43, 0x33, 0x23, 0x01, 0x00,
    ],
    // Busy
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x54, 0x65, 0x55, 0x04, 0x00, 0x00, 0x00, 0x50, 0x86, 0x99, 0x89, 0x56,
        0x01, 0x00, 0x00, 0x75, 0xAA, 0xAA, 0xAA, 0x7A, 0x15, 0x00, 0x50, 0xA7, 0x9A, 0x78, 0x98,
        0xAA, 0x57, 0x02, 0x64, 0xAA, 0x69, 0x55, 0x65, 0xA9, 0x6A, 0x14, 0x85, 0x9A, 0x46, 0x65,
        0x45, 0x96, 0x8A, 0x25, 0x95, 0x8A, 0x55, 0x98, 0x58, 0x85, 0x9A, 0x35, 0x96, 0x7A, 0x65,
        0xA9, 0x69, 0x75, 0x9A, 0x36, 0x95, 0x8A, 0x55, 0x98, 0x58, 0x85, 0x9A, 0x35, 0x85, 0x9A,
        0x46, 0x65, 0x45, 0x96, 0x8A, 0x35, 0x64, 0xAA, 0x69, 0x55, 0x65, 0xA9, 0x6A, 0x34, 0x51,
        0xA7, 0x9A, 0x78, 0x98, 0xAA, 0x57, 0x33, 0x21, 0x75, 0xAA, 0xAA, 0xAA, 0x7A, 0x35, 0x33,
        0x20, 0x53, 0x86, 0x99, 0x89, 0x56, 0x33, 0x23, 0x00, 0x32, 0x54, 0x65, 0x55, 0x34, 0x33,
        0x12, 0x00, 0x21, 0x33, 0x33, 0x33, 0x33, 0x23, 0x01, 0x00, 0x00, 0x21, 0x33, 0x33, 0x23,
        0x12, 0x00, 0x00, 0x00, 0x00, 0x21, 0x22, 0x11, 0x00, 0x00,
    ],
];

const TONE_ALPHA: [u8; 16] = CURSOR_TONE_ALPHA;

/// Render a polymorphic AA soft-shadowed cursor directly into a `64x64` RGBA8888 hardware
/// cursor tile (VirtIO-GPU `UPDATE_CURSOR`, zero heap, zero FPU).
/// Returns `(hotspot_x, hotspot_y)` in tile coordinates.
#[cfg_attr(target_os = "none", inline(never))]
pub fn rasterize_hw_cursor_rgba64(
    shape: CursorShape,
    scale: u16,
    outline_px: u32,
    fill_px: u32,
    tile_out: &mut [u32; 64 * 64],
) -> (u16, u16) {
    tile_out.fill(0);
    let s = u32::from(scale.clamp(1, 3));
    let inv = CURSOR_SCALE_INV[s as usize];
    let (bx, by) = shape.hotspot();
    let (hx, hy) = (
        bx.saturating_mul(s as u16).min(63),
        by.saturating_mul(s as u16).min(63),
    );
    let w = (16 * s).min(64);
    let h = (20 * s).min(64);
    let sprite = &CURSOR_SPRITES[shape as usize];
    let mut py = 0u32;
    while py < h {
        let row = ((py * inv) >> 8).min(19) as usize;
        let row_off = (py as usize) * 64;
        let mut px = 0u32;
        while px < w {
            let col = ((px * inv) >> 8).min(15) as usize;
            let tone = usize::from((sprite[row * 8 + (col >> 1)] >> ((col & 1) << 2)) & 0xF);
            let a = TONE_ALPHA[tone];
            if a != 0 {
                let rgb = if tone > 6 {
                    blend_argb32_scalar(outline_px, fill_px, a)
                } else if tone > 3 {
                    outline_px
                } else {
                    0
                };
                let alpha_out = if tone > 6 { 0xFFu32 } else { u32::from(a) };
                tile_out[row_off + px as usize] = (alpha_out << 24) | (rgb & 0x00FF_FFFF);
            }
            px += 1;
        }
        py += 1;
    }
    (hx, hy)
}

/// Composite a 4x4-supersampled anti-aliased, soft drop-shadowed cursor onto a band surface
/// anchored at hotspot `(cursor_x, cursor_y)`. Zero heap, zero FPU, compact bare-metal `.text`.
// ALLOW_REASON: bare-metal zero-heap band rasterizer takes explicit bounds and palette colors directly.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_cursor_aa_band(
    shape: CursorShape,
    cursor_x: u16,
    cursor_y: u16,
    surface: &mut [u32],
    fb_w: u16,
    fb_stride: usize,
    band_y_origin: u16,
    band_height_px: u16,
    scale: u16,
    outline_px: u32,
    fill_px: u32,
) {
    let s = u32::from(scale.clamp(1, 3));
    let inv = CURSOR_SCALE_INV[s as usize];
    let rect = shape.bounds_rect(cursor_x, cursor_y, s as u16);
    let b0 = u32::from(band_y_origin);
    let ry0 = u32::from(rect.y);
    let rx0 = u32::from(rect.x);
    let y0 = ry0.max(b0);
    let y1 = (ry0 + 20 * s).min(b0 + u32::from(band_height_px));
    let x1 = (rx0 + 16 * s).min(u32::from(fb_w));
    if y0 >= y1 || rx0 >= x1 {
        return;
    }
    let sprite = &CURSOR_SPRITES[shape as usize];
    let mut row_off = ((y0 - b0) as usize) * fb_stride;
    for py in y0..y1 {
        let row = (((py - ry0) * inv) >> 8).min(19) as usize;
        for px in rx0..x1 {
            let col = (((px - rx0) * inv) >> 8).min(15) as usize;
            let tone = usize::from((sprite[row * 8 + (col >> 1)] >> ((col & 1) << 2)) & 0xF);
            let a = TONE_ALPHA[tone];
            if a != 0
                && let Some(dst) = surface.get_mut(row_off + px as usize)
            {
                let d = if tone > 6 { outline_px } else { *dst };
                let over = if tone > 6 {
                    fill_px
                } else if tone > 3 {
                    outline_px
                } else {
                    0
                };
                *dst = blend_argb32_scalar(d, over, a);
            }
        }
        row_off += fb_stride;
    }
}
