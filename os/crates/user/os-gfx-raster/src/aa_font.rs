//! Smooth A8 linear-light anti-aliased multi-size glyph rasterizer (`10x20`, `12x24`, `16x32`,
//! `24x48`) synthesized zero-heap & zero-extra-`.rodata` from the canonical 8x16 glyph atlas
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 FPU).
//!
//! Uses 4x4 subpixel area-box integration combined with EPX/Scale2x-style continuous diagonal
//! corner beveling so angled strokes (`/`, `\`, `A`, `V`, `W`, `X`, `>`, `0`, `8`) render
//! smoothly without staircase artifacts while vertical/horizontal stems remain razor-sharp.

use crate::glyph_font::ascii_glyph_8x16_ref;
use crate::linear_color::{blend_swar_lin12_q8, rgb_to_swar_lin12, swar_lin12_to_rgb_biased};
use crate::scaled_raster::BG_TRANSPARENT;

/// First printable ASCII codepoint baked in [`PrebakedAsciiA8Atlas`].
pub const ASCII_ATLAS_FIRST: u16 = 0x20;
/// Number of printable ASCII glyphs (`0x20..=0x7F`) baked in [`PrebakedAsciiA8Atlas`].
pub const ASCII_ATLAS_COUNT: usize = 96;
/// Maximum cell width supported by [`PrebakedAsciiA8Atlas`] (`16` = 4K 2x cell).
pub const ASCII_ATLAS_MAX_CELL_W: usize = 16;
/// Maximum cell height supported by [`PrebakedAsciiA8Atlas`] (`32` = 4K 2x cell).
pub const ASCII_ATLAS_MAX_CELL_H: usize = 32;
/// Maximum byte stride per glyph inside [`PrebakedAsciiA8Atlas`] (`16 * 32 = 512 B`).
pub const ASCII_ATLAS_GLYPH_STRIDE_MAX: usize = ASCII_ATLAS_MAX_CELL_W * ASCII_ATLAS_MAX_CELL_H;
/// Total `.bss` capacity of [`PrebakedAsciiA8Atlas`] (`96 * 512 = 49,152 B` = 48 KiB; `27.0 KiB` active at 12x24).
pub const ASCII_ATLAS_POOL_BYTES: usize = ASCII_ATLAS_COUNT * ASCII_ATLAS_GLYPH_STRIDE_MAX;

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

/// Precomputed 17-entry 12-bit linear-light sRGB blend ramp for 4x4 coverage steps `0..=16` (`68 B`).
/// Built once per `(fg, bg)` color run so inner glyph rasterization does 0 divisions & 0 gamma math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinearAaRamp17(pub [u32; 17]);

impl LinearAaRamp17 {
    pub const ZERO: Self = Self([0; 17]);

    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn build(bg: u32, fg: u32) -> Self {
        let mut out = [bg; 17];
        out[16] = fg;
        let bg_lin = rgb_to_swar_lin12(bg);
        let fg_lin = rgb_to_swar_lin12(fg);
        let mut h = 1usize;
        while h < 16 {
            let alpha = ((h as u32 * 255 + 8) >> 4) as u8;
            out[h] = swar_lin12_to_rgb_biased(blend_swar_lin12_q8(bg_lin, fg_lin, alpha), 8);
            h += 1;
        }
        Self(out)
    }
}

/// Zero-heap, zero-`.data` L1/L2-resident pre-baked smooth A8 ASCII glyph atlas (`0x20..=0x7F`).
/// Bakes all 96 ASCII glyphs ONCE per `(cell_w, cell_h)` with hoisted coordinate tables (`144` divs
/// total at `12x24` instead of `25.8M` divs/frame) so per-pixel rendering is a single A8 + ramp load.
#[repr(C)]
pub struct PrebakedAsciiA8Atlas {
    cell_w: u16,
    cell_h: u16,
    glyph_stride: u16,
    valid: bool,
    masks: [u8; ASCII_ATLAS_POOL_BYTES],
}

impl PrebakedAsciiA8Atlas {
    // ALLOW_REASON: const ZERO initializer is placed directly into static `.bss` (`SHT_NOBITS`, zero stack copy).
    #[allow(clippy::large_stack_arrays)]
    pub const ZERO: Self = Self {
        cell_w: 0,
        cell_h: 0,
        glyph_stride: 0,
        valid: false,
        masks: [0; ASCII_ATLAS_POOL_BYTES],
    };

    #[inline]
    #[must_use]
    pub const fn cell_dims(&self) -> (usize, usize) {
        (self.cell_w as usize, self.cell_h as usize)
    }

    #[inline]
    #[must_use]
    pub const fn is_ready_for(&self, cell_w: usize, cell_h: usize) -> bool {
        self.valid && self.cell_w as usize == cell_w && self.cell_h as usize == cell_h
    }

    #[inline]
    #[must_use]
    pub const fn active_bytes(&self) -> usize {
        if self.valid {
            ASCII_ATLAS_COUNT * (self.glyph_stride as usize)
        } else {
            0
        }
    }

    /// Ensure all 96 printable ASCII glyphs are baked for `(cell_w, cell_h)`. Returns `true` when ready.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn ensure_baked(&mut self, cell_w: usize, cell_h: usize) -> bool {
        if cell_w == 0
            || cell_h == 0
            || cell_w > ASCII_ATLAS_MAX_CELL_W
            || cell_h > ASCII_ATLAS_MAX_CELL_H
        {
            return false;
        }
        if self.is_ready_for(cell_w, cell_h) {
            return true;
        }
        const SUB: [usize; 4] = [1, 3, 5, 7];
        let mut ux_tbl = [[0i32; 4]; ASCII_ATLAS_MAX_CELL_W];
        let mut uy_tbl = [[0i32; 4]; ASCII_ATLAS_MAX_CELL_H];
        let cw8 = cell_w * 8;
        let ch8 = cell_h * 8;
        let mut dx = 0usize;
        while dx < cell_w {
            let mut si = 0usize;
            while si < 4 {
                ux_tbl[dx][si] = (((dx * 8 + SUB[si]) * (8 * 256)) / cw8) as i32;
                si += 1;
            }
            dx += 1;
        }
        let mut dy = 0usize;
        while dy < cell_h {
            let mut si = 0usize;
            while si < 4 {
                uy_tbl[dy][si] = (((dy * 8 + SUB[si]) * (16 * 256)) / ch8) as i32;
                si += 1;
            }
            dy += 1;
        }
        let stride = cell_w * cell_h;
        let mut gi = 0usize;
        while gi < ASCII_ATLAS_COUNT {
            let bits = ascii_glyph_8x16_ref((ASCII_ATLAS_FIRST as usize + gi) as u8);
            let base = gi * stride;
            let mut y = 0usize;
            while y < cell_h {
                let row_off = base + y * cell_w;
                let uy_row = &uy_tbl[y];
                let mut x = 0usize;
                while x < cell_w {
                    let ux_col = &ux_tbl[x];
                    let mut hits = 0u32;
                    let mut sy_i = 0usize;
                    while sy_i < 4 {
                        let uy = uy_row[sy_i];
                        let mut sx_i = 0usize;
                        while sx_i < 4 {
                            if sample_glyph_subpixel(bits, ux_col[sx_i], uy) {
                                hits += 1;
                            }
                            sx_i += 1;
                        }
                        sy_i += 1;
                    }
                    self.masks[row_off + x] = if hits == 0 {
                        0
                    } else if hits >= 16 {
                        255
                    } else {
                        ((hits * 255 + 8) >> 4) as u8
                    };
                    x += 1;
                }
                y += 1;
            }
            gi += 1;
        }
        self.cell_w = cell_w as u16;
        self.cell_h = cell_h as u16;
        self.glyph_stride = stride as u16;
        self.valid = true;
        true
    }

    /// O(1) slice lookup of the pre-baked `cell_w x cell_h` A8 mask for printable ASCII `cp`.
    #[inline]
    #[must_use]
    pub fn glyph_mask(&self, cp: u16) -> Option<&[u8]> {
        if !self.valid || cp < ASCII_ATLAS_FIRST {
            return None;
        }
        let idx = usize::from(cp - ASCII_ATLAS_FIRST);
        if idx >= ASCII_ATLAS_COUNT {
            return None;
        }
        let stride = usize::from(self.glyph_stride);
        let start = idx * stride;
        self.masks.get(start..start + stride)
    }
}

/// Unified zero-copy A8 glyph atlas reference backed either by a process-local `.bss` atlas or
/// by `FONTD`'s 96 KiB hardware-`RO+NX` shared physical page (`KERN_ASSET_FONT_RO_VA`).
#[derive(Clone, Copy)]
pub enum GlyphAtlasRef<'a> {
    Local(&'a PrebakedAsciiA8Atlas),
    SharedRo(os_abi::swapchain_abi::SharedGlyphAtlasRef<'a>),
}

impl<'a> GlyphAtlasRef<'a> {
    #[inline]
    #[must_use]
    pub const fn is_ready_for(&self, cell_w: usize, cell_h: usize) -> bool {
        match *self {
            Self::Local(a) => a.is_ready_for(cell_w, cell_h),
            Self::SharedRo(s) => s.is_ready_for(cell_w, cell_h),
        }
    }

    #[inline]
    #[must_use]
    pub fn glyph_mask(&self, cp: u16) -> Option<&'a [u8]> {
        match *self {
            Self::Local(a) => a.glyph_mask(cp),
            Self::SharedRo(s) => s.glyph_mask(cp),
        }
    }
}

/// Zero-division band blit of a pre-baked `cell_w x cell_h` A8 glyph mask with optional SIMD row ops.
#[cfg_attr(target_os = "none", inline(never))]
// ALLOW_REASON: bare-metal pre-baked A8 glyph blit accepts flat scalar coordinates without heap structs.
#[allow(clippy::too_many_arguments)]
pub fn raster_glyph_a8_slice_band_ops(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    cell_w: usize,
    mask: &[u8],
    bg: u32,
    fg: u32,
    ramp: &LinearAaRamp17,
    simd_ops: Option<crate::swar_pixel::RowSimdOps>,
) -> u64 {
    let transparent = bg == BG_TRANSPARENT;
    let fg_lin = if transparent && simd_ops.is_none() {
        rgb_to_swar_lin12(fg)
    } else {
        0
    };
    let mut drawn = 0u64;
    let mut r = y_start;
    while r < y_end {
        let m_off = r * cell_w;
        let off = (rel_y + (r - y_start)) * stride + px;
        if let (Some(dst), Some(m_row)) = (
            pixels.get_mut(off..off + cell_w),
            mask.get(m_off..m_off + cell_w),
        ) {
            if transparent {
                if let Some(ops) = simd_ops {
                    (ops.blend_a8_mask)(dst, m_row, fg);
                } else {
                    let mut dx = 0usize;
                    while dx < cell_w {
                        let a = m_row[dx];
                        if a == 255 {
                            dst[dx] = fg;
                        } else if a != 0 {
                            let dl = rgb_to_swar_lin12(dst[dx]);
                            dst[dx] =
                                swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, fg_lin, a), 8);
                        }
                        dx += 1;
                    }
                }
            } else {
                let mut dx = 0usize;
                while dx < cell_w {
                    let a = m_row[dx];
                    dst[dx] = ramp.0[(usize::from(a) + 8) >> 4];
                    dx += 1;
                }
            }
            drawn += cell_w as u64;
        }
        r += 1;
    }
    drawn
}

/// Zero-division band blit of a pre-baked `cell_w x cell_h` A8 glyph mask using a hoisted
/// [`LinearAaRamp17`] (opaque background: 1 table load/pixel; transparent: straight-alpha SWAR).
#[cfg_attr(target_os = "none", inline(never))]
// ALLOW_REASON: bare-metal pre-baked A8 glyph blit accepts flat scalar coordinates without heap structs.
#[allow(clippy::too_many_arguments)]
pub fn raster_glyph_a8_slice_band(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    cell_w: usize,
    mask: &[u8],
    bg: u32,
    fg: u32,
    ramp: &LinearAaRamp17,
) -> u64 {
    let transparent = bg == BG_TRANSPARENT;
    let fg_lin = if transparent {
        rgb_to_swar_lin12(fg)
    } else {
        0
    };
    let mut drawn = 0u64;
    let mut r = y_start;
    while r < y_end {
        let m_off = r * cell_w;
        let off = (rel_y + (r - y_start)) * stride + px;
        if let (Some(dst), Some(m_row)) = (
            pixels.get_mut(off..off + cell_w),
            mask.get(m_off..m_off + cell_w),
        ) {
            if transparent {
                let mut dx = 0usize;
                while dx < cell_w {
                    let a = m_row[dx];
                    if a == 255 {
                        dst[dx] = fg;
                    } else if a != 0 {
                        let dl = rgb_to_swar_lin12(dst[dx]);
                        dst[dx] = swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, fg_lin, a), 8);
                    }
                    dx += 1;
                }
            } else {
                let mut dx = 0usize;
                while dx < cell_w {
                    let a = m_row[dx];
                    dst[dx] = ramp.0[(usize::from(a) + 8) >> 4];
                    dx += 1;
                }
            }
            drawn += cell_w as u64;
        }
        r += 1;
    }
    drawn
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
    let ramp = if transparent {
        LinearAaRamp17::ZERO
    } else {
        LinearAaRamp17::build(bg, fg)
    };
    let fg_lin = if transparent {
        rgb_to_swar_lin12(fg)
    } else {
        0
    };
    let mut drawn = 0u64;
    let mut r = y_start;
    while r < y_end {
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + cell_w) {
            let mut dx = 0usize;
            while dx < cell_w {
                let alpha = sample_glyph_a8(bits, cell_w, cell_h, dx, r);
                if transparent {
                    if alpha == 255 {
                        dst[dx] = fg;
                    } else if alpha != 0 {
                        let dl = rgb_to_swar_lin12(dst[dx]);
                        dst[dx] =
                            swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, fg_lin, alpha), 8);
                    }
                } else {
                    dst[dx] = ramp.0[(usize::from(alpha) + 8) >> 4];
                }
                dx += 1;
            }
            drawn += cell_w as u64;
        }
        r += 1;
    }
    drawn
}

// ── Consolidated Submodule: `input_ux` ─────────────────────────────────────
/// Physical input ergonomics & nested-border geometry hygiene (`#![no_std]`, `#![forbid(unsafe_code)]`,
/// 0 heap, 0 FPU): `4px` pointer drag deadzone, `150ms` scroll-lock cooldown, CJK IME composition
/// guard, and single-stroke nested container border stripping.
pub mod input_ux {
    use os_abi::display_abi::DirtyRect;

    /// Minimum pointer displacement (in pixels) required before a press promotes to a drag gesture.
    pub const POINTER_DRAG_DEADZONE_PX: u16 = 4;

    /// Cooldown window (in milliseconds) during which wheel scrolling suppresses accidental hover/drag.
    pub const SCROLL_LOCK_COOLDOWN_MS: u64 = 150;

    /// Stateful `4px` deadzone filter preventing accidental micro-drags during pointer clicks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PointerDeadzoneFilter {
        anchor_x: u16,
        anchor_y: u16,
        pressed: bool,
        dragging: bool,
    }

    impl PointerDeadzoneFilter {
        pub const ZERO: Self = Self {
            anchor_x: 0,
            anchor_y: 0,
            pressed: false,
            dragging: false,
        };

        #[inline]
        pub fn on_press(&mut self, x: u16, y: u16) {
            self.anchor_x = x;
            self.anchor_y = y;
            self.pressed = true;
            self.dragging = false;
        }

        /// Update pointer position; returns `true` iff motion has crossed the `4px` drag deadzone.
        #[inline]
        pub fn on_move(&mut self, x: u16, y: u16) -> bool {
            if !self.pressed {
                return false;
            }
            if !self.dragging {
                let dx = x.abs_diff(self.anchor_x);
                let dy = y.abs_diff(self.anchor_y);
                if dx >= POINTER_DRAG_DEADZONE_PX || dy >= POINTER_DRAG_DEADZONE_PX {
                    self.dragging = true;
                }
            }
            self.dragging
        }

        #[inline]
        pub fn on_release(&mut self) -> bool {
            let was_drag = self.dragging;
            self.pressed = false;
            self.dragging = false;
            was_drag
        }

        #[inline]
        #[must_use]
        pub const fn is_dragging(&self) -> bool {
            self.dragging
        }
    }

    /// `150ms` scroll-lock cooldown guard suppressing spurious hover/click jitter during wheel scroll.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ScrollLockGuard {
        last_scroll_tick: u64,
        active: bool,
    }

    impl ScrollLockGuard {
        pub const ZERO: Self = Self {
            last_scroll_tick: 0,
            active: false,
        };

        #[inline]
        pub fn record_scroll(&mut self, now_tick: u64) {
            self.last_scroll_tick = now_tick;
            self.active = true;
        }

        /// Returns `true` while `now_tick - last_scroll_tick < cooldown_ticks`.
        #[inline]
        #[must_use]
        pub const fn is_locked(&self, now_tick: u64, cooldown_ticks: u64) -> bool {
            self.active && now_tick.saturating_sub(self.last_scroll_tick) < cooldown_ticks
        }

        #[inline]
        pub fn expire_if_elapsed(&mut self, now_tick: u64, cooldown_ticks: u64) {
            if self.active && now_tick.saturating_sub(self.last_scroll_tick) >= cooldown_ticks {
                self.active = false;
            }
        }
    }

    /// CJK IME pre-edit composition guard preventing premature command submission or shortcut hijack.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ImeCompositionGuard {
        composing: bool,
        preedit_chars: u16,
    }

    impl ImeCompositionGuard {
        pub const ZERO: Self = Self {
            composing: false,
            preedit_chars: 0,
        };

        #[inline]
        pub fn begin_or_update(&mut self, preedit_chars: u16) {
            self.composing = preedit_chars > 0;
            self.preedit_chars = preedit_chars;
        }

        #[inline]
        pub fn commit_or_cancel(&mut self) {
            self.composing = false;
            self.preedit_chars = 0;
        }

        /// While composing, single-key console actions (`Enter`, `Tab`, `Ctrl+P`, `Ctrl+K`) must defer.
        #[inline]
        #[must_use]
        pub const fn suppresses_shortcuts(&self) -> bool {
            self.composing
        }

        #[inline]
        #[must_use]
        pub const fn preedit_chars(&self) -> u16 {
            self.preedit_chars
        }
    }

    /// Inset an inner container rect by `border_px` so nested containers never draw double borders.
    #[inline]
    #[must_use]
    pub const fn strip_nested_border_rect(outer: DirtyRect, border_px: u16) -> DirtyRect {
        let double = border_px.saturating_mul(2);
        if outer.width <= double || outer.height <= double {
            return DirtyRect {
                x: outer.x,
                y: outer.y,
                width: 0,
                height: 0,
            };
        }
        DirtyRect {
            x: outer.x.saturating_add(border_px),
            y: outer.y.saturating_add(border_px),
            width: outer.width - double,
            height: outer.height - double,
        }
    }
}
