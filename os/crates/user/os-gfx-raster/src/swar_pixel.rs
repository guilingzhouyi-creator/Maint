//! Zero-`unsafe`, zero-FPU, zero-heap 64-bit SWAR (SIMD-Within-A-Register) pixel & cell
//! operators (`#![no_std]`, `#![forbid(unsafe_code)]`, runs natively on `-sse` bare-metal Ring 1/2).

/// 7-stop nonlinear alpha fade curve (`y ~= x^1.5`, Q8 `0..=255`) for smooth viewport scroll fades.
pub const SCROLL_FADE_7STOP_Q8: [u8; 8] = [0, 13, 38, 77, 128, 179, 217, 255];

/// Safe zero-`unsafe` row-level pixel kernel dispatch table (`RowSimdOps::SCALAR` default for
/// `-sse` Ring 0/1; overridden with runtime-verified AVX2 kernels in CPL3 Ring 2 binaries).
#[derive(Clone, Copy)]
pub struct RowSimdOps {
    pub fill_u32: fn(&mut [u32], u32),
    pub blend_argb32: fn(&mut [u32], &[u32], u8),
    pub blend_a8_mask: fn(&mut [u32], &[u8], u32),
}

fn fill_u32_row_scalar_fallback(dst: &mut [u32], val: u32) {
    dst.fill(val);
}

fn blend_a8_mask_row_scalar_fallback(dst: &mut [u32], alpha_mask: &[u8], fg_rgb: u32) {
    let n = dst.len().min(alpha_mask.len());
    let fg_r = (fg_rgb >> 16) & 0xFF;
    let fg_g = (fg_rgb >> 8) & 0xFF;
    let fg_b = fg_rgb & 0xFF;
    let mut i = 0usize;
    while i < n {
        let raw_a = u32::from(alpha_mask[i]);
        let a = raw_a + (raw_a >> 7);
        let inv = 256u32 - a;
        let d = dst[i];
        let r = ((fg_r * a + ((d >> 16) & 0xFF) * inv) >> 8) & 0xFF;
        let g = ((fg_g * a + ((d >> 8) & 0xFF) * inv) >> 8) & 0xFF;
        let b = ((fg_b * a + (d & 0xFF) * inv) >> 8) & 0xFF;
        dst[i] = (r << 16) | (g << 8) | b;
        i += 1;
    }
}

impl RowSimdOps {
    /// Portable zero-SIMD SWAR/scalar baseline (safe for `-sse` bare-metal and Ring 1).
    pub const SCALAR: Self = Self {
        fill_u32: fill_u32_row_scalar_fallback,
        blend_argb32: blend_argb32_row_swar,
        blend_a8_mask: blend_a8_mask_row_scalar_fallback,
    };
}

const RB_MASK_64: u64 = 0x00FF_00FF_00FF_00FF;
const G_MASK_64: u64 = 0x0000_FF00_0000_FF00;
const HALF_MASK_64: u64 = 0x007F_7F7F_007F_7F7F;

#[inline(always)]
#[must_use]
pub const fn pack_px2(p0: u32, p1: u32) -> u64 {
    (p0 as u64) | ((p1 as u64) << 32)
}

#[inline(always)]
#[must_use]
pub const fn unpack_px2(pair: u64) -> (u32, u32) {
    (pair as u32, (pair >> 32) as u32)
}

/// Scalar reference Q8 alpha blend matching [`blend_argb32_pair_swar`] bit-for-bit (`0..=255`).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn blend_argb32_scalar(dst: u32, src: u32, alpha_q8: u8) -> u32 {
    if alpha_q8 == 0 {
        return dst & 0x00FF_FFFF;
    }
    if alpha_q8 == 255 {
        return src & 0x00FF_FFFF;
    }
    let a = alpha_q8 as u32;
    let inv = 256u32 - a;
    let r = ((((src >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) >> 8) & 0xFF;
    let g = ((((src >> 8) & 0xFF) * a + ((dst >> 8) & 0xFF) * inv) >> 8) & 0xFF;
    let b = (((src & 0xFF) * a + (dst & 0xFF) * inv) >> 8) & 0xFF;
    (r << 16) | (g << 8) | b
}

/// Blend 2 packed 24-bit `0x00RRGGBB` / `0x00BBGGRR` pixels in parallel using 64-bit SWAR.
/// Guaranteed 100% bit-equivalent to calling [`blend_argb32_scalar`] on each lane.
#[inline(always)]
#[must_use]
pub const fn blend_argb32_pair_swar(dst2: u64, src2: u64, alpha_q8: u8) -> u64 {
    if alpha_q8 == 0 {
        return dst2 & 0x00FF_FFFF_00FF_FFFF;
    }
    if alpha_q8 == 255 {
        return src2 & 0x00FF_FFFF_00FF_FFFF;
    }
    let a = alpha_q8 as u64;
    let inv = 256u64 - a;
    let s_rb = src2 & RB_MASK_64;
    let d_rb = dst2 & RB_MASK_64;
    let rb = ((s_rb.wrapping_mul(a).wrapping_add(d_rb.wrapping_mul(inv))) >> 8) & RB_MASK_64;
    let s_g = (src2 & G_MASK_64) >> 8;
    let d_g = (dst2 & G_MASK_64) >> 8;
    let g = (s_g.wrapping_mul(a).wrapping_add(d_g.wrapping_mul(inv))) & G_MASK_64;
    rb | g
}

/// Blend `src` over `dst` in-place using 2-pixel 64-bit SWAR (`alpha_q8` in `0..=255`).
pub fn blend_argb32_row_swar(dst: &mut [u32], src: &[u32], alpha_q8: u8) {
    let n = dst.len().min(src.len());
    if alpha_q8 == 0 || n == 0 {
        return;
    }
    if alpha_q8 == 255 {
        for (d, &s) in dst[..n].iter_mut().zip(&src[..n]) {
            *d = s & 0x00FF_FFFF;
        }
        return;
    }
    let mut i = 0usize;
    while i + 1 < n {
        let d2 = pack_px2(dst[i], dst[i + 1]);
        let s2 = pack_px2(src[i], src[i + 1]);
        let (o0, o1) = unpack_px2(blend_argb32_pair_swar(d2, s2, alpha_q8));
        dst[i] = o0;
        dst[i + 1] = o1;
        i += 2;
    }
    if i < n {
        dst[i] = blend_argb32_scalar(dst[i], src[i], alpha_q8);
    }
}

/// Blend a uniform solid color over `dst` in-place using 2-pixel 64-bit SWAR (for tint/fade masks).
/// Hoists loop-invariant `src * alpha` channel products outside the 2-pixel loop (50% fewer muls).
#[cfg_attr(target_os = "none", inline(never))]
pub fn blend_argb32_row_solid_swar(dst: &mut [u32], color: u32, alpha_q8: u8) {
    let n = dst.len();
    if alpha_q8 == 0 || n == 0 {
        return;
    }
    let c = color & 0x00FF_FFFF;
    if alpha_q8 == 255 {
        dst.fill(c);
        return;
    }
    let a = u64::from(alpha_q8);
    let inv = 256u64 - a;
    let c2 = pack_px2(c, c);
    let s_rb_a = (c2 & RB_MASK_64).wrapping_mul(a);
    let s_g_a = ((c2 & G_MASK_64) >> 8).wrapping_mul(a);
    #[cfg(not(target_os = "none"))]
    {
        let (chunks, rem) = dst.as_chunks_mut::<2>();
        for [p0, p1] in chunks {
            let d2 = pack_px2(*p0, *p1);
            let d_rb = d2 & RB_MASK_64;
            let rb = ((s_rb_a.wrapping_add(d_rb.wrapping_mul(inv))) >> 8) & RB_MASK_64;
            let d_g = (d2 & G_MASK_64) >> 8;
            let g = (s_g_a.wrapping_add(d_g.wrapping_mul(inv))) & G_MASK_64;
            let (o0, o1) = unpack_px2(rb | g);
            *p0 = o0;
            *p1 = o1;
        }
        if let Some(tail) = rem.first_mut() {
            *tail = blend_argb32_scalar(*tail, c, alpha_q8);
        }
    }
    #[cfg(target_os = "none")]
    {
        let mut i = 0usize;
        while i + 1 < n {
            let d2 = pack_px2(dst[i], dst[i + 1]);
            let d_rb = d2 & RB_MASK_64;
            let rb = ((s_rb_a.wrapping_add(d_rb.wrapping_mul(inv))) >> 8) & RB_MASK_64;
            let d_g = (d2 & G_MASK_64) >> 8;
            let g = (s_g_a.wrapping_add(d_g.wrapping_mul(inv))) & G_MASK_64;
            let (o0, o1) = unpack_px2(rb | g);
            dst[i] = o0;
            dst[i + 1] = o1;
            i += 2;
        }
        if i < n {
            dst[i] = blend_argb32_scalar(dst[i], c, alpha_q8);
        }
    }
}

/// Apply 7-stop nonlinear scroll fade (`stop_idx = 0..=7`) toward `bg` using 64-bit SWAR.
#[cfg_attr(target_os = "none", inline(never))]
pub fn fade_scanline_7stop_swar(row: &mut [u32], bg: u32, stop_idx: u8) {
    let alpha = SCROLL_FADE_7STOP_Q8[usize::from(stop_idx.min(7))];
    blend_argb32_row_solid_swar(row, bg, alpha);
}

/// Branchless 2-pixel 64-bit SWAR 50% scanline dimmer (`(px >> 1) & 0x007F_7F7F`) for L2 veil.
pub fn dim_scanline_50pct_swar(row: &mut [u32]) {
    let n = row.len();
    let mut i = 0usize;
    while i + 1 < n {
        let pair = (pack_px2(row[i], row[i + 1]) >> 1) & HALF_MASK_64;
        let (o0, o1) = unpack_px2(pair);
        row[i] = o0;
        row[i + 1] = o1;
        i += 2;
    }
    if i < n {
        row[i] = (row[i] >> 1) & 0x007F_7F7F;
    }
}

/// Pure-integer O(W) sliding-window horizontal box blur (`window = 2^k` where `k = radius_shift.clamp(1, 4)`).
/// Zero floating point, zero integer division (exact `>> k` shift), bounded per-channel accumulators.
#[cfg_attr(target_os = "none", inline(never))]
pub fn box_blur_horizontal_u32(src: &[u32], dst: &mut [u32], radius_shift: u8) {
    let n = src.len().min(dst.len());
    if n == 0 {
        return;
    }
    if radius_shift == 0 {
        dst[..n].copy_from_slice(&src[..n]);
        return;
    }
    let k = u32::from(radius_shift.min(4));
    let win = 1usize << k; // 2, 4, 8, or 16 pixels
    let half = win >> 1;
    // SWAR packed RB (`0x00RR_00BB`, max 16*255 = 4080 < 65536 per lane -> zero carry collision) + G.
    let (mut srb, mut sg) = (0u32, 0u32);
    for j in 0..win {
        let p = src[j.saturating_sub(half).min(n - 1)];
        srb += p & 0x00FF_00FF;
        sg += (p >> 8) & 0xFF;
    }
    #[cfg(target_os = "none")]
    {
        for (x, out) in dst[..n].iter_mut().enumerate() {
            *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
            let po = src[x.saturating_sub(half)];
            let pi = src[(x + half).min(n - 1)];
            srb = srb + (pi & 0x00FF_00FF) - (po & 0x00FF_00FF);
            sg = sg + ((pi >> 8) & 0xFF) - ((po >> 8) & 0xFF);
        }
    }
    #[cfg(not(target_os = "none"))]
    if n <= win {
        for (x, out) in dst[..n].iter_mut().enumerate() {
            *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
            let po = src[x.saturating_sub(half)];
            let pi = src[(x + half).min(n - 1)];
            srb = srb + (pi & 0x00FF_00FF) - (po & 0x00FF_00FF);
            sg = sg + ((pi >> 8) & 0xFF) - ((po >> 8) & 0xFF);
        }
        return;
    }
    // Left clamped edge `[0..half)`.
    #[cfg(not(target_os = "none"))]
    {
        let p_first = src[0];
        let p_first_rb = p_first & 0x00FF_00FF;
        let p_first_g = (p_first >> 8) & 0xFF;
        for (out, &pi) in dst[..half].iter_mut().zip(&src[half..win]) {
            *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
            srb = srb + (pi & 0x00FF_00FF) - p_first_rb;
            sg = sg + ((pi >> 8) & 0xFF) - p_first_g;
        }
        // Branchless interior `[half..n - half)` (0 clamping branches, 0 bounds checks).
        for ((out, &po), &pi) in dst[half..n - half]
            .iter_mut()
            .zip(&src[..n - win])
            .zip(&src[win..n])
        {
            *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
            srb = srb + (pi & 0x00FF_00FF) - (po & 0x00FF_00FF);
            sg = sg + ((pi >> 8) & 0xFF) - ((po >> 8) & 0xFF);
        }
        // Right clamped edge `[n - half..n)`.
        let p_last = src[n - 1];
        let p_last_rb = p_last & 0x00FF_00FF;
        let p_last_g = (p_last >> 8) & 0xFF;
        for (out, &po) in dst[n - half..n].iter_mut().zip(&src[n - win..n - half]) {
            *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
            srb = srb + p_last_rb - (po & 0x00FF_00FF);
            sg = sg + p_last_g - ((po >> 8) & 0xFF);
        }
    }
}

/// 64-bit SWAR 2-cell dirty-span locator returning exact `(first_diff, last_diff)` inclusive.
#[must_use]
pub fn diff_u32_span_swar(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let mut first = usize::MAX;
    let mut last = 0usize;
    let (a_chunks, a_rem) = a[..n].as_chunks::<2>();
    let (b_chunks, b_rem) = b[..n].as_chunks::<2>();
    for (pair_idx, (&[a0, a1], &[b0, b1])) in a_chunks.iter().zip(b_chunks.iter()).enumerate() {
        let x = pack_px2(a0, a1) ^ pack_px2(b0, b1);
        if x != 0 {
            let base = pair_idx << 1;
            if (x & 0xFFFF_FFFF) != 0 {
                first = first.min(base);
                last = base;
            }
            if (x >> 32) != 0 {
                first = first.min(base + 1);
                last = base + 1;
            }
        }
    }
    if let (Some(&la), Some(&lb)) = (a_rem.first(), b_rem.first())
        && la != lb
    {
        let idx = n - 1;
        first = first.min(idx);
        last = idx;
    }
    (first <= last).then_some((first, last))
}

// ── Consolidated Submodule: `cursor_art` ─────────────────────────────────────
/// Anti-aliased, soft drop-shadowed polymorphic cursor rasterizer (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
///
/// Replaces the legacy 1-bit `10x14` bitmap cursor with analytical Q8 sub-pixel signed-distance
/// coverage + 2px soft translucent shadow + crisp high-contrast outline across `1x/2x/3x` DPI.
pub mod cursor_art {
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
            0x00, 0x00, 0x44, 0x44, 0x44, 0x04, 0x00, 0x00, 0x00, 0x50, 0x66, 0x66, 0x66, 0x56,
            0x01, 0x00, 0x00, 0x64, 0xAA, 0xAA, 0xAA, 0x6A, 0x14, 0x00, 0x00, 0x60, 0x77, 0xA8,
            0x78, 0x67, 0x23, 0x01, 0x00, 0x20, 0x44, 0xA7, 0x47, 0x34, 0x33, 0x01, 0x00, 0x20,
            0x43, 0xA7, 0x47, 0x33, 0x23, 0x00, 0x00, 0x10, 0x42, 0xA7, 0x47, 0x23, 0x12, 0x00,
            0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13,
            0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7,
            0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00,
            0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00,
            0x00, 0x00, 0x40, 0xA7, 0x47, 0x13, 0x00, 0x00, 0x00, 0x50, 0x55, 0xA7, 0x57, 0x55,
            0x00, 0x00, 0x00, 0x64, 0x99, 0xA9, 0x99, 0x69, 0x14, 0x00, 0x00, 0x60, 0x88, 0x88,
            0x88, 0x68, 0x23, 0x00, 0x00, 0x40, 0x55, 0x55, 0x55, 0x45, 0x33, 0x01, 0x00, 0x20,
            0x33, 0x33, 0x33, 0x33, 0x23, 0x01,
        ],
        // PointerHand
        [
            0x00, 0x40, 0x66, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA7, 0x57, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x50, 0xA9, 0x59, 0x13, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x59,
            0x23, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x69, 0x24, 0x00, 0x00, 0x00, 0x00, 0x50,
            0xA9, 0x69, 0x67, 0x45, 0x00, 0x00, 0x00, 0x50, 0xA9, 0x99, 0x7A, 0x67, 0x14, 0x00,
            0x00, 0x64, 0xA9, 0x99, 0x9A, 0x8A, 0x25, 0x01, 0x50, 0x66, 0xA9, 0x9A, 0x9A, 0x8A,
            0x35, 0x02, 0x64, 0xAA, 0xA9, 0xAA, 0x9A, 0x8A, 0x35, 0x02, 0x60, 0xA9, 0xAA, 0xAA,
            0xAA, 0x8A, 0x35, 0x02, 0x50, 0xA6, 0xAA, 0xAA, 0xAA, 0x8A, 0x35, 0x02, 0x20, 0x85,
            0xAA, 0xAA, 0xAA, 0x7A, 0x35, 0x02, 0x10, 0x64, 0xA9, 0xAA, 0xAA, 0x9A, 0x36, 0x02,
            0x00, 0x42, 0x96, 0xAA, 0xAA, 0xAA, 0x46, 0x02, 0x00, 0x21, 0x64, 0xA9, 0xAA, 0x9A,
            0x36, 0x13, 0x00, 0x10, 0x42, 0x96, 0xAA, 0x7A, 0x35, 0x13, 0x00, 0x00, 0x21, 0x65,
            0x87, 0x56, 0x33, 0x12, 0x00, 0x00, 0x10, 0x33, 0x55, 0x34, 0x33, 0x02, 0x00, 0x00,
            0x00, 0x31, 0x33, 0x33, 0x23, 0x01,
        ],
        // ResizeNs
        [
            0x00, 0x00, 0x00, 0x65, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x97, 0x57, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x64, 0xA9, 0x69, 0x14, 0x00, 0x00, 0x00, 0x40, 0x96, 0xAA,
            0x9A, 0x46, 0x01, 0x00, 0x00, 0x60, 0xA9, 0xA9, 0xA9, 0x69, 0x02, 0x00, 0x00, 0x74,
            0x8A, 0xA7, 0x87, 0x7A, 0x24, 0x00, 0x00, 0x61, 0x67, 0xA7, 0x67, 0x67, 0x33, 0x01,
            0x00, 0x31, 0x54, 0xA7, 0x57, 0x34, 0x33, 0x01, 0x00, 0x20, 0x53, 0xA7, 0x57, 0x33,
            0x23, 0x01, 0x00, 0x10, 0x52, 0xA7, 0x57, 0x23, 0x12, 0x00, 0x00, 0x00, 0x50, 0xA7,
            0x57, 0x13, 0x00, 0x00, 0x00, 0x00, 0x50, 0xA7, 0x57, 0x13, 0x00, 0x00, 0x00, 0x50,
            0x66, 0xA7, 0x67, 0x56, 0x00, 0x00, 0x00, 0x64, 0x79, 0xA7, 0x77, 0x69, 0x14, 0x00,
            0x00, 0x64, 0x9A, 0xA7, 0x97, 0x6A, 0x24, 0x01, 0x00, 0x51, 0xA7, 0xAA, 0xAA, 0x57,
            0x33, 0x01, 0x00, 0x21, 0x85, 0xAA, 0x8A, 0x35, 0x33, 0x01, 0x00, 0x20, 0x63, 0xA8,
            0x68, 0x33, 0x23, 0x00, 0x00, 0x00, 0x42, 0x76, 0x46, 0x33, 0x12, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x33, 0x23, 0x01, 0x00,
        ],
        // Busy
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x54, 0x65, 0x55, 0x04, 0x00, 0x00, 0x00, 0x50, 0x86, 0x99,
            0x89, 0x56, 0x01, 0x00, 0x00, 0x75, 0xAA, 0xAA, 0xAA, 0x7A, 0x15, 0x00, 0x50, 0xA7,
            0x9A, 0x78, 0x98, 0xAA, 0x57, 0x02, 0x64, 0xAA, 0x69, 0x55, 0x65, 0xA9, 0x6A, 0x14,
            0x85, 0x9A, 0x46, 0x65, 0x45, 0x96, 0x8A, 0x25, 0x95, 0x8A, 0x55, 0x98, 0x58, 0x85,
            0x9A, 0x35, 0x96, 0x7A, 0x65, 0xA9, 0x69, 0x75, 0x9A, 0x36, 0x95, 0x8A, 0x55, 0x98,
            0x58, 0x85, 0x9A, 0x35, 0x85, 0x9A, 0x46, 0x65, 0x45, 0x96, 0x8A, 0x35, 0x64, 0xAA,
            0x69, 0x55, 0x65, 0xA9, 0x6A, 0x34, 0x51, 0xA7, 0x9A, 0x78, 0x98, 0xAA, 0x57, 0x33,
            0x21, 0x75, 0xAA, 0xAA, 0xAA, 0x7A, 0x35, 0x33, 0x20, 0x53, 0x86, 0x99, 0x89, 0x56,
            0x33, 0x23, 0x00, 0x32, 0x54, 0x65, 0x55, 0x34, 0x33, 0x12, 0x00, 0x21, 0x33, 0x33,
            0x33, 0x33, 0x23, 0x01, 0x00, 0x00, 0x21, 0x33, 0x33, 0x23, 0x12, 0x00, 0x00, 0x00,
            0x00, 0x21, 0x22, 0x11, 0x00, 0x00,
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
}

// ── Consolidated Submodule: `viewport` ─────────────────────────────────────
/// Viewport horizontal centering and docked status-bar row pixel layout helpers
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod viewport {
    use os_abi::display_scale::ConsoleCellMetrics;

    /// Symmetrical horizontal text-grid padding inside a framebuffer of width `fb_width`
    /// using explicit [`ConsoleCellMetrics::cell_w`].
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn viewport_pad_x(
        fb_width: u16,
        visible_cols: usize,
        cell_w: u16,
        fallback_pad_x: u16,
    ) -> usize {
        let text_w = visible_cols.saturating_mul(cell_w as usize);
        let fb_w = fb_width as usize;
        if text_w < fb_w {
            (fb_w - text_w) / 2
        } else {
            fallback_pad_x as usize
        }
    }

    /// Canonical `(y0, y1, text_y0)` pixel bounds for `vis_row` using explicit [`ConsoleCellMetrics`],
    /// anchoring the status bar flush to the framebuffer bottom (`fb_height - status_bar_h .. fb_height`).
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn viewport_row_y_bounds(
        vis_row: usize,
        visible_rows: usize,
        has_status_bar: bool,
        pad_y: u16,
        fb_height: u16,
        metrics: ConsoleCellMetrics,
    ) -> (u16, u16, u16) {
        let bar_h = metrics.status_bar_h;
        if has_status_bar && vis_row + 1 == visible_rows && fb_height >= bar_h {
            let y0 = fb_height - bar_h;
            return (y0, fb_height, y0.saturating_add(metrics.status_text_off_y));
        }
        let max_y = if has_status_bar && fb_height >= bar_h {
            fb_height - bar_h
        } else {
            fb_height
        };
        let raw_y0 = pad_y.saturating_add((vis_row as u16).saturating_mul(metrics.cell_h));
        let y0 = if raw_y0 > max_y { max_y } else { raw_y0 };
        let y1 = y0.saturating_add(metrics.cell_h);
        (y0, if y1 > max_y { max_y } else { y1 }, y0)
    }
}
