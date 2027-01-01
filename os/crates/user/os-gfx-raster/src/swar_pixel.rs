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
