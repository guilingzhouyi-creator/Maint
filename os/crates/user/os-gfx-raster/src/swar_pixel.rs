//! Zero-`unsafe`, zero-FPU, zero-heap 64-bit SWAR (SIMD-Within-A-Register) pixel & cell
//! operators (`#![no_std]`, `#![forbid(unsafe_code)]`, runs natively on `-sse` bare-metal Ring 1/2).

/// 7-stop nonlinear alpha fade curve (`y ~= x^1.5`, Q8 `0..=255`) for smooth viewport scroll fades.
pub const SCROLL_FADE_7STOP_Q8: [u8; 8] = [0, 13, 38, 77, 128, 179, 217, 255];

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
    let c2 = pack_px2(c, c);
    let mut i = 0usize;
    while i + 1 < n {
        let d2 = pack_px2(dst[i], dst[i + 1]);
        let (o0, o1) = unpack_px2(blend_argb32_pair_swar(d2, c2, alpha_q8));
        dst[i] = o0;
        dst[i + 1] = o1;
        i += 2;
    }
    if i < n {
        dst[i] = blend_argb32_scalar(dst[i], c, alpha_q8);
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
    for (x, out) in dst[..n].iter_mut().enumerate() {
        *out = (((srb >> k) & 0x00FF_00FF) | ((sg >> k) << 8)) & 0x00FF_FFFF;
        let po = src[x.saturating_sub(half)];
        let pi = src[(x + win - half).min(n - 1)];
        srb = srb + (pi & 0x00FF_00FF) - (po & 0x00FF_00FF);
        sg = sg + ((pi >> 8) & 0xFF) - ((po >> 8) & 0xFF);
    }
}

/// 64-bit SWAR 2-cell dirty-span locator returning exact `(first_diff, last_diff)` inclusive.
#[must_use]
pub fn diff_u32_span_swar(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let mut first = usize::MAX;
    let mut last = 0usize;
    let mut i = 0usize;
    while i + 1 < n {
        let pa = pack_px2(a[i], a[i + 1]);
        let pb = pack_px2(b[i], b[i + 1]);
        let x = pa ^ pb;
        if x != 0 {
            if (x & 0xFFFF_FFFF) != 0 {
                first = first.min(i);
                last = i;
            }
            if (x >> 32) != 0 {
                first = first.min(i + 1);
                last = i + 1;
            }
        }
        i += 2;
    }
    if i < n && a[i] != b[i] {
        first = first.min(i);
        last = i;
    }
    (first <= last).then_some((first, last))
}
