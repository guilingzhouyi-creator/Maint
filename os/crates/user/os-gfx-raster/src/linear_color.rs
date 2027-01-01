//! Pure-integer linear-light sRGB color transfer, 64-bit SWAR premultiplied linear blending,
//! global-coordinate 4x4 Bayer micro-dithering, and zero-FPU WCAG 2.2 contrast resolution
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU, `116 B` `.rodata`).

/// 17-entry sRGB 8-bit (`0..=256` step 16) -> 12-bit linear (`0..=4095`) lookup table (`34 B`).
const SRGB_TO_LIN12: [u16; 17] = [
    0, 21, 59, 121, 210, 329, 479, 664, 884, 1142, 1440, 1778, 2159, 2583, 3052, 3568, 4132,
];

/// 33-entry low-range linear (`0..=256` step 8) -> sRGB 8-bit lookup table (`33 B`).
const LIN12_TO_SRGB_LO: [u8; 33] = [
    0, 6, 13, 18, 22, 25, 28, 31, 34, 36, 38, 40, 42, 44, 46, 48, 49, 51, 53, 54, 56, 57, 58, 60,
    61, 62, 64, 65, 66, 67, 68, 70, 71,
];

/// 33-entry full-range linear (`0..=4096` step 128) -> sRGB 8-bit lookup table (`33 B`).
const LIN12_TO_SRGB_HI: [u8; 33] = [
    0, 49, 71, 86, 99, 110, 120, 129, 137, 145, 152, 158, 165, 171, 177, 182, 188, 193, 198, 202,
    207, 212, 216, 220, 225, 229, 233, 237, 240, 244, 248, 251, 255,
];

/// 4x4 ordered Bayer threshold matrix (`0..=15`) for deterministic global-coordinate micro-dither.
const BAYER_4X4: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

/// Bitmask for 3×12-bit linear channels packed at 20-bit lanes (`0..12`, `20..32`, `40..52`).
/// Leaving 8 guard bits per lane allows exact 0..=256 SWAR multiply-add with zero cross-lane carry.
pub const SWAR_LIN12_MASK: u64 = 0x000F_FF00_FFF0_0FFF;
const SWAR_ROUND_256: u64 = 0x0000_8000_0800_0080;
const SWAR_ROUND_16: u64 = 0x0000_0800_0080_0008;

/// Convert one 8-bit sRGB channel (`0..=255`) into 12-bit linear light (`0..=4095`, zero division).
#[inline]
#[must_use]
pub const fn srgb8_to_lin12(c: u8) -> u16 {
    let idx = (c >> 4) as usize;
    let rem = (c & 15) as u32;
    let a = SRGB_TO_LIN12[idx] as u32;
    let b = SRGB_TO_LIN12[idx + 1] as u32;
    let v = a + (((b - a) * rem + 8) >> 4);
    if v > 4095 { 4095 } else { v as u16 }
}

/// Convert one 12-bit linear channel to 8-bit sRGB with ordered threshold `thresh_q4` (`0..=15`).
#[inline]
const fn lin12_to_srgb8_biased(lin: u16, thresh_q4: u32) -> u8 {
    if lin >= 4095 {
        return 255;
    }
    let v = lin as u32;
    let raw = if v < 256 {
        let idx = (v >> 3) as usize;
        let a = LIN12_TO_SRGB_LO[idx] as u32;
        let b = LIN12_TO_SRGB_LO[idx + 1] as u32;
        a + ((((b - a) * (v & 7)) * 2 + thresh_q4) >> 4)
    } else {
        let idx = (v >> 7) as usize;
        let a = LIN12_TO_SRGB_HI[idx] as u32;
        let b = LIN12_TO_SRGB_HI[idx + 1] as u32;
        a + (((b - a) * (v & 127) + (thresh_q4 << 3)) >> 7)
    };
    if raw > 255 { 255 } else { raw as u8 }
}

/// Convert one 12-bit linear-light channel (`0..=4095`) back to 8-bit sRGB (`0..=255`, zero div).
/// Pure 50/50 linear average of black (`0`) and white (`4095`) encodes to exact sRGB `188`.
#[inline]
#[must_use]
pub const fn lin12_to_srgb8(lin: u16) -> u8 {
    lin12_to_srgb8_biased(lin, 8)
}

/// Pack `0x00RRGGBB` sRGB into 64-bit SWAR 20-bit-lane linear light (`r | g<<20 | b<<40`).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn rgb_to_swar_lin12(rgb: u32) -> u64 {
    let mut out = 0u64;
    let mut i = 0u32;
    while i < 3 {
        let c = ((rgb >> (16 - i * 8)) & 0xFF) as u8;
        out |= (srgb8_to_lin12(c) as u64) << (i * 20);
        i += 1;
    }
    out
}

/// Encode 64-bit SWAR linear light into `0x00RRGGBB` sRGB using ordered threshold `thresh_q4`.
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn swar_lin12_to_rgb_biased(lin: u64, thresh_q4: u32) -> u32 {
    let mut out = 0u32;
    let mut i = 0u32;
    while i < 3 {
        let ch = ((lin >> (i * 20)) & 0xFFF) as u16;
        out |= (lin12_to_srgb8_biased(ch, thresh_q4) as u32) << (16 - i * 8);
        i += 1;
    }
    out
}

/// Branchless 64-bit SWAR linear-light blend across all 3 RGB lanes in parallel (`alpha_q8` 0..=255).
/// Zero loops, zero divisions, zero cross-channel carry (`4095 * 256 < 2^20`).
#[inline]
#[must_use]
pub const fn blend_swar_lin12_q8(dst: u64, src: u64, alpha_q8: u8) -> u64 {
    let a = if alpha_q8 == 255 {
        256u64
    } else {
        alpha_q8 as u64
    };
    let inv = 256u64 - a;
    ((dst
        .wrapping_mul(inv)
        .wrapping_add(src.wrapping_mul(a))
        .wrapping_add(SWAR_ROUND_256))
        >> 8)
        & SWAR_LIN12_MASK
}

/// Divide a 16-sample 64-bit SWAR linear accumulator by 16 with symmetric rounding (zero loops).
#[inline]
#[must_use]
pub const fn avg16_swar_lin12(acc: u64) -> u64 {
    ((acc.wrapping_add(SWAR_ROUND_16)) >> 4) & SWAR_LIN12_MASK
}

/// Decode `0x00RRGGBB` sRGB into 12-bit linear `[r, g, b]`.
#[inline]
#[must_use]
pub const fn rgb_to_lin12(rgb: u32) -> [u16; 3] {
    let p = rgb_to_swar_lin12(rgb);
    [
        (p & 0xFFF) as u16,
        ((p >> 20) & 0xFFF) as u16,
        ((p >> 40) & 0xFFF) as u16,
    ]
}

/// Encode 12-bit linear `[r, g, b]` into `0x00RRGGBB` sRGB.
#[inline]
#[must_use]
pub const fn lin12_to_rgb(lin: [u16; 3]) -> u32 {
    let p = (lin[0] as u64) | ((lin[1] as u64) << 20) | ((lin[2] as u64) << 40);
    swar_lin12_to_rgb_biased(p, 8)
}

/// Global-coordinate 4x4 Bayer threshold (`0..=15`) for deterministic micro-dithering.
#[inline]
#[must_use]
pub const fn bayer4x4_threshold_q4(x_global: usize, y_global: usize) -> u8 {
    BAYER_4X4[((y_global & 3) << 2) | (x_global & 3)]
}

/// Column-independent 1D vertical bit-reversed ordered dither (`0..=15`, Argus `argus_sprites.hlsl`
/// pattern): eliminates horizontal grain and keeps rows uniform for SIMD/run-fill vectorization.
#[inline]
#[must_use]
pub const fn dither_1d_row_q4(y_global: usize) -> u8 {
    ((y_global as u8).reverse_bits() >> 4) & 0xF
}

/// Apply bounded `±0.5 LSB` ordered Bayer dithering during 12-bit linear -> 8-bit sRGB encoding.
#[inline]
#[must_use]
pub const fn lin12_to_rgb_dithered(lin: [u16; 3], x_global: usize, y_global: usize) -> u32 {
    let p = (lin[0] as u64) | ((lin[1] as u64) << 20) | ((lin[2] as u64) << 40);
    swar_lin12_to_rgb_biased(p, bayer4x4_threshold_q4(x_global, y_global) as u32)
}

/// Source-over linear-light premultiplied blend (`dst` and `src` in `0x00RRGGBB`, `alpha_q8` in `0..=255`).
#[inline]
#[must_use]
pub const fn blend_linear_rgb_q8(dst_rgb: u32, src_rgb: u32, alpha_q8: u8) -> u32 {
    if alpha_q8 == 0 {
        return dst_rgb & 0x00FF_FFFF;
    }
    if alpha_q8 == 255 {
        return src_rgb & 0x00FF_FFFF;
    }
    let dl = rgb_to_swar_lin12(dst_rgb);
    let sl = rgb_to_swar_lin12(src_rgb);
    swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, sl, alpha_q8), 8)
}

/// Zero-FPU WCAG 2.2 relative luminance (`0..=4095`, matching `0.2126 R + 0.7152 G + 0.0722 B`).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn wcag_relative_luminance_q12(rgb: u32) -> u16 {
    let p = rgb_to_swar_lin12(rgb);
    let r = (p & 0xFFF) as u32;
    let g = ((p >> 20) & 0xFFF) as u32;
    let b = ((p >> 40) & 0xFFF) as u32;
    ((218u32 * r + 732u32 * g + 74u32 * b + 512) >> 10) as u16
}

/// Zero-FPU WCAG 2.2 contrast ratio scaled by 10 (e.g., `45` = `4.5:1`, `70` = `7.0:1`).
#[inline]
#[must_use]
pub const fn wcag_contrast_ratio_x10(fg_rgb: u32, bg_rgb: u32) -> u16 {
    let l1 = wcag_relative_luminance_q12(fg_rgb) as u32;
    let l2 = wcag_relative_luminance_q12(bg_rgb) as u32;
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (((hi + 205) * 10) / (lo + 205)) as u16
}

/// Resolve an accessible `0x00RRGGBB` foreground color against `bg_rgb` satisfying `min_ratio_x10`
/// (e.g. `45` for WCAG 2.2 AA `4.5:1`).
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn resolve_accessible_fg_rgb(fg_rgb: u32, bg_rgb: u32, min_ratio_x10: u16) -> u32 {
    let fg = fg_rgb & 0x00FF_FFFF;
    if wcag_contrast_ratio_x10(fg, bg_rgb) >= min_ratio_x10 {
        return fg;
    }
    let dark = wcag_relative_luminance_q12(bg_rgb) < 1400;
    let target = if dark { 0x00F2_F4FF } else { 0x000B_0F19 };
    if wcag_contrast_ratio_x10(target, bg_rgb) >= min_ratio_x10 {
        target
    } else if dark {
        0x00FF_FFFF
    } else {
        0x0000_0000
    }
}
