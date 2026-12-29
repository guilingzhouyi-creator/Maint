//! Zero-heap, zero-FPU analytical anti-aliased silk-arc desktop wallpaper rasterizer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`), compiled directly from the master vector artwork
//! (`gateos-wallpaper.svg`, `viewBox="0 0 1440 810"`).

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::{DirtyRect, encode_pixel};

use crate::linear_color::{
    avg16_swar_lin12, bayer4x4_threshold_q4, blend_swar_lin12_q8, rgb_to_swar_lin12,
    swar_lin12_to_rgb_biased,
};
use crate::swar_pixel::blend_argb32_scalar;
use crate::tokens::theme_tokens_by_id;

/// Canonical 3-stop gradients for the 4 layered silk arcs (`gateos-visual-spec.html`).
pub const WALLPAPER_SKY_STOPS: [u32; 3] = [0x0017_1B38, 0x0035_4372, 0x006B_60A2];
pub const WALLPAPER_WAVE_STOPS: [u32; 3] = [0x0024_2459, 0x0050_65A8, 0x00AA_BAFF];
pub const WALLPAPER_RIDGE_STOPS: [u32; 3] = [0x001C_2044, 0x0034_3673, 0x00A1_86D7];
pub const WALLPAPER_SILK_STOPS: [u32; 3] = [0x00CA_B0FD, 0x0079_6CBB, 0x0030_365F];

/// Number of ordered sculpted fold boundaries extracted from `gateos-wallpaper.svg`.
pub const WALLPAPER_CURVE_COUNT: usize = 8;

/// Maximum resident width of the static `.bss` 1D column geometry cache (1080p full-width).
pub const WALLPAPER_CACHE_MAX_COLS: usize = 1920;

const SVG_W: i32 = 1440;
const SVG_H: i32 = 810;

/// Responsive / accessibility wallpaper variant.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperVariant {
    Wide = 0,
    Narrow = 1,
    LowColor = 2,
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

/// Cache-line-local (`40 B`) per-column sculpted fold heights (`Q16.16`) and signed slopes (`Q5`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WallpaperColumnEdges {
    pub y_q16: [u32; WALLPAPER_CURVE_COUNT],
    pub slope_q5: [i8; WALLPAPER_CURVE_COUNT],
}

impl WallpaperColumnEdges {
    pub const ZERO: Self = Self {
        y_q16: [0; WALLPAPER_CURVE_COUNT],
        slope_q5: [0; WALLPAPER_CURVE_COUNT],
    };
}

type CubicSeg = [i16; 8];

/// 20 exact monotonic cubic-Bezier segments for all 8 boundaries of `gateos-wallpaper.svg` (`320 B`).
const SVG_SEGS: [CubicSeg; 20] = [
    [-20, 599, 369, 620, 633, 473, 843, 344],
    [843, 344, 1088, 194, 1185, 133, 1460, 87],
    [-20, 613, 366, 613, 678, 474, 878, 351],
    [878, 351, 1077, 230, 1244, 145, 1460, 122],
    [-20, 661, 372, 674, 601, 579, 813, 402],
    [813, 402, 1017, 232, 1095, 115, 1274, 156],
    [1274, 156, 1348, 173, 1406, 231, 1460, 301],
    [-20, 667, 375, 692, 631, 601, 851, 427],
    [851, 427, 1001, 309, 1109, 151, 1241, 157],
    [1241, 157, 1332, 162, 1397, 224, 1460, 301],
    [-20, 740, 278, 707, 541, 803, 853, 615],
    [853, 615, 1071, 484, 1155, 237, 1305, 235],
    [1305, 235, 1382, 234, 1421, 283, 1460, 382],
    [-20, 754, 316, 716, 605, 830, 920, 651],
    [920, 651, 1091, 554, 1179, 307, 1306, 267],
    [1306, 267, 1378, 244, 1426, 303, 1460, 382],
    [324, 832, 677, 751, 899, 806, 1097, 687],
    [1097, 687, 1250, 595, 1323, 388, 1460, 332],
    [858, 823, 1014, 784, 1106, 743, 1214, 658],
    [1214, 658, 1319, 576, 1370, 498, 1460, 487],
];

/// `[seg_start, seg_count, hem_half_q4, hem_slope_q4]` (`hem_slope_q4 = round(alpha * 16 / half)`).
const CURVE_SPECS: [[u8; 4]; WALLPAPER_CURVE_COUNT] = [
    [0, 2, 12, 147],
    [2, 2, 14, 198],
    [4, 3, 12, 181],
    [7, 3, 12, 247],
    [10, 3, 18, 199],
    [13, 3, 0, 0],
    [16, 2, 14, 160],
    [18, 2, 14, 131],
];

const INV_HYPOT_Q8: [u8; 65] = [
    255, 254, 253, 250, 246, 242, 238, 232, 227, 221, 215, 209, 202, 196, 190, 185, 179, 173, 168,
    163, 158, 153, 149, 145, 140, 136, 133, 129, 126, 122, 119, 116, 113, 111, 108, 105, 103, 101,
    98, 96, 94, 92, 90, 88, 87, 85, 83, 82, 80, 79, 77, 76, 75, 73, 72, 71, 70, 69, 68, 66, 65, 64,
    63, 63, 62,
];

const GRAD_DIRS: [[i8; 3]; 10] = [
    [42, 78, 0],
    [72, -62, 55],
    [44, -76, 66],
    [76, -58, 50],
    [74, 62, -13],
    [72, -74, 64],
    [82, 48, -8],
    [54, -74, 70],
    [76, 52, -10],
    [96, -30, 10],
];

const SVG_COOL_STOPS: [[u32; 3]; 10] = [
    [0x12_1932, 0x2F_3E72, 0x78_67AC],
    [0x24_376C, 0x58_6CBA, 0xC4_ABFA],
    [0x12_1A46, 0x38_4790, 0x88_9AFA],
    [0x32_4590, 0x84_A8F4, 0xCA_DBFF],
    [0x9B_AFFF, 0x47_56B1, 0x17_1A4A],
    [0x25_3466, 0x85_7FE2, 0xEF_CEFF],
    [0x6B_65C7, 0x38_387F, 0x12_1635],
    [0x12_1A3B, 0x42_4389, 0x97_80D9],
    [0x52_4E9E, 0x28_2964, 0x12_1635],
    [0x6C_8EFF, 0xB8_C8FC, 0xEA_DCFF],
];

const CLAUDE_WARM_STOPS: [[u32; 3]; 10] = [
    [0x14_100D, 0x26_1E19, 0x44_362D],
    [0x1E_1916, 0x3B_2E26, 0x70_5D50],
    [0x18_1411, 0x2D_231D, 0x52_4237],
    [0x2B_221C, 0x5A_473B, 0x9A_765E],
    [0x88_644E, 0x3E_3027, 0x1A_1512],
    [0x25_1F1B, 0x70_5544, 0xD9_7757],
    [0x58_4437, 0x2C_221C, 0x14_100D],
    [0x19_1512, 0x42_332A, 0x8F_634C],
    [0x3B_2E26, 0x25_1F1B, 0x14_100D],
    [0x9A_745D, 0xDA_7756, 0xF0_EFEC],
];

const SKY_GLOWS: [(u32, u8, u8, u16, u8, u8); 2] = [
    (0x8A_9FFA, 197, 118, 30_276, 185, 180),
    (0xAE_83EA, 253, 33, 28_561, 168, 155),
];

/// Cache-line-local 1D column geometry cache (`75 KiB .bss`, `0 B .data`, zero heap).
#[repr(C)]
pub struct WallpaperColumnCache<const MAX_COLS: usize = WALLPAPER_CACHE_MAX_COLS> {
    valid_width: u16,
    valid_height: u16,
    valid_variant: u8,
    valid_flag: u8,
    cols: [WallpaperColumnEdges; MAX_COLS],
}

impl<const MAX_COLS: usize> WallpaperColumnCache<MAX_COLS> {
    pub const ZERO: Self = Self {
        valid_width: 0,
        valid_height: 0,
        valid_variant: 0,
        valid_flag: 0,
        cols: [WallpaperColumnEdges::ZERO; MAX_COLS],
    };

    #[inline]
    pub fn invalidate(&mut self) {
        self.valid_flag = 0;
    }

    #[inline]
    #[must_use]
    pub const fn matches(&self, width: u16, height: u16, variant: WallpaperVariant) -> bool {
        self.valid_flag != 0
            && self.valid_width == width
            && self.valid_height == height
            && self.valid_variant == variant as u8
            && (width as usize) <= MAX_COLS
    }

    #[inline]
    #[must_use]
    pub const fn resident_bytes() -> usize {
        core::mem::size_of::<Self>()
    }

    pub fn prepare(&mut self, width: u16, height: u16, variant: WallpaperVariant) -> bool {
        if self.matches(width, height, variant) {
            return false;
        }
        let w = usize::from(width);
        if w == 0 || w > MAX_COLS || height == 0 {
            self.valid_flag = 0;
            return false;
        }
        let narrow = variant == WallpaperVariant::Narrow;
        let (cw, ch) = (u32::from(width), u32::from(height));
        for (x, slot) in self.cols.iter_mut().take(w).enumerate() {
            eval_column_edges_into(x as u32, cw, ch, narrow, slot);
        }
        (
            self.valid_width,
            self.valid_height,
            self.valid_variant,
            self.valid_flag,
        ) = (width, height, variant as u8, 1);
        true
    }

    #[inline]
    #[must_use]
    pub fn column(&self, x: usize) -> ([u32; WALLPAPER_CURVE_COUNT], [i8; WALLPAPER_CURVE_COUNT]) {
        let c = self.cols[x];
        (c.y_q16, c.slope_q5)
    }
}

/// Lookup `inv_hypot_q8 = 255 / sqrt(1 + (s/32)^2)` from `|slope_q5|` (`0..=128`, max err `<= 2/255`).
#[inline]
#[must_use]
pub const fn inv_hypot_from_slope_q5(slope_q5: i8) -> u8 {
    INV_HYPOT_Q8[(slope_q5.unsigned_abs() >> 1) as usize]
}

#[cfg_attr(target_os = "none", inline(never))]
const fn cubic_axis_q8(seg: &CubicSeg, is_y: bool, t: i32) -> (i32, i32) {
    let a0 = is_y as usize;
    let p0 = (seg[a0] as i32) << 8;
    let p1 = (seg[a0 + 2] as i32) << 8;
    let p2 = (seg[a0 + 4] as i32) << 8;
    let p3 = (seg[a0 + 6] as i32) << 8;
    let mt = 1024 - t;
    let a = (mt * p0 + t * p1) >> 10;
    let b = (mt * p1 + t * p2) >> 10;
    let c = (mt * p2 + t * p3) >> 10;
    let d = (mt * a + t * b) >> 10;
    let e = (mt * b + t * c) >> 10;
    ((mt * d + t * e) >> 10, e - d)
}

#[cfg_attr(target_os = "none", inline(never))]
fn eval_column_edges_into(
    x_global: u32,
    cw: u32,
    ch: u32,
    narrow: bool,
    out: &mut WallpaperColumnEdges,
) {
    let cw_i = (cw.max(1)) as i32;
    let ch_i = (ch.max(1)) as i32;
    let (x_off, x_span) = if narrow {
        (220i32, 1220i32)
    } else {
        (0i32, SVG_W)
    };
    let u_q8 = (x_off << 8) + (((x_global as i32 * 2 + 1) * (x_span << 7)) / cw_i);
    let offscreen = (ch.saturating_add(8)) << 16;
    let aspect_q7 = (((ch_i * x_span) << 7) / (SVG_H * cw_i)).max(1);

    for (k, spec) in CURVE_SPECS.iter().enumerate() {
        out.y_q16[k] = offscreen;
        out.slope_q5[k] = 0;
        let s0 = usize::from(spec[0]);
        let Some(segs) = SVG_SEGS.get(s0..s0 + usize::from(spec[1])) else {
            continue;
        };
        if u_q8 < (i32::from(segs[0][0]) << 8) {
            continue;
        }
        let mut seg = &segs[0];
        for cand in segs {
            seg = cand;
            if u_q8 <= (i32::from(cand[6]) << 8) {
                break;
            }
        }
        let (mut lo, mut hi) = (0i32, 1024i32);
        for _ in 0..10 {
            let mid = (lo + hi) >> 1;
            if cubic_axis_q8(seg, false, mid).0 < u_q8 {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let t = lo;
        let dx = (cubic_axis_q8(seg, false, t).1 >> 2).max(1);
        let (y_q8, dy) = cubic_axis_q8(seg, true, t);
        let y_px = (((y_q8.max(0) as u32).saturating_mul(ch)) / (SVG_H as u32)) << 8;
        out.y_q16[k] = y_px.min(offscreen);
        out.slope_q5[k] = (((dy >> 2) * aspect_q7) / (dx << 2)).clamp(-127, 127) as i8;
    }
}

/// Evaluate exact `(y_q16, slope_q5)` for all 8 sculpted SVG folds at global pixel center `x + 0.5`.
#[inline]
#[must_use]
pub fn eval_column_edges(
    x_global: u32,
    cw: u32,
    ch: u32,
    narrow: bool,
) -> ([u32; WALLPAPER_CURVE_COUNT], [i8; WALLPAPER_CURVE_COUNT]) {
    let mut r = WallpaperColumnEdges::ZERO;
    eval_column_edges_into(x_global, cw, ch, narrow, &mut r);
    (r.y_q16, r.slope_q5)
}

struct ShadeEnv {
    stops: &'static [[u32; 3]; 10],
    veil_lin: u64,
    sky_fast_y: u16,
    pf: u16,
    cool: bool,
    low_color: bool,
}

#[cfg_attr(target_os = "none", inline(never))]
fn eval_layer_lin(env: &ShadeEnv, layer: usize, u_q8: u8, v_q8: u8) -> u64 {
    let idx = layer.min(9);
    let st = &env.stops[idx];
    let dir = GRAD_DIRS[idx];
    let raw_t = (((i32::from(dir[0]) * i32::from(u_q8) + i32::from(dir[1]) * i32::from(v_q8)) >> 7)
        + (i32::from(dir[2]) << 1))
        .clamp(0, 255) as u32;
    let t = if env.low_color {
        if raw_t < 85 {
            0
        } else if raw_t < 170 {
            128
        } else {
            255
        }
    } else {
        raw_t
    };
    let hi = usize::from(t >= 128);
    let f = if t == 255 {
        255
    } else {
        ((t & 127) << 1) as u8
    };
    let mut rgb = blend_argb32_scalar(st[hi], st[hi + 1], f);
    if idx == 0 && !env.low_color && env.cool {
        for &(col, gx, gy, r2_u16, gain, cap) in &SKY_GLOWS {
            let dx = i32::from(u_q8) - i32::from(gx);
            let dy = i32::from(v_q8) - i32::from(gy);
            let r2 = u32::from(r2_u16);
            let d2 = (dx * dx + dy * dy) as u32;
            if d2 < r2 {
                let fall = ((r2 - d2) * u32::from(gain)) >> 15;
                rgb = blend_argb32_scalar(rgb, col, ((fall * fall) >> 8).min(u32::from(cap)) as u8);
            }
        }
    }
    rgb_to_swar_lin12(rgb)
}

/// Resolve 4x4 stratified crossing sub-samples into 64-bit SWAR linear light (0% bleed, 0 loops/blend).
#[cold]
#[cfg_attr(target_os = "none", inline(never))]
fn shade_crossing_lin(
    env: &ShadeEnv,
    col: &WallpaperColumnEdges,
    u_q8: u8,
    v_q8: u8,
    yc_q16: i32,
) -> u64 {
    let mut hits = [0u8; WALLPAPER_CURVE_COUNT + 1];
    for s in 0..16i32 {
        let dx8 = ((s & 3) << 1) - 3;
        let y_sub = yc_q16 + ((((s >> 2) << 1) - 3) << 13);
        let mut vis = 0usize;
        for j in (0..WALLPAPER_CURVE_COUNT).rev() {
            if y_sub >= (col.y_q16[j] as i32) + ((i32::from(col.slope_q5[j]) * dx8) << 8) {
                vis = j + 1;
                break;
            }
        }
        hits[vis] += 1;
    }
    let mut acc = 0u64;
    for (layer, &cnt) in hits.iter().enumerate() {
        if cnt != 0 {
            acc = acc
                .wrapping_add(eval_layer_lin(env, layer, u_q8, v_q8).wrapping_mul(u64::from(cnt)));
        }
    }
    avg16_swar_lin12(acc)
}

#[cfg_attr(target_os = "none", inline(never))]
fn shade_pixel(
    env: &ShadeEnv,
    col: &WallpaperColumnEdges,
    x_rel: u16,
    y_rel: u16,
    u_q8: u8,
    v_q8: u8,
) -> u32 {
    let yc_q16 = (i32::from(y_rel) << 16) + 0x8000;
    let (mut top, mut near_cnt, mut near_k, mut near_sd) = (0usize, 0u8, 0usize, 0i32);
    let mut near_spec = [0u8; 4];
    if y_rel >= env.sky_fast_y {
        for k in (0..WALLPAPER_CURVE_COUNT).rev() {
            let spec = CURVE_SPECS[k];
            let dy = yc_q16 - (col.y_q16[k] as i32);
            // Provably overflow-free for all `dy: i32` (`|dy >> 8| <= 2^23`, `* 255 < 2^31`).
            let sd = (dy >> 8) * i32::from(inv_hypot_from_slope_q5(col.slope_q5[k]));
            let margin = (0x8000i32).max(i32::from(spec[2]) << 12) + 0x1000;
            if sd >= margin {
                top = k + 1;
                break;
            }
            if sd > -margin {
                near_cnt += 1;
                near_k = k;
                near_sd = sd;
                near_spec = spec;
            }
        }
    }

    let mut lin = if near_cnt > 1 {
        shade_crossing_lin(env, col, u_q8, v_q8, yc_q16)
    } else {
        let mut c = eval_layer_lin(env, top, u_q8, v_q8);
        if near_cnt == 1 {
            let cov = ((near_sd + 0x8000).clamp(0, 0xFFFF) >> 8) as u8;
            c = blend_swar_lin12_q8(c, eval_layer_lin(env, near_k + 1, u_q8, v_q8), cov);
            let hem_half = i32::from(near_spec[2]) << 12;
            let abs_sd = near_sd.abs();
            if !env.low_color && abs_sd < hem_half {
                let ha =
                    ((((hem_half - abs_sd) >> 10) * i32::from(near_spec[3])) >> 6).min(255) as u8;
                c = blend_swar_lin12_q8(c, eval_layer_lin(env, 9, u_q8, v_q8), ha);
            }
        }
        c
    };

    if v_q8 > 183 {
        // `v_q8 - 183 <= 72`, so `(72 * 754) >> 8 = 212 < 255` (overflow-free).
        let a = ((u32::from(v_q8 - 183) * 754) >> 8) as u8;
        lin = blend_swar_lin12_q8(lin, env.veil_lin, a);
    }
    let thresh = if env.low_color {
        8u32
    } else {
        u32::from(bayer4x4_threshold_q4(
            usize::from(x_rel),
            usize::from(y_rel),
        ))
    };
    encode_pixel(swar_lin12_to_rgb_biased(lin, thresh), env.pf)
}

pub(crate) struct WallpaperDrawArgs {
    pub(crate) stride: usize,
    pub(crate) band_y: u16,
    pub(crate) band_h: u16,
    pub(crate) canvas: DirtyRect,
    pub(crate) clip: DirtyRect,
    pub(crate) theme_preset_id: u16,
    pub(crate) variant: WallpaperVariant,
    pub(crate) pixel_format: u16,
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn render_wallpaper_core(
    surface: &mut [u32],
    args: &WallpaperDrawArgs,
    cache: Option<&mut WallpaperColumnCache<WALLPAPER_CACHE_MAX_COLS>>,
) -> bool {
    let stride = args.stride;
    let b0 = usize::from(args.band_y);
    let cx0 = usize::from(args.canvas.x);
    let cy0 = usize::from(args.canvas.y);
    let y0 = cy0.max(usize::from(args.clip.y)).max(b0);
    let y1 = (cy0 + usize::from(args.canvas.height))
        .min(usize::from(args.clip.y) + usize::from(args.clip.height))
        .min(b0 + usize::from(args.band_h));
    let x0 = cx0.max(usize::from(args.clip.x)).min(stride);
    let x1 = (cx0 + usize::from(args.canvas.width))
        .min(usize::from(args.clip.x) + usize::from(args.clip.width))
        .min(stride);
    if y0 >= y1 || x0 >= x1 || stride == 0 {
        return false;
    }
    let tok = theme_tokens_by_id(args.theme_preset_id);
    if args.variant == WallpaperVariant::SolidOnly {
        let solid = encode_pixel(tok.surface1, args.pixel_format);
        let w = x1 - x0;
        let mut off = (y0 - b0) * stride + x0;
        for _ in y0..y1 {
            if let Some(row) = surface.get_mut(off..off + w) {
                row.fill(solid);
            }
            off += stride;
        }
        return false;
    }

    let cw = u32::from(args.canvas.width.max(1));
    let ch = u32::from(args.canvas.height.max(1));
    let cool = args.theme_preset_id != ConsoleThemePreset::ClaudeDark as u16;
    let env = ShadeEnv {
        stops: if cool {
            &SVG_COOL_STOPS
        } else {
            &CLAUDE_WARM_STOPS
        },
        veil_lin: rgb_to_swar_lin12(if cool { 0x0010_152E } else { tok.bg_bot }),
        sky_fast_y: (ch >> 4) as u16,
        pf: args.pixel_format,
        cool,
        low_color: args.variant == WallpaperVariant::LowColor,
    };
    let mut rebuilt = false;
    let cached_cols = if let Some(c) = cache
        && usize::from(args.canvas.width) <= WALLPAPER_CACHE_MAX_COLS
    {
        rebuilt = c.prepare(args.canvas.width, args.canvas.height, args.variant);
        Some(&c.cols[..])
    } else {
        None
    };
    let narrow = args.variant == WallpaperVariant::Narrow;
    let mut tmp = WallpaperColumnEdges::ZERO;
    for x in x0..x1 {
        let x_rel = x - cx0;
        let col = if let Some(c) = cached_cols.and_then(|s| s.get(x_rel)) {
            c
        } else {
            eval_column_edges_into(x_rel as u32, cw, ch, narrow, &mut tmp);
            &tmp
        };
        let u_q8 = (((x_rel as u32) * 255) / cw) as u8;
        let mut off = (y0 - b0) * stride + x;
        for y in y0..y1 {
            let y_rel = y - cy0;
            let v_q8 = (((y_rel as u32) * 255) / ch) as u8;
            if let Some(dst) = surface.get_mut(off) {
                *dst = shade_pixel(&env, col, x_rel as u16, y_rel as u16, u_q8, v_q8);
            }
            off += stride;
        }
    }
    rebuilt
}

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
    let args = WallpaperDrawArgs {
        stride,
        band_y,
        band_h,
        canvas,
        clip,
        theme_preset_id,
        variant,
        pixel_format,
    };
    let _ = render_wallpaper_core(surface, &args, None);
}

// ALLOW_REASON: zero-alloc cached scanline rasterizer takes explicit canvas/clip bounds and `.bss` cache.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_silk_wallpaper_band_cached(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    canvas: DirtyRect,
    clip: DirtyRect,
    theme_preset_id: u16,
    variant: WallpaperVariant,
    pixel_format: u16,
    cache: &mut WallpaperColumnCache<WALLPAPER_CACHE_MAX_COLS>,
) {
    let args = WallpaperDrawArgs {
        stride,
        band_y,
        band_h,
        canvas,
        clip,
        theme_preset_id,
        variant,
        pixel_format,
    };
    let _ = render_wallpaper_core(surface, &args, Some(cache));
}
