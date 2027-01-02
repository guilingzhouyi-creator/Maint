//! M8-C contracts: linear-light 64-bit SWAR transfer & WCAG 2.2 AA contrast, analytical AA SVG
//! wallpaper smoothness & 0% crossing bleed vs f64 reference, 96+ full-vs-band/clip/cached/4K
//! bit-identical parity, and `LocalVisualAssetPool` `.bss` reuse & O(1) epoch invalidation.

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888};
use os_abi::display_abi::DirtyRect;
use os_gfx_raster::{
    AssetOutputKey, LocalVisualAssetPool, OpticalIconKind, SWAR_LIN12_MASK, THEME_TOKENS,
    WallpaperVariant, avg16_swar_lin12, blend_linear_rgb_q8, blend_swar_lin12_q8,
    draw_silk_wallpaper_band, draw_silk_wallpaper_band_clipped, eval_column_edges,
    inv_hypot_from_slope_q5, lin12_to_srgb8, rasterize_optical_icon_a8, resolve_accessible_fg_rgb,
    rgb_to_swar_lin12, srgb8_to_lin12, swar_lin12_to_rgb_biased, wcag_contrast_ratio_x10,
};

const SVG_W_F64: f64 = 1440.0;
const SVG_H_F64: f64 = 810.0;

// Independent f64 reference cubic Bezier segments from `gateos-wallpaper.svg` (curve 0 & 1).
const REF_CURVE0: [[f64; 8]; 2] = [
    [-20.0, 599.0, 369.0, 620.0, 633.0, 473.0, 843.0, 344.0],
    [843.0, 344.0, 1088.0, 194.0, 1185.0, 133.0, 1460.0, 87.0],
];

fn ref_cubic(p0: f64, p1: f64, p2: f64, p3: f64, t: f64) -> f64 {
    let mt = 1.0 - t;
    mt * mt * mt * p0 + 3.0 * mt * mt * t * p1 + 3.0 * mt * t * t * p2 + t * t * t * p3
}

fn ref_eval_curve0_y_px(x_px: f64, cw: f64, ch: f64) -> f64 {
    let u = ((x_px + 0.5) / cw) * SVG_W_F64;
    let seg = if u <= REF_CURVE0[0][6] {
        REF_CURVE0[0]
    } else {
        REF_CURVE0[1]
    };
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    for _ in 0..48 {
        let mid = 0.5 * (lo + hi);
        if ref_cubic(seg[0], seg[2], seg[4], seg[6], mid) < u {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let y_svg = ref_cubic(seg[1], seg[3], seg[5], seg[7], 0.5 * (lo + hi));
    (y_svg / SVG_H_F64) * ch
}

fn unpack_bgrx_luma(px: u32) -> i32 {
    let r = ((px >> 16) & 0xFF) as i32;
    let g = ((px >> 8) & 0xFF) as i32;
    let b = (px & 0xFF) as i32;
    (r * 213 + g * 715 + b * 72) / 1000
}

#[test]
fn linear_color_swar_and_wcag_aa_contracts() {
    // TECHNICAL_ART_PIPELINE §3.4: 50/50 linear average of black (0) & white (4095) == sRGB 188.
    assert_eq!(srgb8_to_lin12(0), 0);
    assert_eq!(srgb8_to_lin12(255), 4095);
    assert_eq!(lin12_to_srgb8(0), 0);
    assert_eq!(lin12_to_srgb8(4095), 255);
    assert_eq!(lin12_to_srgb8(2048), 188);
    assert_eq!(
        blend_linear_rgb_q8(0x0000_0000, 0x00FF_FFFF, 128),
        0x00BC_BCBC
    );

    // Exhaustive 64-bit SWAR linear blend parity vs scalar reference (0 cross-lane carry).
    let samples = [
        0x0000_0000u32,
        0x00FF_FFFF,
        0x0012_1932,
        0x00C4_ABFA,
        0x00EF_CEFF,
        0x00D9_7757,
        0x0089_B4FA,
    ];
    for &dst_rgb in &samples {
        for &src_rgb in &samples {
            let dl = rgb_to_swar_lin12(dst_rgb);
            let sl = rgb_to_swar_lin12(src_rgb);
            assert_eq!(dl & !SWAR_LIN12_MASK, 0);
            for a in [0u8, 1, 64, 127, 128, 192, 254, 255] {
                let got = blend_swar_lin12_q8(dl, sl, a);
                assert_eq!(got & !SWAR_LIN12_MASK, 0);
                let aa = if a == 255 { 256u64 } else { u64::from(a) };
                let inv = 256u64 - aa;
                for lane in 0..3 {
                    let sh = lane * 20;
                    let dc = (dl >> sh) & 0xFFF;
                    let sc = (sl >> sh) & 0xFFF;
                    let exp = (dc * inv + sc * aa + 128) >> 8;
                    assert_eq!((got >> sh) & 0xFFF, exp);
                }
            }
            let acc16 = dl.wrapping_mul(7).wrapping_add(sl.wrapping_mul(9));
            let avg = avg16_swar_lin12(acc16);
            assert_eq!(avg & !SWAR_LIN12_MASK, 0);
            for lane in 0..3 {
                let sh = lane * 20;
                let dc = (dl >> sh) & 0xFFF;
                let sc = (sl >> sh) & 0xFFF;
                assert_eq!((avg >> sh) & 0xFFF, (dc * 7 + sc * 9 + 8) >> 4);
            }
            let _ = swar_lin12_to_rgb_biased(avg, 8);
        }
    }

    // Zero-FPU WCAG 2.2 AA (>= 4.5:1) contract across dark chrome, light chrome, and all presets.
    for bg in [
        0x0031_3244u32,
        0x0045_475A,
        0x0030_334B,
        0x0022_2238,
        0x00F2_F4FF,
        0x00FF_FFFF,
        0x0000_0000,
    ] {
        let fg = resolve_accessible_fg_rgb(0x0060_6581, bg, 45);
        assert!(
            wcag_contrast_ratio_x10(fg, bg) >= 45,
            "resolved fg {fg:#08x} on bg {bg:#08x} must satisfy WCAG 2.2 AA >= 4.5:1"
        );
    }
    for tok in &THEME_TOKENS {
        assert!(wcag_contrast_ratio_x10(tok.fg_primary, tok.surface0) >= 45);
        assert!(wcag_contrast_ratio_x10(tok.fg_primary, tok.surface2) >= 45);
        assert!(wcag_contrast_ratio_x10(tok.fg_primary, tok.surface3) >= 45);
    }
}

#[test]
fn analytical_aa_svg_wallpaper_smoothness_and_zero_crossing_bleed() {
    let (w, h) = (1920u16, 1080u16);
    // 1. Curve 0 integer evaluation tracks independent f64 cubic Bezier within <= 1.0 px.
    for x in (40..1880).step_by(96) {
        let (ys, slopes) = eval_column_edges(x as u32, u32::from(w), u32::from(h), false);
        let got_y = (ys[0] as f64) / 65536.0;
        let ref_y = ref_eval_curve0_y_px(x as f64, f64::from(w), f64::from(h));
        assert!(
            (got_y - ref_y).abs() <= 1.0,
            "curve 0 mismatch at x={x}: got={got_y:.3} ref={ref_y:.3}"
        );
        assert!(inv_hypot_from_slope_q5(slopes[0]) >= 62);
    }

    // 2. Render full 1920x1080 wallpaper in 64-row bands using LocalVisualAssetPool and verify
    //    smooth anti-aliased edge transitions (no binary stairsteps) and 0% sky bleed at crossings.
    let mut pool = LocalVisualAssetPool::ZERO;
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
    };
    let key = AssetOutputKey {
        output_gen: 1,
        width_px: w,
        height_px: h,
        scale_px: 1,
        theme_preset_id: ConsoleThemePreset::MidnightBlue as u16,
        variant: WallpaperVariant::Wide,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        policy_locked: false,
    };
    let mut fb = vec![0u32; usize::from(w) * usize::from(h)];
    let band_h = 64u16;
    let mut y = 0u16;
    while y < h {
        let ch = band_h.min(h - y);
        let off = usize::from(y) * usize::from(w);
        let len = usize::from(ch) * usize::from(w);
        let clip = DirtyRect {
            x: 0,
            y,
            width: w,
            height: ch,
        };
        pool.draw_wallpaper_band_clipped(
            &mut fb[off..off + len],
            usize::from(w),
            y,
            ch,
            canvas,
            clip,
            key,
        );
        y += ch;
    }

    // Check curved boundary smoothness across 24 columns on curve 5 (hem_half = 0, pure analytical
    // coverage transition) and curve 0 (coverage + specular hem ridge).
    // Curve 5 has zero specular ridge overlay, so pixels crossing it must lie strictly between
    // `above` and `below` (no binary stairstep jump, no overshoot).
    let mut contrasted_c5_cols = 0usize;
    let mut smooth_c5_cols = 0usize;
    let mut c0_hem_cols = 0usize;
    for x in (320..1600).step_by(52) {
        let (ys, _) = eval_column_edges(x as u32, u32::from(w), u32::from(h), false);
        let y5 = (ys[5] >> 16) as usize;
        if y5 >= 4 && y5 + 4 < usize::from(h) && y5 + 6 < (ys[6] >> 16) as usize {
            let above = unpack_bgrx_luma(fb[(y5 - 3) * usize::from(w) + x]);
            let below = unpack_bgrx_luma(fb[(y5 + 3) * usize::from(w) + x]);
            let (lo, hi) = if above <= below {
                (above, below)
            } else {
                (below, above)
            };
            if hi > lo + 12 {
                contrasted_c5_cols += 1;
                let mut has_intermediate = false;
                for yy in (y5 - 2)..=(y5 + 2) {
                    let lum = unpack_bgrx_luma(fb[yy * usize::from(w) + x]);
                    if lum > lo + 2 && lum + 2 < hi {
                        has_intermediate = true;
                    }
                }
                if has_intermediate {
                    smooth_c5_cols += 1;
                }
            }
        }
        // Curve 0 carries a subtle specular silk hem ridge (`CURVE_SPECS[0][2]=12`), so its seam
        // exhibits a smooth luma profile without a single-row binary discontinuity.
        let y0 = (ys[0] >> 16) as usize;
        if y0 >= 4 && y0 + 4 < usize::from(h) {
            let mut max_step = 0i32;
            let mut prev = unpack_bgrx_luma(fb[(y0 - 3) * usize::from(w) + x]);
            let mut peak = prev;
            for yy in (y0 - 2)..=(y0 + 3) {
                let lum = unpack_bgrx_luma(fb[yy * usize::from(w) + x]);
                max_step = max_step.max((lum - prev).abs());
                peak = peak.max(lum);
                prev = lum;
            }
            if peak > unpack_bgrx_luma(fb[(y0 - 3) * usize::from(w) + x]) && max_step <= 80 {
                c0_hem_cols += 1;
            }
        }
    }
    assert!(
        contrasted_c5_cols >= 12 && smooth_c5_cols * 10 >= contrasted_c5_cols * 9,
        "expected >=90% of contrasted curve-5 columns to have smooth AA transitions: {smooth_c5_cols}/{contrasted_c5_cols}"
    );
    assert!(
        c0_hem_cols >= 18,
        "expected smooth hem-ridge transitions on >=18/25 curve-0 columns, got {c0_hem_cols}"
    );

    // Check fold crossing region around x=1650..1850 (SVG x ~1240..1390 where curves 2/3 & 4/5 converge):
    // every pixel strictly inside fold 2/3 crossing must NOT bleed deep dark sky (#121932, luma ~25).
    for x in (1650usize..1850).step_by(10) {
        let (ys, _) = eval_column_edges(x as u32, u32::from(w), u32::from(h), false);
        let y_c2 = (ys[2] >> 16) as usize;
        let y_c3 = (ys[3] >> 16) as usize;
        if y_c2 > (ys[0] >> 16) as usize + 12 && y_c3 + 4 < usize::from(h) {
            for yy in y_c2.saturating_sub(2)..=(y_c3 + 2) {
                let lum = unpack_bgrx_luma(fb[yy * usize::from(w) + x]);
                assert!(
                    lum >= 40,
                    "unexpected dark sky bleed at fold crossing ({x},{yy}): luma={lum}"
                );
            }
        }
    }
}

#[test]
fn wallpaper_band_clip_cached_and_4k_bit_identical_parity() {
    let cases = [(640u16, 479u16), (641, 481), (1280, 720), (1920, 1080)];
    let configs = [
        (
            ConsoleThemePreset::MidnightBlue as u16,
            WallpaperVariant::Wide,
        ),
        (
            ConsoleThemePreset::MidnightBlue as u16,
            WallpaperVariant::Narrow,
        ),
        (
            ConsoleThemePreset::MidnightBlue as u16,
            WallpaperVariant::LowColor,
        ),
        (
            ConsoleThemePreset::ClaudeDark as u16,
            WallpaperVariant::Wide,
        ),
        (
            ConsoleThemePreset::HighContrast as u16,
            WallpaperVariant::SolidOnly,
        ),
    ];
    let formats = [UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888];
    let band_heights = [16u16, 32, 64];
    let mut pool = LocalVisualAssetPool::ZERO;
    let mut checked_cases = 0usize;

    for &(w, h) in &cases {
        let stride = usize::from(w) + 11;
        let canvas = DirtyRect {
            x: 0,
            y: 0,
            width: w,
            height: h,
        };
        for &(tid, variant) in &configs {
            for &pf in &formats {
                let mut full_ref = vec![0xFEED_FACEu32; usize::from(h) * stride];
                draw_silk_wallpaper_band(&mut full_ref, stride, 0, h, canvas, tid, variant, pf);
                // Verify non-tight stride sentinel was never overwritten.
                for y in 0..usize::from(h) {
                    for x in usize::from(w)..stride {
                        assert_eq!(full_ref[y * stride + x], 0xFEED_FACE);
                    }
                }
                let key = AssetOutputKey {
                    output_gen: (checked_cases as u32) + 1,
                    width_px: w,
                    height_px: h,
                    scale_px: 1,
                    theme_preset_id: tid,
                    variant,
                    pixel_format: pf,
                    policy_locked: variant == WallpaperVariant::SolidOnly,
                };
                for &bh in &band_heights {
                    let clip = DirtyRect {
                        x: w / 5,
                        y: h / 3,
                        width: (w / 3).max(17),
                        height: bh.min(h - h / 3),
                    };
                    let mut uncached_clip = vec![0xCAFE_BABEu32; usize::from(bh) * stride];
                    draw_silk_wallpaper_band_clipped(
                        &mut uncached_clip,
                        stride,
                        clip.y,
                        bh,
                        canvas,
                        clip,
                        tid,
                        variant,
                        pf,
                    );
                    let mut cached_clip = vec![0xCAFE_BABEu32; usize::from(bh) * stride];
                    pool.draw_wallpaper_band_clipped(
                        &mut cached_clip,
                        stride,
                        clip.y,
                        bh,
                        canvas,
                        clip,
                        key,
                    );
                    assert_eq!(
                        uncached_clip, cached_clip,
                        "cached vs uncached mismatch on {w}x{h} tid={tid} var={variant:?} pf={pf} bh={bh}"
                    );
                    for dy in 0..usize::from(clip.height) {
                        let gy = usize::from(clip.y) + dy;
                        for x in usize::from(clip.x)..usize::from(clip.x + clip.width) {
                            assert_eq!(
                                cached_clip[dy * stride + x],
                                full_ref[gy * stride + x],
                                "clipped band vs full-frame mismatch at ({x},{gy}) on {w}x{h}"
                            );
                        }
                    }
                    checked_cases += 1;
                }
            }
        }
    }
    assert!(checked_cases >= 96, "must verify >=96 parity combinations");

    // 4K (3840x2160 > 1920 cache cap): uncached fallback parity across clipped sub-rect vs full band.
    let (w4k, h4k) = (3840u16, 2160u16);
    let stride4k = usize::from(w4k) + 7;
    let canvas4k = DirtyRect {
        x: 0,
        y: 0,
        width: w4k,
        height: h4k,
    };
    let band_y = 960u16;
    let band_h = 32u16;
    let mut band_full = vec![0x1122_3344u32; usize::from(band_h) * stride4k];
    draw_silk_wallpaper_band(
        &mut band_full,
        stride4k,
        band_y,
        band_h,
        canvas4k,
        ConsoleThemePreset::MidnightBlue as u16,
        WallpaperVariant::Wide,
        UI_PIXEL_FMT_BGRX8888,
    );
    let clip4k = DirtyRect {
        x: 2400,
        y: band_y + 4,
        width: 256,
        height: 16,
    };
    let mut band_clip = vec![0x1122_3344u32; usize::from(band_h) * stride4k];
    let key4k = AssetOutputKey {
        output_gen: 999,
        width_px: w4k,
        height_px: h4k,
        scale_px: 2,
        theme_preset_id: ConsoleThemePreset::MidnightBlue as u16,
        variant: WallpaperVariant::Wide,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        policy_locked: false,
    };
    pool.draw_wallpaper_band_clipped(
        &mut band_clip,
        stride4k,
        band_y,
        band_h,
        canvas4k,
        clip4k,
        key4k,
    );
    for dy in 4..20usize {
        for x in 2400..2656usize {
            assert_eq!(band_clip[dy * stride4k + x], band_full[dy * stride4k + x]);
        }
    }
}

#[test]
fn local_visual_asset_pool_reuse_invalidation_and_optical_icons() {
    assert!(
        LocalVisualAssetPool::resident_bytes() <= 96 * 1024,
        "LocalVisualAssetPool must remain <= 96 KiB .bss, got {} B",
        LocalVisualAssetPool::resident_bytes()
    );

    let mut pool = LocalVisualAssetPool::ZERO;
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let mut key = AssetOutputKey {
        output_gen: 1,
        width_px: 1280,
        height_px: 720,
        scale_px: 1,
        theme_preset_id: ConsoleThemePreset::MidnightBlue as u16,
        variant: WallpaperVariant::Wide,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        policy_locked: false,
    };
    let mut surf = vec![0u32; 1280 * 64];
    for band in 0..6u16 {
        let by = band * 64;
        let clip = DirtyRect {
            x: 0,
            y: by,
            width: 1280,
            height: 64,
        };
        pool.draw_wallpaper_band_clipped(&mut surf, 1280, by, 64, canvas, clip, key);
    }
    let t1 = pool.telemetry();
    assert_eq!(t1.wallpaper_misses, 1);
    assert_eq!(t1.wallpaper_hits, 5);
    assert_eq!(t1.rebuilds, 1);

    // Taskbar + Menu share the exact same 20px Terminal A8 mask (1 miss + 1 hit).
    pool.draw_optical_icon_band(
        &mut surf,
        1280,
        0,
        64,
        16,
        16,
        20,
        OpticalIconKind::Terminal,
        false,
        0x00F2_F4FF,
        0x0089_B4FA,
    );
    pool.draw_optical_icon_band(
        &mut surf,
        1280,
        0,
        64,
        64,
        16,
        20,
        OpticalIconKind::Terminal,
        false,
        0x00F2_F4FF,
        0x0089_B4FA,
    );
    let t2 = pool.telemetry();
    assert_eq!(t2.icon_misses, 1);
    assert_eq!(t2.icon_hits, 1);

    // All 4 active scope icons produce distinct, non-empty A8 masks with AA edges on diagonal/ring strokes.
    let kinds = [
        OpticalIconKind::DesktopBadge,
        OpticalIconKind::Terminal,
        OpticalIconKind::ExitDesktop,
        OpticalIconKind::PowerOff,
    ];
    let mut masks = [[0u8; 1024]; 4];
    for (idx, &k) in kinds.iter().enumerate() {
        rasterize_optical_icon_a8(k, 20, false, &mut masks[idx]);
        let non_zero = masks[idx][..400].iter().filter(|&&a| a > 0).count();
        assert!(
            non_zero >= 40,
            "icon {k:?} mask unexpectedly sparse: {non_zero}"
        );
    }
    for i in 0..4 {
        for j in (i + 1)..4 {
            assert_ne!(
                masks[i][..400],
                masks[j][..400],
                "icons {i} and {j} must be distinct"
            );
        }
    }
    // PowerOff open ring must exhibit smooth intermediate A8 coverage values (`0 < a < 255`).
    let power_aa = masks[3][..400]
        .iter()
        .filter(|&&a| a > 0 && a < 255)
        .count();
    assert!(
        power_aa >= 12,
        "PowerOff ring expected >=12 AA pixels, got {power_aa}"
    );

    // O(1) epoch invalidation on output_gen change forces clean rebuild on next band + icon.
    key.output_gen = 2;
    let clip0 = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 64,
    };
    pool.draw_wallpaper_band_clipped(&mut surf, 1280, 0, 64, canvas, clip0, key);
    pool.draw_optical_icon_band(
        &mut surf,
        1280,
        0,
        64,
        16,
        16,
        20,
        OpticalIconKind::Terminal,
        false,
        0x00F2_F4FF,
        0x0089_B4FA,
    );
    let t3 = pool.telemetry();
    assert_eq!(t3.invalidations, 1);
    assert_eq!(t3.wallpaper_misses, 2);
    assert_eq!(t3.icon_misses, 2);
}

#[test]
#[ignore = "controlled host microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_m8c_wallpaper_cached_vs_uncached_microbench() {
    use std::hint::black_box;
    use std::time::Instant;

    let (w, h) = (1920u16, 1080u16);
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
    };
    let key = AssetOutputKey {
        output_gen: 1,
        width_px: w,
        height_px: h,
        scale_px: 1,
        theme_preset_id: ConsoleThemePreset::MidnightBlue as u16,
        variant: WallpaperVariant::Wide,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        policy_locked: false,
    };
    let mut pool = LocalVisualAssetPool::ZERO;
    let mut band_buf = vec![0u32; usize::from(w) * 64];
    let band_clip = DirtyRect {
        x: 0,
        y: 448,
        width: w,
        height: 64,
    };
    let cursor_clip = DirtyRect {
        x: 944,
        y: 464,
        width: 32,
        height: 32,
    };

    // Warm cache once before measuring steady-state hits.
    pool.draw_wallpaper_band_clipped(
        &mut band_buf,
        usize::from(w),
        448,
        64,
        canvas,
        band_clip,
        key,
    );

    fn run_trials(mut f: impl FnMut() -> u64) -> (u128, u128, u128, u64) {
        let mut samples = [0u128; 7];
        let mut chk = 0u64;
        for s in &mut samples {
            let t0 = Instant::now();
            chk = black_box(f());
            *s = t0.elapsed().as_micros();
        }
        samples.sort_unstable();
        (samples[0], samples[3], samples[6], chk)
    }

    let (u_min, u_med, u_max, u_chk) = run_trials(|| {
        draw_silk_wallpaper_band_clipped(
            &mut band_buf,
            usize::from(w),
            448,
            64,
            canvas,
            band_clip,
            key.theme_preset_id,
            key.variant,
            key.pixel_format,
        );
        band_buf
            .iter()
            .fold(0u64, |a, &p| a.wrapping_add(u64::from(p)))
    });
    let (c_min, c_med, c_max, c_chk) = run_trials(|| {
        pool.draw_wallpaper_band_clipped(
            &mut band_buf,
            usize::from(w),
            448,
            64,
            canvas,
            band_clip,
            key,
        );
        band_buf
            .iter()
            .fold(0u64, |a, &p| a.wrapping_add(u64::from(p)))
    });
    assert_eq!(u_chk, c_chk, "1920x64 band checksum mismatch");

    let (du_min, du_med, du_max, du_chk) = run_trials(|| {
        let mut acc = 0u64;
        for _ in 0..64 {
            draw_silk_wallpaper_band_clipped(
                &mut band_buf,
                usize::from(w),
                448,
                64,
                canvas,
                cursor_clip,
                key.theme_preset_id,
                key.variant,
                key.pixel_format,
            );
            acc = acc.wrapping_add(u64::from(band_buf[16 * usize::from(w) + 960]));
        }
        acc
    });
    let (dc_min, dc_med, dc_max, dc_chk) = run_trials(|| {
        let mut acc = 0u64;
        for _ in 0..64 {
            pool.draw_wallpaper_band_clipped(
                &mut band_buf,
                usize::from(w),
                448,
                64,
                canvas,
                cursor_clip,
                key,
            );
            acc = acc.wrapping_add(u64::from(band_buf[16 * usize::from(w) + 960]));
        }
        acc
    });
    assert_eq!(du_chk, dc_chk, "32x32 dirty-rect checksum mismatch");

    println!(
        "M8C_BENCH_1920x64_BAND uncached_us=(min={u_min},med={u_med},max={u_max}) cached_us=(min={c_min},med={c_med},max={c_max}) resident_bss_bytes={}",
        LocalVisualAssetPool::resident_bytes()
    );
    println!(
        "M8C_BENCH_32x32x64_DIRTY uncached_us=(min={du_min},med={du_med},max={du_max}) cached_us=(min={dc_min},med={dc_med},max={dc_max})"
    );
}

#[test]
fn m22_view_logic_glide_layout_cache_three_projections_and_asset_fsm() {
    use os_gfx_raster::{
        A11ySemanticNode, AssetLifecycleState, AssetPoolLifecycleFsm, AssetSizeBucket,
        SCENE_NODE_DISABLED, SCENE_NODE_FOCUSED, SCENE_NODE_HIT_ENABLED, SCENE_NODE_VISIBLE,
        SceneDrawCmd, SceneNodeHot, SceneSemanticRole, SeparatedLayoutCache, SingleSourceScene,
        StagingUploadLease, WheelGlideQ16, fill_linear_gradient_row_bayer,
    };

    // 1. WheelGlideQ16: exact convergence in smooth mode & instant snap in reduced_motion.
    let mut glide = WheelGlideQ16::ZERO;
    glide.add_impulse_rows(9);
    let mut total = 0i32;
    let mut frames = 0u32;
    while glide.is_active() && frames < 120 {
        total += i32::from(glide.step_frame(16, false));
        frames += 1;
    }
    assert_eq!(total, 9, "WheelGlideQ16 must converge to exact target rows");
    assert!(!glide.is_active());
    glide.add_impulse_rows(-6);
    assert_eq!(glide.step_frame(16, true), -6);
    assert!(!glide.is_active());
    // Regression (P1-2): saturating target_q16 at i32::MIN must never overflow or flip sign.
    glide.add_impulse_rows(i16::MIN);
    glide.add_impulse_rows(i16::MIN);
    let min_delta = glide.step_frame(16, true);
    assert!(
        min_delta < 0,
        "i32::MIN snap must stay negative, got {min_delta}"
    );
    assert!(!glide.is_active());

    // 2. SeparatedLayoutCache: measure vs final isolation, 1/64 px deadzone, font-epoch invalidation.
    let mut lcache = SeparatedLayoutCache::<16>::ZERO;
    lcache.sync_font_epoch(1);
    assert!(lcache.lookup_measure(7, 640 * 64, 480 * 64, 64).is_none());
    lcache.store_measure(7, 640 * 64, 480 * 64, 64, 240, 32);
    lcache.store_final(
        7,
        64,
        DirtyRect {
            x: 10,
            y: 20,
            width: 240,
            height: 32,
        },
    );
    // 1/64 px scale delta hits both caches without jitter rebuild.
    assert_eq!(
        lcache.lookup_measure(7, 640 * 64 + 1, 480 * 64, 65),
        Some((240, 32))
    );
    assert!(lcache.lookup_final(7, 65).is_some());
    // Re-measuring with a different probe constraint does NOT clobber final layout cache.
    lcache.store_measure(7, 320 * 64, 480 * 64, 64, 200, 48);
    assert_eq!(lcache.lookup_final(7, 64).map(|r| r.width), Some(240));
    // Font epoch bump invalidates both caches in O(1).
    lcache.sync_font_epoch(2);
    assert!(lcache.lookup_measure(7, 320 * 64, 480 * 64, 64).is_none());
    assert!(lcache.lookup_final(7, 64).is_none());

    // 3. SingleSourceScene: DrawList + 4,471-point exact rational HitTest (shadow never inflates hit) + A11y.
    let mut scene = SingleSourceScene::<8>::ZERO;
    scene.begin_generation(42);
    // Node 1: background window (z=1)
    assert!(scene.push_node(SceneNodeHot {
        node_id: 1,
        parent_id: 0,
        paint_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 100,
            height: 100,
        },
        hit_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 100,
            height: 100,
        },
        z_order: 1,
        role: SceneSemanticRole::Window as u8,
        flags: SCENE_NODE_VISIBLE | SCENE_NODE_HIT_ENABLED,
        fg_token_idx: 0,
        bg_token_idx: 1,
    }));
    // Node 2: button (z=5) with drop shadow expanding paint_rect by +8px on every edge,
    // while hit_rect stays strictly [20..60, 20..50).
    assert!(scene.push_node(SceneNodeHot {
        node_id: 2,
        parent_id: 1,
        paint_rect: DirtyRect {
            x: 12,
            y: 12,
            width: 56,
            height: 46,
        },
        hit_rect: DirtyRect {
            x: 20,
            y: 20,
            width: 40,
            height: 30,
        },
        z_order: 5,
        role: SceneSemanticRole::Button as u8,
        flags: SCENE_NODE_VISIBLE | SCENE_NODE_HIT_ENABLED | SCENE_NODE_FOCUSED,
        fg_token_idx: 2,
        bg_token_idx: 3,
    }));
    // Node 3: disabled overlay (z=9) must NOT swallow pointer hits.
    assert!(scene.push_node(SceneNodeHot {
        node_id: 3,
        parent_id: 1,
        paint_rect: DirtyRect {
            x: 25,
            y: 25,
            width: 20,
            height: 10,
        },
        hit_rect: DirtyRect {
            x: 25,
            y: 25,
            width: 20,
            height: 10,
        },
        z_order: 9,
        role: SceneSemanticRole::MenuItem as u8,
        flags: SCENE_NODE_VISIBLE | SCENE_NODE_HIT_ENABLED | SCENE_NODE_DISABLED,
        fg_token_idx: 0,
        bg_token_idx: 0,
    }));

    let mut draws = [SceneDrawCmd::default(); 8];
    let dn = scene.project_draw_list(&mut draws);
    assert_eq!(dn, 3);
    assert_eq!(
        [draws[0].node_id, draws[1].node_id, draws[2].node_id],
        [1, 2, 3]
    );
    assert_eq!(draws[0].scene_gen, 42);

    // 4,471 exact rational hit probes across [0..100)^2 with denom=2 (pixel centers & half-edges).
    let mut probed = 0usize;
    let mut idx = 0i64;
    while probed < 4_471 {
        let px = (idx * 37) % 200;
        let py = (idx * 73) % 200;
        let got = scene.hit_test_rational(px, py, 2);
        let in_btn = (40..120).contains(&px) && (40..100).contains(&py);
        let expected = Some(if in_btn { 2 } else { 1 });
        assert_eq!(got, expected, "rational hit mismatch at ({px}/2, {py}/2)");
        probed += 1;
        idx += 1;
    }

    let mut a11y = [A11ySemanticNode::default(); 8];
    let an = scene.project_a11y_tree(&mut a11y);
    assert_eq!(an, 3);
    assert_eq!(a11y[1].role, SceneSemanticRole::Button);
    assert!(a11y[1].focused && !a11y[1].disabled);
    assert!(a11y[2].disabled);

    // 4. AssetOutputKey::wallpaper_geom_matches MUST reject scale_px mismatch!
    let k1 = AssetOutputKey {
        output_gen: 1,
        width_px: 1920,
        height_px: 1080,
        scale_px: 1,
        theme_preset_id: 0,
        variant: WallpaperVariant::Wide,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        policy_locked: false,
    };
    let mut k2 = k1;
    k2.scale_px = 2;
    assert!(!k1.wallpaper_geom_matches(&k2));

    // 5. AssetPoolLifecycleFsm: in-flight GPU fence & pin protection + bucket classification.
    assert_eq!(AssetSizeBucket::classify(24, 24), AssetSizeBucket::Small256);
    assert_eq!(
        AssetSizeBucket::classify(64, 48),
        AssetSizeBucket::Medium512
    );
    assert_eq!(
        AssetSizeBucket::classify(1920, 64),
        AssetSizeBucket::DedicatedBand
    );
    let mut fsm = AssetPoolLifecycleFsm::<2>::ZERO;
    let s0 = fsm.acquire(101, 24, 24, 1024).unwrap_or(99);
    assert!(s0 < 2 && fsm.prepare(s0) && fsm.publish(s0, 10));
    let s1 = fsm.acquire(102, 1920, 64, 4096).unwrap_or(99);
    assert!(s1 < 2 && fsm.prepare(s1) && fsm.publish(s1, 12));
    // Both pages are GPU in-flight (completed_gpu_fence = 5 < 10, 12) -> acquire & purge MUST fail!
    fsm.observe_completed_fence(5);
    assert!(fsm.retire(s0));
    assert!(!fsm.purge(s0), "in-flight GPU page must NEVER be purged");
    assert!(fsm.acquire(103, 16, 16, 512).is_none());
    assert!(fsm.blocked_inflight_evictions >= 2);
    // Once completed_gpu_fence >= 10, s0 can be purged cleanly, while s1 (fence=12) stays protected.
    fsm.observe_completed_fence(10);
    assert!(fsm.purge(s0));
    assert_eq!(
        fsm.slot(s0).map(|s| s.state),
        Some(AssetLifecycleState::Purged)
    );
    assert!(fsm.retain(s1, 12));
    fsm.observe_completed_fence(20);
    assert_eq!(fsm.trim_cold_pages(), 0, "pinned s1 must survive trim");
    assert!(fsm.release(s1));
    assert_eq!(fsm.trim_cold_pages(), 4096);
    // Regression (P2-5): fence == u64::MAX must still be evictable once completed_gpu_fence == u64::MAX.
    let mut fsm_max = AssetPoolLifecycleFsm::<1>::ZERO;
    let acquired = fsm_max.acquire(77, 32, 32, 4096);
    assert!(acquired.is_some(), "fsm_max acquire must succeed");
    let Some(sm) = acquired else {
        return;
    };
    assert!(fsm_max.prepare(sm) && fsm_max.publish(sm, u64::MAX));
    fsm_max.observe_completed_fence(u64::MAX);
    assert_eq!(fsm_max.acquire(78, 32, 32, 4096), Some(0));

    // 6. Non-blocking StagingUploadLease & ordered Bayer linear-light gradient row.
    let mut lease = StagingUploadLease::ZERO;
    assert!(lease.try_acquire_nonblocking(10, 9));
    assert!(!lease.try_acquire_nonblocking(11, 9));
    assert_eq!((lease.staging_hits, lease.direct_fallbacks), (1, 1));
    assert!(lease.try_acquire_nonblocking(12, 10));

    let mut row = [0u32; 64];
    fill_linear_gradient_row_bayer(
        &mut row,
        0,
        3,
        0x000B_0F19,
        0x001E_293B,
        UI_PIXEL_FMT_BGRX8888,
    );
    assert_ne!(row[0], row[63]);
}
