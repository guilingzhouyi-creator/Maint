//! Bit-exactness contracts for zero-`unsafe` 64-bit SWAR pixel & cell operators (`os-gfx-raster`).

use os_abi::display_abi::DirtyRect;
use os_gfx_raster::{
    SCROLL_FADE_7STOP_Q8, WallpaperVariant, blend_argb32_pair_swar, blend_argb32_row_solid_swar,
    blend_argb32_row_swar, blend_argb32_scalar, box_blur_horizontal_u32, diff_u32_span_swar,
    dim_scanline_50pct_swar, draw_silk_wallpaper_band, draw_silk_wallpaper_band_clipped,
    fade_scanline_7stop_swar,
};

#[test]
fn swar_alpha_blend_matches_scalar_across_all_lengths_and_alphas() {
    for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 63, 64, 129, 257] {
        let src: Vec<u32> = (0..len)
            .map(|i| (((i * 73) & 0xFF) << 16 | ((i * 41) & 0xFF) << 8 | ((i * 19) & 0xFF)) as u32)
            .collect();
        let base: Vec<u32> = (0..len)
            .map(|i| {
                (((i * 17 + 5) & 0xFF) << 16 | ((i * 97) & 0xFF) << 8 | ((i * 53) & 0xFF)) as u32
            })
            .collect();
        for alpha in [0u8, 1, 13, 64, 128, 191, 235, 254, 255] {
            let mut got = base.clone();
            blend_argb32_row_swar(&mut got, &src, alpha);
            for i in 0..len {
                let exp = if alpha == 0 {
                    base[i]
                } else {
                    blend_argb32_scalar(base[i], src[i], alpha)
                };
                assert_eq!(got[i], exp, "len={len} alpha={alpha} idx={i}");
            }
        }
    }
    // Pair helper direct parity check.
    let p = blend_argb32_pair_swar(0x0010_2030_00AA_BBCC, 0x00F0_8040_0011_2233, 180);
    assert_eq!(p as u32, blend_argb32_scalar(0x00AA_BBCC, 0x0011_2233, 180));
    assert_eq!(
        (p >> 32) as u32,
        blend_argb32_scalar(0x0010_2030, 0x00F0_8040, 180)
    );
}

#[test]
fn swar_dim_50pct_fade_7stop_box_blur_and_dirty_span_work() {
    // 50% dim parity on odd length.
    let mut row = [0x00FF_FE80u32, 0x0012_3456, 0x00AB_CDEF];
    dim_scanline_50pct_swar(&mut row);
    assert_eq!(row, [0x007F_7F40, 0x0009_1A2B, 0x0055_6677]);

    // 7-stop monotonicity check.
    for w in SCROLL_FADE_7STOP_Q8.windows(2) {
        assert!(w[0] < w[1]);
    }
    let mut solid = [0x00FF_FFFFu32; 9];
    fade_scanline_7stop_swar(&mut solid, 0x0000_0000, 7);
    assert_eq!(solid, [0u32; 9]);

    let mut tint = [0x0020_4060u32; 7];
    blend_argb32_row_solid_swar(&mut tint, 0x00FF_FFFF, 128);
    assert_eq!(tint[0], blend_argb32_scalar(0x0020_4060, 0x00FF_FFFF, 128));
    assert_eq!(tint[6], tint[0]);

    // Constant-color input must remain invariant under horizontal box blur.
    let src = [0x0044_88CCu32; 33];
    let mut dst = [0u32; 33];
    box_blur_horizontal_u32(&src, &mut dst, 2);
    assert_eq!(dst, src);

    // Dirty span locator parity.
    let a = [1u32, 2, 3, 4, 5, 6, 7];
    let mut b = a;
    assert_eq!(diff_u32_span_swar(&a, &b), None);
    b[1] = 99;
    b[6] = 88;
    assert_eq!(diff_u32_span_swar(&a, &b), Some((1, 6)));

    // Split interior/edge box blur must match naive clamped sliding-window reference bit-for-bit.
    for len in [1usize, 2, 4, 7, 8, 16, 17, 63, 128] {
        let src_v: Vec<u32> = (0..len)
            .map(|i| (((i * 53) & 0xFF) << 16 | ((i * 29) & 0xFF) << 8 | ((i * 97) & 0xFF)) as u32)
            .collect();
        for shift in 0u8..=4 {
            let mut got = vec![0u32; len];
            box_blur_horizontal_u32(&src_v, &mut got, shift);
            let mut exp = vec![0u32; len];
            if shift == 0 {
                exp.copy_from_slice(&src_v);
            } else {
                let win = 1usize << shift;
                let half = win >> 1;
                for (x, out) in exp.iter_mut().enumerate() {
                    let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
                    for j in 0..win {
                        let p = src_v[(x + j).saturating_sub(half).min(len - 1)];
                        sr += (p >> 16) & 0xFF;
                        sg += (p >> 8) & 0xFF;
                        sb += p & 0xFF;
                    }
                    *out = ((sr >> shift) << 16) | ((sg >> shift) << 8) | (sb >> shift);
                }
            }
            assert_eq!(got, exp, "box_blur mismatch len={len} shift={shift}");
        }
    }
}

#[test]
fn clipped_silk_wallpaper_matches_full_band_bit_for_bit() {
    let (w, h, band_h) = (1280u16, 720u16, 64u16);
    let stride = usize::from(w);
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
    };
    let clips = [
        DirtyRect {
            x: 612,
            y: 440,
            width: 32,
            height: 32,
        },
        DirtyRect {
            x: 8,
            y: 540,
            width: 240,
            height: 128,
        },
        DirtyRect {
            x: 0,
            y: 664,
            width: w,
            height: 56,
        },
    ];
    for clip in clips {
        let band_y = (clip.y / band_h) * band_h;
        let bh = band_h.min(h - band_y);
        let mut full = vec![0u32; stride * usize::from(bh)];
        let mut partial = vec![0xDEAD_BEEFu32; stride * usize::from(bh)];
        draw_silk_wallpaper_band(
            &mut full,
            stride,
            band_y,
            bh,
            canvas,
            0,
            WallpaperVariant::Wide,
            0,
        );
        draw_silk_wallpaper_band_clipped(
            &mut partial,
            stride,
            band_y,
            bh,
            canvas,
            clip,
            0,
            WallpaperVariant::Wide,
            0,
        );
        let y0 = usize::from(clip.y.max(band_y));
        let y1 = usize::from(clip.bottom().min(u32::from(band_y + bh)) as u16);
        let x0 = usize::from(clip.x);
        let x1 = usize::from(clip.right().min(u32::from(w)) as u16);
        for y in y0..y1 {
            let row = (y - usize::from(band_y)) * stride;
            assert_eq!(&partial[row + x0..row + x1], &full[row + x0..row + x1]);
            if x0 > 0 {
                assert_eq!(
                    partial[row], 0xDEAD_BEEF,
                    "must not touch pixels left of clip"
                );
            }
            if x1 < stride {
                assert_eq!(
                    partial[row + stride - 1],
                    0xDEAD_BEEF,
                    "must not touch pixels right of clip"
                );
            }
        }
    }
}

#[test]
#[ignore = "controlled before/after SWAR vs scalar microbenchmark (run with --release -- --ignored --nocapture)"]
fn bench_swar_vs_scalar_controlled_trials() {
    use std::hint::black_box;
    use std::time::Instant;

    fn measure(iters: usize, mut f: impl FnMut()) -> (f64, f64, f64) {
        let mut samples = [0.0f64; 7];
        for s in &mut samples {
            let t0 = Instant::now();
            for _ in 0..iters {
                f();
            }
            *s = t0.elapsed().as_nanos() as f64 / iters as f64;
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        (samples[3], samples[0], samples[6])
    }

    let n_blend = 1280usize;
    let src: Vec<u32> = (0..n_blend)
        .map(|i| ((i * 73) & 0xFF_FFFF) as u32)
        .collect();
    let base: Vec<u32> = (0..n_blend)
        .map(|i| ((i * 29 + 7) & 0xFF_FFFF) as u32)
        .collect();
    let mut dst_s = base.clone();
    let mut dst_w = base;
    for (d, &s) in dst_s.iter_mut().zip(&src) {
        *d = blend_argb32_scalar(*d, s, 192);
    }
    blend_argb32_row_swar(&mut dst_w, &src, 192);
    assert_eq!(dst_s, dst_w);

    let (sc_med, sc_min, sc_max) = measure(20_000, || {
        for (d, &s) in dst_s.iter_mut().zip(&src) {
            *d = blend_argb32_scalar(black_box(*d), black_box(s), 192);
        }
        black_box(dst_s[0]);
    });
    let (sw_med, sw_min, sw_max) = measure(20_000, || {
        blend_argb32_row_swar(black_box(&mut dst_w), black_box(&src), 192);
        black_box(dst_w[0]);
    });
    println!(
        "SWAR blend_argb32 (1280px, alpha=192): scalar={sc_med:.1}ns [{sc_min:.1}..{sc_max:.1}] swar={sw_med:.1}ns [{sw_min:.1}..{sw_max:.1}] speedup={:.2}x",
        sc_med / sw_med
    );

    let mut row_s = vec![0x00AB_CDEFu32; 1920];
    let mut row_w = vec![0x00AB_CDEFu32; 1920];
    let (ds_med, ds_min, ds_max) = measure(20_000, || {
        for px in &mut row_s {
            *px = (black_box(*px) >> 1) & 0x007F_7F7F;
        }
        black_box(row_s[0]);
    });
    let (dw_med, dw_min, dw_max) = measure(20_000, || {
        dim_scanline_50pct_swar(black_box(&mut row_w));
        black_box(row_w[0]);
    });
    println!(
        "SWAR dim_50pct (1920px): scalar={ds_med:.1}ns [{ds_min:.1}..{ds_max:.1}] swar={dw_med:.1}ns [{dw_min:.1}..{dw_max:.1}] speedup={:.2}x",
        ds_med / dw_med
    );

    let a = vec![0x1122_3344u32; 160];
    let mut b = a.clone();
    b[150] ^= 1;
    let (cs_med, cs_min, cs_max) = measure(100_000, || {
        let mut first = usize::MAX;
        let mut last = 0usize;
        for i in 0..160 {
            if black_box(a[i]) != black_box(b[i]) {
                first = first.min(i);
                last = i;
            }
        }
        black_box((first, last));
    });
    let (cw_med, cw_min, cw_max) = measure(100_000, || {
        black_box(diff_u32_span_swar(black_box(&a), black_box(&b)));
    });
    println!(
        "SWAR diff_u32_span (160 cells): scalar={cs_med:.1}ns [{cs_min:.1}..{cs_max:.1}] swar={cw_med:.1}ns [{cw_min:.1}..{cw_max:.1}] speedup={:.2}x",
        cs_med / cw_med
    );

    let mut solid_row = vec![0x0024_3658u32; 1280];
    let (sb_med, sb_min, sb_max) = measure(20_000, || {
        blend_argb32_row_solid_swar(black_box(&mut solid_row), 0x00CA_B0FD, 192);
        black_box(solid_row[0]);
    });
    println!(
        "SWAR blend_argb32_solid (1280px, hoisted): median={sb_med:.1}ns [{sb_min:.1}..{sb_max:.1}]"
    );

    let blur_src: Vec<u32> = (0..1280).map(|i| ((i * 37) & 0xFF_FFFF) as u32).collect();
    let mut blur_dst = vec![0u32; 1280];
    let (bl_med, bl_min, bl_max) = measure(10_000, || {
        box_blur_horizontal_u32(black_box(&blur_src), black_box(&mut blur_dst), 3);
        black_box(blur_dst[640]);
    });
    println!(
        "SWAR box_blur_horizontal (1280px, win=8): median={bl_med:.1}ns [{bl_min:.1}..{bl_max:.1}]"
    );

    // Controlled A/B: full-band (1280x64) vs clipped cursor dirty-rect (32x32) silk wallpaper.
    let mut surf_full = vec![0u32; 1280 * 64];
    let mut surf_clip = vec![0u32; 1280 * 64];
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let cursor_clip = DirtyRect {
        x: 612,
        y: 448,
        width: 32,
        height: 32,
    };
    let (wf_med, wf_min, wf_max) = measure(200, || {
        draw_silk_wallpaper_band(
            black_box(&mut surf_full),
            1280,
            448,
            64,
            canvas,
            0,
            WallpaperVariant::Wide,
            0,
        );
        black_box(surf_full[612]);
    });
    let (wc_med, wc_min, wc_max) = measure(2_000, || {
        draw_silk_wallpaper_band_clipped(
            black_box(&mut surf_clip),
            1280,
            448,
            64,
            canvas,
            cursor_clip,
            0,
            WallpaperVariant::Wide,
            0,
        );
        black_box(surf_clip[612]);
    });
    println!(
        "Wallpaper dirty-clip (1280x64 -> 32x32): full={wf_med:.1}ns [{wf_min:.1}..{wf_max:.1}] clipped={wc_med:.1}ns [{wc_min:.1}..{wc_max:.1}] speedup={:.2}x",
        wf_med / wc_med
    );
}
