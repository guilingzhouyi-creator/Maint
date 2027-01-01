//! Bit-exactness contracts for `os-arch-x86_64::simd` AVX2 vs scalar pixel & cell kernels.

use os_arch_x86_64::simd::{
    blend_a8_mask_row_scalar, blend_a8_mask_row_simd, blend_argb32_row_scalar,
    blend_argb32_row_simd, diff_packed_cells_scalar, diff_packed_cells_simd, fill_u32_row_simd,
};

#[test]
fn avx2_blend_fill_and_cell_diff_match_scalar_bit_for_bit() {
    for len in [0usize, 1, 7, 8, 9, 15, 16, 31, 32, 65, 160, 257] {
        let src: Vec<u32> = (0..len)
            .map(|i| (((i * 59) & 0xFF) << 16 | ((i * 29) & 0xFF) << 8 | ((i * 11) & 0xFF)) as u32)
            .collect();
        let base: Vec<u32> = (0..len)
            .map(|i| {
                (((i * 23 + 3) & 0xFF) << 16 | ((i * 83) & 0xFF) << 8 | ((i * 37) & 0xFF)) as u32
            })
            .collect();
        for alpha in [0u8, 1, 64, 128, 235, 255] {
            let mut got = base.clone();
            let mut exp = base.clone();
            blend_argb32_row_simd(&mut got, &src, alpha);
            blend_argb32_row_scalar(&mut exp, &src, alpha);
            assert_eq!(got, exp, "blend mismatch len={len} alpha={alpha}");
        }

        let mut filled = vec![0u32; len];
        fill_u32_row_simd(&mut filled, 0x001E_1E2E);
        assert!(filled.iter().all(|&p| p == 0x001E_1E2E));

        let mut mod_row = base.clone();
        assert_eq!(diff_packed_cells_simd(&base, &mod_row), None);
        if len >= 2 {
            mod_row[0] ^= 1;
            mod_row[len - 1] ^= 0x10;
            assert_eq!(
                diff_packed_cells_simd(&base, &mod_row),
                diff_packed_cells_scalar(&base, &mod_row)
            );
            assert_eq!(diff_packed_cells_simd(&base, &mod_row), Some((0, len - 1)));
        }
    }
}

#[test]
fn avx2_a8_mask_blend_matches_scalar_bit_for_bit() {
    let alphas_seed = [0u8, 1, 17, 64, 127, 128, 192, 254, 255];
    for len in [0usize, 1, 7, 8, 9, 15, 16, 31, 32, 65, 257] {
        let base: Vec<u32> = (0..len)
            .map(|i| {
                (((i * 31 + 7) & 0xFF) << 16 | ((i * 73 + 11) & 0xFF) << 8 | ((i * 19 + 5) & 0xFF))
                    as u32
            })
            .collect();
        let mask: Vec<u8> = (0..len)
            .map(|i| alphas_seed[(i * 5 + 3) % alphas_seed.len()])
            .collect();
        for fg in [0x0000_0000u32, 0x00FF_FFFF, 0x00D8_E2F8, 0x007C_A8FF] {
            let mut got = base.clone();
            let mut exp = base.clone();
            blend_a8_mask_row_simd(&mut got, &mask, fg);
            blend_a8_mask_row_scalar(&mut exp, &mask, fg);
            assert_eq!(got, exp, "a8 blend mismatch len={len} fg={fg:#x}");
            for (i, &a) in mask.iter().enumerate() {
                if a == 0 {
                    assert_eq!(got[i], base[i] & 0x00FF_FFFF);
                } else if a == 255 {
                    assert_eq!(got[i], fg & 0x00FF_FFFF);
                }
            }
        }
    }
}

#[test]
#[ignore = "controlled before/after AVX2 vs scalar microbenchmark (run with --release -- --ignored --nocapture)"]
fn bench_avx2_vs_scalar_controlled_trials() {
    use os_arch_x86_64::simd::fill_u32_row_scalar;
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

    let src: Vec<u32> = (0..1280).map(|i| ((i * 59) & 0xFF_FFFF) as u32).collect();
    let mut dst_s: Vec<u32> = (0..1280)
        .map(|i| ((i * 23 + 3) & 0xFF_FFFF) as u32)
        .collect();
    let mut dst_v = dst_s.clone();
    blend_argb32_row_scalar(&mut dst_s, &src, 192);
    blend_argb32_row_simd(&mut dst_v, &src, 192);
    assert_eq!(dst_s, dst_v);

    let (bs_med, bs_min, bs_max) = measure(20_000, || {
        blend_argb32_row_scalar(black_box(&mut dst_s), black_box(&src), 192);
        black_box(dst_s[0]);
    });
    let (bv_med, bv_min, bv_max) = measure(20_000, || {
        blend_argb32_row_simd(black_box(&mut dst_v), black_box(&src), 192);
        black_box(dst_v[0]);
    });
    println!(
        "AVX2 blend_argb32 (1280px, alpha=192): scalar={bs_med:.1}ns [{bs_min:.1}..{bs_max:.1}] simd={bv_med:.1}ns [{bv_min:.1}..{bv_max:.1}] speedup={:.2}x",
        bs_med / bv_med
    );

    let mut f_s = vec![0u32; 1920];
    let mut f_v = vec![0u32; 1920];
    let (fs_med, fs_min, fs_max) = measure(50_000, || {
        fill_u32_row_scalar(black_box(&mut f_s), black_box(0x001E_1E2E));
        black_box(f_s[0]);
    });
    let (fv_med, fv_min, fv_max) = measure(50_000, || {
        fill_u32_row_simd(black_box(&mut f_v), black_box(0x001E_1E2E));
        black_box(f_v[0]);
    });
    println!(
        "AVX2 fill_u32 (1920px): scalar={fs_med:.1}ns [{fs_min:.1}..{fs_max:.1}] simd={fv_med:.1}ns [{fv_min:.1}..{fv_max:.1}] speedup={:.2}x",
        fs_med / fv_med
    );

    let a = vec![0x1122_3344u32; 160];
    let mut b = a.clone();
    b[150] ^= 1;
    assert_eq!(
        diff_packed_cells_scalar(&a, &b),
        diff_packed_cells_simd(&a, &b)
    );
    let (ds_med, ds_min, ds_max) = measure(100_000, || {
        black_box(diff_packed_cells_scalar(black_box(&a), black_box(&b)));
    });
    let (dv_med, dv_min, dv_max) = measure(100_000, || {
        black_box(diff_packed_cells_simd(black_box(&a), black_box(&b)));
    });
    println!(
        "AVX2 diff_packed_cells (160 cells): scalar={ds_med:.1}ns [{ds_min:.1}..{ds_max:.1}] simd={dv_med:.1}ns [{dv_min:.1}..{dv_max:.1}] speedup={:.2}x",
        ds_med / dv_med
    );
}
