//! M10-B / M11 additive benchmarks: Argus-inspired A8 glyph atlas raster, division-free
//! `ScrollCanvasRing`, AVX2 `loadu/storeu` pixel/A8/cell kernels, and power-of-2 `ScrollbackRing`.

use std::hint::black_box;

use os_abi::color_abi::{PAL_BG, PAL_FG};
use os_abi::display_abi::PackedCell;
use os_arch_x86_64::simd::{blend_a8_mask_row_simd, blend_argb32_row_simd, diff_packed_cells_simd};
use os_console::{ScrollCanvasRing, ScrollbackRing};
use os_gfx_raster::{LinearAaRamp17, PrebakedAsciiA8Atlas, raster_glyph_a8_slice_band};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

pub fn append_render_simd_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 123. Pre-baked FONTD/A8 ASCII atlas 80-glyph 12x24 row raster (zero division, zero alloc)
    let mut atlas = Box::new(PrebakedAsciiA8Atlas::ZERO);
    if !atlas.ensure_baked(12, 24) {
        return Err("PrebakedAsciiA8Atlas::ensure_baked(12, 24) failed".to_owned());
    }
    let ramp = LinearAaRamp17::build(0x001E_1E2E, 0x00D8_E2F8);
    let mut fb = vec![0x001E_1E2Eu32; 960 * 24];
    let text = b"gateos@kern.ns://s1/workspace $ svc.list --status running --format compact [OK] ";
    out.push(measure_7_rounds(
        "gfx_a8_atlas_80_glyph_row",
        2_000,
        28_000.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let mut drawn = 0u64;
                for (col, &b) in text.iter().enumerate() {
                    if let Some(mask) = atlas.glyph_mask(u16::from(b)) {
                        drawn += raster_glyph_a8_slice_band(
                            black_box(&mut fb),
                            960,
                            col * 12,
                            0,
                            0,
                            24,
                            12,
                            mask,
                            0x001E_1E2E,
                            0x00D8_E2F8,
                            &ramp,
                        );
                    }
                }
                if drawn == (80 * 12 * 24) as u64 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 124. Division-free Argus ScrollCanvasRing advance + physical_row mapping
    let mut canvas_ring = ScrollCanvasRing::ZERO;
    canvas_ring.reset_geometry(36, 840, 24);
    out.push(measure_7_rounds(
        "gfx_scroll_canvas_ring_advance",
        400_000,
        30.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let exposed = canvas_ring.scroll_by(black_box(1), 35);
                let phys = canvas_ring.physical_row(34, 35);
                canvas_ring.mark_committed(35);
                if exposed == 1 && phys < 35 {
                    black_box(phys);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 125. AVX2 loadu/storeu 256-pixel ARGB32 row blend
    let src_row: Vec<u32> = (0..256u32)
        .map(|i| ((i * 59) & 0xFF) << 16 | ((i * 29) & 0xFF) << 8 | ((i * 11) & 0xFF))
        .collect();
    let mut dst_row = vec![0x001E_1E2Eu32; 256];
    out.push(measure_7_rounds(
        "simd_avx2_blend_argb32_256px",
        100_000,
        400.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                blend_argb32_row_simd(black_box(&mut dst_row), black_box(&src_row), 192);
                if dst_row[0] != 0xFFFF_FFFF {
                    black_box(dst_row[255]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 126. AVX2 loadu/storeu 256-pixel A8 coverage mask tint blend
    let a8_mask: Vec<u8> = (0..256u32).map(|i| ((i * 37) & 0xFF) as u8).collect();
    let mut a8_dst = vec![0x001E_1E2Eu32; 256];
    out.push(measure_7_rounds(
        "simd_avx2_blend_a8_mask_256px",
        100_000,
        450.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                blend_a8_mask_row_simd(black_box(&mut a8_dst), black_box(&a8_mask), 0x00D8_E2F8);
                if a8_dst[0] != 0xFFFF_FFFF {
                    black_box(a8_dst[255]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 127. AVX2 loadu 160-cell PackedCell dirty-span diff
    let cells_a = vec![0x0041_0F00u32; 160];
    let mut cells_b = cells_a.clone();
    cells_b[150] ^= 1;
    out.push(measure_7_rounds(
        "simd_avx2_diff_cells_160",
        200_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some((lo, hi)) =
                    diff_packed_cells_simd(black_box(&cells_a), black_box(&cells_b))
                    && lo == 150
                    && hi == 150
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 128. Power-of-2 32 KiB ScrollbackRing push + 2-span wrapped memcpy decode (80-cell row)
    let mut sb = Box::new(ScrollbackRing::new());
    let mut row = [PackedCell::SPACE_DEFAULT; 80];
    for (i, &b) in text.iter().enumerate() {
        row[i] = PackedCell::new(u16::from(b), PAL_FG, PAL_BG, 0);
    }
    let mut decoded = [PackedCell::SPACE_DEFAULT; 80];
    out.push(measure_7_rounds(
        "ring2_scrollback_pow2_push_decode",
        40_000,
        1_200.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                sb.push_row(black_box(&row), PAL_BG);
                let last = sb.len().saturating_sub(1);
                if sb.decode_line(last, black_box(&mut decoded))
                    && decoded[0].glyph() == u16::from(b'g')
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
