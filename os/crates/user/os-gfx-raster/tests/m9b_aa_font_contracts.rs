//! Contract tests for M9-B smooth A8 linear-light multi-size anti-aliased glyph rasterizer
//! (`sample_glyph_a8`, `rasterize_glyph_a8_mask`, and `raster_glyph_aa_band`).

use os_gfx_raster::{
    aa_font::{raster_glyph_aa_band, rasterize_glyph_a8_mask, sample_glyph_a8},
    glyph_8x16,
    scaled_raster::write_glyph_row_scaled,
};

#[test]
fn aa_font_produces_smooth_intermediate_coverage_on_diagonal_strokes_at_125_and_150_percent() {
    let glyph_a = glyph_8x16(u16::from(b'A'));
    for &(cw, ch) in &[(10usize, 20usize), (12, 24), (16, 32)] {
        let mut mask = [0u8; 32 * 64];
        let written = rasterize_glyph_a8_mask(&glyph_a, cw, ch, &mut mask);
        assert_eq!(written, cw * ch);
        let intermediate = mask[..written]
            .iter()
            .filter(|&&a| a > 0 && a < 255)
            .count();
        let solid = mask[..written].iter().filter(|&&a| a == 255).count();
        assert!(
            intermediate >= 8,
            "Expected smooth AA edge coverage on 'A' at {cw}x{ch}, got {intermediate}"
        );
        assert!(solid >= 16, "Expected solid core stems on 'A' at {cw}x{ch}");
    }
    let glyph_sp = glyph_8x16(u16::from(b' '));
    for y in 0..24 {
        for x in 0..12 {
            assert_eq!(sample_glyph_a8(&glyph_sp, 12, 24, x, y), 0);
        }
    }
}

#[test]
fn aa_font_band_renders_linear_blended_pixels_for_scaled_text_and_keeps_1x_exact() {
    let fg = 0x00F0_F4F8u32;
    let bg = 0x0014_1824u32;
    let glyph_x = glyph_8x16(u16::from(b'X'));
    // 1.5x scaled ('X' at 12x24) MUST contain smooth intermediate blended pixels between fg and bg.
    let mut fb_15x = vec![bg; 32 * 32];
    let drawn = raster_glyph_aa_band(&mut fb_15x, 32, 4, 4, 0, 24, 12, 24, &glyph_x, bg, fg);
    assert_eq!(drawn, 12 * 24);
    let mid_px = fb_15x.iter().filter(|&&p| p != fg && p != bg).count();
    let fg_px = fb_15x.iter().filter(|&&p| p == fg).count();
    assert!(
        mid_px >= 10,
        "Expected linear AA blended edge pixels on 'X', got {mid_px}"
    );
    assert!(
        fg_px >= 10,
        "Expected core foreground pixels on 'X', got {fg_px}"
    );

    // 1.0x (8x16) remains strictly bit-identical crisp monochrome (zero intermediate pixels).
    let mut fb_1x = vec![bg; 16 * 24];
    for (r, &row_bits) in glyph_x.iter().enumerate() {
        let off = (2 + r) * 16 + 2;
        write_glyph_row_scaled(&mut fb_1x[off..off + 8], row_bits, 2, bg, fg);
    }
    assert_eq!(
        fb_1x.iter().filter(|&&p| p != fg && p != bg).count(),
        0,
        "1x 8x16 glyphs must remain exact crisp monochrome for 720p parity"
    );
}
