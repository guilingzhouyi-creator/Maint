//! Stage F3 contracts for decoupled `os-gfx-raster`: preset color isolation, exhaustive
//! `BandPaletteCache` parity, `Ascii8x16FontAtlas`, 2-pixel LUT `write_glyph_row_8px`, and
//! viewport layout bounds (`0` unsafe, `0` heap).

use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientColorResolver, ConsoleThemePreset, PAL_BG, PAL_CURSOR, PAL_FG,
    PAL_PATH_FG, PAL_PROMPT_OK, TRUSTED_COLOR_MIN_DELTA, rgb_manhattan_distance,
};
use os_abi::constants::{UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888};
use os_abi::display_geom::encode_pixel;
use os_abi::locale_abi::FontAtlasPort;
use os_gfx_raster::{
    Ascii8x16FontAtlas, BandPaletteCache, client_palette_by_preset, slate_dark_palette,
    trusted_palette_by_preset, verify_preset_isolation, viewport_pad_x, viewport_row_y_bounds,
    write_glyph_row_8px,
};

#[test]
fn f3_palettes_band_cache_glyph_atlas_and_2px_lut_parity() {
    for preset in [
        ConsoleThemePreset::SlateDark,
        ConsoleThemePreset::MidnightBlue,
        ConsoleThemePreset::HighContrast,
    ] {
        assert!(verify_preset_isolation(preset));
        let cp = client_palette_by_preset(preset);
        let tp = trusted_palette_by_preset(preset);
        for c in cp.colors {
            for t in tp.colors {
                assert!(rgb_manhattan_distance(c, t) >= TRUSTED_COLOR_MIN_DELTA);
            }
        }
        for fmt in [UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888] {
            let cache = BandPaletteCache::build(cp, fmt);
            assert!(cache.contrast_mask.is_some());
            for bg in 0..(CLIENT_COLOR_COUNT as u8) {
                for fg in 0..(CLIENT_COLOR_COUNT as u8) {
                    let (ref_fg, ref_bg) = ClientColorResolver::resolve_pair(cp, fg, bg);
                    assert_eq!(
                        cache.resolve_pair(fg, bg),
                        (encode_pixel(ref_fg, fmt), encode_pixel(ref_bg, fmt))
                    );
                }
            }
        }
    }

    let mocha = slate_dark_palette();
    assert_eq!(mocha.color(PAL_BG), 0x001E_1E2E);
    assert_eq!(mocha.color(PAL_FG), 0x00CD_D6F4);
    assert_eq!(mocha.color(PAL_PATH_FG), 0x00F5_C2E7);
    assert_eq!(mocha.color(PAL_PROMPT_OK), 0x0089_B4FA);
    assert_eq!(mocha.color(PAL_CURSOR), 0x00F5_E0DC);

    let font = Ascii8x16FontAtlas;
    assert_eq!((font.glyph_cell_width(), font.glyph_cell_height()), (8, 16));
    assert!(font.lookup_glyph_8x16(u32::from('A')).is_some());
    assert_eq!(font.lookup_glyph_16x16(0x4E2D), None);

    let fg = encode_pixel(0x00AA_BBCC, UI_PIXEL_FMT_BGRX8888);
    let bg = encode_pixel(0x0011_2233, UI_PIXEL_FMT_BGRX8888);
    for mask in 0u8..=u8::MAX {
        let mut actual = [0u32; 8];
        write_glyph_row_8px(&mut actual, mask, bg, fg);
        let mut expected = [0u32; 8];
        for (bit_i, slot) in expected.iter_mut().enumerate() {
            *slot = if (mask & (0x80 >> bit_i)) != 0 {
                fg
            } else {
                bg
            };
        }
        assert_eq!(actual, expected);
    }

    assert_eq!(viewport_pad_x(1280, 156, 8, 16), 16);
    assert_eq!(
        viewport_row_y_bounds(
            43,
            44,
            true,
            10,
            720,
            os_abi::display_scale::ConsoleCellMetrics::SCALE_1X,
        ),
        (698, 720, 702)
    );
}
