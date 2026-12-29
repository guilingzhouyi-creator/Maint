//! Contracts for P2/P3 `os-gfx-raster` primitives:
//! - Unified 5-preset `THEME_TOKENS` SSOT & Layer 1/Layer 2 isolation (`verify_token_isolation`)
//! - `blend_or_fill_rect_band` honoring `BackdropMaterial::Solid` vs `Acrylic`/`LiquidGlass`
//! - `4x4` integer SDF rounded corners (`0|4|8|12`) + focused/blurred Specular Rim
//! - `4px` pointer drag deadzone, `150ms` scroll lock cooldown, CJK IME guard, nested border strip

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, rgb_manhattan_distance};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_gfx_raster::{
    ImeCompositionGuard, POINTER_DRAG_DEADZONE_PX, PointerDeadzoneFilter, SCROLL_LOCK_COOLDOWN_MS,
    ScrollLockGuard, THEME_TOKENS, apply_rounded_corners_band, blend_or_fill_rect_band,
    client_palette_by_preset, corner_alpha_q8, draw_specular_rim_band, normalize_corner_radius,
    strip_nested_border_rect, theme_tokens_by_id, verify_token_isolation,
};

#[test]
fn theme_tokens_five_presets_isolated_and_wcag_readable() {
    assert_eq!(THEME_TOKENS.len(), 5);
    for id in 0u16..5 {
        let tok = theme_tokens_by_id(id);
        let preset_opt = ConsoleThemePreset::from_u16(id);
        assert!(preset_opt.is_some(), "preset {id} must decode");
        let Some(preset) = preset_opt else {
            return;
        };
        let trusted = os_gfx_raster::trusted_palette_by_preset(preset);
        assert!(verify_token_isolation(tok, &trusted.colors));
        let pal = client_palette_by_preset(preset);
        assert_eq!(tok.surface1, pal.color(PAL_BG));
        assert!(
            rgb_manhattan_distance(tok.fg_primary, tok.surface1) >= 240,
            "preset {id} fg/bg contrast too low"
        );
        assert!(
            rgb_manhattan_distance(tok.fg_muted, tok.surface1) >= 150,
            "preset {id} muted/bg contrast too low"
        );
    }
    // Unknown IDs fail-closed to SlateDark (preset 0).
    assert_eq!(theme_tokens_by_id(99).surface0, THEME_TOKENS[0].surface0);
}

#[test]
fn rounded_sdf_corners_specular_rim_and_blend_band_contracts() {
    assert_eq!(normalize_corner_radius(0), 0);
    assert_eq!(normalize_corner_radius(4), 4);
    assert_eq!(normalize_corner_radius(7), 4);
    assert_eq!(normalize_corner_radius(8), 8);
    assert_eq!(normalize_corner_radius(12), 12);
    assert_eq!(normalize_corner_radius(20), 12);

    // Outer corner pixel (0,0) is completely outside; inner corner pixel (r-1,r-1) is inside.
    for r in [4u8, 8, 12] {
        assert_eq!(corner_alpha_q8(0, 0, r), 0);
        assert_eq!(corner_alpha_q8((r - 1) as usize, (r - 1) as usize, r), 255);
    }

    let w = 64usize;
    let h = 48usize;
    let bg = encode_pixel(0x0010_2030, UI_PIXEL_FMT_BGRX8888);
    let inner = encode_pixel(0x0030_4050, UI_PIXEL_FMT_BGRX8888);
    let rim = encode_pixel(0x0080_C0FF, UI_PIXEL_FMT_BGRX8888);
    let rect = DirtyRect {
        x: 0,
        y: 0,
        width: w as u16,
        height: h as u16,
    };

    let mut fb_focus = vec![inner; w * h];
    let mut fb_blur = vec![inner; w * h];
    draw_specular_rim_band(&mut fb_focus, w, 0, h as u16, rect, 8, 1, rim, true);
    draw_specular_rim_band(&mut fb_blur, w, 0, h as u16, rect, 8, 1, rim, false);
    // Focused rim must be visibly brighter than blurred rim at (x=16, y=1).
    assert_ne!(fb_focus[w + 16], inner);
    assert_ne!(fb_focus[w + 16], fb_blur[w + 16]);
    // Inset corners at (x=0, y=1) remain untouched by specular rim.
    assert_eq!(fb_focus[w], inner);

    apply_rounded_corners_band(&mut fb_focus, w, 0, h as u16, rect, 8, bg);
    assert_eq!(fb_focus[0], bg);
    assert_eq!(fb_focus[w - 1], bg);
    assert_eq!(fb_focus[(h - 1) * w], bg);
    assert_eq!(fb_focus[h * w - 1], bg);

    // Solid material always overwrites opaquely even if opacity < 1000.
    let mut fb_solid = vec![bg; w * h];
    blend_or_fill_rect_band(
        &mut fb_solid,
        w,
        0,
        h as u16,
        rect,
        inner,
        BackdropMaterial::Solid,
        700,
        2,
    );
    assert_eq!(fb_solid[w * 10 + 10], inner);

    // Translucent Acrylic blends toward tint over existing surface pixels.
    let mut fb_glass = vec![bg; w * h];
    blend_or_fill_rect_band(
        &mut fb_glass,
        w,
        0,
        h as u16,
        rect,
        inner,
        BackdropMaterial::Acrylic,
        750,
        2,
    );
    assert_ne!(fb_glass[w * 10 + 10], bg);
    assert_ne!(fb_glass[w * 10 + 10], inner);
}

#[test]
fn input_ux_deadzone_scroll_lock_ime_and_nested_border_contracts() {
    assert_eq!(POINTER_DRAG_DEADZONE_PX, 4);
    assert_eq!(SCROLL_LOCK_COOLDOWN_MS, 150);

    let mut dz = PointerDeadzoneFilter::ZERO;
    dz.on_press(100, 100);
    assert!(!dz.on_move(103, 102));
    assert!(!dz.is_dragging());
    assert!(dz.on_move(104, 100));
    assert!(dz.is_dragging());
    assert!(dz.on_release());
    assert!(!dz.is_dragging());

    let mut sl = ScrollLockGuard::ZERO;
    assert!(!sl.is_locked(100, 150));
    sl.record_scroll(1_000);
    assert!(sl.is_locked(1_149, 150));
    assert!(!sl.is_locked(1_150, 150));
    sl.expire_if_elapsed(1_150, 150);
    assert!(!sl.is_locked(1_150, 150));

    let mut ime = ImeCompositionGuard::ZERO;
    assert!(!ime.suppresses_shortcuts());
    ime.begin_or_update(3);
    assert!(ime.suppresses_shortcuts());
    assert_eq!(ime.preedit_chars(), 3);
    ime.commit_or_cancel();
    assert!(!ime.suppresses_shortcuts());

    let stripped = strip_nested_border_rect(
        DirtyRect {
            x: 10,
            y: 20,
            width: 100,
            height: 60,
        },
        2,
    );
    assert_eq!(stripped.x, 12);
    assert_eq!(stripped.y, 22);
    assert_eq!(stripped.width, 96);
    assert_eq!(stripped.height, 56);
}

#[test]
fn resolve_accessible_fg_enforces_wcag_22_aa_across_all_five_presets() {
    use os_abi::color_abi::{
        PAL_FG, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG,
        PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_NUMBER,
        PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
    };
    use os_gfx_raster::resolve_accessible_fg;

    fn rel_lum(rgb: u32) -> f64 {
        let lin = |c: f64| {
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        let r = lin(((rgb >> 16) & 0xFF) as f64 / 255.0);
        let g = lin(((rgb >> 8) & 0xFF) as f64 / 255.0);
        let b = lin((rgb & 0xFF) as f64 / 255.0);
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }
    fn contrast_ratio(a: u32, b: u32) -> f64 {
        let (la, lb) = (rel_lum(a), rel_lum(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    let fg_slots = [
        PAL_FG,
        PAL_PROMPT_OK,
        PAL_PROMPT_ERR,
        PAL_TOK_COMMAND,
        PAL_TOK_PARAM,
        PAL_TOK_STRING,
        PAL_TOK_NUMBER,
        PAL_TOK_DURATION,
        PAL_TOK_TYPE,
        PAL_TOK_ERROR,
        PAL_TOK_MUTED,
        PAL_LIST_FG,
    ];
    let bg_slots = [PAL_BG, PAL_SELECTION_BG, PAL_LIST_SEL_BG];
    for id in 0u16..5 {
        let Some(preset) = ConsoleThemePreset::from_u16(id) else {
            return;
        };
        let pal = client_palette_by_preset(preset);
        for bg in bg_slots {
            for fg in fg_slots {
                let resolved = resolve_accessible_fg(fg, bg);
                let cr = contrast_ratio(pal.color(resolved), pal.color(bg));
                assert!(
                    cr >= 4.5,
                    "preset {id} bg={bg} fg={fg} -> {resolved} contrast {cr:.3} < 4.5"
                );
            }
        }
    }
    // Unhighlighted base background preserves exact semantic token slot unchanged.
    assert_eq!(resolve_accessible_fg(PAL_TOK_MUTED, PAL_BG), PAL_TOK_MUTED);
}

#[test]
fn pointer_ballistics_absolute_mapping_zero_drift_across_viewports() {
    use os_gfx_raster::PointerBallisticsQ16;

    for (fb_w, fb_h) in [(1280u16, 720u16), (1920u16, 1080u16), (3840u16, 2160u16)] {
        let mut b = PointerBallisticsQ16::ZERO;
        // Every screen X coordinate must round-trip with 0 px error through 0..=32767.
        let mw = u64::from(fb_w - 1);
        let mh = u64::from(fb_h - 1);
        for px in (0..fb_w).step_by(if fb_w > 2000 { 3 } else { 1 }) {
            let ax = (((u64::from(px) * 32_767) + (mw / 2)) / mw) as i16;
            let (rx, _) = b.apply_delta(ax, 0, false, fb_w, fb_h);
            assert_eq!(rx, px, "abs X drift at fb_w={fb_w} px={px} ax={ax}");
        }
        for py in (0..fb_h).step_by(if fb_h > 1200 { 3 } else { 1 }) {
            let ay = (((u64::from(py) * 32_767) + (mh / 2)) / mh) as i16;
            let (_, ry) = b.apply_delta(0, ay, false, fb_w, fb_h);
            assert_eq!(ry, py, "abs Y drift at fb_h={fb_h} py={py} ay={ay}");
        }
        // Extreme jump corner-to-corner must bypass SmoothEpp acceleration completely.
        assert_eq!(b.apply_delta(0, 0, false, fb_w, fb_h), (0, 0));
        assert_eq!(
            b.apply_delta(32_767, 32_767, false, fb_w, fb_h),
            (fb_w - 1, fb_h - 1)
        );
    }
}
