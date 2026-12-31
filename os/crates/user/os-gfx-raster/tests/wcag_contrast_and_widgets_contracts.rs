//! Offline WCAG AA contrast verification (`GUI_DESIGN_SYSTEM.md §3`, host-only float math;
//! bare-metal remains 100% integer-only) and reusable stateless widget/popover band-parity tests.

use os_abi::color_abi::{
    ConsoleThemePreset, PAL_BG, PAL_FG, PAL_LIST_SEL_BG, PAL_SELECTION_BG, PAL_TOK_ERROR,
    PAL_TOK_PARAM, PAL_TOK_TYPE, TRUSTED_COLOR_MIN_DELTA, TrustedColorSlot, rgb_manhattan_distance,
};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
use os_abi::display::ui_contract::{
    UiActionIntent, UiActionSource, UiComponentState, UiFreshnessState, UiLayoutEpoch, UiNodeId,
};
use os_abi::display_abi::DirtyRect;
use os_gfx_raster::{
    BadgeKind, BadgeSpec, ButtonSpec, FocusRingSpec, ProgressBarSpec, StatusBannerSpec,
    T2_MODAL_DARK_SPEC, T2_MODAL_HIGH_CONTRAST_SPEC, WidgetBandTarget, anchor_popover_rect,
    client_palette_by_preset, compute_progress_fill_px, compute_shared_edges, draw_badge_band,
    draw_button_band, draw_focus_ring_band, draw_progress_bar_band, draw_status_banner_band,
    theme_tokens_by_preset, trusted_palette_by_preset, verify_preset_isolation,
};

fn srgb_channel_linear(ch: u8) -> f64 {
    let c = f64::from(ch) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(rgb: u32) -> f64 {
    let r = srgb_channel_linear(((rgb >> 16) & 0xFF) as u8);
    let g = srgb_channel_linear(((rgb >> 8) & 0xFF) as u8);
    let b = srgb_channel_linear((rgb & 0xFF) as u8);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn wcag_contrast(fg: u32, bg: u32) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

#[test]
fn wcag_aa_contrast_and_trusted_isolation_across_all_five_presets() {
    let presets = [
        ConsoleThemePreset::SlateDark,
        ConsoleThemePreset::MidnightBlue,
        ConsoleThemePreset::HighContrast,
        ConsoleThemePreset::ObsidianGlass,
        ConsoleThemePreset::ClaudeDark,
    ];
    for preset in presets {
        let pal = client_palette_by_preset(preset);
        let trusted = trusted_palette_by_preset(preset);
        assert!(
            verify_preset_isolation(preset),
            "{preset:?} failed 21x7 client/trusted isolation delta >= {TRUSTED_COLOR_MIN_DELTA}"
        );
        // Primary body text on canvas, selection, and list-selected row must meet WCAG AA >= 4.5:1.
        let fg_bg = wcag_contrast(pal.color(PAL_FG), pal.color(PAL_BG));
        let fg_sel = wcag_contrast(pal.color(PAL_FG), pal.color(PAL_SELECTION_BG));
        let fg_list_sel = wcag_contrast(pal.color(PAL_FG), pal.color(PAL_LIST_SEL_BG));
        assert!(fg_bg >= 4.5, "{preset:?} FG/BG contrast {fg_bg:.3} < 4.5");
        assert!(
            fg_sel >= 4.5,
            "{preset:?} FG/SelectionBg contrast {fg_sel:.3} < 4.5"
        );
        assert!(
            fg_list_sel >= 4.5,
            "{preset:?} FG/ListSelBg contrast {fg_list_sel:.3} < 4.5"
        );
        // Semantic tokens on canvas background must also meet AA >= 4.5:1.
        for slot in [PAL_TOK_PARAM, PAL_TOK_ERROR, PAL_TOK_TYPE] {
            let c = wcag_contrast(pal.color(slot), pal.color(PAL_BG));
            assert!(c >= 4.5, "{preset:?} slot {slot}/BG contrast {c:.3} < 4.5");
        }
        // Theme tokens: primary text on surface0/surface1/surface2 >= 4.5:1, accent on surface0 >= 3.0:1.
        let tok = theme_tokens_by_preset(preset);
        for surf in [tok.bg_bot, tok.surface0, tok.surface1, tok.surface2] {
            let c = wcag_contrast(tok.fg_primary, surf);
            assert!(
                c >= 4.5,
                "{preset:?} token fg_primary/surface({surf:#08x}) contrast {c:.3} < 4.5"
            );
        }
        let acc_c = wcag_contrast(tok.accent, tok.surface0);
        assert!(
            acc_c >= 3.0,
            "{preset:?} token accent/surface0 contrast {acc_c:.3} < 3.0"
        );
        // Trusted approval modal title/border/watchdog must meet AA text (>=4.5) and UI border (>=3.0).
        let t_title = wcag_contrast(
            trusted.color(TrustedColorSlot::ApprovalTitle),
            trusted.color(TrustedColorSlot::ApprovalBg),
        );
        let t_border = wcag_contrast(
            trusted.color(TrustedColorSlot::ApprovalBorder),
            trusted.color(TrustedColorSlot::ApprovalBg),
        );
        let t_wd = wcag_contrast(
            trusted.color(TrustedColorSlot::WatchdogBannerFg),
            trusted.color(TrustedColorSlot::WatchdogBannerBg),
        );
        assert!(
            t_title >= 4.5,
            "{preset:?} trusted title {t_title:.3} < 4.5"
        );
        assert!(
            t_border >= 3.0,
            "{preset:?} trusted border {t_border:.3} < 3.0"
        );
        assert!(t_wd >= 4.5, "{preset:?} watchdog banner {t_wd:.3} < 4.5");
        assert!(
            rgb_manhattan_distance(
                trusted.color(TrustedColorSlot::ApprovalBg),
                pal.color(PAL_BG)
            ) >= TRUSTED_COLOR_MIN_DELTA
        );
    }
    // Verify canonical T2 modal spec palettes directly.
    for spec in [T2_MODAL_DARK_SPEC, T2_MODAL_HIGH_CONTRAST_SPEC] {
        assert!(wcag_contrast(spec.title_rgb, spec.bg_rgb) >= 4.5);
        assert!(wcag_contrast(spec.body_rgb, spec.bg_rgb) >= 4.5);
        assert!(wcag_contrast(spec.border_rgb, spec.bg_rgb) >= 3.0);
        assert!(!spec.enter_confirm_allowed);
    }
}

#[test]
fn popover_anchor_flips_on_bottom_right_collision_and_shared_edges_conserve_width() {
    let vp = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    // Room below/right: expands below anchor.
    let top_anchor = DirtyRect {
        x: 40,
        y: 40,
        width: 80,
        height: 24,
    };
    let below = anchor_popover_rect(top_anchor, 240, 140, vp);
    assert_eq!(below.y, 64);
    assert_eq!(below.x, 40);
    assert!(below.right() <= 1280 && below.bottom() <= 720);

    // Near bottom-right corner: flips ABOVE anchor and shifts left inside viewport.
    let bot_anchor = DirtyRect {
        x: 1180,
        y: 660,
        width: 80,
        height: 24,
    };
    let flipped = anchor_popover_rect(bot_anchor, 240, 140, vp);
    assert!(flipped.bottom() <= u32::from(bot_anchor.y));
    assert!(flipped.right() <= 1280);
    assert!(flipped.x <= 1040);

    // Shared-edge split across 100/125/150/200% equivalent widths: zero 1px seams or overlaps.
    for w in [640i32, 800, 1008, 1280, 1920, 2560, 3840] {
        let mut edges = [0i32; 5];
        assert_eq!(compute_shared_edges(0, w, &[1, 2, 3, 2], &mut edges), 5);
        assert_eq!(edges[0], 0);
        assert_eq!(edges[4], w);
        let sum: i32 = (0..4).map(|i| edges[i + 1] - edges[i]).sum();
        assert_eq!(sum, w);
        for i in 0..4 {
            assert!(edges[i] <= edges[i + 1]);
        }
    }
}

#[test]
fn stateless_widgets_band_parity_progress_honesty_and_ui_intent_contract() {
    let tok = theme_tokens_by_preset(ConsoleThemePreset::SlateDark);
    let (w, h) = (320usize, 192usize);
    let mut full = vec![0u32; w * h];
    let mut banded = vec![0u32; w * h];

    let paint = |buf: &mut [u32], by: u16, bh: u16| {
        let mut dst = WidgetBandTarget {
            surface: buf,
            stride: w,
            band_y: by,
            band_h: bh,
            pixel_format: UI_PIXEL_FMT_BGRX8888,
            scale: 1,
        };
        let hit_ok = draw_button_band(
            &mut dst,
            tok,
            ButtonSpec {
                rect: DirtyRect {
                    x: 12,
                    y: 12,
                    width: 120,
                    height: 32,
                },
                label: "Launch",
                state: UiComponentState::FOCUSED.with(UiComponentState::HOVERED),
                primary: true,
            },
        );
        assert!(!hit_ok.is_empty());
        let hit_dis = draw_button_band(
            &mut dst,
            tok,
            ButtonSpec {
                rect: DirtyRect {
                    x: 144,
                    y: 12,
                    width: 120,
                    height: 32,
                },
                label: "Busy",
                state: UiComponentState::DISABLED,
                primary: false,
            },
        );
        assert!(hit_dis.is_empty());
        draw_badge_band(
            &mut dst,
            tok,
            BadgeSpec {
                rect: DirtyRect {
                    x: 12,
                    y: 56,
                    width: 110,
                    height: 24,
                },
                label: "READY",
                kind: BadgeKind::Active,
            },
        );
        draw_badge_band(
            &mut dst,
            tok,
            BadgeSpec {
                rect: DirtyRect {
                    x: 132,
                    y: 56,
                    width: 110,
                    height: 24,
                },
                label: "WAIT",
                kind: BadgeKind::Waiting,
            },
        );
        let (fpx, sub, indet) = draw_progress_bar_band(
            &mut dst,
            tok,
            ProgressBarSpec {
                rect: DirtyRect {
                    x: 12,
                    y: 92,
                    width: 202,
                    height: 24,
                },
                done: 50,
                total: 200,
                stage_label: "sync",
            },
        );
        assert_eq!((fpx, sub, indet), (50, false, false));
        draw_status_banner_band(
            &mut dst,
            tok,
            StatusBannerSpec {
                rect: DirtyRect {
                    x: 12,
                    y: 128,
                    width: 280,
                    height: 32,
                },
                message: "ERR: quota full",
                is_error: true,
            },
        );
        draw_focus_ring_band(
            &mut dst,
            tok,
            FocusRingSpec {
                rect: DirtyRect {
                    x: 12,
                    y: 128,
                    width: 280,
                    height: 32,
                },
                state: UiComponentState::FOCUSED,
            },
        );
    };

    paint(&mut full, 0, h as u16);
    for by in (0..h).step_by(64) {
        let bh = 64.min(h - by);
        paint(&mut banded[by * w..(by + bh) * w], by as u16, bh as u16);
    }
    assert_eq!(
        full, banded,
        "64px banded widgets must match full-frame pixel-for-pixel"
    );

    // Progress honesty edge cases: unknown total, overflow done > total, and <1px non-zero.
    assert_eq!(compute_progress_fill_px(10, 0, 100), (0, false, true));
    assert_eq!(compute_progress_fill_px(201, 200, 100), (0, false, true));
    assert_eq!(compute_progress_fill_px(1, 1000, 100), (0, true, false));

    // Layer 0 UiActionIntent layout-epoch binding & freshness degradation contract.
    let ep1 = UiLayoutEpoch::ZERO.next();
    let ep2 = ep1.next();
    let intent = UiActionIntent::new(UiNodeId(7), ep1, 1, UiActionSource::Keyboard, 42);
    assert!(intent.matches_layout(ep1));
    assert!(!intent.matches_layout(ep2));
    assert!(UiFreshnessState::Live.is_computable());
    assert!(!UiFreshnessState::Contended.is_computable());
    assert!(!UiFreshnessState::Revoked.is_computable());
}

#[test]
fn prebaked_ascii_a8_atlas_matches_direct_aa_raster_bit_exactly_and_checks_1d_dither() {
    use os_abi::display_abi::encode_pixel;
    use os_gfx_raster::aa_font::raster_glyph_aa_band;
    use os_gfx_raster::{
        ASCII_ATLAS_COUNT, LinearAaRamp17, PrebakedAsciiA8Atlas, dither_1d_row_q4, glyph_8x16,
        raster_glyph_a8_slice_band,
    };

    let mut atlas = Box::new(PrebakedAsciiA8Atlas::ZERO);
    assert!(atlas.ensure_baked(12, 24));
    assert_eq!(atlas.active_bytes(), ASCII_ATLAS_COUNT * 12 * 24);

    let bg = encode_pixel(0x001E_1E2E, UI_PIXEL_FMT_BGRX8888);
    let fg = encode_pixel(0x00CD_D6F4, UI_PIXEL_FMT_BGRX8888);
    let ramp = LinearAaRamp17::build(bg, fg);
    let mut direct_buf = vec![0u32; 12 * 24];
    let mut atlas_buf = vec![0u32; 12 * 24];
    for ch in *b"AW/\\8g~" {
        direct_buf.fill(0);
        atlas_buf.fill(0);
        let bits = glyph_8x16(u16::from(ch));
        raster_glyph_aa_band(&mut direct_buf, 12, 0, 0, 0, 24, 12, 24, &bits, bg, fg);
        let mask_opt = atlas.glyph_mask(u16::from(ch));
        assert!(mask_opt.is_some(), "ASCII glyph baked");
        let mask = mask_opt.unwrap_or(&[]);
        raster_glyph_a8_slice_band(&mut atlas_buf, 12, 0, 0, 0, 24, 12, mask, bg, fg, &ramp);
        assert_eq!(
            atlas_buf, direct_buf,
            "PrebakedAsciiA8Atlas diverged from direct raster_glyph_aa_band for {:?}",
            ch as char
        );
        // Transparent overlay path must also match 12-bit linear-light blend bit-for-bit!
        direct_buf.fill(bg);
        atlas_buf.fill(bg);
        raster_glyph_aa_band(
            &mut direct_buf,
            12,
            0,
            0,
            0,
            24,
            12,
            24,
            &bits,
            os_gfx_raster::scaled_raster::BG_TRANSPARENT,
            fg,
        );
        raster_glyph_a8_slice_band(
            &mut atlas_buf,
            12,
            0,
            0,
            0,
            24,
            12,
            mask,
            os_gfx_raster::scaled_raster::BG_TRANSPARENT,
            fg,
            &ramp,
        );
        assert_eq!(
            atlas_buf, direct_buf,
            "PrebakedAsciiA8Atlas transparent diverged for {:?}",
            ch as char
        );
    }

    // 1D vertical bit-reversed ordered dither covers all 16 thresholds across 16 consecutive rows.
    let mut seen = 0u16;
    for y in 0..16usize {
        seen |= 1u16 << dither_1d_row_q4(y);
    }
    assert_eq!(seen, u16::MAX);

    // SlateDark & MidnightBlue muted & ghost tokens meet WCAG AA >= 4.5:1.
    for preset in [
        ConsoleThemePreset::SlateDark,
        ConsoleThemePreset::MidnightBlue,
    ] {
        let pal = client_palette_by_preset(preset);
        let ghost_c = wcag_contrast(
            pal.color(os_abi::color_abi::PAL_GHOST_PREDICT),
            pal.color(PAL_BG),
        );
        assert!(
            ghost_c >= 4.5,
            "{preset:?} PAL_GHOST_PREDICT/PAL_BG contrast {ghost_c:.3} < 4.5"
        );
        let tok = theme_tokens_by_preset(preset);
        for surf in [tok.surface0, tok.surface1, tok.surface2, tok.surface3] {
            let c = wcag_contrast(tok.fg_muted, surf);
            assert!(
                c >= 4.5,
                "{preset:?} fg_muted/surface({surf:#08x}) contrast {c:.3} < 4.5"
            );
        }
    }
}
