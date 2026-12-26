//! Contracts for `Δ1` & `Δ3` `os-gfx-raster` additions:
//! - Half-open shared-edge geometry & breakpoints (`640/641`, `1007/1008`, `68ch`)
//! - `PointerCaptureFsm` zero-action guarantee on interruption
//! - 4-layer silk wallpaper band==full-frame parity & `HighContrast`/`PolicyLocked` solid fallback
//! - Optical monochrome icons (`16/20/24/32`, `DesktopBadge` + `Terminal` ONLY) & T2 modal spec

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::display_abi::DirtyRect;
use os_gfx_raster::{
    BreakpointClass, COMMAND_TABLE_MAX_COLS, CaptureCancelReason, ChromeSizeMetrics,
    OPTICAL_ICON_SIZES, OpticalIconKind, PointerCaptureFsm, RectI32, T2_MODAL_DARK_SPEC,
    T2_MODAL_HIGH_CONTRAST_SPEC, WALLPAPER_RIDGE_STOPS, WALLPAPER_SILK_STOPS, WALLPAPER_SKY_STOPS,
    WALLPAPER_WAVE_STOPS, WallpaperVariant, WindowEdgeMode, compute_shared_edges,
    draw_optical_icon_band, draw_silk_wallpaper_band, optical_icon_safe_margin,
};

#[test]
fn breakpoints_shared_edges_and_chrome_metrics_contracts() {
    assert_eq!(BreakpointClass::from_width(640), BreakpointClass::Compact);
    assert!(BreakpointClass::from_width(640).dock_align_left());
    assert_eq!(BreakpointClass::from_width(641), BreakpointClass::Medium);
    assert!(!BreakpointClass::from_width(641).dock_align_left());
    assert_eq!(BreakpointClass::from_width(1007), BreakpointClass::Medium);
    assert_eq!(BreakpointClass::from_width(1008), BreakpointClass::Expanded);
    assert_eq!(COMMAND_TABLE_MAX_COLS, 68);
    assert_eq!(
        BreakpointClass::Expanded.recommended_table_max_cols(120),
        68
    );

    // Chrome sizes: 36/48/32/44; outer radius drops to 0 unless floating + safe clip proven.
    let unsafe_float = ChromeSizeMetrics::for_scale(1, WindowEdgeMode::Floating, false);
    assert_eq!(unsafe_float.title_bar_h, 36);
    assert_eq!(unsafe_float.dock_h, 48);
    assert_eq!(unsafe_float.control_h, 32);
    assert_eq!(unsafe_float.touch_min_px, 44);
    assert_eq!(unsafe_float.outer_radius_px, 0);
    assert_eq!(unsafe_float.inner_radius_px, 4);
    let safe_float = ChromeSizeMetrics::for_scale(1, WindowEdgeMode::Floating, true);
    assert_eq!(safe_float.outer_radius_px, 8);
    let tiled = ChromeSizeMetrics::for_scale(2, WindowEdgeMode::TiledOrFullscreen, true);
    assert_eq!(tiled.outer_radius_px, 0);

    // Shared-edge split: zero gaps, zero overlaps, exact sum.
    let mut edges = [0i32; 4];
    assert_eq!(compute_shared_edges(10, 310, &[1, 2, 1], &mut edges), 4);
    assert_eq!(edges, [10, 85, 235, 310]);
    for w in edges.windows(2) {
        assert!(w[1] >= w[0]);
    }
    // Negative coords safely clip without wrap.
    let neg = RectI32 {
        x0: -20,
        y0: -10,
        x1: 50,
        y1: 30,
    };
    let clipped = neg.clip_outward_dirty(100, 100);
    assert_eq!(
        clipped,
        DirtyRect {
            x: 0,
            y: 0,
            width: 50,
            height: 30
        }
    );
    assert!(neg.contains(0, 0));
    assert!(!neg.contains(50, 0));
}

#[test]
fn pointer_capture_fsm_fires_zero_actions_on_every_interruption() {
    let reasons = [
        CaptureCancelReason::TrustedModal,
        CaptureCancelReason::SessionInvalid,
        CaptureCancelReason::ControlDisabled,
        CaptureCancelReason::FocusLost,
        CaptureCancelReason::ThemeChanged,
        CaptureCancelReason::DeviceUnplugged,
        CaptureCancelReason::LayoutChanged,
    ];
    let mut fsm = PointerCaptureFsm::ZERO;
    for r in reasons {
        assert!(fsm.on_press(42, false, true, true));
        fsm.cancel(r);
        assert_eq!(fsm.last_cancel_reason(), Some(r));
        assert_eq!(fsm.on_release(Some(42)), None);
    }
    assert_eq!(fsm.cancelled_count(), reasons.len() as u32);
    // Clean press & release on same target succeeds; mismatched target yields None.
    assert!(fsm.on_press(7, false, true, true));
    assert_eq!(fsm.on_release(Some(8)), None);
    assert!(fsm.on_press(7, false, true, true));
    assert_eq!(fsm.on_release(Some(7)), Some(7));
    // Blocked while trusted modal is active.
    assert!(!fsm.on_press(7, true, true, true));
}

#[test]
fn silk_wallpaper_band_parity_variants_and_optical_icon_separation() {
    // Exact spec color anchors from gateos-visual-spec.html.
    assert_eq!(WALLPAPER_SKY_STOPS, [0x171B38, 0x354372, 0x6B60A2]);
    assert_eq!(WALLPAPER_WAVE_STOPS, [0x242459, 0x5065A8, 0xAABAFF]);
    assert_eq!(WALLPAPER_RIDGE_STOPS, [0x1C2044, 0x343673, 0xA186D7]);
    assert_eq!(WALLPAPER_SILK_STOPS, [0xCAB0FD, 0x796CBB, 0x30365F]);
    const {
        assert!(!T2_MODAL_DARK_SPEC.enter_confirm_allowed);
        assert!(!T2_MODAL_HIGH_CONTRAST_SPEC.enter_confirm_allowed);
    }
    let tp_dark = os_gfx_raster::trusted_palette_by_preset(ConsoleThemePreset::SlateDark);
    let tp_hc = os_gfx_raster::trusted_palette_by_preset(ConsoleThemePreset::HighContrast);
    assert_eq!(T2_MODAL_DARK_SPEC.bg_rgb, tp_dark.colors[0]);
    assert_eq!(T2_MODAL_DARK_SPEC.border_rgb, tp_dark.colors[1]);
    assert_eq!(T2_MODAL_DARK_SPEC.title_rgb, tp_dark.colors[2]);
    assert_eq!(T2_MODAL_DARK_SPEC.stamp_rgb, tp_dark.colors[3]);
    assert_eq!(T2_MODAL_HIGH_CONTRAST_SPEC.bg_rgb, tp_hc.colors[0]);
    assert_eq!(T2_MODAL_HIGH_CONTRAST_SPEC.border_rgb, tp_hc.colors[1]);
    assert_eq!(T2_MODAL_HIGH_CONTRAST_SPEC.title_rgb, tp_hc.colors[2]);
    assert_eq!(T2_MODAL_HIGH_CONTRAST_SPEC.stamp_rgb, tp_hc.colors[3]);

    assert_eq!(
        WallpaperVariant::resolve(1280, ConsoleThemePreset::HighContrast as u16, false, false),
        WallpaperVariant::SolidOnly
    );
    assert_eq!(
        WallpaperVariant::resolve(1280, ConsoleThemePreset::SlateDark as u16, true, false),
        WallpaperVariant::SolidOnly
    );
    assert_eq!(
        WallpaperVariant::resolve(640, ConsoleThemePreset::SlateDark as u16, false, false),
        WallpaperVariant::Narrow
    );

    let (w, h) = (160u16, 96u16);
    let canvas = DirtyRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
    };
    let mut full = vec![0u32; (w as usize) * (h as usize)];
    draw_silk_wallpaper_band(
        &mut full,
        w as usize,
        0,
        h,
        canvas,
        0,
        WallpaperVariant::Wide,
        0,
    );
    // Render in 16px scanline bands and verify bit-exact parity.
    let mut banded = vec![0u32; (w as usize) * (h as usize)];
    let mut y = 0u16;
    while y < h {
        let bh = 16u16.min(h - y);
        let dst = &mut banded[(y as usize) * (w as usize)..((y + bh) as usize) * (w as usize)];
        draw_silk_wallpaper_band(dst, w as usize, y, bh, canvas, 0, WallpaperVariant::Wide, 0);
        y += bh;
    }
    assert_eq!(full, banded);

    // Optical icons: 20x20 leaves 2-unit margin; DesktopBadge and Terminal are distinct in grayscale.
    assert_eq!(optical_icon_safe_margin(20), 2);
    for &sz in &OPTICAL_ICON_SIZES {
        let n = (sz as usize) * (sz as usize);
        let (mut a, mut b, mut b_act) = (vec![0u32; n], vec![0u32; n], vec![0u32; n]);
        draw_optical_icon_band(
            &mut a,
            sz as usize,
            0,
            sz,
            0,
            0,
            sz,
            OpticalIconKind::DesktopBadge,
            false,
            0x00FF_FFFF,
            0x0080_8080,
        );
        draw_optical_icon_band(
            &mut b,
            sz as usize,
            0,
            sz,
            0,
            0,
            sz,
            OpticalIconKind::Terminal,
            false,
            0x00FF_FFFF,
            0x0080_8080,
        );
        draw_optical_icon_band(
            &mut b_act,
            sz as usize,
            0,
            sz,
            0,
            0,
            sz,
            OpticalIconKind::Terminal,
            true,
            0x00FF_FFFF,
            0x0080_8080,
        );
        assert_ne!(a, b, "icons must remain distinguishable at {sz}px");
        assert_ne!(b, b_act, "active state must differ beyond hue at {sz}px");
    }
}
