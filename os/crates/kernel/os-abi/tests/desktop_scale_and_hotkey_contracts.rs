//! Wave D0 contract tests: PS/2 `Super/Alt` `Win+X` decode, resolution-independent
//! `DisplayScaleMetrics` (720p/1080p/2K/4K), `SurfaceLease` window-local flags, and
//! context-aware IDL catalog session visibility filtering.

use os_abi::compositor_abi::{
    SURFACE_LEASE_FLAG_ACTIVE, SURFACE_LEASE_FLAG_WINDOW_LOCAL, SurfaceLease, SurfaceLeaseSyncSlot,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
    GLOBAL_HOTKEY_MASK_DEFAULT, HOTKEY_ID_FOCUS_CYCLE, HOTKEY_ID_QUICK_MENU,
    IDL_CONTRACT_DESKTOP_ABSENT_ONLY, IDL_CONTRACT_DESKTOP_PRESENT_ONLY, KEY_MOD_ALT,
    KEY_MOD_SUPER, KEY_TAB, KEY_X, OP_COMPOSITOR_DESKTOP_BAR, OP_PROCMGR_SESSION_ENTER_DESKTOP,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::{DisplayScaleMetrics, safe_band_height_px};
use os_abi::display_scale_spec::{
    AspectClass, DPR_X120_100, DPR_X120_125, DPR_X120_150, DPR_X120_200, DisplayScaleSpec,
    scale_px_120,
};
use os_abi::idl::{
    CatalogProjectionView, IdlEffectMask, IdlOpContract, complete_with_lcp_in_session,
    is_contract_visible_in_session,
};
use os_abi::input_abi::match_global_hotkey;
use os_abi::operation_abi::CatalogEntryState;
use os_abi::ps2_emergency::Ps2EmergencyDecoder;

#[test]
fn ps2_emergency_decodes_super_x_and_alt_tab_without_sticking() {
    let mut dec = Ps2EmergencyDecoder::new_zero();
    // Press Left Win (E0 5B), then X (0x2D), then release Left Win (E0 DB)
    assert_eq!(dec.decode_set1_scancode(0xE0), None);
    assert_eq!(dec.decode_set1_scancode(0x5B), None);
    let Some((kc, mods, ch)) = dec.decode_set1_scancode(0x2D) else {
        assert_eq!(0, 1, "Win+X press");
        return;
    };
    assert_eq!(kc, KEY_X);
    assert_eq!(mods & KEY_MOD_SUPER, KEY_MOD_SUPER);
    assert_eq!(ch, b'x');
    assert_eq!(
        match_global_hotkey(kc, mods, GLOBAL_HOTKEY_MASK_DEFAULT),
        Some(HOTKEY_ID_QUICK_MENU)
    );
    // Release Left Win -> subsequent X must NOT carry SUPER
    assert_eq!(dec.decode_set1_scancode(0xE0), None);
    assert_eq!(dec.decode_set1_scancode(0xDB), None);
    let Some((kc2, mods2, _)) = dec.decode_set1_scancode(0x2D) else {
        assert_eq!(0, 1, "plain X");
        return;
    };
    assert_eq!(kc2, KEY_X);
    assert_eq!(mods2, 0);
    assert_eq!(
        match_global_hotkey(kc2, mods2, GLOBAL_HOTKEY_MASK_DEFAULT),
        None
    );

    // Alt+Tab & optional Alt+X
    assert_eq!(dec.decode_set1_scancode(0x38), None);
    let Some((tkc, tmods, _)) = dec.decode_set1_scancode(0x0F) else {
        assert_eq!(0, 1, "Alt+Tab");
        return;
    };
    assert_eq!(tkc, KEY_TAB);
    assert_eq!(tmods & KEY_MOD_ALT, KEY_MOD_ALT);
    assert_eq!(
        match_global_hotkey(tkc, tmods, GLOBAL_HOTKEY_MASK_DEFAULT),
        Some(HOTKEY_ID_FOCUS_CYCLE)
    );
    let Some((xkc, xmods, _)) = dec.decode_set1_scancode(0x2D) else {
        assert_eq!(0, 1, "Alt+X");
        return;
    };
    assert_eq!(
        match_global_hotkey(xkc, xmods, GLOBAL_HOTKEY_BIT_SUPER_X),
        None
    );
    assert_eq!(
        match_global_hotkey(xkc, xmods, GLOBAL_HOTKEY_BIT_ALT_X),
        Some(HOTKEY_ID_QUICK_MENU)
    );
    assert_eq!(dec.decode_set1_scancode(0xB8), None);
}

#[test]
fn display_scale_metrics_adapts_720p_1080p_2k_4k_and_custom_ratio() {
    for &(w, h, expect_scale) in &[
        (1280u16, 720u16, 1u16),
        (1920, 1080, 1),
        (2560, 1440, 1),
        (3840, 2160, 2),
    ] {
        let m = DisplayScaleMetrics::new(w, h);
        let lay = m.compute_layout(true);
        assert_eq!(lay.scale_factor, expect_scale);
        assert_eq!(
            lay.canvas_rect,
            DirtyRect {
                x: 0,
                y: 0,
                width: w,
                height: h
            }
        );
        assert!(lay.bottom_bar_rect.height > 0);
        assert_eq!(
            lay.work_area_rect.height + lay.bottom_bar_rect.height,
            lay.canvas_rect.height
        );
        assert!(lay.console_window_rect.right() <= lay.work_area_rect.right());
        assert!(lay.console_window_rect.bottom() <= lay.work_area_rect.bottom());
        assert!(lay.quick_menu_rect.bottom() <= lay.work_area_rect.bottom());

        let hidden = m.compute_layout(false);
        assert!(hidden.bottom_bar_rect.is_empty());
        assert_eq!(hidden.work_area_rect, hidden.canvas_rect);
    }

    // Custom 80% centered canvas occupancy
    let custom = DisplayScaleMetrics {
        fb_width: 2560,
        fb_height: 1440,
        canvas_ratio_permille: 800,
        window_w_permille: 750,
        window_h_permille: 750,
        ui_scale_x100: 100,
    };
    let lay = custom.compute_layout(true);
    assert_eq!(lay.canvas_rect.width, 2048);
    assert_eq!(lay.canvas_rect.height, 1152);
    assert_eq!(lay.canvas_rect.x, 256);
    assert_eq!(lay.canvas_rect.y, 144);

    // 4K stride safe band calculation (320 KiB band at 3840 stride = 21 scanlines, never 0 or overflow)
    assert_eq!(safe_band_height_px(3840, 327_680, 2160), 21);
}

#[test]
fn context_aware_idl_catalog_filters_enter_desktop_and_desktop_bar() {
    let mut view: CatalogProjectionView<8, 16, 128> = CatalogProjectionView::new();
    let mut enter = IdlOpContract::empty();
    enter.domain_id = DOMAIN_PROCMGR;
    enter.operation_id = OP_PROCMGR_SESSION_ENTER_DESKTOP;
    enter.required_tier = 1;
    enter.effect_mask = IdlEffectMask(1);
    (enter.name, enter.name_len) = os_abi::idl::copy_fixed_ascii("session.enter-desktop");
    enter.contract_flags |= IDL_CONTRACT_DESKTOP_ABSENT_ONLY;

    let mut bar = IdlOpContract::empty();
    bar.domain_id = DOMAIN_COMPOSITOR;
    bar.operation_id = OP_COMPOSITOR_DESKTOP_BAR;
    bar.required_tier = 1;
    bar.effect_mask = IdlEffectMask(1);
    (bar.name, bar.name_len) = os_abi::idl::copy_fixed_ascii("desktop.bar");
    bar.contract_flags |= IDL_CONTRACT_DESKTOP_PRESENT_ONLY;

    let _ = view.push_contract(&enter, CatalogEntryState::ExecutableNow);
    let _ = view.push_contract(&bar, CatalogEntryState::ExecutableNow);

    assert!(is_contract_visible_in_session(enter.contract_flags, false));
    assert!(!is_contract_visible_in_session(enter.contract_flags, true));
    assert!(!is_contract_visible_in_session(bar.contract_flags, false));
    assert!(is_contract_visible_in_session(bar.contract_flags, true));

    let mut idxs = [0u8; 8];
    let mut lcp = [0u8; 48];
    // When desktop is alive: session.enter-desktop is completely hidden from completion!
    let (n_alive, _) =
        complete_with_lcp_in_session(&view, "session.", 2, u32::MAX, true, &mut idxs, &mut lcp);
    assert_eq!(n_alive, 0);
    let (n_bar_alive, _) =
        complete_with_lcp_in_session(&view, "desktop.", 2, u32::MAX, true, &mut idxs, &mut lcp);
    assert_eq!(n_bar_alive, 1);

    // When desktop is absent (fullscreen system console): session.enter-desktop IS exposed and desktop.bar is hidden!
    let (n_abs, _) =
        complete_with_lcp_in_session(&view, "session.", 2, u32::MAX, false, &mut idxs, &mut lcp);
    assert_eq!(n_abs, 1);
    let (n_bar_abs, _) =
        complete_with_lcp_in_session(&view, "desktop.", 2, u32::MAX, false, &mut idxs, &mut lcp);
    assert_eq!(n_bar_abs, 0);

    // SurfaceLeaseSyncSlot session mirror & window-local flag sanity
    let sync = SurfaceLeaseSyncSlot::new_zeroed();
    sync.publish_session_mirror(
        GLOBAL_HOTKEY_MASK_DEFAULT,
        0x0100_0301,
        0x0002_0003,
        0x0320_03E8,
        0x0064_030C,
    );
    assert_eq!(
        sync.read_session_mirror(),
        (
            GLOBAL_HOTKEY_MASK_DEFAULT,
            0x0100_0301,
            0x0002_0003,
            0x0320_03E8,
            0x0064_030C
        )
    );
    let lease = SurfaceLease {
        surface_id: 2,
        owner_gen: 1,
        owner_pid: 3,
        z_tier: 1,
        occluder_count: 0,
        active: SURFACE_LEASE_FLAG_ACTIVE | SURFACE_LEASE_FLAG_WINDOW_LOCAL,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect {
            x: 100,
            y: 60,
            width: 960,
            height: 540,
        },
        occluders: [DirtyRect::default(); os_abi::compositor_abi::SURFACE_LEASE_MAX_OCCLUDERS],
    };
    assert!(lease.is_active());
    assert!(lease.is_window_local());
}

#[test]
fn display_scale_spec_unifies_dpr_x120_and_ultrawide_window_clamp() {
    let s720 = DisplayScaleSpec::from_resolution(1280, 720, 0);
    assert_eq!(s720.dpr_x120, DPR_X120_100);
    assert_eq!(s720.aspect_class, AspectClass::Widescreen16x9);
    assert_eq!(s720.console_scale_x2(), 2);

    let s1080 = DisplayScaleSpec::from_resolution(1920, 1080, 0);
    assert_eq!(s1080.dpr_x120, DPR_X120_125);
    assert_eq!(s1080.aspect_class, AspectClass::Widescreen16x9);
    assert_eq!(s1080.console_scale_x2(), 3);
    assert_eq!(scale_px_120(40, s1080.dpr_x120), 50);

    let s1200 = DisplayScaleSpec::from_resolution(1920, 1200, 0);
    assert_eq!(s1200.dpr_x120, DPR_X120_125);
    assert_eq!(s1200.aspect_class, AspectClass::TallWide16x10);

    let s1600 = DisplayScaleSpec::from_resolution(2560, 1600, 0);
    assert_eq!(s1600.dpr_x120, DPR_X120_150);
    assert_eq!(s1600.aspect_class, AspectClass::TallWide16x10);
    assert_eq!(s1600.console_scale_x2(), 3);

    let s4k = DisplayScaleSpec::from_resolution(3840, 2160, 0);
    assert_eq!(s4k.dpr_x120, DPR_X120_200);
    assert_eq!(s4k.console_scale_x2(), 4);

    // Explicit 100% override honors user scale cleanly.
    assert_eq!(
        DisplayScaleSpec::from_resolution(1920, 1080, 100).dpr_x120,
        DPR_X120_100
    );

    // 21:9 ultrawide (3440x1440) clamps terminal window width below 75% raw width so lines stay ergonomic.
    let uw = DisplayScaleMetrics::new(3440, 1440);
    assert_eq!(uw.scale_spec().aspect_class, AspectClass::UltraWide21x9);
    let lay = uw.compute_layout(true);
    assert!(lay.console_window_rect.width <= 2600);
    assert!(lay.console_window_rect.width < ((3440u32 * 75) / 100) as u16);
    assert!(lay.console_window_rect.right() <= lay.work_area_rect.right());
    assert!(lay.console_window_rect.bottom() <= lay.work_area_rect.bottom());
}

#[test]
fn cursor_plane_q16_bounds_and_row_compositor_contracts() {
    use os_abi::cursor_plane::{
        composite_arrow_cursor_row, cursor_arrow_bounds, integrate_pointer_axis_q16,
        sample_arrow_cursor_bgra,
    };

    // Extreme dimensions & deltas must never overflow or panic.
    let hi_abs = integrate_pointer_axis_q16(0, i16::MAX, u16::MAX, 256, false);
    assert_eq!(hi_abs, 32_767i32 << 16);
    let hi_rel = integrate_pointer_axis_q16(0, i16::MAX, 1920, 2304, true);
    assert_eq!(hi_rel, 1919i32 << 16);
    let lo_rel = integrate_pointer_axis_q16(100 << 16, i16::MIN, 1920, 2304, true);
    assert_eq!(lo_rel, 0);

    // Hotspot (1*s, 1*s) bounds & pixel parity.
    let b1 = cursor_arrow_bounds(500, 300, 1);
    assert_eq!((b1.x, b1.y, b1.width, b1.height), (499, 299, 16, 20));
    assert_ne!(
        sample_arrow_cursor_bgra(1, 1, 1, 0x0005_0810, 0x00F4_F6FA) >> 24,
        0
    );
    assert_eq!(
        sample_arrow_cursor_bgra(16, 0, 1, 0x0005_0810, 0x00F4_F6FA),
        0
    );

    let bg = [0x001E_1E2Eu32; 16];
    let mut out = [0u32; 16];
    composite_arrow_cursor_row(2, 0, 1, 0x0005_0810, 0x00F4_F6FA, &bg, &mut out);
    assert_ne!(out[1], bg[1]);
    assert_eq!(out[15], bg[15]);
}
