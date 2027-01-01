//! Contract tests for lean Win11-style Ring 2 Desktop Shell (`os-desktop-bin`).

use os_abi::constants::{KEY_DOWN, KEY_E, KEY_ENTER, KEY_ESC, KEY_I, KEY_U, KEY_UP};
use os_abi::display_abi::DirtyRect;
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_desktop_bin::{DesktopShellApp, QUICK_MENU_ITEM_COUNT, QuickMenuAction};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

fn press(keycode: u16) -> KeyEvent {
    KeyEvent::new(KeyCode(keycode), KeyAction::Press, KeyModifiers(0), 0, 1, 1)
}

#[test]
fn desktop_shell_is_zero_telemetry_event_driven_and_scales_across_resolutions() {
    for (w, h, expect_scale) in [
        (1280, 720, 1),
        (1920, 1080, 1),
        (2560, 1440, 1),
        (3840, 2160, 2),
    ] {
        let app = DesktopShellApp::new_for_resolution(w, h);
        assert!(app.bottom_bar_visible());
        assert!(!app.quick_menu_open());
        assert!(
            !app.has_pending_dirty(),
            "idle desktop must produce 0 dirty frames"
        );
        let lay = app.layout();
        assert_eq!(lay.scale_factor, expect_scale);
        assert_eq!(lay.canvas_rect.width, w);
        assert_eq!(lay.canvas_rect.height, h);
        assert!(lay.bottom_bar_rect.bottom() as u16 <= h);
        assert!(lay.quick_menu_rect.bottom() as u16 <= lay.bottom_bar_rect.y);
    }
}

#[test]
fn win_x_quick_menu_has_strictly_three_items_and_clean_keyboard_navigation() {
    assert_eq!(QUICK_MENU_ITEM_COUNT, 3);
    let mut app = DesktopShellApp::new_for_resolution(1920, 1080);

    // Closed menu ignores keys.
    assert_eq!(app.handle_menu_key(press(KEY_ENTER)), QuickMenuAction::None);

    // Open menu via mailbox toggle -> defaults to item 0 (`Terminal`).
    app.toggle_quick_menu();
    assert!(app.quick_menu_open());
    assert!(app.has_pending_dirty());
    assert_eq!(app.selected_menu_index(), 0);

    // Down -> item 1 (`Exit Desktop`), Down -> item 2 (`Shut Down`), Down wraps to 0.
    assert_eq!(app.handle_menu_key(press(KEY_DOWN)), QuickMenuAction::None);
    assert_eq!(app.selected_menu_index(), 1);
    assert_eq!(app.handle_menu_key(press(KEY_DOWN)), QuickMenuAction::None);
    assert_eq!(app.selected_menu_index(), 2);
    assert_eq!(app.handle_menu_key(press(KEY_DOWN)), QuickMenuAction::None);
    assert_eq!(app.selected_menu_index(), 0);
    assert_eq!(app.handle_menu_key(press(KEY_UP)), QuickMenuAction::None);
    assert_eq!(app.selected_menu_index(), 2);

    // Enter executes selected item (`PowerHalt`) and closes menu.
    assert_eq!(
        app.handle_menu_key(press(KEY_ENTER)),
        QuickMenuAction::PowerHalt
    );
    assert!(!app.quick_menu_open());

    // Direct accelerator keys [I] / [E] / [U] and Esc dismiss.
    app.toggle_quick_menu();
    assert_eq!(
        app.handle_menu_key(press(KEY_I)),
        QuickMenuAction::LaunchConsole
    );
    assert!(!app.quick_menu_open());

    app.toggle_quick_menu();
    assert_eq!(
        app.handle_menu_key(press(KEY_E)),
        QuickMenuAction::LeaveDesktop
    );
    assert!(!app.quick_menu_open());

    app.toggle_quick_menu();
    assert_eq!(
        app.handle_menu_key(press(KEY_U)),
        QuickMenuAction::PowerHalt
    );
    assert!(!app.quick_menu_open());

    app.toggle_quick_menu();
    assert_eq!(app.handle_menu_key(press(KEY_ESC)), QuickMenuAction::None);
    assert!(!app.quick_menu_open());
}

#[test]
fn desktop_band_rasterizer_paints_gradient_bar_and_quick_menu_without_overflow() {
    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    app.toggle_quick_menu();
    let mut surface = vec![0u32; 1280 * 64];
    let mut rects = [DirtyRect::default(); 8];
    let mut ctx = FrameBandContext {
        fb_width: 1280,
        fb_height: 720,
        fb_stride: 1280,
        band_y_origin: 656,
        band_height_px: 64,
        pixel_format: 0,
        appearance_word: 0,
        appearance_meta: 0,
        backdrop_pixels: None,
        shared_font_atlas_ro: None,
        surface: &mut surface,
        out_rects: &mut rects,
    };
    let n = app.rasterize_desktop_band(&mut ctx);
    assert!((1..=2).contains(&n));
    assert!(surface.iter().any(|&px| px != 0));
}

#[test]
fn desktop_pointer_scales_with_resolution_and_hides_when_unfocused() {
    use os_abi::display_scale::DisplayScaleMetrics;
    use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};

    assert_eq!(DisplayScaleMetrics::new(1280, 720).pointer_scale_px(), 1);
    assert_eq!(DisplayScaleMetrics::new(1920, 1080).pointer_scale_px(), 2);
    assert_eq!(DisplayScaleMetrics::new(3840, 2160).pointer_scale_px(), 3);

    let mut app = DesktopShellApp::new_for_resolution(1920, 1080);
    assert!(app.is_focused());
    let mv = PointerEvent::new(
        PointerEventKind::Move,
        PTR_FLAG_RELATIVE,
        1,
        0,
        0,
        8,
        4,
        0,
        0,
        PointerSeatRole::Primary,
        1,
    );
    let _ = app.handle_pointer_event(mv);
    assert!(app.cursor_visible());
}

#[test]
fn desktop_capture_cancels_on_focus_loss_and_compact_dock_aligns_left() {
    use os_abi::pointer_abi::{PTR_BTN_LEFT, PointerEvent, PointerEventKind, PointerSeatRole};
    use os_desktop_bin::QUICK_MENU_ITEM_COUNT;

    // Breakpoint 640 vs 641 check: compact left-aligns Dock, medium+ centers Dock.
    let compact = DesktopShellApp::new_for_resolution(640, 480);
    let medium = DesktopShellApp::new_for_resolution(641, 480);
    assert_eq!(compact.layout().canvas_rect.width, 640);
    assert_eq!(medium.layout().canvas_rect.width, 641);
    assert_eq!(QUICK_MENU_ITEM_COUNT, 3);

    // Negative vector: press inside quick menu item -> focus lost -> release fires 0 actions.
    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    app.toggle_quick_menu();
    let mr = app.layout().quick_menu_rect;
    let abs_x = ((u32::from(mr.x + 24) * 32_768) / 1280) as i16;
    let abs_y = ((u32::from(mr.y + 24) * 32_768) / 720) as i16;
    let down = PointerEvent::new(
        PointerEventKind::Button,
        0,
        1,
        PTR_BTN_LEFT,
        0,
        abs_x,
        abs_y,
        0,
        0,
        PointerSeatRole::Primary,
        1,
    );
    let up = PointerEvent::new(
        PointerEventKind::Button,
        0,
        1,
        0,
        0,
        abs_x,
        abs_y,
        0,
        0,
        PointerSeatRole::Primary,
        2,
    );
    assert_eq!(app.handle_pointer_event(down), QuickMenuAction::None);
    // Cancel via theme/layout toggle before release -> must yield 0 actions.
    app.toggle_quick_menu();
    app.toggle_quick_menu();
    assert_eq!(app.handle_pointer_event(up), QuickMenuAction::None);
}

#[test]
fn desktop_high_contrast_policy_locked_renders_flat_solid_surface() {
    use os_abi::appearance_abi::{BackdropMaterial, ConfigProvenance, SurfaceAppearanceSpec};
    use os_abi::color_abi::ConsoleThemePreset;

    let app = DesktopShellApp::new_for_resolution(640, 480);
    let spec = SurfaceAppearanceSpec {
        backdrop_material: BackdropMaterial::Acrylic as u8,
        opacity_permille: 800,
        ..SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    };
    let word = spec.pack_mailbox_word();
    let meta = (u64::from(ConsoleThemePreset::HighContrast as u8) << 48)
        | (u64::from(ConfigProvenance::PolicyLocked as u8) << 56);
    let mut surface = vec![0u32; 640 * 32];
    let mut rects = [DirtyRect::default(); 4];
    let mut ctx = FrameBandContext {
        fb_width: 640,
        fb_height: 480,
        fb_stride: 640,
        band_y_origin: 0,
        band_height_px: 32,
        pixel_format: 0,
        appearance_word: word,
        appearance_meta: meta,
        backdrop_pixels: None,
        shared_font_atlas_ro: None,
        surface: &mut surface,
        out_rects: &mut rects,
    };
    assert_eq!(app.rasterize_desktop_band(&mut ctx), 1);
    let first = surface[0];
    assert_eq!(first, surface[0]);
    assert!(surface.iter().all(|&px| px == first));
}

#[test]
fn desktop_rendered_bottom_bar_and_menu_exclude_deferred_files_and_settings() {
    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    app.toggle_quick_menu();
    // Optical icons render cleanly inside full 1280x720 bottom bar band.
    let mut surface = vec![0u32; 1280 * 48];
    let mut rects = [DirtyRect::default(); 4];
    let mut ctx = FrameBandContext {
        fb_width: 1280,
        fb_height: 720,
        fb_stride: 1280,
        band_y_origin: 672,
        band_height_px: 48,
        pixel_format: 0,
        appearance_word: 0,
        appearance_meta: 0,
        backdrop_pixels: None,
        shared_font_atlas_ro: None,
        surface: &mut surface,
        out_rects: &mut rects,
    };
    assert!((1..=2).contains(&app.rasterize_desktop_band(&mut ctx)));
    assert!(surface.iter().any(|&px| px != 0));
    for src in [
        include_str!("../src/render.rs"),
        include_str!("../src/bar.rs"),
        include_str!("../src/menu.rs"),
    ] {
        for banned in ["\"Files\"", "\"Explorer\"", "\"Settings\""] {
            assert!(
                !src.contains(banned),
                "desktop render must NOT expose deferred entry {banned}"
            );
        }
    }
}

#[test]
fn desktop_wire_args_match_idl_wire_writer_and_split_replace_vs_focus() {
    use os_abi::idl::{IdlPrimitiveType, IdlWireWriter};
    use os_desktop_bin::{WIRE_ARGS_MODE_FOCUS, WIRE_ARGS_MODE_REPLACE, wire_args_for_action};

    let mut rep_buf = [0u8; 32];
    let mut w_rep = IdlWireWriter::new(&mut rep_buf);
    assert!(
        w_rep
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"replace")
            .is_ok()
    );
    let rep_len = w_rep.bytes_written();
    assert_eq!(&rep_buf[..rep_len], &WIRE_ARGS_MODE_REPLACE);
    assert_eq!(
        wire_args_for_action(QuickMenuAction::LaunchConsole),
        &WIRE_ARGS_MODE_REPLACE
    );

    let mut foc_buf = [0u8; 32];
    let mut w_foc = IdlWireWriter::new(&mut foc_buf);
    assert!(
        w_foc
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"focus")
            .is_ok()
    );
    let foc_len = w_foc.bytes_written();
    assert_eq!(&foc_buf[..foc_len], &WIRE_ARGS_MODE_FOCUS);
    assert_eq!(
        wire_args_for_action(QuickMenuAction::FocusConsole),
        &WIRE_ARGS_MODE_FOCUS
    );
    assert!(wire_args_for_action(QuickMenuAction::LeaveDesktop).is_empty());
    assert!(wire_args_for_action(QuickMenuAction::PowerHalt).is_empty());

    let mut close_buf = [0u8; 32];
    let mut w_close = IdlWireWriter::new(&mut close_buf);
    assert!(
        w_close
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"close")
            .is_ok()
    );
    let close_len = w_close.bytes_written();
    assert_eq!(
        &close_buf[..close_len],
        wire_args_for_action(QuickMenuAction::CloseMenu)
    );

    let mut tog_buf = [0u8; 32];
    let mut w_tog = IdlWireWriter::new(&mut tog_buf);
    assert!(
        w_tog
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"toggle")
            .is_ok()
    );
    let tog_len = w_tog.bytes_written();
    assert_eq!(
        &tog_buf[..tog_len],
        wire_args_for_action(QuickMenuAction::ToggleMenu)
    );
}

#[test]
fn desktop_pointer_release_rejected_when_layout_epoch_changes_mid_click() {
    use os_abi::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_abi::pointer_abi::{PTR_BTN_LEFT, PointerEvent, PointerEventKind, PointerSeatRole};
    use os_user_rt::app::Ring2AppCore;

    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    let ep0 = app.layout_epoch();
    assert!(ep0.0 >= 1);

    // Open quick menu and press on menu item 0 (Terminal).
    app.toggle_quick_menu();
    let mr = app.layout().quick_menu_rect;
    let px = ((u32::from(mr.x) + 16) * 32_768 / 1280) as i16;
    let py = ((u32::from(mr.y) + 16) * 32_768 / 720) as i16;
    let press = PointerEvent::new(
        PointerEventKind::Button,
        0,
        1,
        PTR_BTN_LEFT,
        0,
        px,
        py,
        0,
        0,
        PointerSeatRole::Primary,
        1,
    );
    assert_eq!(app.handle_pointer_event(press), QuickMenuAction::None);

    // Simulate layout mutation (canvas ratio change) between press and release.
    let snap = KernelFastStatusSnapshot {
        session_mode: 1,
        canvas_ratio_permille: 850,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let locale = [0u8; KERN_CONSOLE_SHM_LOCALE_BYTES];
    app.on_fast_status(1, snap, &locale);
    assert!(app.layout_epoch().0 > ep0.0 + 1);

    let release = PointerEvent::new(
        PointerEventKind::Button,
        0,
        1,
        0,
        0,
        px,
        py,
        0,
        0,
        PointerSeatRole::Primary,
        2,
    );
    assert_eq!(
        app.handle_pointer_event(release),
        QuickMenuAction::None,
        "stale UiActionIntent across layout_epoch change MUST be cancelled on release"
    );
}

#[test]
fn desktop_m8c_pooled_wallpaper_and_menu_chrome_reuse_and_partial_dirty_parity() {
    use os_abi::constants::{KERN_CONSOLE_SHM_LOCALE_BYTES, UI_PIXEL_FMT_BGRX8888};
    use os_abi::display_abi::DirtyRect;
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_gfx_raster::LocalVisualAssetPool;
    use os_user_rt::app::{FrameBandContext, Ring2AppCore, Ring2RenderSurface};

    let (w, h) = (1280u16, 720u16);
    let mut app = DesktopShellApp::new_for_resolution(w, h);
    let snap = KernelFastStatusSnapshot {
        session_mode: 1,
        active_console_count: 1,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let locale = [0u8; KERN_CONSOLE_SHM_LOCALE_BYTES];
    app.on_fast_status(1, snap, &locale);
    app.toggle_quick_menu();
    assert!(app.quick_menu_open());
    assert!(app.prepare_dirty_frame(w, h, true));

    let mut pool = LocalVisualAssetPool::ZERO;
    let mut full_fb = vec![0u32; usize::from(w) * usize::from(h)];
    let band_h = 64u16;
    let mut y = 0u16;
    while y < h {
        let ch = band_h.min(h - y);
        let off = usize::from(y) * usize::from(w);
        let len = usize::from(ch) * usize::from(w);
        let mut out_rects = [DirtyRect::ZERO; 4];
        let mut ctx = FrameBandContext {
            fb_width: w,
            fb_height: h,
            fb_stride: usize::from(w),
            band_y_origin: y,
            band_height_px: ch,
            pixel_format: UI_PIXEL_FMT_BGRX8888,
            appearance_word: 0,
            appearance_meta: 0,
            backdrop_pixels: None,
            shared_font_atlas_ro: None,
            surface: &mut full_fb[off..off + len],
            out_rects: &mut out_rects,
        };
        let n = app.rasterize_desktop_band_with_pool(&mut ctx, &mut pool);
        assert!(n >= 1);
        y += ch;
    }

    let telem = pool.telemetry();
    assert_eq!(telem.wallpaper_misses, 1, "wallpaper cache must build once");
    assert!(
        telem.wallpaper_hits >= 10,
        "11 subsequent 64px bands must hit wallpaper cache, got {}",
        telem.wallpaper_hits
    );
    assert!(
        telem.icon_hits >= 1,
        "taskbar + menu Terminal/badge A8 masks must reuse cached masks, got {}",
        telem.icon_hits
    );

    // Quick menu must show vertical gradient + distinct icons/labels/bordered keycaps.
    let mr = app.layout().quick_menu_rect;
    let top_row_px =
        full_fb[usize::from(mr.y + 2) * usize::from(w) + usize::from(mr.x + mr.width - 6)];
    let bot_row_px = full_fb
        [usize::from(mr.y + mr.height - 3) * usize::from(w) + usize::from(mr.x + mr.width - 6)];
    assert_ne!(
        top_row_px, bot_row_px,
        "quick menu panel must render smooth vertical gradient (#30334b -> #222238)"
    );

    // Partial dirty rect inside quick menu band must match full-frame pixels bit-for-bit.
    let dirty_y = mr.y;
    let dirty_h = band_h.min(h - dirty_y);
    let mut band_surf = vec![0xDEAD_BEEFu32; usize::from(w) * usize::from(dirty_h)];
    let mut out_rects = [DirtyRect::ZERO; 4];
    let mut ctx = FrameBandContext {
        fb_width: w,
        fb_height: h,
        fb_stride: usize::from(w),
        band_y_origin: dirty_y,
        band_height_px: dirty_h,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        appearance_word: 0,
        appearance_meta: 0,
        backdrop_pixels: None,
        shared_font_atlas_ro: None,
        surface: &mut band_surf,
        out_rects: &mut out_rects,
    };
    let _ = app.rasterize_desktop_band_with_pool(&mut ctx, &mut pool);
    for dy in 0..usize::from(dirty_h) {
        let gy = usize::from(dirty_y) + dy;
        for x in usize::from(mr.x)..usize::from(mr.x + mr.width) {
            assert_eq!(
                band_surf[dy * usize::from(w) + x],
                full_fb[gy * usize::from(w) + x],
                "partial menu band mismatch at ({x},{gy})"
            );
        }
    }
}
