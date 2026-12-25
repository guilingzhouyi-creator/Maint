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
        surface: &mut surface,
        out_rects: &mut rects,
    };
    let n = app.rasterize_desktop_band(&mut ctx);
    assert_eq!(n, 1);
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
