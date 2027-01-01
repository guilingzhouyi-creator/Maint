//! M5-B contracts: `DirtyRectSet<4>` partial dirty rect emission, `PendingActionQueue<4>` dedup,
//! hardware cursor software-draw exit (`SHELL_STATE_HW_CURSOR_ACTIVE`), and `ClientShellState`.

use os_abi::UiLayoutEpoch;
use os_abi::client_mailbox::{
    ClientControlMailbox, ClientShellState, SHELL_STATE_HW_CURSOR_ACTIVE,
    SHELL_STATE_QUICK_MENU_OPEN,
};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
use os_abi::display_abi::DirtyRect;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};
use os_desktop_bin::{DesktopShellApp, DirtyRectSet, PendingActionQueue, QuickMenuAction};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

#[test]
fn dirty_rect_set_keeps_disjoint_rects_and_clips_band_partially() {
    let mut set = DirtyRectSet::<4>::ZERO;
    assert!(set.is_empty());

    // Two disjoint regions: bottom-left quick menu and bottom-right toast.
    let menu = DirtyRect {
        x: 8,
        y: 540,
        width: 240,
        height: 120,
    };
    let toast = DirtyRect {
        x: 980,
        y: 620,
        width: 280,
        height: 30,
    };
    set.insert(menu);
    set.insert(toast);
    assert_eq!(set.count(), 2);

    // Band [600..664) should emit 2 partial rects, NOT a full-width 1280px span!
    let mut out = [DirtyRect::ZERO; 4];
    let n = set.collect_band_rects(600, 64, 1280, &mut out);
    assert_eq!(n, 2);
    assert!(out[0].width < 1280 && out[1].width < 1280);
    assert_eq!(
        out[0],
        DirtyRect {
            x: 8,
            y: 600,
            width: 240,
            height: 60
        }
    );
    assert_eq!(
        out[1],
        DirtyRect {
            x: 980,
            y: 620,
            width: 280,
            height: 30
        }
    );

    // Overlapping rect merges cleanly without inflating count.
    set.insert(DirtyRect {
        x: 200,
        y: 550,
        width: 80,
        height: 40,
    });
    assert_eq!(set.count(), 2);
}

#[test]
fn pending_action_queue_deduplicates_same_action_and_epoch_fifo() {
    let mut q = PendingActionQueue::<4>::ZERO;
    let ep1 = UiLayoutEpoch::ZERO.next();
    let ep2 = ep1.next();

    assert!(!q.push(QuickMenuAction::None, ep1));
    assert!(q.push(QuickMenuAction::LaunchConsole, ep1));
    assert!(
        !q.push(QuickMenuAction::LaunchConsole, ep1),
        "duplicate (action, epoch) must be deduplicated"
    );
    assert!(q.push(QuickMenuAction::FocusConsole, ep1));
    assert!(q.push(QuickMenuAction::LaunchConsole, ep2));
    assert_eq!(q.len(), 3);

    assert_eq!(q.pop(), Some((QuickMenuAction::LaunchConsole, ep1)));
    assert_eq!(q.pop(), Some((QuickMenuAction::FocusConsole, ep1)));
    assert_eq!(q.pop(), Some((QuickMenuAction::LaunchConsole, ep2)));
    assert_eq!(q.pop(), None);
}

#[test]
fn hw_cursor_active_exits_software_cursor_drawing_and_skips_motion_dirty() {
    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    let move_ev = PointerEvent::new(
        PointerEventKind::Move,
        PTR_FLAG_RELATIVE,
        1,
        0,
        0,
        40,
        30,
        0,
        0,
        PointerSeatRole::Primary,
        1,
    );

    // Software cursor mode: pointer motion marks dirty rects and cursor is visible.
    let _ = app.handle_pointer_event(move_ev);
    assert!(app.cursor_visible());
    assert!(app.has_pending_dirty());

    // Activating hardware cursor plane marks one erase dirty rect and hides software cursor.
    app.set_hw_cursor_active(true);
    assert!(app.hw_cursor_active());
    assert!(!app.cursor_visible());

    // Simulate frame commit clearing dirty set; subsequent motion must emit 0 dirty rects!
    let hb = os_abi::stream_abi::StreamRenderHeartbeat::new();
    app.on_frame_committed(&hb, 20, 1);
    assert!(!app.has_pending_dirty());

    let move_ev2 = PointerEvent::new(
        PointerEventKind::Move,
        PTR_FLAG_RELATIVE,
        1,
        0,
        0,
        25,
        15,
        0,
        0,
        PointerSeatRole::Primary,
        1,
    );
    let _ = app.handle_pointer_event(move_ev2);
    assert!(
        !app.has_pending_dirty(),
        "when HW cursor plane is active, pointer motion over empty canvas must produce 0 dirty rects"
    );

    // Partial dirty rect check on desktop rasterizer when quick menu opens.
    app.toggle_quick_menu();
    assert!(app.dirty_rect_count() >= 1);
    let mr = app.layout().quick_menu_rect;
    let mut surface = vec![0u32; 1280 * 64];
    let mut out = [DirtyRect::ZERO; 8];
    let mut ctx = FrameBandContext {
        fb_width: 1280,
        fb_height: 720,
        fb_stride: 1280,
        band_y_origin: mr.y,
        band_height_px: 64,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        appearance_word: 0,
        appearance_meta: 0,
        backdrop_pixels: None,
        shared_font_atlas_ro: None,
        surface: &mut surface,
        out_rects: &mut out,
    };
    let n = app.rasterize_desktop_band(&mut ctx);
    assert!(n >= 1);
    assert_eq!(out[0].x, mr.x);
    assert_eq!(out[0].width, mr.width);
    assert!(out[0].width < 1280, "menu dirty commit must stay partial");
}

#[test]
fn client_control_mailbox_shell_state_word_and_stable_viewport_roundtrip() {
    let mb = ClientControlMailbox::new_zeroed();
    mb.init_viewport(
        5,
        3,
        DirtyRect {
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
        },
        0x06,
        100,
    );
    mb.publish_shell_state(
        SHELL_STATE_QUICK_MENU_OPEN | SHELL_STATE_HW_CURSOR_ACTIVE,
        7,
    );
    let checked = mb.read_viewport_stable(Default::default(), 0);
    assert!(checked.stable);
    assert_eq!(checked.geom_epoch, 2);
    assert_eq!(
        checked.shell_state,
        ClientShellState {
            quick_menu_open: true,
            hw_cursor_active: true,
            toast_visible: false,
            menu_state_epoch: 7,
        }
    );
    assert_eq!(
        ClientShellState::from_raw(checked.shell_state.to_raw()),
        checked.shell_state
    );
}

#[test]
fn desktop_menu_toggle_preserves_visual_gen_and_keeps_wallpaper_cache_warm() {
    let mut app = DesktopShellApp::new_for_resolution(1280, 720);
    let vg0 = app.visual_gen();
    let le0 = app.layout_epoch();
    let mut pool = os_gfx_raster::LocalVisualAssetPool::ZERO;
    let mr = app.layout().quick_menu_rect;
    let band_h = mr.height.min(64);
    let mut surface = vec![0u32; 1280 * usize::from(band_h)];
    let mut out = [DirtyRect::ZERO; 4];

    // Warm up wallpaper cache once.
    {
        let mut ctx = FrameBandContext {
            fb_width: 1280,
            fb_height: 720,
            fb_stride: 1280,
            band_y_origin: mr.y,
            band_height_px: band_h,
            pixel_format: 1,
            appearance_word: 0,
            appearance_meta: 0,
            backdrop_pixels: None,
            shared_font_atlas_ro: None,
            surface: &mut surface,
            out_rects: &mut out,
        };
        let _ = app.rasterize_desktop_band_with_pool(&mut ctx, &mut pool);
    }
    let misses_after_warm = pool.telemetry().wallpaper_misses;
    assert_eq!(misses_after_warm, 1);

    // Toggle menu open & closed 4 times: layout_epoch advances for capture safety,
    // but visual_gen MUST remain unchanged so wallpaper cache never thrashes.
    for _ in 0..4 {
        app.toggle_quick_menu();
        assert_eq!(app.visual_gen(), vg0);
        assert_ne!(app.layout_epoch(), le0);
        let mut ctx = FrameBandContext {
            fb_width: 1280,
            fb_height: 720,
            fb_stride: 1280,
            band_y_origin: mr.y,
            band_height_px: band_h,
            pixel_format: 1,
            appearance_word: 0,
            appearance_meta: 0,
            backdrop_pixels: None,
            shared_font_atlas_ro: None,
            surface: &mut surface,
            out_rects: &mut out,
        };
        let n = app.rasterize_desktop_band_with_pool(&mut ctx, &mut pool);
        assert!(n >= 1);
    }
    let t = pool.telemetry();
    assert_eq!(
        t.wallpaper_misses, 1,
        "menu toggle must not rebuild wallpaper cache"
    );
    assert_eq!(
        t.invalidations, 0,
        "menu toggle must not invalidate asset pool"
    );
    assert!(t.wallpaper_hits >= 4);
}
