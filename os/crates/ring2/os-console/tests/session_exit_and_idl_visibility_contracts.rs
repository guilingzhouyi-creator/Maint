//! Contract tests for Wave D4 console decoupling:
//! 1. `exit` and `console.exit` return `ConsoleLoopEvent::ExitRequested` (closing ONLY this console).
//! 2. Whitespace/empty lines emit a clean fresh prompt with zero syntax error.
//! 3. Context-aware IDL visibility driven by `KernelFastStatusSnapshot::desktop_alive()` hides
//!    `session.enter-desktop` when Desktop is alive and hides `desktop.bar`/`desktop.config` when absent.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_TOK_COMMAND, PAL_TOK_ERROR};
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX};
use os_abi::fast_status::{KernelFastStatusSnapshot, SESSION_FLAG_DESKTOP_ALIVE, SessionModeKind};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::{
    CompletionPlan, ConsoleLoopEvent, InteractiveConsole, StyledTokenSpan,
    compute_schema_completion_in_session_into, highlight_input_line_in_session,
};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view};

fn make_full_catalog() -> CatalogProjectionView<64> {
    let Ok(reg) = IdlSchemaRegistry::<64>::with_builtins() else {
        return CatalogProjectionView::<64>::new();
    };
    let mut view = CatalogProjectionView::<64>::new();
    let n = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view);
    assert_eq!(n, reg.count());
    view
}

fn make_console() -> Box<InteractiveConsole> {
    let scope = UserSessionScope {
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    let cat = make_full_catalog();
    let mut c = Box::new(InteractiveConsole::ZERO);
    assert!(
        c.init_in_place_ref(1280, 720, ConsoleThemePreset::SlateDark, scope, &cat)
            .is_ok()
    );
    c
}

#[test]
fn exit_and_console_exit_request_local_console_termination() {
    // 1. Desktop ALIVE -> `exit` and `console.exit` close ONLY the windowed console.
    let mut desktop_snap = KernelFastStatusSnapshot::EMPTY;
    desktop_snap.session_mode = SessionModeKind::DesktopSession as u8;
    desktop_snap.session_flags = SESSION_FLAG_DESKTOP_ALIVE;

    let mut c = make_console();
    c.update_fast_status_with(1, desktop_snap, &os_abi::locale_abi::EnglishDefaultLocale);
    let mut got_exit = false;
    for &b in b"exit\n" {
        if matches!(c.feed_serial_byte(b, 10), ConsoleLoopEvent::ExitRequested) {
            got_exit = true;
        }
    }
    assert!(
        got_exit,
        "shorthand `exit` under Desktop must emit ExitRequested"
    );

    let mut c2 = make_console();
    c2.update_fast_status_with(1, desktop_snap, &os_abi::locale_abi::EnglishDefaultLocale);
    let mut got_idl_exit = false;
    for &b in b"console.exit\n" {
        if matches!(c2.feed_serial_byte(b, 20), ConsoleLoopEvent::ExitRequested) {
            got_idl_exit = true;
        }
    }
    assert!(
        got_idl_exit,
        "`console.exit` under Desktop must emit ExitRequested"
    );

    // 2. Standalone System Console (`desktop_alive == false`) -> `exit` & `console.exit` blocked gracefully!
    let mut syscon_snap = KernelFastStatusSnapshot::EMPTY;
    syscon_snap.session_mode = SessionModeKind::SystemConsoleOnly as u8;
    syscon_snap.session_flags = 0;

    let mut c3 = make_console();
    c3.update_fast_status_with(2, syscon_snap, &os_abi::locale_abi::EnglishDefaultLocale);
    for line in [b"exit\n".as_slice(), b"console.exit\n".as_slice()] {
        for &b in line {
            assert!(
                !matches!(c3.feed_serial_byte(b, 30), ConsoleLoopEvent::ExitRequested),
                "standalone system console must not emit ExitRequested"
            );
        }
    }
}

#[test]
fn empty_and_whitespace_lines_never_emit_syntax_error() {
    let mut c = make_console();
    for line in [b"\n".as_slice(), b"   \n".as_slice()] {
        for &b in line {
            let ev = c.feed_serial_byte(b, 30);
            assert!(
                !matches!(ev, ConsoleLoopEvent::ParseRejected(_)),
                "empty/whitespace line must not fail syntax check"
            );
        }
    }
}

#[test]
fn session_aware_completion_and_highlighting_enforce_desktop_presence_rules() {
    let cat = make_full_catalog();
    let mut plan = CompletionPlan::empty();
    let mut spans = [StyledTokenSpan::default(); 8];

    // Desktop ALIVE -> `session.enter-desktop` hidden from completion & red in highlighter;
    // `desktop.bar` visible & green in highlighter.
    compute_schema_completion_in_session_into(
        "session.enter",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        true,
        &mut plan,
    );
    assert_eq!(plan.match_count, 0);

    let n1 = highlight_input_line_in_session(
        "session.enter-desktop",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
        &mut spans,
    );
    assert_eq!(n1, 1);
    assert_eq!(spans[0].pal_fg, PAL_TOK_ERROR);

    let n2 = highlight_input_line_in_session(
        "desktop.bar --visible off",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
        &mut spans,
    );
    assert_eq!(n2, 3);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);

    // Desktop ABSENT -> `session.enter-desktop` exposed & green; `desktop.bar` hidden & red.
    compute_schema_completion_in_session_into(
        "session.enter",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        false,
        &mut plan,
    );
    assert_eq!(plan.match_count, 1);
    assert_eq!(plan.lcp_str(), "session.enter-desktop");

    let n3 = highlight_input_line_in_session(
        "session.enter-desktop",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        &mut spans,
    );
    assert_eq!(n3, 1);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);

    compute_schema_completion_in_session_into(
        "desktop.",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        false,
        &mut plan,
    );
    assert_eq!(plan.match_count, 0);

    // `console.exit` is hidden in standalone System Console mode (`desktop_alive == false`),
    // and visible when Desktop is alive (`desktop_alive == true`).
    compute_schema_completion_in_session_into(
        "console.ex",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        false,
        &mut plan,
    );
    assert_eq!(plan.match_count, 0);
    let n_ce_absent = highlight_input_line_in_session(
        "console.exit",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        &mut spans,
    );
    assert_eq!(n_ce_absent, 1);
    assert_eq!(spans[0].pal_fg, PAL_TOK_ERROR);

    compute_schema_completion_in_session_into(
        "console.ex",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        false,
        true,
        &mut plan,
    );
    assert_eq!(plan.match_count, 1);
    assert_eq!(plan.lcp_str(), "console.exit");
    let n_ce_present = highlight_input_line_in_session(
        "console.exit",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
        &mut spans,
    );
    assert_eq!(n_ce_present, 1);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);

    // Live fast status update switches InteractiveConsole's dynamic session filtering immediately.
    let mut c = make_console();
    let mut snap = KernelFastStatusSnapshot::EMPTY;
    snap.session_mode = SessionModeKind::DesktopSession as u8;
    snap.session_flags = SESSION_FLAG_DESKTOP_ALIVE;
    c.update_fast_status_with(1, snap, &os_abi::locale_abi::EnglishDefaultLocale);
    for &b in b"session.enter\t" {
        let _ = c.feed_serial_byte(b, 40);
    }
    assert_eq!(c.draft.as_str(), "session.enter");
}

#[test]
fn scaled_console_viewport_1080p_2k_4k_edge_to_edge_and_right_scrollbar() {
    use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp};
    use os_gfx_raster::viewport_pad_x_scaled;

    for (fb_w, fb_h, exp_scale, exp_cell_w, exp_cell_h, max_pad_x) in [
        (1280u16, 720u16, 2u8, 8u16, 16u16, 16usize),
        (1920u16, 1080u16, 3u8, 12u16, 24u16, 20usize),
        (2560u16, 1440u16, 4u8, 16u16, 32u16, 20usize),
        (3840u16, 2160u16, 6u8, 24u16, 48u16, 28usize),
    ] {
        let mut c = make_console();
        c.reconfigure_viewport_geometry_scaled(fb_w, fb_h, 0, 0);
        let cm = c.grid.cell_metrics();
        assert_eq!(cm.scale_x2, exp_scale);
        assert_eq!(cm.cell_w, exp_cell_w);
        assert_eq!(cm.cell_h, exp_cell_h);
        assert!(c.grid.visible_cols() >= 156 && c.grid.visible_cols() <= 160);
        let pad_x = viewport_pad_x_scaled(fb_w, c.grid.visible_cols(), cm.cell_w, c.theme.pad_x_px);
        assert!(
            pad_x <= max_pad_x,
            "{fb_w}x{fb_h}: expected edge-to-edge pad_x <= {max_pad_x}, got {pad_x}"
        );
        let fill_pct = (c.grid.visible_cols() * usize::from(cm.cell_w) * 100) / usize::from(fb_w);
        assert!(
            fill_pct >= 97,
            "{fb_w}x{fb_h}: expected >=97% fill, got {fill_pct}%"
        );
    }

    // Verify 1080p 1.5x (12x24) rasterization + right-edge-anchored scrollbar + runtime --ui-scale.
    let mut c = make_console();
    c.reconfigure_viewport_geometry_scaled(1920, 1080, 0, 0);
    c.reset_fullscreen_header();
    c.render_projected_catalog_help();
    c.render_projected_catalog_help();
    assert!(c.scroll_by_delta_at(10, 100));
    let sb = c.compute_scrollbar_metrics(1920, 1080);
    assert!(sb.visible);
    assert!(
        sb.track_x >= 1904 && sb.track_x + sb.track_w <= 1920,
        "scrollbar must hug right screen edge, got track_x={}",
        sb.track_x
    );
    let mut band = vec![0u32; 1920 * 64];
    let mut rects = [DirtyRect::default(); 32];
    let (n, px) = c.rasterize_viewport_band(
        1920,
        1080,
        1920,
        0,
        64,
        0,
        ScrollbarDrawOp::Draw(sb),
        &mut band,
        &mut rects,
    );
    assert!(n > 0 && px > 0);
    assert!(band.iter().any(|&p| p != 0));

    // Runtime --ui-scale 200 override cleanly switches 1080p from 1.5x (3) to 2.0x (4).
    c.reconfigure_viewport_geometry_scaled(1920, 1080, 0, 200);
    assert_eq!(c.grid.cell_metrics().scale_x2, 4);
}
