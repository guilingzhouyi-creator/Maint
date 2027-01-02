//! M20-B Fullscreen Console 5-Layer Scroll Regression Tests (`os-console` host tests).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{
    KEY_DOWN, KEY_END, KEY_LCTRL, KEY_LSHIFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP,
    KEY_UP,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers, SerialCsiDecoder};
use os_abi::operation_abi::DataFreshness;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::pointer_abi::{
    PTR_FLAG_HIGH_RES_WHEEL, PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
};
use os_abi::stream_abi::StreamOriginBadge;
use os_console::{ConsoleLoopEvent, InteractiveConsole};

fn make_console_with_history() -> Option<InteractiveConsole> {
    let scope = UserSessionScope {
        principal_kind: os_abi::constants::SVC_PRINCIPAL_HUMAN_CLI,
        session_id: 1,
        session_badge: 1,
        max_tier: os_abi::constants::SVC_TIER_MAX,
        max_rights_mask: os_abi::constants::KERN_CAP_RIGHT_ALL,
        ns_epoch: 1,
        max_mem_pages: 512,
        max_concurrent_jobs: 4,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    let cat = CatalogProjectionView::ZERO;
    let mut c =
        InteractiveConsole::new(1280, 720, ConsoleThemePreset::SlateDark, scope, cat).ok()?;
    for _ in 0..90u32 {
        c.render_notice_with_provenance(
            "history-line-payload-for-scroll-verification",
            0,
            DataFreshness::Live,
            StreamOriginBadge::default(),
        );
    }
    c.grid.clear_dirty();
    Some(c)
}

#[test]
fn standalone_modifier_never_snaps_back_and_repeat_scrolls() {
    let c_opt = make_console_with_history();
    assert!(c_opt.is_some(), "init console must succeed");
    let Some(mut c) = c_opt else {
        return;
    };
    assert!(c.scrollback_len() >= 30);
    // Scroll up 1 page via PageUp Press.
    let pgup = KeyEvent::new(
        KeyCode(KEY_PGUP),
        KeyAction::Press,
        KeyModifiers(0),
        0,
        1,
        10,
    );
    assert!(matches!(
        c.feed_key_event(pgup, 10),
        ConsoleLoopEvent::Edited
    ));
    let off1 = c.scroll_offset();
    assert!(off1 > 0);
    assert!(c.scroll_canvas.scroll_blits >= 1);

    // Standalone Shift / Ctrl press MUST NOT snap viewport back to 0!
    for kc in [KEY_LSHIFT, KEY_LCTRL] {
        let ev = KeyEvent::new(
            KeyCode(kc),
            KeyAction::Press,
            KeyModifiers(KEY_MOD_SHIFT),
            0,
            1,
            11,
        );
        assert!(matches!(c.feed_key_event(ev, 11), ConsoleLoopEvent::NoOp));
        assert_eq!(c.scroll_offset(), off1);
    }

    // KeyAction::Repeat on Shift+Up MUST keep scrolling upward.
    let shift_up_rep = KeyEvent::new(
        KeyCode(KEY_UP),
        KeyAction::Repeat,
        KeyModifiers(KEY_MOD_SHIFT),
        0,
        1,
        12,
    );
    assert!(matches!(
        c.feed_key_event(shift_up_rep, 12),
        ConsoleLoopEvent::Edited
    ));
    assert_eq!(c.scroll_offset(), off1 + 1);

    // prepare_frame_dirty_rows MUST NOT wipe dirty scroll region rows on scroll!
    assert_eq!(c.prepare_frame_dirty_rows(), 0);
    assert!(c.grid.has_dirty_rows());

    // Live output while scrolled up MUST anchor history (exact delta == new scrollback lines)
    // and increment unread_live_lines while keeping the anchored top row visually unchanged.
    let before_off = c.scroll_offset();
    let before_sb = c.scrollback_len();
    let anchored_cell = c.cell_at_view(0, 0);
    c.render_notice_with_provenance(
        "background-live-output-line",
        0,
        DataFreshness::Live,
        StreamOriginBadge::default(),
    );
    let delta_sb = c.scrollback_len().saturating_sub(before_sb);
    assert!(delta_sb >= 1);
    assert_eq!(c.scroll_offset(), before_off + delta_sb);
    assert_eq!(c.cell_at_view(0, 0), anchored_cell);
    assert!(c.unread_live_lines() >= 1);

    // Ctrl+End snaps cleanly to bottom and clears unread_live_lines.
    let ctrl_end = KeyEvent::new(
        KeyCode(KEY_END),
        KeyAction::Press,
        KeyModifiers(KEY_MOD_CTRL),
        0,
        1,
        20,
    );
    assert!(matches!(
        c.feed_key_event(ctrl_end, 20),
        ConsoleLoopEvent::Edited
    ));
    assert_eq!(c.scroll_offset(), 0);
    assert_eq!(c.unread_live_lines(), 0);
}

#[test]
fn hi_res_wheel_normalizes_120_and_retains_remainder() {
    let c_opt = make_console_with_history();
    assert!(c_opt.is_some(), "init console must succeed");
    let Some(mut c) = c_opt else {
        return;
    };
    assert!(c.scrollback_len() >= 30);
    // Two half-detent (60/120) events accumulate to exactly 1 detent (3 lines), NOT 180 lines!
    let half = PointerEvent::new(
        PointerEventKind::Wheel,
        PTR_FLAG_RELATIVE | PTR_FLAG_HIGH_RES_WHEEL,
        0x1001,
        0,
        0,
        0,
        0,
        60,
        0,
        PointerSeatRole::Primary,
        1,
    );
    assert!(matches!(
        c.feed_pointer_event_at(half, 100),
        ConsoleLoopEvent::NoOp
    ));
    assert_eq!(c.scroll_offset(), 0);
    assert!(matches!(
        c.feed_pointer_event_at(half, 101),
        ConsoleLoopEvent::Edited
    ));
    assert_eq!(c.scroll_offset(), 3);

    // Legacy 1-detent wheel down (-1) returns cleanly to 0.
    let down = PointerEvent::new(
        PointerEventKind::Wheel,
        PTR_FLAG_RELATIVE,
        0x1001,
        0,
        0,
        0,
        0,
        -1,
        0,
        PointerSeatRole::Primary,
        1,
    );
    assert!(matches!(
        c.feed_pointer_event_at(down, 102),
        ConsoleLoopEvent::Edited
    ));
    assert_eq!(c.scroll_offset(), 0);
}

#[test]
fn serial_csi_decodes_pgup_pgdn_and_shift_arrows() {
    let mut dec = SerialCsiDecoder::ZERO;
    let feed_seq = |d: &mut SerialCsiDecoder, bytes: &[u8]| -> Option<(u16, u8, u8)> {
        let mut out = None;
        for &b in bytes {
            if let Some(t) = d.feed_byte(b) {
                out = Some(t);
            }
        }
        out
    };
    assert_eq!(feed_seq(&mut dec, b"\x1b[5~"), Some((KEY_PGUP, 0, 0)));
    assert_eq!(feed_seq(&mut dec, b"\x1b[6~"), Some((KEY_PGDN, 0, 0)));
    assert_eq!(
        feed_seq(&mut dec, b"\x1b[1;2A"),
        Some((KEY_UP, KEY_MOD_SHIFT, 0))
    );
    assert_eq!(
        feed_seq(&mut dec, b"\x1b[1;2B"),
        Some((KEY_DOWN, KEY_MOD_SHIFT, 0))
    );
    assert_eq!(
        feed_seq(&mut dec, b"\x1b[1;5F"),
        Some((KEY_END, KEY_MOD_CTRL, 0))
    );
    // Truncated `ESC [` must time out cleanly without wedging subsequent input.
    assert_eq!(dec.feed_byte(0x1B), None);
    assert_eq!(dec.feed_byte(b'['), None);
    for _ in 0..4 {
        assert_eq!(dec.poll_timeout_esc(), None);
    }
    assert!(!dec.has_pending_esc());
    // Unknown private CSI (`ESC [ ? 2 5 h`) must be consumed without leaking literal bytes.
    for &b in b"\x1b[?25h" {
        assert_eq!(dec.feed_byte(b), None);
    }
    // Embedded `ESC` restarts CSI cleanly so following `ESC [ 5 ~` still yields PgUp.
    assert_eq!(dec.feed_byte(0x1B), None);
    assert_eq!(dec.feed_byte(b'['), None);
    assert_eq!(dec.feed_byte(0x1B), None);
    assert_eq!(dec.feed_byte(b'['), None);
    assert_eq!(dec.feed_byte(b'5'), None);
    assert_eq!(dec.feed_byte(b'~'), Some((KEY_PGUP, 0, 0)));

    // SIMD packed cell row diff parity check (`diff_packed_cell_rows_simd`).
    let a = [os_abi::display_abi::PackedCell::SPACE_DEFAULT; 32];
    let mut b = a;
    assert_eq!(
        os_console::render::l0_renderer::diff_packed_cell_rows_simd(&a, &b),
        None
    );
    b[5] = os_abi::display_abi::PackedCell::new(u16::from(b'X'), 1, 0, 0);
    b[29] = os_abi::display_abi::PackedCell::new(u16::from(b'Y'), 1, 0, 0);
    assert_eq!(
        os_console::render::l0_renderer::diff_packed_cell_rows_simd(&a, &b),
        Some((5, 29))
    );
}
