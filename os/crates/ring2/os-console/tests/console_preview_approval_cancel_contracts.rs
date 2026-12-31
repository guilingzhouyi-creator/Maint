//! Stage Q5 Ring 2 modern console C2–C4 deterministic event-replay, UTF-8/Bidi/paste safety,
//! Row-Hash dirty-rect pruning, and strict zero-heap (`CountingAlloc == 0`) contract tests.

// ALLOW_REASON: const thread_local initializer is already used; clippy fires on macro expansion.
#![allow(clippy::missing_const_for_thread_local)]

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;
use std::cell::Cell;

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_FG};
use os_abi::constants::{
    IDL_MSG_FLAG_PREVIEW, KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_F1,
    KEY_LEFT, KEY_MOD_CTRL, KEY_RIGHT, KEY_TAB, KEY_UP, SVC_TIER_MAX,
};
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::parse::command::{ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES};
use os_console::{
    ActiveDrawer, ConsoleLoopEvent, InteractiveConsole, PasteOutcome, TerminalGridSoA,
    escape_display_text, is_bidi_override,
};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

thread_local! {
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct CountingAlloc;

// SAFETY: Delegates directly to std `System` allocator while counting thread-local allocations.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOC_COUNT.try_with(|c| c.set(c.get().saturating_add(1)));
        // SAFETY: Forwarding unchanged `layout` to `System::alloc`.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarding unchanged `(ptr, layout)` to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn thread_alloc_count() -> usize {
    ALLOC_COUNT.with(Cell::get)
}

fn make_catalog() -> CatalogProjectionView {
    let mut reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    let _ = register_core_domain_services(&mut reg);
    let mut view = CatalogProjectionView::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view);
    view
}

fn make_scope(session_id: u32) -> UserSessionScope {
    UserSessionScope {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: u64::from(session_id),
        ns_epoch: 1,
        max_mem_pages: 512,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal()
}

fn key(keycode: u16, modifiers: u8, scalar: u32, tick: u64) -> KeyEvent {
    KeyEvent {
        keycode,
        action: KeyAction::Press as u8,
        modifiers,
        utf8_scalar: scalar,
        focus_generation: 1,
        timestamp_ticks: tick,
        ..KeyEvent::default()
    }
}

#[test]
fn q5_c2_c4_drawers_preview_utf8_bidi_paste_and_zero_alloc() {
    let cat = make_catalog();
    let mut console = InteractiveConsole::<80, 24, 1920>::new_const();
    assert!(
        console
            .init_in_place(
                640,
                400,
                ConsoleThemePreset::SlateDark,
                make_scope(1),
                cat.clone()
            )
            .is_ok()
    );

    // Measure strict zero heap allocations across the ENTIRE interactive replay!
    let before_allocs = thread_alloc_count();

    // 1. Tab on ambiguous `storage.` -> LCP + CandidateList drawer, Up/Down moves cursor, Enter fills ONLY.
    for &b in b"storage." {
        let _ = console.feed_key_event(key(0, 0, u32::from(b), 1), 1);
    }
    let tab_ev = console.feed_key_event(key(KEY_TAB, 0, 0, 2), 2);
    assert!(matches!(tab_ev, ConsoleLoopEvent::Completed(n) if n > 1));
    assert!(matches!(
        console.draft.drawer,
        ActiveDrawer::CandidateList { selected: 0, .. }
    ));
    let _ = console.feed_key_event(key(KEY_DOWN, 0, 0, 3), 3);
    assert!(matches!(
        console.draft.drawer,
        ActiveDrawer::CandidateList { selected: 1, .. }
    ));
    let _ = console.feed_key_event(key(KEY_UP, 0, 0, 4), 4);
    assert!(matches!(
        console.draft.drawer,
        ActiveDrawer::CandidateList { selected: 0, .. }
    ));
    let _ = console.feed_key_event(key(KEY_DOWN, 0, 0, 5), 5);
    // Enter fills draft from candidate 1 WITHOUT auto-submitting!
    let enter_ev = console.feed_key_event(key(KEY_ENTER, 0, 0, 6), 6);
    assert_eq!(enter_ev, ConsoleLoopEvent::Edited);
    assert!(console.input_str().starts_with("storage."));
    assert_eq!(console.draft.drawer, ActiveDrawer::None);
    assert_eq!(console.active_req_seq(), 0);

    // 2. F1 toggles FieldHelp drawer; Esc closes it.
    let _ = console.feed_key_event(key(KEY_F1, 0, 0, 7), 7);
    assert_eq!(console.draft.drawer, ActiveDrawer::FieldHelp);
    let _ = console.feed_key_event(key(KEY_ESC, 0, 0, 8), 8);
    assert_eq!(console.draft.drawer, ActiveDrawer::None);

    // 3. Ctrl+P emits IDL_MSG_FLAG_PREVIEW with 0 local mutation & opens PreviewConfirm drawer.
    console.draft.clear();
    for &b in b"storage.mount --volume-id 10 --target /work --mode ro" {
        let _ = console.feed_key_event(key(0, 0, u32::from(b), 9), 9);
    }
    let prev_ev = console.feed_key_event(key(0, KEY_MOD_CTRL, u32::from(b'p'), 10), 10);
    assert!(matches!(prev_ev, ConsoleLoopEvent::IdlDispatched(_)));
    let ConsoleLoopEvent::IdlDispatched(prev_inv) = prev_ev else {
        return;
    };
    assert!(prev_inv.is_preview());
    assert_ne!(prev_inv.header.flags & IDL_MSG_FLAG_PREVIEW, 0);
    assert!(matches!(
        console.draft.drawer,
        ActiveDrawer::PreviewConfirm { .. }
    ));
    // Draft stays populated after Ctrl+P so user can confirm with Enter or abort with Ctrl+C!
    assert!(console.input_str().contains("storage.mount"));

    // 4. Ctrl+C while editing clears draft & drawer WITHOUT killing jobs.
    let cancel_edit = console.feed_key_event(key(0, KEY_MOD_CTRL, u32::from(b'c'), 11), 11);
    assert_eq!(cancel_edit, ConsoleLoopEvent::Edited);
    assert_eq!(console.input_str(), "");
    assert_eq!(console.draft.drawer, ActiveDrawer::None);

    // 5. UTF-8 scalar cursor movement & backspace never split multi-byte scalars.
    let _ = console.feed_key_event(key(0, 0, u32::from('中'), 12), 12);
    let _ = console.feed_key_event(key(0, 0, u32::from('文'), 13), 13);
    assert_eq!(console.input_str(), "中文");
    assert_eq!(console.draft.cursor, 6);
    let _ = console.feed_key_event(key(KEY_LEFT, 0, 0, 14), 14);
    assert_eq!(console.draft.cursor, 3);
    let _ = console.feed_key_event(key(0, 0, u32::from('A'), 15), 15);
    assert_eq!(console.input_str(), "中A文");
    let _ = console.feed_key_event(key(KEY_RIGHT, 0, 0, 16), 16);
    assert_eq!(console.draft.cursor, 7);
    let _ = console.feed_key_event(key(KEY_BACKSPACE, 0, 0, 17), 17);
    assert_eq!(console.input_str(), "中A");
    console.draft.clear();

    // 6. 256-byte hard cap invalidates whole draft on overflow (NEVER silently truncates & executes!).
    let full = [b'a'; MAX_CONSOLE_LINE_BYTES];
    assert!(
        console
            .draft
            .set_text(core::str::from_utf8(&full).unwrap_or(""))
    );
    let _ = console.feed_key_event(key(0, 0, u32::from(b'a'), 20), 20);
    assert!(console.draft.overflowed);
    let ov_ev = console.feed_key_event(key(KEY_ENTER, 0, 0, 400), 400);
    assert!(matches!(
        ov_ev,
        ConsoleLoopEvent::ParseRejected(e) if e.kind == ConsoleParseErrorKind::LineTooLong
    ));

    // 7. Multi-line paste is isolated into PasteStaging without auto-executing newlines.
    let paste_out = console.feed_paste_text("sys.status\npower.halt\n");
    assert_eq!(paste_out, PasteOutcome::StagedMultiLine { lines: 2 });
    assert!(matches!(
        console.draft.drawer,
        ActiveDrawer::PasteStaging { line_count: 2, .. }
    ));
    let load_ev = console.feed_key_event(key(KEY_ENTER, 0, 0, 401), 401);
    assert_eq!(load_ev, ConsoleLoopEvent::Edited);
    assert_eq!(console.input_str(), "sys.status");

    // 8. ANSI + Unicode Bidi overrides render as visible escape sequences.
    assert!(is_bidi_override(0x202E));
    assert!(is_bidi_override(0x2066));
    let mut esc = [0u8; 64];
    let elen = escape_display_text("a\x1B[31m\u{202E}b", &mut esc);
    assert_eq!(
        core::str::from_utf8(&esc[..elen]),
        Ok("a\\x1B[31m\\u{202E}b")
    );

    // 9. Principal switch wipes draft, history, and drawer cleanly.
    let _ = console.feed_key_event(key(KEY_ENTER, 0, 0, 402), 402);
    assert!(!console.history.is_empty());
    let _ = console.feed_key_event(key(0, 0, u32::from(b'x'), 403), 403);
    assert!(console.switch_session(make_scope(2), cat).is_ok());
    assert_eq!(console.input_str(), "");
    assert!(console.history.is_empty());
    assert_eq!(console.draft.drawer, ActiveDrawer::None);

    let after_allocs = thread_alloc_count();
    assert_eq!(
        after_allocs - before_allocs,
        0,
        "Ring 2 console replay MUST allocate 0 bytes on heap"
    );
}

#[test]
fn q5_terminal_grid_row_hash_prunes_unchanged_repainted_rows() {
    let mut grid = TerminalGridSoA::<80, 24, 1920>::new(80, 24);
    let _ = grid.write_str_at(0, 0, "GateOS Native Console", PAL_FG, PAL_BG);
    let _ = grid.write_str_at(1, 0, "prompt> sys.status", PAL_FG, PAL_BG);
    assert_eq!(grid.dirty_rows().count_ones(), 2);
    // First flush latches committed_row_hashes for rows 0 and 1.
    grid.clear_dirty();
    assert!(grid.dirty_rows().is_empty());

    // Repainting row 0 & row 1 with IDENTICAL text marks them dirty, then Row-Hash prunes BOTH!
    grid.clear_row(0, PAL_BG);
    let _ = grid.write_str_at(0, 0, "GateOS Native Console", PAL_FG, PAL_BG);
    grid.clear_row(1, PAL_BG);
    let _ = grid.write_str_at(1, 0, "prompt> sys.status", PAL_FG, PAL_BG);
    assert_eq!(grid.dirty_rows().count_ones(), 2);
    assert_eq!(grid.prune_unchanged_dirty_rows(), 2);
    assert!(grid.dirty_rows().is_empty());
    assert_eq!(grid.row_hash_skips(), 2);

    // Modifying row 1 keeps row 1 dirty while pruning unchanged row 0.
    grid.clear_row(0, PAL_BG);
    let _ = grid.write_str_at(0, 0, "GateOS Native Console", PAL_FG, PAL_BG);
    grid.clear_row(1, PAL_BG);
    let _ = grid.write_str_at(1, 0, "prompt> dev.list", PAL_FG, PAL_BG);
    assert_eq!(grid.prune_unchanged_dirty_rows(), 1);
    assert_eq!(
        grid.dirty_rows(),
        os_abi::display_abi::DirtyRowMask128::single(1)
    );
    assert_eq!(grid.row_hash_skips(), 3);

    // Theme/full redraw invalidation (`mark_all_dirty`) MUST NOT prune any row.
    grid.clear_dirty();
    grid.mark_all_dirty();
    assert_eq!(grid.prune_unchanged_dirty_rows(), 0);
    assert_eq!(grid.dirty_rows().count_ones(), 24);
}
