//! Stage P1–P4 regression contracts: ghost-cursor elimination, minimal cell-diff keystroke
//! spans, bottom breathing cushion, compressed `ScrollbackRing`, pixel-exact right scrollbar,
//! zero-truncation 24/24 `console.help`, and band-staged Domain E fail-closed validation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_CURSOR};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeader,
};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KERN_CONSOLE_SHM_IDL_BUF_BYTES, KERN_CONSOLE_SHM_IDL_REP_OFF,
    KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS,
    KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_SHM_VA, KERN_USER_CONSOLE_STACK_PAGES,
    KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP,
    KEY_TAB, KEY_UP, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp};
use os_abi::display_geom::encode_pixel;
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::{ConsoleLoopEvent, InteractiveConsole};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

struct CountingAlloc;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `System` while counting allocations for zero-alloc regression proof.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Forwarding unchanged layout to global `System` allocator.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarding unchanged pointer/layout to global `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;
static ALLOC_TEST_LOCK: Mutex<()> = Mutex::new(());

fn build_catalog() -> CatalogProjectionView {
    let mut reg: IdlSchemaRegistry<{ os_abi::constants::CONSOLE_CATALOG_CAP }> =
        IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut view = CatalogProjectionView::new();
    assert!(
        project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view) > 0
    );
    view
}

fn human_scope() -> UserSessionScope {
    UserSessionScope {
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
    .seal()
}

const POISON_PX: u32 = 0xDEAD_BEEF;

fn flush_bands_to_fb<const C: usize, const R: usize, const N: usize>(
    c: &mut InteractiveConsole<C, R, N>,
    fb: &mut [u32],
    band_buf: &mut [u32],
    force_sb: bool,
) {
    let (fb_w, fb_h, stride, band_h) = (1024u16, 768u16, 1024usize, 64u16);
    let _ = c.grid.prune_unchanged_dirty_rows();
    let Some((_, _, sb, sb_op)) = c.dirty_pixel_bounds(fb_w, fb_h, force_sb) else {
        return;
    };
    let mut rects = [DirtyRect::default(); 48];
    let mut cursor_y = 0u16;
    while let Some((y, cur_h)) = c.next_dirty_band(cursor_y, band_h, fb_h, sb_op) {
        // Poison the entire ephemeral band buffer before EVERY pass: if any emitted rect
        // leaks even 1 unrasterized pixel (Bug R1!), `POISON_PX` shows up immediately in `fb`.
        band_buf.fill(POISON_PX);
        let (n, _) = c.rasterize_viewport_band(
            fb_w,
            fb_h,
            stride,
            y,
            cur_h,
            UI_PIXEL_FMT_BGRX8888,
            sb_op,
            band_buf,
            &mut rects,
        );
        for r in rects.iter().take(n) {
            assert!(r.y >= y, "band rect underflow");
            let rx = usize::from(r.x);
            let rw = usize::from(r.width);
            for row in 0..usize::from(r.height) {
                let sy = usize::from(r.y - y) + row;
                let dy = usize::from(r.y) + row;
                let src = &band_buf[sy * stride + rx..sy * stride + rx + rw];
                assert!(
                    !src.contains(&POISON_PX),
                    "Bug R1 regression: unrasterized poisoned pixel leaked at rect ({},{},{},{})",
                    r.x,
                    r.y,
                    r.width,
                    r.height
                );
                fb[dy * stride + rx..dy * stride + rx + rw].copy_from_slice(src);
            }
        }
        cursor_y = y.saturating_add(cur_h);
    }
    c.grid.clear_dirty();
    c.mark_scrollbar_committed(sb);
}

fn key(code: u16, mods: u8) -> KeyEvent {
    KeyEvent::new(
        KeyCode(code),
        KeyAction::Press,
        KeyModifiers(mods),
        0,
        1,
        10,
    )
}

#[test]
fn remote_command_fold_intermediate_flush_leaves_zero_ghost_cursor_bar() {
    let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut c = Box::new(InteractiveConsole::<124, 46, 5704>::new_const());
    assert!(
        c.init_in_place(
            1024,
            768,
            ConsoleThemePreset::SlateDark,
            human_scope(),
            build_catalog()
        )
        .is_ok()
    );

    let bg_px = encode_pixel(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let cur_px = encode_pixel(c.theme.color(PAL_CURSOR), UI_PIXEL_FMT_BGRX8888);
    let mut fb = vec![bg_px; 1024 * 768];
    let mut band = vec![bg_px; 1024 * 64];

    // Type Ring 1 remote command `compositor.stats` and flush live frame.
    if cfg!(miri) {
        c.grid.clear_dirty();
    }
    for &b in b"compositor.stats" {
        let _ = c.feed_serial_byte(b, 10);
    }
    let folded_row = usize::from(c.grid.cursor_row);
    let old_cursor_col = usize::from(c.grid.cursor_col);
    assert!(
        old_cursor_col > 40,
        "prompt + verb should place cursor past col 40"
    );
    flush_bands_to_fb(&mut c, &mut fb, &mut band, true);

    // Confirm cursor bar pixel was genuinely drawn at (folded_row, old_cursor_col) before Enter.
    let px = usize::from(c.theme.pad_x_px) + old_cursor_col * usize::from(UI_GLYPH_WIDTH_PX);
    let py = usize::from(c.theme.pad_y_px) + folded_row * usize::from(UI_GLYPH_HEIGHT_PX);
    assert_eq!(
        fb[(py + 4) * 1024 + px],
        cur_px,
        "cursor must be visible prior to submit"
    );

    // Submit Enter (folds prompt to `❯ compositor.stats` and hides cursor) + intermediate flush
    // matching `os-console-bin` before Ring 1 IPC block!
    let ev = c.feed_serial_byte(b'\n', 11);
    assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
    assert!(!c.grid.cursor_visible);
    flush_bands_to_fb(&mut c, &mut fb, &mut band, false);

    // Every pixel in the old cursor cell on `folded_row` MUST be clean PAL_BG (0 ghost `|`!).
    for dy in 0..16usize {
        for dx in 0..8usize {
            assert_eq!(
                fb[(py + dy) * 1024 + (px + dx)],
                bg_px,
                "ghost cursor pixel leaked at ({dx}, {dy}) on folded row"
            );
        }
    }
}

#[test]
fn cursor_arrow_move_not_pruned_and_typing_dirties_minimal_span() {
    let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut c = Box::new(InteractiveConsole::<124, 46, 5704>::new_const());
    assert!(
        c.init_in_place(
            1024,
            768,
            ConsoleThemePreset::SlateDark,
            human_scope(),
            build_catalog()
        )
        .is_ok()
    );
    let bg_px = encode_pixel(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let mut fb = vec![bg_px; 1024 * 768];
    let mut band = vec![bg_px; 1024 * 64];

    if cfg!(miri) {
        c.grid.clear_dirty();
    }
    for &b in b"sys.status " {
        let _ = c.feed_serial_byte(b, 20);
    }
    flush_bands_to_fb(&mut c, &mut fb, &mut band, true);

    // Move cursor left by 1 char: MUST NOT be pruned, and dirty span MUST be exactly 2 cells!
    let r = usize::from(c.grid.cursor_row);
    let _ = c.feed_key_event(key(KEY_LEFT, 0), 21);
    let _ = c.grid.prune_unchanged_dirty_rows();
    assert!(
        c.grid.dirty_rows().contains(r),
        "cursor-only move must not be pruned"
    );
    let (lo, hi) = c.grid.dirty_span(r).unwrap_or((0, 255));
    assert!(
        hi - lo <= 1,
        "cursor-only move dirty span too wide: {lo}..={hi}"
    );
    flush_bands_to_fb(&mut c, &mut fb, &mut band, false);

    // Move back to end (after space) and type one arg char: unchanged prefix `"sys.status "`
    // must NOT be dirtied (only the new char + cursor cell: <= 3 cells vs 124 full row!).
    let _ = c.feed_key_event(key(os_abi::constants::KEY_RIGHT, 0), 22);
    flush_bands_to_fb(&mut c, &mut fb, &mut band, false);
    let _ = c.feed_serial_byte(b'x', 23);
    let _ = c.grid.prune_unchanged_dirty_rows();
    let (lo2, hi2) = c.grid.dirty_span(r).unwrap_or((0, 255));
    assert!(
        hi2 - lo2 <= 3,
        "single keystroke must not dirty full row: {lo2}..={hi2}"
    );
}

#[test]
fn breathing_gap_scrollback_scrollbar_and_zero_truncation_help_zero_alloc() {
    let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cat = build_catalog();
    let scope = human_scope();
    let mut c = Box::new(InteractiveConsole::<124, 46, 5704>::new_const());
    assert!(
        c.init_in_place(1024, 768, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );
    assert_eq!(
        c.grid.reserved_bottom_rows(),
        2,
        "1024x768 reserves Row 44 gap + Row 45 bar"
    );
    assert_eq!(c.grid.scroll_rows(), 44);
    assert!(
        !c.compute_scrollbar_metrics(1024, 768).visible,
        "scrollbar MUST remain hidden until scrollback overflows"
    );

    let bg_px = encode_pixel(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let mut fb = if cfg!(miri) {
        Vec::new()
    } else {
        vec![bg_px; 1024 * 768]
    };
    let mut band = vec![POISON_PX; 1024 * 64];

    let before = ALLOCS.load(Ordering::Relaxed);
    c.render_projected_catalog_help();
    if !cfg!(miri) {
        flush_bands_to_fb(&mut c, &mut fb, &mut band, false);
    }

    // Verify 24/24 console.help rows have ZERO `..` ellipsis truncation!
    for r in 0..c.grid.scroll_rows() {
        let mut line = [0u8; 124];
        for (col, slot) in line.iter_mut().enumerate() {
            *slot = c.grid.cell_at(r, col).map_or(b' ', |(g, _, _)| g as u8);
        }
        let s = core::str::from_utf8(&line).unwrap_or("");
        assert!(!s.contains(".."), "console.help row truncated: {s}");
    }

    // Push extra lines -> exercises ScrollbackRing wraparound (cap 256 on native, >=12 on Miri) with 0 heap allocs.
    let target_sb = if cfg!(miri) { 12 } else { 256 };
    for _ in 0..300 {
        c.render_projected_catalog_help();
        if c.scrollback_len() >= target_sb {
            break;
        }
    }
    assert!(c.scrollback_len() >= if cfg!(miri) { 12 } else { 100 });

    // Verify Row 44 breathing gap stays strictly blank spaces even after heavy scrolling + Tab drawer!
    for &b in b"storage." {
        let _ = c.feed_serial_byte(b, 50);
    }
    let _ = c.feed_key_event(key(KEY_TAB, 0), 51);
    let gap_row = c.grid.visible_rows() - 2;
    for col in 0..c.grid.visible_cols() {
        assert_eq!(
            c.grid.cell_at(gap_row, col).map(|(g, _, bg)| (g, bg)),
            Some((0x20, PAL_BG))
        );
    }

    // Verify auto-hide scrollbar stays strictly hidden during ordinary overflow, appears on
    // PageUp (`PinnedHistory`), shows muted `Transient` when scrolled back to 0, then auto-erases!
    c.set_scrollbar_autohide_ticks(100);
    if !cfg!(miri) {
        flush_bands_to_fb(&mut c, &mut fb, &mut band, false);
    } else {
        c.grid.clear_dirty();
    }
    assert!(
        !c.compute_scrollbar_metrics(1024, 768).visible,
        "scrollbar MUST stay hidden during passive overflow until user scrolls"
    );
    assert_eq!(
        c.feed_key_event(key(KEY_PGUP, 0), 52),
        ConsoleLoopEvent::Edited
    );
    if !cfg!(miri) {
        flush_bands_to_fb(&mut c, &mut fb, &mut band, false);
    } else {
        c.grid.clear_dirty();
        c.mark_scrollbar_committed(c.compute_scrollbar_metrics(1024, 768));
    }
    assert!(c.scroll_offset() > 0);
    assert!(
        !c.grid.cursor_visible,
        "cursor must hide while viewing history"
    );
    let sb_mid = c.compute_scrollbar_metrics(1024, 768);
    assert!(sb_mid.visible && sb_mid.active_scroll && sb_mid.track_w == 4);

    let _ = c.feed_key_event(key(KEY_UP, KEY_MOD_SHIFT), 53);
    let _ = c.feed_key_event(key(KEY_DOWN, KEY_MOD_SHIFT), 54);
    let _ = c.feed_key_event(key(KEY_HOME, KEY_MOD_CTRL), 55);
    assert_eq!(c.scroll_offset(), c.scrollback_len());
    let sb_top = c.compute_scrollbar_metrics(1024, 768);
    assert_eq!(sb_top.thumb_y, sb_top.track_y);
    assert!(sb_top.thumb_y < sb_mid.thumb_y);
    let _ = c.feed_key_event(key(KEY_PGDN, 0), 56);
    let _ = c.feed_key_event(key(KEY_END, KEY_MOD_CTRL), 57);
    assert_eq!(c.scroll_offset(), 0);
    assert!(c.grid.cursor_visible);
    assert!(!c.compute_scrollbar_metrics(1024, 768).visible);

    // Scroll up then scroll down via PgDn back to live bottom -> Transient feedback -> auto-hide!
    let _ = c.feed_key_event(key(KEY_PGUP, 0), 100);
    assert!(c.scroll_offset() > 0);
    let _ = c.feed_key_event(key(KEY_PGDN, 0), 110);
    assert_eq!(c.scroll_offset(), 0);
    let sb_transient = c.compute_scrollbar_metrics(1024, 768);
    assert!(sb_transient.visible && !sb_transient.active_scroll);
    assert_eq!(c.next_scrollbar_deadline_tick(), Some(210));
    assert!(!c.tick_scrollbar_autohide(209));
    assert!(c.tick_scrollbar_autohide(210));
    assert_eq!(c.next_scrollbar_deadline_tick(), None);
    let (sb_after_hide, op_after_hide) = c.scrollbar_draw_op(1024, 768, false);
    assert!(!sb_after_hide.visible);
    assert!(matches!(op_after_hide, ScrollbarDrawOp::Erase(_)));

    // Typing while scrolled up must auto-snap back to live bottom and hide scrollbar!
    let _ = c.feed_key_event(key(KEY_PGUP, 0), 220);
    assert!(c.scroll_offset() > 0);
    let _ = c.feed_serial_byte(b'a', 221);
    assert_eq!(c.scroll_offset(), 0);

    // Clearing the console hides the scrollbar and erases old gutter pixels cleanly back to PAL_BG.
    c.reset_fullscreen_header();
    let (sb_after, op_after) = c.scrollbar_draw_op(1024, 768, false);
    assert!(!sb_after.visible);
    assert!(matches!(op_after, ScrollbarDrawOp::Erase(_)));
    if cfg!(miri) {
        c.grid.clear_dirty();
        let mut rects = [DirtyRect::default(); 8];
        let (n, _) = c.rasterize_viewport_band(
            1024,
            768,
            1024,
            0,
            64,
            UI_PIXEL_FMT_BGRX8888,
            op_after,
            &mut band,
            &mut rects,
        );
        assert!(n >= 1);
    } else {
        flush_bands_to_fb(&mut c, &mut fb, &mut band, false);
        let tx = usize::from(sb_mid.track_x);
        let ty = usize::from(sb_mid.track_y);
        for dy in 0..usize::from(sb_mid.track_h) {
            for dx in 0..usize::from(sb_mid.track_w) {
                assert_eq!(
                    fb[(ty + dy) * 1024 + (tx + dx)],
                    bg_px,
                    "stale scrollbar pixel survived console.clear at ({dx}, {dy})"
                );
            }
        }
    }
    assert_eq!(
        ALLOCS.load(Ordering::Relaxed) - before,
        0,
        "0 heap allocs allowed"
    );
}

#[test]
fn band_portal_validation_and_console_stack_headroom() {
    // 1. W2 `.bss` placement (`StaticBssSlot`) shrinks Ring 2 stack to 12 pages (`48 KiB`),
    // leaving >= 36 KiB headroom since `InteractiveConsole<160, 50, 8000>` no longer lives on stack.
    let stack_bytes = KERN_USER_CONSOLE_STACK_PAGES * 4096;
    assert_eq!(KERN_USER_CONSOLE_STACK_PAGES, 12);
    assert_eq!(stack_bytes, 48 * 1024);

    // 2. Band-staged portal header (320 KiB = 64 px @ 1280 stride) validates cleanly; < 64 px fails closed.
    let base = ConsoleShmPortalHeader {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: 1280,
        fb_height: 720,
        fb_stride_pixels: 1280,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: 0,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: 1280 * 64 * 4,
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + 1280 * 64 * 4,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: KERN_USER_CONSOLE_SHM_VA,
        portal_phys_base: 0x0040_0000,
        boot_tick: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        session_entropy_lo: 1,
        session_entropy_hi: 2,
        principal_kind: 0,
        session_max_tier: 2,
        session_realm: 2,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(base.validate().is_ok());
    assert_eq!(base.surface_band_height_px(), 64);

    let mut undersized = base;
    undersized.surface_bytes = 1280 * 32 * 4;
    let undersized = undersized.seal();
    assert!(
        undersized.validate().is_err(),
        "band < 64 px must fail closed"
    );
}

#[test]
fn scroll_canvas_ring_tracks_wrapped_row_offset_and_deltas_in_20_bytes() {
    use os_console::ScrollCanvasRing;

    assert_eq!(core::mem::size_of::<ScrollCanvasRing>(), 20);
    let mut ring = ScrollCanvasRing::ZERO;
    ring.reset_geometry(10, 720, 24);
    ring.mark_committed(30);
    assert_eq!(ring.scroll_by(3, 30), 3);
    assert_eq!(ring.head_row, 3);
    assert_eq!(ring.physical_row(0, 30), 3);
    assert_eq!(ring.physical_row(29, 30), 2);
    assert_eq!(ring.scroll_by(-5, 30), 5);
    assert_eq!(ring.head_row, 28);
    assert_eq!(ring.scroll_by(30, 30), 30);
    assert_eq!(ring.head_row, 0);
    assert_eq!(ring.valid_rows, 0);
}
