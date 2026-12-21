//! Stage P1–P4 regression contracts: ghost-cursor elimination, minimal cell-diff keystroke
//! spans, bottom breathing cushion, compressed `ScrollbackRing`, pixel-exact right scrollbar,
//! zero-truncation 24/24 `console.help`, and band-staged Domain E fail-closed validation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_CURSOR};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeaderV2,
};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KERN_CONSOLE_SHM_IDL_BUF_BYTES, KERN_CONSOLE_SHM_IDL_REP_OFF,
    KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS,
    KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_SHM_VA, KERN_USER_CONSOLE_STACK_PAGES,
    KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP,
    KEY_TAB, KEY_UP, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::display_geom::encode_pixel_v2;
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::pipeline_abi::UserSessionScopeV2;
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

fn build_catalog() -> CatalogProjectionView<32> {
    let mut reg: IdlSchemaRegistry<40> = IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut view = CatalogProjectionView::<32>::new();
    assert!(
        project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view) > 0
    );
    view
}

fn human_scope() -> UserSessionScopeV2 {
    UserSessionScopeV2 {
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal()
}

fn flush_bands_to_fb(
    c: &mut InteractiveConsole,
    fb: &mut [u32],
    band_buf: &mut [u32],
    force_sb: bool,
) {
    let (fb_w, fb_h, stride, band_h) = (1024u16, 768u16, 1024usize, 128u16);
    let _ = c.grid.prune_unchanged_dirty_rows();
    let Some((min_y, max_y, sb_opt)) = c.dirty_pixel_bounds(fb_w, fb_h, force_sb) else {
        return;
    };
    let mut rects = [DirtyRectV2::default(); 48];
    let mut y = min_y;
    while y < max_y {
        let cur_h = band_h.min(max_y - y);
        let (n, _) = c.rasterize_viewport_band(
            fb_w,
            fb_h,
            stride,
            y,
            cur_h,
            UI_PIXEL_FMT_BGRX8888,
            sb_opt,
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
                fb[dy * stride + rx..dy * stride + rx + rw]
                    .copy_from_slice(&band_buf[sy * stride + rx..sy * stride + rx + rw]);
            }
        }
        y = y.saturating_add(cur_h);
    }
    c.grid.clear_dirty();
    if let Some(sb) = sb_opt {
        c.mark_scrollbar_committed(sb);
    }
}

fn key(code: u16, mods: u8) -> KeyEventV2 {
    KeyEventV2::new(
        KeyCodeV2(code),
        KeyActionV2::Press,
        KeyModifiersV2(mods),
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

    let bg_px = encode_pixel_v2(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let cur_px = encode_pixel_v2(c.theme.color(PAL_CURSOR), UI_PIXEL_FMT_BGRX8888);
    let mut fb = vec![bg_px; 1024 * 768];
    let mut band = vec![bg_px; 1024 * 128];

    // Type Ring 1 remote command `compositor.stats` and flush live frame.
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
    let bg_px = encode_pixel_v2(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let mut fb = vec![bg_px; 1024 * 768];
    let mut band = vec![bg_px; 1024 * 128];

    for &b in b"sys.status " {
        let _ = c.feed_serial_byte(b, 20);
    }
    flush_bands_to_fb(&mut c, &mut fb, &mut band, true);

    // Move cursor left by 1 char: MUST NOT be pruned, and dirty span MUST be exactly 2 cells!
    let r = usize::from(c.grid.cursor_row);
    let _ = c.feed_key_event(key(KEY_LEFT, 0), 21);
    let _ = c.grid.prune_unchanged_dirty_rows();
    assert_ne!(
        c.grid.dirty_rows() & (1u64 << r),
        0,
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

    let before = ALLOCS.load(Ordering::Relaxed);
    c.render_projected_catalog_help();

    // Verify 24/24 console.help rows have ZERO `..` ellipsis truncation!
    for r in 0..c.grid.scroll_rows() {
        let mut line = [0u8; 124];
        for (col, slot) in line.iter_mut().enumerate() {
            *slot = c.grid.cell_at(r, col).map_or(b' ', |(g, _, _)| g as u8);
        }
        let s = core::str::from_utf8(&line).unwrap_or("");
        assert!(!s.contains(".."), "console.help row truncated: {s}");
    }

    // Push 300 extra lines -> exercises ScrollbackRing wraparound (cap 256) with 0 heap allocs.
    for _ in 0..300 {
        c.render_projected_catalog_help();
        if c.scrollback_len() >= 256 {
            break;
        }
    }
    assert!(c.scrollback_len() >= 100);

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

    // Verify PageUp / Shift+Up / Shift+Down / Ctrl+Home / Ctrl+End & scrollbar monotonicity.
    let sb_live = c.compute_scrollbar_metrics(1024, 768);
    assert!(sb_live.visible && !sb_live.active_scroll);
    assert_eq!(
        c.feed_key_event(key(KEY_PGUP, 0), 52),
        ConsoleLoopEvent::Edited
    );
    assert!(c.scroll_offset() > 0);
    assert!(
        !c.grid.cursor_visible,
        "cursor must hide while viewing history"
    );
    let sb_mid = c.compute_scrollbar_metrics(1024, 768);
    assert!(sb_mid.active_scroll && sb_mid.thumb_y < sb_live.thumb_y);

    let _ = c.feed_key_event(key(KEY_UP, KEY_MOD_SHIFT), 53);
    let _ = c.feed_key_event(key(KEY_DOWN, KEY_MOD_SHIFT), 54);
    let _ = c.feed_key_event(key(KEY_HOME, KEY_MOD_CTRL), 55);
    assert_eq!(c.scroll_offset(), c.scrollback_len());
    let sb_top = c.compute_scrollbar_metrics(1024, 768);
    assert_eq!(sb_top.thumb_y, sb_top.track_y);
    let _ = c.feed_key_event(key(KEY_PGDN, 0), 56);
    let _ = c.feed_key_event(key(KEY_END, KEY_MOD_CTRL), 57);
    assert_eq!(c.scroll_offset(), 0);
    assert!(c.grid.cursor_visible);

    // Typing while scrolled up must auto-snap back to live bottom!
    let _ = c.feed_key_event(key(KEY_PGUP, 0), 58);
    assert!(c.scroll_offset() > 0);
    let _ = c.feed_serial_byte(b'a', 59);
    assert_eq!(c.scroll_offset(), 0);
    assert_eq!(
        ALLOCS.load(Ordering::Relaxed) - before,
        0,
        "0 heap allocs allowed"
    );
}

#[test]
fn band_portal_validation_and_console_stack_headroom() {
    // 1. InteractiveConsole + rustc 2x MIR constructor frame + call chain fit safely in Ring 2 stack.
    let con_sz = core::mem::size_of::<InteractiveConsole<124, 46, 5704>>();
    let stack_bytes = KERN_USER_CONSOLE_STACK_PAGES * 4096;
    assert!(
        con_sz.saturating_mul(2) + 24 * 1024 <= stack_bytes,
        "2x InteractiveConsole ({con_sz} B) leaves < 24 KiB headroom in {stack_bytes} B stack"
    );

    // 2. Band-staged portal header (512 KiB = 128 px @ 1024 stride) validates cleanly; < 128 px fails closed.
    let base = ConsoleShmPortalHeaderV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: 1024,
        fb_height: 768,
        fb_stride_pixels: 1024,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: 0,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: 1024 * 128 * 4,
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + 1024 * 128 * 4,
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
    assert_eq!(base.surface_band_height_px(), 128);

    let mut undersized = base;
    undersized.surface_bytes = 1024 * 64 * 4;
    let undersized = undersized.seal();
    assert!(
        undersized.validate().is_err(),
        "band < 128 px must fail closed"
    );
}
