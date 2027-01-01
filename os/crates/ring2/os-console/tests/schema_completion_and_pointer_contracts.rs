//! Stage V2/V3/V5 contracts: schema-driven parameter/value/pipeline completion, quiet empty
//! Enter, precise parse error mapping, PointerEvent scroll-wheel handling, and pixel-identical
//! 64px multi-band T2 approval card rasterization (0 heap allocs).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KEY_DOWN, KEY_ENTER, KEY_RIGHT, KEY_TAB, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_TIER_MAX, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRect;
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};
use os_console::{ActiveDrawer, CompletionKind, ConsoleLoopEvent, InteractiveConsole};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};
use os_svc_compositor::{rasterize_approval_card_band, rasterize_approval_card_overlay};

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
static LOCK: Mutex<()> = Mutex::new(());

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

fn key(code: u16) -> KeyEvent {
    KeyEvent::new(KeyCode(code), KeyAction::Press, KeyModifiers(0), 0, 1, 10)
}

fn grid_contains<const C: usize, const R: usize, const N: usize>(
    c: &InteractiveConsole<C, R, N>,
    needle: &str,
) -> bool {
    for r in 0..c.grid.visible_rows() {
        let mut buf = [0u8; 124];
        let vc = c.grid.visible_cols().min(124);
        for (col, slot) in buf[..vc].iter_mut().enumerate() {
            *slot = c.grid.cell_at(r, col).map_or(b' ', |(g, _, _)| g as u8);
        }
        if core::str::from_utf8(&buf[..vc])
            .unwrap_or("")
            .contains(needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn schema_driven_param_value_pipe_completion_and_quiet_enter_zero_alloc() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let before = ALLOCS.load(Ordering::Relaxed);

    // 1. Quiet empty / whitespace Enter: NO red parse error spam!
    assert_eq!(c.feed_serial_byte(b'\n', 1), ConsoleLoopEvent::Edited);
    for &b in b"   \n" {
        let ev = c.feed_serial_byte(b, 2);
        if b == b'\n' {
            assert_eq!(ev, ConsoleLoopEvent::Edited);
        }
    }
    assert!(!grid_contains(&c, "ERR: invalid typed IDL syntax"));

    // 2. FlagName completion after `storage.mount ` (required flags first, token-preserving).
    for &b in b"storage.mount " {
        let _ = c.feed_serial_byte(b, 3);
    }
    let ev = c.feed_key_event(key(KEY_TAB), 4);
    assert!(matches!(ev, ConsoleLoopEvent::Completed(6)));
    assert_eq!(c.draft.cand_kind, CompletionKind::FlagName);
    assert!(matches!(
        c.draft.drawer,
        ActiveDrawer::CandidateList {
            selected: 0,
            count: 6
        }
    ));
    // Move down to 2nd required flag (`--target`) and press Enter -> preserves `storage.mount `.
    let _ = c.feed_key_event(key(KEY_DOWN), 5);
    assert_eq!(
        c.feed_key_event(key(KEY_ENTER), 6),
        ConsoleLoopEvent::Edited
    );
    assert_eq!(c.input_str(), "storage.mount --target ");

    // 3. Partial flag completion `--v` + Tab -> unique `--volume-id ` (already-used `--target` excluded).
    for &b in b"/work --v" {
        let _ = c.feed_serial_byte(b, 7);
    }
    assert_eq!(
        c.feed_key_event(key(KEY_TAB), 8),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(c.input_str(), "storage.mount --target /work --volume-id ");

    // 4. Schema-driven FlagValue completion on `console.theme --name `.
    c.draft.clear();
    for &b in b"console.theme --name " {
        let _ = c.feed_serial_byte(b, 9);
    }
    assert_eq!(
        c.feed_key_event(key(KEY_TAB), 10),
        ConsoleLoopEvent::Completed(3)
    );
    assert_eq!(c.draft.cand_kind, CompletionKind::FlagValue);
    // Typing `h` + Right arrow accepts ghost `igh-contrast`.
    let _ = c.feed_serial_byte(b'h', 11);
    assert_eq!(
        c.feed_key_event(key(KEY_RIGHT), 12),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(c.input_str(), "console.theme --name high-contrast");

    // 5. Pipeline stage completion after `sys.status |> `.
    c.draft.clear();
    for &b in b"sys.status |> " {
        let _ = c.feed_serial_byte(b, 13);
    }
    assert_eq!(
        c.feed_key_event(key(KEY_TAB), 14),
        ConsoleLoopEvent::Completed(10)
    );
    assert_eq!(c.draft.cand_kind, CompletionKind::PipeStage);
    for &b in b"wh" {
        let _ = c.feed_serial_byte(b, 15);
    }
    assert_eq!(
        c.feed_key_event(key(KEY_TAB), 16),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(c.input_str(), "sys.status |> where ");

    // 6. Precise parse error messages (not generic invalid syntax) & preserved safe draft.
    c.draft.clear();
    for &b in b"storage.growth --window\n" {
        let _ = c.feed_serial_byte(b, 17);
    }
    assert!(grid_contains(&c, "--window requires a value"));
    assert_eq!(c.input_str(), "storage.growth --window ");

    c.draft.clear();
    for &b in b"storage.mount --volume-id 9999 --target /a\n" {
        let _ = c.feed_serial_byte(b, 18);
    }
    assert!(grid_contains(&c, "out of contract bounds"));

    // 7. Mouse scroll-wheel `PointerEvent` drives scrollback cleanly and rejects stale focus gen.
    for _ in 0..4 {
        c.render_projected_catalog_help();
    }
    assert!(c.scrollback_len() > 20);
    let wheel_up = PointerEvent::new(
        PointerEventKind::Wheel,
        PTR_FLAG_RELATIVE,
        0x0201,
        0,
        0,
        0,
        0,
        2,
        0,
        PointerSeatRole::Primary,
        1,
    );
    assert_eq!(c.feed_pointer_event(wheel_up), ConsoleLoopEvent::Edited);
    assert_eq!(c.scroll_offset(), 6);
    let wheel_down = PointerEvent::new(
        PointerEventKind::Wheel,
        PTR_FLAG_RELATIVE,
        0x0202,
        0,
        1,
        0,
        0,
        -1,
        0,
        PointerSeatRole::Secondary,
        1,
    );
    assert_eq!(c.feed_pointer_event(wheel_down), ConsoleLoopEvent::Edited);
    assert_eq!(c.scroll_offset(), 3);
    let invalid_ev = PointerEvent::empty();
    assert_eq!(c.feed_pointer_event(invalid_ev), ConsoleLoopEvent::NoOp);
    assert_eq!(c.scroll_offset(), 3);

    assert_eq!(
        ALLOCS.load(Ordering::Relaxed) - before,
        0,
        "V2/V3 interactive console paths must allocate 0 bytes"
    );
}

#[test]
fn approval_card_64px_multi_band_is_pixel_identical_to_full_frame() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (fb_h, stride, card) = if cfg!(miri) {
        (
            128u16,
            160usize,
            DirtyRect {
                x: 20,
                y: 24,
                width: 120,
                height: 80,
            },
        )
    } else {
        (
            768u16,
            1024usize,
            DirtyRect {
                x: (1024 - 520) / 2,
                y: (768 - 112) / 2,
                width: 520,
                height: 112,
            },
        )
    };
    let trusted = os_gfx_raster::trusted_palette_by_preset(ConsoleThemePreset::SlateDark);
    let summary = "Orderly Ring 0 quiesce and machine halt (T2 approval)";

    let mut full_fb = vec![0x1122_3344u32; stride * usize::from(fb_h)];
    let _ = rasterize_approval_card_overlay(
        &mut full_fb,
        stride,
        card,
        UI_PIXEL_FMT_BGRX8888,
        trusted,
        summary,
    );

    let mut band_fb = vec![0x1122_3344u32; stride * usize::from(fb_h)];
    let mut band_buf = vec![0xDEAD_BEEFu32; stride * 64];
    let mut y = 0u16;
    while y < fb_h {
        let cur_h = 64u16.min(fb_h - y);
        band_buf.fill(0xDEAD_BEEF);
        if let Some(r) = rasterize_approval_card_band(
            &mut band_buf,
            stride,
            card,
            y,
            cur_h,
            UI_PIXEL_FMT_BGRX8888,
            trusted,
            summary,
        ) {
            let rx = usize::from(r.x);
            let rw = usize::from(r.width);
            for row in 0..usize::from(r.height) {
                let sy = usize::from(r.y - y) + row;
                let dy = usize::from(r.y) + row;
                let src = &band_buf[sy * stride + rx..sy * stride + rx + rw];
                assert!(!src.contains(&0xDEAD_BEEF));
                band_fb[dy * stride + rx..dy * stride + rx + rw].copy_from_slice(src);
            }
        }
        y = y.saturating_add(cur_h);
    }
    assert_eq!(full_fb, band_fb);
}
