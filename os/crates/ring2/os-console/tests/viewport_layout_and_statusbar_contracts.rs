//! Stage M3 regression contracts: 124-col full-viewport dynamic tables, zero-truncation
//! `console.help`, OCap no-`root` forward-slash prompt, enriched `Tab` drawer, and pinned
//! Domain A engineering status bar (strictly zero heap allocation).

// ALLOW_REASON: const thread_local initializers are used; clippy fires on macro expansion.
#![allow(clippy::missing_const_for_thread_local)]

use std::alloc::{GlobalAlloc, Layout, System};

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KEY_ESC, KEY_TAB, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::stream_abi::StreamOriginBadge;
use os_console::{InteractiveConsole, ViewportColumnLayout};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

struct CountingAlloc;
thread_local! {
    static COUNT_ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static THREAD_ALLOCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// SAFETY: Delegates directly to `System` while counting per-thread allocations for zero-alloc proof.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT_ACTIVE.try_with(|a| {
            if a.get() {
                let _ = THREAD_ALLOCS.try_with(|c| c.set(c.get().saturating_add(1)));
            }
        });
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

fn measure_zero_alloc<R>(f: impl FnOnce() -> R) -> (R, usize) {
    THREAD_ALLOCS.with(|c| c.set(0));
    COUNT_ACTIVE.with(|a| a.set(true));
    let out = f();
    COUNT_ACTIVE.with(|a| a.set(false));
    (out, THREAD_ALLOCS.with(|c| c.get()))
}

fn row_text<const C: usize, const R: usize, const N: usize>(
    c: &InteractiveConsole<C, R, N>,
    row: usize,
) -> String {
    let mut s = String::new();
    for col in 0..c.grid.visible_cols() {
        let ch = c
            .grid
            .cell_at(row, col)
            .and_then(|(g, _, _)| char::from_u32(u32::from(g)))
            .unwrap_or(' ');
        s.push(ch);
    }
    s
}

fn build_projected_catalog() -> CatalogProjectionView {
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

#[test]
fn m3_viewport_help_ocap_prompt_enriched_tab_and_pinned_status_bar_zero_alloc() {
    let cat = build_projected_catalog();
    let scope = human_scope();
    let mut c = Box::new(InteractiveConsole::<124, 46, 5704>::new_const());
    assert!(
        c.init_in_place(1024, 768, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );
    let snap = KernelFastStatusSnapshot {
        policy_epoch: 1,
        mem_committed_pages: 900,
        mem_total_pages: 65_536,
        mem_free_pages: 64_636,
        ipc_switches: 12,
        ticks_executed: 500,
        active_procs: 6,
        active_timers: 1,
        devices_discovered: 10,
        devices_online: 3,
        online_cpus: 2,
        disks_online: 1,
        storage_epoch: 0,
        locale_ready: false,
        session_flags: os_abi::fast_status::SESSION_FLAG_DEV_PROFILE_ACTIVE,
        ..KernelFastStatusSnapshot::default()
    };

    // Measure strictly zero heap allocation across all M3 rendering paths!
    let ((), alloc_count) = measure_zero_alloc(|| {
        c.update_fast_status(2, snap);
        c.render_projected_catalog_help();

        // Render aligned sys.status table with provenance badge.
        let mut tbl = IdlResultTable::new("LIVE SYSTEM STATUS");
        assert!(tbl.add_column(IdlColumnDesc::new("METRIC", 22)).is_ok());
        assert!(tbl.add_column(IdlColumnDesc::new("VALUE", 20)).is_ok());
        assert!(tbl.add_column(IdlColumnDesc::new("DOMAIN", 14)).is_ok());
        assert!(
            tbl.push_row(&[
                IdlCell::text("active_procs"),
                IdlCell::U64(6),
                IdlCell::text("procmgr"),
            ])
            .is_ok()
        );
        let badge =
            StreamOriginBadge::new(13, ProcessRealm::GovernanceControl, DataFreshness::Live, 0);
        c.render_table_with_provenance(&tbl, DataFreshness::Live, badge);

        // Update workspace dynamically and trigger enriched Tab drawer on `storage.`.
        c.set_active_workspace("build-only");
        for &b in b"storage." {
            let _ = c.feed_serial_byte(b, 100);
        }
        let _ = c.feed_key_event(
            KeyEvent::new(
                KeyCode(KEY_TAB),
                KeyAction::Press,
                KeyModifiers(0),
                u32::from(b'\t'),
                1,
                101,
            ),
            101,
        );
    });
    assert_eq!(
        alloc_count, 0,
        "M3 render/drawer/status bar must perform 0 heap allocs"
    );

    // 1. Verify full-width ViewportColumnLayout uses 124 cols and zero truncated summaries.
    let layout = ViewportColumnLayout::compute(124, 2, &[12, 7, 8, 24], &[22, 7, 20, 64], 0b1100);
    assert!(layout.widths[3] >= 64);
    assert!(
        c.scrollback.len() >= 15,
        "58-op help + table should populate scrollback ring without dropping latest rows"
    );
    let mut all_rows: Vec<String> = Vec::new();
    let vc = c.grid.visible_cols();
    let mut sb_buf = vec![os_abi::display_abi::PackedCell::SPACE_DEFAULT; vc];
    for idx in 0..c.scrollback.len() {
        let _ = c.scrollback.decode_line(idx, &mut sb_buf);
        let s: String = sb_buf
            .iter()
            .map(|cell| char::from_u32(u32::from(cell.glyph())).unwrap_or(' '))
            .collect();
        all_rows.push(s.trim_end().to_owned());
    }
    for r in 0..c.grid.visible_rows() {
        all_rows.push(row_text(&c, r));
    }
    let joined = all_rows.join("\n");
    assert!(
        joined.contains("VERB")
            && joined.contains("ACCESS")
            && joined.contains("PARAMS")
            && joined.contains("SUMMARY")
    );
    assert!(joined.contains("T0:LOC") && joined.contains("T0:RO") && joined.contains("T2:GATE"));
    assert!(
        !joined.contains("STATE"),
        "Repetitive STATE=exec column must be removed"
    );
    assert!(
        joined.contains("Format block device (T2 destructive approval)"),
        "storage.disk.format summary must NOT truncate on 124-col viewport"
    );
    assert!(
        joined.contains("Inspect compositor direct-blit hits, layers, and occlusions"),
        "compositor summary must NOT truncate on 124-col viewport"
    );
    assert!(
        joined.contains("Preview bounded cache reclaim plan (TTL/budget)"),
        "reclaim summary must NOT truncate on 124-col viewport"
    );

    // 2. Verify OCap prompt has ZERO `root` and ZERO `..\`, and shows dynamic workspace.
    assert!(
        !joined.contains("system/root"),
        "Misleading system/root must be absent"
    );
    assert!(!joined.contains("..\\"), "Windows backslash must be absent");
    assert!(
        joined.contains("human@s1"),
        "Prompt must show principal@session"
    );
    assert!(
        !joined.contains("kern.ns://s1/build-only"),
        "V4: Fullscreen prompt must omit redundant kern.ns:// (anchored in bottom bar)"
    );
    assert!(
        joined.contains("s1/build-only"),
        "Fullscreen bottom bar must anchor active workspace"
    );
    assert!(joined.contains("T0..T2"), "Prompt must show tier envelope");

    // 3. Verify enriched Tab drawer (rendered as upward overlay when near bottom) & restoration of
    //    `LIVE SYSTEM STATUS` header provenance after closing the overlay with Esc.
    assert!(joined.contains("[T1:MUT]") || joined.contains("[T2:GATE]"));
    let _ = c.feed_key_event(
        KeyEvent::new(
            KeyCode(KEY_ESC),
            KeyAction::Press,
            KeyModifiers(0),
            0x1B,
            1,
            102,
        ),
        102,
    );
    let restored: String = (0..c.grid.visible_rows())
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(restored.contains("LIVE SYSTEM STATUS") && restored.contains("[R1:sys] live"));

    // 4. Verify refactored fullscreen bottom status bar at row `vr - 1` uses `PAL_LIST_SEL_BG`,
    //    omits legacy `GateOS 0.1.0 | ep:` & key-hints, and survives 60 newlines!
    let bar_row = c.grid.visible_rows() - 1;
    let bar_before = row_text(&c, bar_row);
    assert!(
        bar_before.contains("MEM 3.5MiB/256MiB | PROCS 6 | CPU 2 | DSK 1"),
        "Fullscreen bar must render refactored 4-module telemetry, got: {bar_before:?}"
    );
    assert!(
        bar_before.contains("s1/build-only"),
        "Fullscreen bar must show compact session/workspace pill, got: {bar_before:?}"
    );
    for forbidden in [
        "GateOS 0.1.0",
        "ep:",
        "Tab:complete",
        "PgUp/Dn:scroll",
        "F1:help",
        "Ctrl+P:preview",
    ] {
        assert!(
            !bar_before.contains(forbidden),
            "Refactored fullscreen bar must NOT contain legacy {forbidden:?}, got: {bar_before:?}"
        );
    }
    // Δ2 WCAG 2.2 AA: bottom status bar sits on PAL_BG so dimmed PAL_TOK_MUTED labels stay >= 4.5:1
    // across all 5 presets while preserving dimmed-label vs bright-value hierarchy.
    assert_eq!(
        c.grid.cell_at(bar_row, 0).map(|(_, _, bg)| bg),
        Some(PAL_BG)
    );

    for _ in 0..60 {
        let _ = c.grid.newline(0);
    }
    let bar_after = row_text(&c, bar_row);
    assert_eq!(
        bar_before, bar_after,
        "Pinned status bar must survive 60+ scroll lines intact"
    );

    // 5. Verify Tab drawer opened at the very bottom scroll row auto-scrolls prompt up and stays visible!
    let _ = c.feed_key_event(
        KeyEvent::new(
            KeyCode(KEY_TAB),
            KeyAction::Press,
            KeyModifiers(0),
            u32::from(b'\t'),
            1,
            102,
        ),
        102,
    );
    let bottom_rows: String = (c.grid.scroll_rows().saturating_sub(8)..c.grid.scroll_rows())
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        bottom_rows.contains("storage.")
            && (bottom_rows.contains("[T0:RO]")
                || bottom_rows.contains("[T1:MUT]")
                || bottom_rows.contains("[T2:GATE]")),
        "Tab drawer at bottom of viewport must stay visible with tier badge"
    );
    assert_eq!(
        row_text(&c, bar_row),
        bar_before,
        "Status bar must remain intact after drawer auto-scroll"
    );
}

#[test]
fn windowed_terminal_has_zero_bottom_bar_and_fullscreen_animates_staggered_q16() {
    let cat = build_projected_catalog();
    let scope = human_scope();
    let mut c = Box::new(InteractiveConsole::<124, 46, 5704>::new_const());
    assert!(
        c.init_in_place(1024, 768, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );
    let snap = KernelFastStatusSnapshot {
        policy_epoch: 1,
        mem_committed_pages: 512,
        mem_total_pages: 65_536,
        mem_free_pages: 65_024,
        active_procs: 5,
        online_cpus: 2,
        disks_online: 1,
        ..KernelFastStatusSnapshot::default()
    };

    // 1. Desktop windowed child terminal: ZERO bottom bar, ZERO reserved rows, ZERO bar animation.
    let ((), alloc_win) = measure_zero_alloc(|| {
        c.set_windowed(true);
        c.update_fast_status(1, snap);
        c.start_status_bar_assembly_with_duration(100, 1_000);
    });
    assert_eq!(alloc_win, 0, "Windowed switch must allocate 0 heap bytes");
    assert!(c.is_windowed());
    assert_eq!(c.grid.reserved_bottom_rows(), 0);
    assert!(!c.is_status_bar_animating());
    assert!(!c.tick_status_bar_assembly(200));
    let last_row_win = row_text(&c, c.grid.visible_rows() - 1);
    assert!(
        !last_row_win.contains("MEM ") && !last_row_win.contains("PROCS "),
        "Windowed terminal must paint ZERO bottom status bar, got: {last_row_win:?}"
    );

    // 2. Fullscreen standalone System Console: 2 reserved rows + monotonic Q16.16 assembly animation
    //    that reveals MEM before DSK and settles to inactive (0 idle wakeups).
    let ((), alloc_fs) = measure_zero_alloc(|| {
        c.set_windowed(false);
        c.start_status_bar_assembly_with_duration(1_000, 1_000);
    });
    assert_eq!(alloc_fs, 0, "Fullscreen switch must allocate 0 heap bytes");
    assert_eq!(c.grid.reserved_bottom_rows(), 2);
    assert!(c.is_status_bar_animating());
    let bar_row = c.grid.visible_rows() - 1;
    let at_start = row_text(&c, bar_row);
    assert!(
        !at_start.contains("DSK 1"),
        "Staggered module 3 (DSK) must not be fully visible at t=0"
    );

    let (tick1, alloc_t1) = measure_zero_alloc(|| c.tick_status_bar_assembly(1_250));
    assert_eq!(alloc_t1, 0);
    assert!(tick1);
    let at_quarter = row_text(&c, bar_row);
    assert!(
        at_quarter.contains("MEM "),
        "Module 0 (MEM) should already be revealing at 25% progress, got: {at_quarter:?}"
    );
    assert!(
        !at_quarter.contains("DSK 1"),
        "Module 3 (DSK) starts at 50% delay so must still be hidden at 25%, got: {at_quarter:?}"
    );

    let ((t2, t3, t4), alloc_rest) = measure_zero_alloc(|| {
        (
            c.tick_status_bar_assembly(1_750),
            c.tick_status_bar_assembly(2_000),
            c.tick_status_bar_assembly(3_000),
        )
    });
    assert_eq!(alloc_rest, 0);
    assert!(t2);
    assert!(t3);
    assert!(
        !c.is_status_bar_animating(),
        "Animation must settle to inactive at t == duration (0 idle wakeups)"
    );
    assert!(!t4, "Settled animation must never request further redraws");
    let at_end = row_text(&c, bar_row);
    assert!(
        at_end.contains("MEM 2MiB/256MiB | PROCS 5 | CPU 2 | DSK 1"),
        "Settled fullscreen bar must show full 4-module telemetry, got: {at_end:?}"
    );
}
