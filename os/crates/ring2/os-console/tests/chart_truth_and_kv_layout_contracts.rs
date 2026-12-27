//! Contracts for `Δ2` diagnostic chart truth rules, `DagSourceKind`, and `compute_kv_three_col`.

use os_abi::op_dag::{OpDagEdge, OpDagKind, OpDagRing};
use os_console::{
    CompositorStatsTruth, DagLaneGraph, DagSourceKind, PoolBarError, PoolBarLayout, ProcBarMetric,
    ProcCommitBar, ProcSelectionGuard, ViewportColumnLayout,
};

#[test]
fn mem_stats_pool_bar_exact_floor_and_conservation_rejection() {
    // Reference vector from RING2_VISUAL_COMPONENTS.md §5:
    // pool_total = 2,097,152 B, used = 32,768 B, free = 2,064,384 B, width = 128 px -> edge = 2 px.
    let ok = PoolBarLayout::compute(2_097_152, 32_768, 2_064_384, 128);
    assert_eq!(
        ok,
        Ok(PoolBarLayout {
            pool_total_bytes: 2_097_152,
            used_bytes: 32_768,
            free_bytes: 2_064_384,
            width_px: 128,
            used_edge_px: 2,
            used_sub_pixel_text_only: false,
            free_sub_pixel_text_only: false,
        })
    );
    // Conservation mismatch (free - 1 B) and zero total reject cleanly.
    assert_eq!(
        PoolBarLayout::compute(2_097_152, 32_768, 2_064_383, 128),
        Err(PoolBarError::ConservationMismatch)
    );
    assert_eq!(
        PoolBarLayout::compute(0, 0, 0, 128),
        Err(PoolBarError::ZeroTotal)
    );
    assert_eq!(
        PoolBarLayout::compute(1024, 512, 512, 0),
        Err(PoolBarError::ZeroWidth)
    );
    assert_eq!(
        PoolBarLayout::compute(1024, u64::MAX, 1, 128),
        Err(PoolBarError::Overflow)
    );
    // Sub-pixel positive segment must NOT inflate to 1 px.
    let sub = PoolBarLayout::compute(2_097_152, 1, 2_097_151, 128);
    assert!(matches!(
        sub,
        Ok(PoolBarLayout {
            used_edge_px: 0,
            used_sub_pixel_text_only: true,
            ..
        })
    ));

    // 64-bit multiplication overflow boundary: 16-step restoring division MUST match u128 floor exactly.
    let overflow_cases: &[(u64, u64, u16)] = &[
        (u64::MAX, u64::MAX - 1, u16::MAX),
        (u64::MAX, u64::MAX / 2, u16::MAX),
        (u64::MAX, (1u64 << 62) + 123_457, 1920),
        (u64::MAX - 17, (u64::MAX / 65535) + 999_983, 65535),
        ((1u64 << 63) + 7, (1u64 << 62) + 3, 4096),
        (u64::MAX, u64::MAX - (1u64 << 48), 256),
    ];
    for &(total, used, width) in overflow_cases {
        let free = total - used;
        let expected = ((u128::from(used) * u128::from(width)) / u128::from(total)) as u16;
        let got = PoolBarLayout::compute(total, used, free, width);
        assert!(matches!(got, Ok(lay) if lay.used_edge_px == expected));
    }
}

#[test]
fn proc_list_commit_bars_selection_guard_and_compositor_stats_truth() {
    let b = ProcCommitBar::compute(256, 1024, 100);
    assert_eq!(b.metric, ProcBarMetric::CommittedBytes);
    assert_eq!(b.bar_px, 25);
    let tiny = ProcCommitBar::compute(1, 1024, 100);
    assert_eq!(tiny.bar_px, 0);
    assert!(tiny.sub_pixel_text_only);

    let mut sel = ProcSelectionGuard::ZERO;
    assert!(!sel.actionable());
    sel.select(5, 0);
    assert!(
        !sel.actionable(),
        "gen=0 view-only selection must not be actionable"
    );
    sel.select(5, 10);
    assert!(sel.actionable());
    assert!(sel.apply_snapshot(2, &[(5, 10), (6, 1)]));
    assert_eq!(sel.selected_pid, 5);
    // Out-of-order stale reply dropped without changing selection.
    assert!(!sel.apply_snapshot(1, &[]));
    assert_eq!(sel.selected_pid, 5);
    // Same PID respawned with new generation clears stale selection.
    assert!(sel.apply_snapshot(3, &[(5, 11)]));
    assert_eq!(sel.selected_pid, 0);
    assert!(!sel.actionable());

    let mut st = CompositorStatsTruth {
        epoch: 1,
        window_ms: 1000,
        frames_submitted_total: 60,
        frames_presented_total: 0,
        occluded_pixels_saved_total: 200,
        raw_damage_pixels_total: 1000,
        pending_commits_now: 1,
        active_surfaces_now: 2,
    };
    assert_eq!(st.confirmed_fps_x100(true), None);
    st.frames_presented_total = 60;
    assert_eq!(st.confirmed_fps_x100(true), Some(6000));
    assert_eq!(st.confirmed_fps_x100(false), None);
    assert_eq!(st.cull_ratio_permille(true), Some(200));
    assert_eq!(st.cull_ratio_permille(false), None);
}

#[test]
fn dag_source_kind_back_edge_and_kv_three_col_contracts() {
    let mut ring: OpDagRing<8> = OpDagRing::new_zero();
    let s1 = ring.record(
        1,
        OpDagKind::InputHotkey,
        OpDagEdge::Completed,
        1,
        0,
        1,
        0,
        1,
        1,
        0,
        0,
        0,
        0,
    );
    let _ = ring.record(
        1,
        OpDagKind::IdlRequest,
        OpDagEdge::Accepted,
        1,
        s1,
        1,
        0,
        1,
        2,
        0,
        0,
        0,
        0,
    );
    let mut g = DagLaneGraph::from_op_dag_ring(&ring);
    assert_eq!(g.source_kind, DagSourceKind::OpDagRing);
    assert_eq!(g.back_edge_count, 0);
    // Explicit back-edge (1 -> 0) flagged accurately.
    assert!(g.push_edge(1, 0));
    assert_eq!(g.back_edge_count, 1);

    let wide = ViewportColumnLayout::compute_kv_three_col(160, 2, [6, 5, 6], [18, 16, 14]);
    let right_edge = wide.starts[2] + wide.widths[2];
    assert!(
        right_edge <= 84,
        "wide 3-col KV table should remain compact (got {right_edge})"
    );
    let narrow = ViewportColumnLayout::compute_kv_three_col(60, 2, [6, 5, 6], [18, 16, 14]);
    assert!(narrow.starts[2] + narrow.widths[2] <= 60);
}

#[test]
fn c2_live_wiring_ctrl_k_error_card_draft_diff_dag_and_mem_pool_bar() {
    use os_abi::catalog_view::CatalogProjectionView;
    use os_abi::color_abi::ConsoleThemePreset;
    use os_abi::constants::{
        CONSOLE_CATALOG_CAP, KERN_CAP_RIGHT_ALL, KEY_ENTER, KEY_ESC, KEY_MOD_CTRL,
        SVC_TIER_T2_ELEVATED,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlColumnDesc, IdlResultTable};
    use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
    use os_abi::pipeline_abi::UserSessionScope;
    use os_console::InteractiveConsole;
    use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

    let mut reg: IdlSchemaRegistry<CONSOLE_CATALOG_CAP> = IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut cat = CatalogProjectionView::new();
    let _ = project_registry_to_view(
        &reg,
        SVC_TIER_T2_ELEVATED,
        KERN_CAP_RIGHT_ALL,
        u32::MAX,
        &mut cat,
    );
    let scope = UserSessionScope {
        principal_kind: 1,
        max_tier: SVC_TIER_T2_ELEVATED,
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
    let Ok(mut c) = InteractiveConsole::<160, 50, 8000>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        scope,
        cat,
    ) else {
        return;
    };
    let row_s = |con: &InteractiveConsole<160, 50, 8000>, r: usize| -> String {
        (0..con.grid.visible_cols())
            .map(|col| {
                char::from_u32(u32::from(
                    con.grid.cell_at(r, col).map_or(0x20, |(g, _, _)| g),
                ))
                .unwrap_or(' ')
            })
            .collect()
    };

    // Ctrl+K opens palette, typing filter keeps top match selectable, non-palette keys never leak,
    // Enter populates draft WITHOUT auto-dispatching, Esc closes cleanly.
    let ctrl_k = KeyEvent::new(
        KeyCode(0),
        KeyAction::Press,
        KeyModifiers(KEY_MOD_CTRL),
        u32::from(b'k'),
        1,
        1,
    );
    let _ = c.feed_key_event(ctrl_k, 1);
    assert!(c.cmd_palette.open);
    for (idx, &ch) in b"mem.stats".iter().enumerate() {
        let _ = c.feed_key_event(
            KeyEvent::new(
                KeyCode(0),
                KeyAction::Press,
                KeyModifiers(0),
                u32::from(ch),
                1,
                2 + idx as u64,
            ),
            2 + idx as u64,
        );
    }
    // Non-palette navigation key (Tab) must be absorbed while palette is open (zero draft leak).
    let tab_ev = KeyEvent::new(
        KeyCode(os_abi::constants::KEY_TAB),
        KeyAction::Press,
        KeyModifiers(0),
        0,
        1,
        12,
    );
    let _ = c.feed_key_event(tab_ev, 12);
    assert!(c.cmd_palette.open);
    assert!(c.draft.is_empty());
    let enter = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        0,
        1,
        13,
    );
    let _ = c.feed_key_event(enter, 13);
    assert!(!c.cmd_palette.open);
    assert_eq!(
        c.draft.as_str(),
        "mem.stats",
        "typing filter + Enter in Ctrl+K must insert matched verb into draft"
    );
    let _ = c.feed_key_event(ctrl_k, 14);
    assert!(c.cmd_palette.open);
    let esc = KeyEvent::new(
        KeyCode(KEY_ESC),
        KeyAction::Press,
        KeyModifiers(0),
        0,
        1,
        15,
    );
    let _ = c.feed_key_event(esc, 15);
    assert!(!c.cmd_palette.open);

    // Live error card, preview diff, DAG source header, and REAL Ring 1 mem.stats / proc.list / compositor.stats titles.
    c.render_error_card_for_status(KernelErrorCode::InvalidField as u16);
    c.render_preview_diff_notice("settings.appearance", "preview(0-writes)");
    let mut g = DagLaneGraph::ZERO;
    g.source_kind = DagSourceKind::OpDagRing;
    let _ = g.push_node(1, 0, 1, 1, "idl.req");
    let _ = g.push_node(2, 1, 1, 1, "idl.rep");
    assert!(g.push_edge(1, 0));
    c.render_dag_graph_view(&g, 4);
    let mut tbl = IdlResultTable::new("MEMORY & PAGE POOL (mem.stats)");
    tbl.col_count = 2;
    tbl.columns[0] = IdlColumnDesc::new("METRIC", 16);
    tbl.columns[1] = IdlColumnDesc::new("VALUE", 16);
    if let Some(mut w) = tbl.begin_row() {
        w.str("pool_total_bytes").bytes(2_097_152);
    }
    if let Some(mut w) = tbl.begin_row() {
        w.str("pool_used_bytes").bytes(32_768);
    }
    if let Some(mut w) = tbl.begin_row() {
        w.str("pool_free_bytes").bytes(2_064_384);
    }
    c.render_table_chart_addon(&tbl);

    // Real proc.list & compositor.stats addons produce real bars and real counter summary (no placeholders).
    let mut proc_tbl = IdlResultTable::new("LIVE PROCESS TABLE (proc.list)");
    proc_tbl.col_count = 2;
    proc_tbl.columns[0] = IdlColumnDesc::new("PID", 6);
    proc_tbl.columns[1] = IdlColumnDesc::new("MEM", 12);
    if let Some(mut w) = proc_tbl.begin_row() {
        w.u64(1).bytes(4_194_304);
    }
    if let Some(mut w) = proc_tbl.begin_row() {
        w.u64(2).bytes(2_097_152);
    }
    c.render_table_chart_addon(&proc_tbl);

    let mut comp_tbl = IdlResultTable::new("RENDER COMPOSITOR TELEMETRY");
    comp_tbl.col_count = 2;
    comp_tbl.columns[0] = IdlColumnDesc::new("METRIC", 18);
    comp_tbl.columns[1] = IdlColumnDesc::new("VALUE", 12);
    if let Some(mut w) = comp_tbl.begin_row() {
        w.str("frames_submitted").u64(12);
    }
    if let Some(mut w) = comp_tbl.begin_row() {
        w.str("frames_presented").u64(10);
    }
    if let Some(mut w) = comp_tbl.begin_row() {
        w.str("active_layers").u64(2);
    }
    c.render_table_chart_addon(&comp_tbl);

    let full: String = (0..c.grid.visible_rows())
        .map(|r| row_s(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(full.contains("[ERR #4]"));
    assert!(full.contains("[DRAFT]"));
    assert!(full.contains("OpDagRing(0x1003)"));
    assert!(full.contains("[BACK]"));
    assert!(full.contains("POOL [--"));
    assert!(full.contains("(<1px used)"));
    assert!(full.contains("pid=1 [####################]"));
    assert!(full.contains("pid=2 [##########..........]"));
    assert!(full.contains("COMP sub=12 pres=10 layers=2 (no FPS window)"));

    let mut tbl2 = IdlResultTable::new("MEMORY & PAGE POOL (mem.stats)");
    tbl2.col_count = 2;
    tbl2.columns[0] = IdlColumnDesc::new("METRIC", 16);
    tbl2.columns[1] = IdlColumnDesc::new("VALUE", 16);
    if let Some(mut w) = tbl2.begin_row() {
        w.str("pool_total_bytes").bytes(2_097_152);
    }
    if let Some(mut w) = tbl2.begin_row() {
        w.str("pool_used_bytes").bytes(131_072);
    }
    if let Some(mut w) = tbl2.begin_row() {
        w.str("pool_free_bytes").bytes(1_966_080);
    }
    c.render_table_chart_addon(&tbl2);
    let full2: String = (0..c.grid.visible_rows())
        .map(|r| row_s(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(full2.contains("POOL [##"));

    // R1-C regressions:
    // 1. Live 9-row `compositor.stats` table produces real summary without fake FPS.
    let mut comp9 = IdlResultTable::new("RENDER COMPOSITOR TELEMETRY");
    comp9.col_count = 2;
    comp9.columns[0] = IdlColumnDesc::new("METRIC", 18);
    comp9.columns[1] = IdlColumnDesc::new("VALUE", 12);
    for (k, v) in [
        ("active_layers", 3u64),
        ("direct_blit_hits", 4),
        ("layer2_occlusions", 1),
        ("pace_decisions", 20),
        ("frames_submitted", 18),
        ("frames_flush_acked", 15),
        ("frames_presented", 15),
        ("buffers_released", 12),
        ("deadline_misses", 0),
    ] {
        if let Some(mut w) = comp9.begin_row() {
            w.str(k).u64(v);
        }
    }
    assert_eq!(comp9.row_count, 9);
    c.render_table_chart_addon(&comp9);

    // 2. `proc_sel_guard` clears stale generation-pinned selection on live `proc.list` (no gen col).
    c.proc_sel_guard.select(1, 77);
    c.render_table_chart_addon(&proc_tbl);
    assert_eq!(c.proc_sel_guard.selected_pid, 0);
    assert_eq!(c.proc_sel_guard.selected_gen, 0);

    // 3. `OP DAG LIVE` table routes through `render_dag_graph_view` with OpDagRing(0x1003) label.
    let mut dag_tbl = IdlResultTable::new("OP DAG LIVE");
    dag_tbl.col_count = 2;
    dag_tbl.columns[0] = IdlColumnDesc::new("RING", 5);
    dag_tbl.columns[1] = IdlColumnDesc::new("SEV", 5);
    if let Some(mut w) = dag_tbl.begin_row() {
        w.str("R1").str("OK");
    }
    if let Some(mut w) = dag_tbl.begin_row() {
        w.str("R2").str("ACC");
    }
    c.render_table_chart_addon(&dag_tbl);

    let full3: String = (0..c.grid.visible_rows())
        .map(|r| row_s(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(full3.contains("COMP sub=18 pres=15 layers=3 (no FPS window)"));
    assert!(full3.contains("[SOURCE: OpDagRing(0x1003)] nodes=2 (no edge cols)"));
}
