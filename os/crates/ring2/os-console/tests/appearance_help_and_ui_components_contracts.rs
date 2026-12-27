//! Contracts for P2/P3/P4 `os-console` features:
//! - Lock-free `EffectiveAppearanceSnapshot` binding (`appearance_bind`)
//! - V1/V2 domain-grouped `console.help`, `--domain <d>`, `--detail`, and `F1 <cmd>` fold hint
//! - V4 windowed vs fullscreen prompt workspace placement
//! - P4 reusable zero-heap components (`unit_fmt`, `error_card`, `dag_lane`, `draft_diff`, `cmd_palette`)

use os_abi::appearance_abi::{
    BackdropMaterial, ConfigProvenance, CursorShapeKind, EffectiveAppearanceSnapshot,
    MotionProfile, ScrollbarMode, SurfaceAppearanceSpec, UnitFormatMode,
};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_FG, PAL_TOK_MUTED};
use os_abi::constants::{CONSOLE_CATALOG_CAP, KERN_CAP_RIGHT_ALL, SVC_TIER_T2_ELEVATED};
use os_abi::error::KernelErrorCode;
use os_abi::op_dag::{OpDagEdge, OpDagKind, OpDagRing};
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::units::ByteFormatStyle;
use os_console::{
    CommandPaletteState, ConsoleAccessContext, DAG_LANE_MAX_DEPTH, DagLaneGraph, DraftDiffKind,
    DraftDiffPreview, InteractiveConsole, build_error_card, entry_domain_prefix,
    format_bytes_fit_for_mode, format_bytes_for_mode, parse_help_query, render_dag_lanes_to_grid,
    render_draft_diff_to_grid, render_error_card_to_grid, render_palette_to_grid,
};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

fn row_text(c: &InteractiveConsole<160, 50, 8000>, row: usize) -> String {
    (0..c.grid.visible_cols())
        .map(|col| {
            let g = c.grid.cell_at(row, col).map_or(0x20, |(ch, _, _)| ch);
            char::from_u32(u32::from(g)).unwrap_or(' ')
        })
        .collect()
}

fn test_scope() -> UserSessionScope {
    UserSessionScope {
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
    .seal()
}

fn build_catalog() -> CatalogProjectionView<CONSOLE_CATALOG_CAP> {
    let mut reg: IdlSchemaRegistry<CONSOLE_CATALOG_CAP> = IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut view = CatalogProjectionView::new();
    let n = project_registry_to_view(
        &reg,
        SVC_TIER_T2_ELEVATED,
        KERN_CAP_RIGHT_ALL,
        u32::MAX,
        &mut view,
    );
    assert!(n > 0);
    view
}

#[test]
fn appearance_snapshot_binding_and_v4_v6_console_contracts() {
    let cat = build_catalog();
    let c_res = InteractiveConsole::<160, 50, 8000>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        test_scope(),
        cat,
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };

    let spec = SurfaceAppearanceSpec {
        opacity_permille: 850,
        padding_tb_px: 12,
        padding_lr_px: 16,
        backdrop_material: BackdropMaterial::Acrylic as u8,
        blur_radius_step: 2,
        corner_radius_px: 8,
        cursor_shape: CursorShapeKind::Block as u8,
        cursor_smooth: 1,
        scrollbar_mode: ScrollbarMode::Hidden as u8,
        unit_format_mode: UnitFormatMode::Compact as u8,
        motion_profile: MotionProfile::Gentle as u8,
        ..SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    };
    let snap = EffectiveAppearanceSnapshot {
        spec,
        theme_preset_id: ConsoleThemePreset::ClaudeDark as u8,
        provenance: ConfigProvenance::Persisted,
        compositor_caps: os_abi::appearance_abi::COMP_CAP_DEFAULT_BAND,
        settings_epoch: 2,
    };
    let w = spec.pack_mailbox_word();
    let m = (u64::from(snap.theme_preset_id)) | ((snap.provenance as u64) << 8);
    assert!(c.apply_appearance_snapshot(w, m, snap));
    // Re-applying identical snapshot is a zero-work no-op.
    assert!(!c.apply_appearance_snapshot(w, m, snap));
    assert_eq!(c.theme.preset_id, ConsoleThemePreset::ClaudeDark as u16);
    assert_eq!(c.theme.pad_x_px, 16);
    assert_eq!(c.theme.cursor_bar_width_px, 8);
    assert_eq!(c.appearance.cursor_shape, CursorShapeKind::Block);
    assert!(c.appearance.cursor_smooth);
    // Anti-fake-transparency: default binding without real backdrop stays Solid.
    assert_eq!(c.appearance.effective_material, BackdropMaterial::Solid);
    // Explicit live intra-window backdrop allows Acrylic until PolicyLocked.
    assert!(c.apply_appearance_snapshot_with_backdrop(w, m, snap, true));
    assert_eq!(c.appearance.effective_material, BackdropMaterial::Acrylic);

    // V6: Bottom bar dims labels with PAL_TOK_MUTED and keeps numeric values bright with PAL_FG
    // on PAL_BG so every preset preserves >= 4.5:1 WCAG 2.2 AA contrast.
    c.paint_pinned_status_bar();
    let bar_row = c.grid.visible_rows() - 1;
    let lbl_cell = c.grid.cell_at(bar_row, 1);
    assert!(lbl_cell.is_some());
    if let Some((_, lbl_fg, lbl_bg)) = lbl_cell {
        assert_eq!(lbl_fg, PAL_TOK_MUTED);
        assert_eq!(lbl_bg, os_abi::color_abi::PAL_BG);
    }
    let val_cell = c.grid.cell_at(bar_row, 5);
    assert!(val_cell.is_some());
    if let Some((_, val_fg, _)) = val_cell {
        assert_eq!(val_fg, PAL_FG);
    }

    // V4: Windowed mode removes bottom bar and shows compact `../workspace` in prompt.
    c.set_windowed(true);
    c.reset_fullscreen_header();
    let screen_win: String = (0..c.grid.visible_rows())
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        screen_win.contains("../workspace"),
        "windowed console must show compact ../workspace in prompt"
    );
}

#[test]
fn help_grouped_domain_and_detail_contracts() {
    assert_eq!(entry_domain_prefix("settings.appearance"), "settings");
    let q_res = parse_help_query("console.help --domain settings --detail");
    assert!(matches!(
        q_res,
        Ok(Some(ref q)) if q.domain == Some("settings") && q.detail
    ));
    assert!(parse_help_query("console.help --bogus").is_err());

    let cat = build_catalog();
    let c_res = InteractiveConsole::<160, 50, 8000>::new(
        1280,
        720,
        ConsoleThemePreset::SlateDark,
        test_scope(),
        cat,
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };
    for &b in b"console.help --domain settings --detail\r" {
        let _ = c.feed_serial_byte(b, 10);
    }
    let screen: String = (0..c.grid.visible_rows())
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(screen.contains("settings.appearance"));
    assert!(screen.contains("settings.ux"));
    assert!(!screen.contains("storage.list"));
}

#[test]
fn p4_reusable_components_zero_hardcoding_contracts() {
    let cat = build_catalog();
    let c_res = InteractiveConsole::<160, 50, 8000>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        test_scope(),
        cat.clone(),
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };

    // 1. unit_fmt
    let mut ubuf = [0u8; 48];
    let n_dual = format_bytes_for_mode(4 * 1024 * 1024, UnitFormatMode::Dual, &mut ubuf, 0);
    assert!(core::str::from_utf8(&ubuf[..n_dual]).is_ok_and(|s| s.contains("MiB")));
    let n_raw = format_bytes_for_mode(4096, UnitFormatMode::Raw, &mut ubuf, 0);
    assert_eq!(core::str::from_utf8(&ubuf[..n_raw]), Ok("4096B"));
    let (_, fit_end) =
        format_bytes_fit_for_mode(4 * 1024 * 1024, UnitFormatMode::Dual, 8, &mut ubuf, 0);
    assert!(fit_end <= 10);
    assert_eq!(
        os_console::style_for_unit_mode(UnitFormatMode::Compact),
        ByteFormatStyle::Compact
    );

    // 2. error_card dynamically harvests T0 verbs from the same domain in catalog
    let card = build_error_card(KernelErrorCode::InvalidField, "settings.appearance", &cat);
    assert!(card.suggested_count >= 1);
    assert!(
        (0..usize::from(card.suggested_count))
            .any(|i| card.suggested_verb(i) == Some("settings.get"))
    );
    let rows_err = render_error_card_to_grid(&mut c.grid, 2, &card);
    assert_eq!(rows_err, 2);
    assert!(row_text(&c, 3).contains("settings.get"));

    // 3. dag_lane projects real OpDagRing spans within <= 32N / 64E / D8
    let mut ring = OpDagRing::<16>::new_zero();
    let s1 = ring.record(
        2,
        OpDagKind::InputHotkey,
        OpDagEdge::Issued,
        1,
        0,
        2,
        1,
        0,
        1,
        0,
        100,
        0,
        0,
    );
    let s2 = ring.record(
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
        110,
        0,
        0,
    );
    let _s3 = ring.record(
        1,
        OpDagKind::IdlReply,
        OpDagEdge::Completed,
        1,
        s2,
        1,
        0,
        1,
        2,
        0,
        120,
        0,
        0,
    );
    let g = DagLaneGraph::from_op_dag_ring(&ring);
    assert_eq!(g.node_count, 3);
    assert_eq!(g.edge_count, 2);
    assert_eq!(g.max_depth, 2);
    assert!(g.max_depth <= DAG_LANE_MAX_DEPTH);
    let rows_dag = render_dag_lanes_to_grid(&mut c.grid, 5, 8, &g);
    assert_eq!(rows_dag, 3);
    assert!(row_text(&c, 7).contains("idl.reply OK"));

    // 4. draft_diff clay-dashed semantic isolation
    let mut diff = DraftDiffPreview::<8>::ZERO;
    assert!(diff.push(DraftDiffKind::Modify, "material", "solid", "acrylic"));
    assert!(diff.push(DraftDiffKind::Add, "corner_radius", "", "8"));
    let rows_diff = render_draft_diff_to_grid(&mut c.grid, 10, 6, &diff);
    assert_eq!(rows_diff, 3);
    assert!(row_text(&c, 10).contains("[DRAFT]"));
    assert!(row_text(&c, 11).contains("solid -> acrylic"));

    // 5. cmd_palette separates library discoverability (`allows_entry`) from product GUI scope
    //    (`is_gui_recommendable_entry`: deferred `storage.*` and `settings.*` stay runnable as
    //    explicit text commands, yet NEVER appear in `Ctrl+K` recommendations per #233).
    let access_fs = ConsoleAccessContext::session(
        SVC_TIER_T2_ELEVATED,
        KERN_CAP_RIGHT_ALL,
        false,
        false,
        false,
    );
    let access_win =
        ConsoleAccessContext::session(SVC_TIER_T2_ELEVATED, KERN_CAP_RIGHT_ALL, true, true, false);
    for deferred in ["settings.get", "settings.appearance", "storage.list"] {
        let ent_opt = cat.lookup_by_name(deferred);
        assert!(ent_opt.is_some(), "expected `{deferred}` in core catalog");
        if let Some(ent) = ent_opt {
            assert!(
                access_fs.allows_entry(ent),
                "explicit command `{deferred}` must remain authorized via allows_entry"
            );
            assert!(
                !ConsoleAccessContext::is_gui_recommendable_entry(ent),
                "`{deferred}` must be filtered from GUI command palette recommendations"
            );
        }
    }
    let mut pal = CommandPaletteState::<24>::ZERO;
    for access in [access_fs, access_win] {
        for q in ["", "settings.", "storage.", "appearance", "catalog"] {
            pal.open_with_query(q);
            let n = pal.refresh_from_catalog(&cat, access);
            for &cat_idx in pal.match_cat_indices.iter().take(n) {
                let ci = usize::from(cat_idx);
                if let Some(e) = cat.entry(ci) {
                    assert!(
                        ConsoleAccessContext::is_gui_recommendable_entry(e),
                        "palette leaked deferred entry `{}` for query `{q}`",
                        e.name_str()
                    );
                }
            }
        }
    }
    // Allowed operational verbs remain discoverable in Ctrl+K and render cleanly.
    pal.open_with_query("sys.status");
    assert!(pal.refresh_from_catalog(&cat, access_fs) >= 1);
    assert_eq!(pal.selected_verb(&cat), Some("sys.status"));
    let rows_pal = render_palette_to_grid(&mut c.grid, 15, 6, &pal, &cat);
    assert!(rows_pal >= 2);
    assert!(row_text(&c, 15).contains("[Ctrl+K]"));

    // Δ0-6: Dropping tier must revoke a previously selected recommendable mutating command
    // instead of substituting whichever command shifts into the same array index.
    pal.open_with_query("");
    let found = pal.refresh_from_catalog(&cat, access_fs);
    assert!(found >= 1);
    let mut mut_idx = None;
    for (i, &cat_idx) in pal
        .match_cat_indices
        .iter()
        .enumerate()
        .take(usize::from(pal.match_count))
    {
        if let Some(e) = cat.entry(usize::from(cat_idx))
            && e.required_tier > 0
        {
            mut_idx = Some(i);
            break;
        }
    }
    assert!(
        mut_idx.is_some(),
        "expected at least one recommendable T1/T2 command"
    );
    if let Some(target_i) = mut_idx {
        while usize::from(pal.selected) != target_i {
            pal.move_selection(1);
        }
        assert!(pal.selected_verb(&cat).is_some());
        let ro_access = ConsoleAccessContext::session(0, KERN_CAP_RIGHT_ALL, false, false, false);
        let _ = pal.refresh_from_catalog(&cat, ro_access);
        assert_eq!(pal.selected_verb(&cat), None);
        assert_eq!(pal.selected_identity(), None);
    }
}
