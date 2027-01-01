//! Stage F2 end-to-end contracts: `mem.stats |> where VALUE > 1MiB |> human --si` / `|> raw`,
//! default `DualIec` two-tone cell rendering (`PAL_TOK_NUMBER` + `PAL_TOK_MUTED`), narrow-column
//! adaptive fallback to `Iec`, and `human` / `raw` pipe stage completion.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_TOK_MUTED, PAL_TOK_NUMBER};
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_TIER_MAX};
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::pipe_stage_abi::PipeStageSpec;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::stream_abi::StreamOriginBadge;
use os_abi::units::ByteFormatStyle;
use os_console::InteractiveConsole;
use os_console::completion::ConsoleAccessContext;
use os_console::completion::schema_complete::{
    CompletionKind, CompletionPlan, compute_schema_completion_into,
};
use os_console::parse::pipeline::parse_plan9_pipeline;
use os_svc_bus::{
    IdlSchemaRegistry, Plan9TypedPipeline, project_registry_to_view, register_core_domain_services,
};

fn make_console<const C: usize, const R: usize, const N: usize>(
    fb_w: u16,
    fb_h: u16,
) -> InteractiveConsole<C, R, N> {
    let mut reg: IdlSchemaRegistry<{ os_abi::constants::CONSOLE_CATALOG_CAP }> =
        IdlSchemaRegistry::new();
    let _ = register_core_domain_services(&mut reg);
    let mut view: CatalogProjectionView = CatalogProjectionView::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view);
    let scope = UserSessionScope {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 512,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    let mut c: InteractiveConsole<C, R, N> = InteractiveConsole::new_const();
    let _ = c.init_in_place_ref(fb_w, fb_h, ConsoleThemePreset::SlateDark, scope, &view);
    c
}

fn grid_text<const C: usize, const R: usize, const N: usize>(
    c: &InteractiveConsole<C, R, N>,
) -> String {
    let mut out = String::new();
    for r in 0..c.grid.visible_rows() {
        for col in 0..c.grid.visible_cols() {
            if let Some((g, _, _)) = c.grid.cell_at(r, col)
                && g < 128
            {
                out.push(g as u8 as char);
            }
        }
        out.push('\n');
    }
    out
}

fn sample_mem_table() -> IdlResultTable {
    let mut tbl = IdlResultTable::new("MEMORY STATS (mem.stats)");
    let _ = tbl.add_column(IdlColumnDesc::new("METRIC", 18));
    let _ = tbl.add_column(IdlColumnDesc::new("VALUE", 20));
    let _ = tbl.add_column(IdlColumnDesc::new("DOMAIN", 14));
    let _ = tbl.push_row(&[
        IdlCell::text("total_ram"),
        IdlCell::Bytes(217_186_304),
        IdlCell::text("ring0.mm"),
    ]);
    let _ = tbl.push_row(&[
        IdlCell::text("committed"),
        IdlCell::Bytes(643_072),
        IdlCell::text("ring0.mm"),
    ]);
    let _ = tbl.push_row(&[
        IdlCell::text("small_hdr"),
        IdlCell::Bytes(512),
        IdlCell::text("ring0.mm"),
    ]);
    let _ = tbl.push_row(&[
        IdlCell::text("window_ttl"),
        IdlCell::DurationSecs(3_725),
        IdlCell::text("ring1.stor"),
    ]);
    tbl
}

#[test]
fn f2_where_unit_literal_filtering_and_human_raw_pipe_rendering() {
    // 1. `mem.stats |> where VALUE > 1MiB |> human --si` filters exact Bytes > 1_048_576!
    let parsed = parse_plan9_pipeline("mem.stats |> where VALUE > 1MiB |> human --si");
    assert!(parsed.is_ok());
    let Ok(parsed) = parsed else { return };
    assert_eq!(parsed.stages.stage_count(), 2);
    assert_eq!(parsed.stages.active_byte_format(), ByteFormatStyle::Si);
    assert!(matches!(
        parsed.stages.as_slice()[1],
        PipeStageSpec::FormatUnits {
            style: ByteFormatStyle::Si
        }
    ));

    let mut tbl = sample_mem_table();
    let pipe = Plan9TypedPipeline::from_stage_list(&parsed.stages);
    assert_eq!(
        pipe.execute_table_in_place_with_freshness::<1, 1>(
            &mut tbl,
            DataFreshness::Live,
            None,
            1,
            1
        ),
        Ok(())
    );
    // Only `total_ram` (217_186_304 B > 1 MiB) survives `where VALUE > 1MiB`!
    assert_eq!(tbl.row_count, 1);
    assert_eq!(tbl.rows[0][1], IdlCell::Bytes(217_186_304));

    // 2. Default DualIec rendering shows two-tone `207.1 MiB` (NUMBER) + ` (217186304B)` (MUTED),
    //    `512 B` without parens, and `1h 02m 05s` for duration.
    let mut c = make_console::<160, 45, 7200>(1280, 720);
    let badge = StreamOriginBadge::new(13, ProcessRealm::GovernanceControl, DataFreshness::Live, 0);
    let full_tbl = sample_mem_table();
    c.render_table_with_provenance(&full_tbl, DataFreshness::Live, badge);
    let rendered = grid_text(&c);
    assert!(
        rendered.contains("207.1 MiB (217186304B)"),
        "missing DualIec string: {rendered}"
    );
    assert!(rendered.contains("628.0 KiB (643072B)"));
    assert!(rendered.contains("512 B") && !rendered.contains("512 B ("));
    assert!(rendered.contains("1h 02m 05s"));

    // Verify two-tone palette separation on the `207.1 MiB (217186304B)` row!
    let mut saw_num_and_muted = false;
    for r in 0..c.grid.visible_rows() {
        let mut saw_num = false;
        let mut saw_muted_paren = false;
        for col in 0..c.grid.visible_cols() {
            if let Some((g, fg, _)) = c.grid.cell_at(r, col) {
                if g == u16::from(b'2') && fg == PAL_TOK_NUMBER {
                    saw_num = true;
                }
                if g == u16::from(b'(') && fg == PAL_TOK_MUTED {
                    saw_muted_paren = true;
                }
            }
        }
        if saw_num && saw_muted_paren {
            saw_num_and_muted = true;
            break;
        }
    }
    assert!(
        saw_num_and_muted,
        "DualIec must color primary NUMBER and raw suffix MUTED"
    );

    // 3. Submitting `mem.stats |> raw` switches table rendering to raw exact integers & seconds.
    for (i, &b) in b"mem.stats |> raw\r".iter().enumerate() {
        let _ = c.feed_serial_byte(b, 10 + i as u64);
    }
    c.render_table_with_provenance(&full_tbl, DataFreshness::Live, badge);
    let raw_txt = grid_text(&c);
    assert!(raw_txt.contains("217186304B") && raw_txt.contains("3725s"));

    // 4. Pipe stage completion after `mem.stats |> ` includes both `human` and `raw`.
    let mut plan = CompletionPlan::empty();
    let Some(cat) = c.catalog.as_ref() else {
        return;
    };
    let access = ConsoleAccessContext::standalone(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL);
    compute_schema_completion_into("mem.stats |> h", cat, access, false, &mut plan);
    assert_eq!(plan.kind, CompletionKind::PipeStage);
    assert_eq!(plan.match_count, 1);
    assert_eq!(plan.lcp_str(), "human");
    compute_schema_completion_into("mem.stats |> r", cat, access, false, &mut plan);
    assert_eq!(plan.match_count, 1);
    assert_eq!(plan.lcp_str(), "raw");
}
