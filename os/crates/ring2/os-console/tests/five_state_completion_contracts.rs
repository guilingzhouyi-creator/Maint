//! Wave F5/F6 contracts for 5-state real-time IDL completion (`Verb`/`FlagName`/`FlagValue`/
//! `PipeStage`/`PipeArg`), post-space continuous inline ghost prediction, `human`/`raw` syntax
//! highlighting, and live parameter bounds validation highlighting.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{PAL_TOK_COMMAND, PAL_TOK_ERROR};
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_TIER_MAX};
use os_abi::utf8::str_from_fixed;
use os_console::completion::schema_complete::{
    CompletionKind, CompletionPlan, compute_schema_completion,
};
use os_console::completion::syntax_predict::{
    StyledTokenSpan, compute_predictions_in_session, highlight_input_line,
};
use os_console::session::history::ConsoleHistory;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

fn full_catalog() -> CatalogProjectionView {
    let mut reg: IdlSchemaRegistry<64> = IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut view = CatalogProjectionView::new();
    let n = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view);
    assert_eq!(n, 64);
    view
}

fn plan_has_item(p: &CompletionPlan, target: &str) -> bool {
    (0..usize::from(p.list_count))
        .any(|i| str_from_fixed(&p.list_items[i], usize::from(p.list_lens[i])) == target)
}

#[test]
fn five_state_completion_covers_pipe_args_and_post_space_ghost() {
    let cat = full_catalog();
    let hist = ConsoleHistory::<16>::new();

    // State 1 (Verb): prefix "settings." predicts settings.*
    let p1 = compute_schema_completion("settings.", &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, true);
    assert_eq!(p1.kind, CompletionKind::Verb);
    assert!(p1.match_count >= 3);

    // State 2 (FlagName): trailing space after verb predicts parameter flags & inline ghost.
    let p2 = compute_schema_completion(
        "settings.set ",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert_eq!(p2.kind, CompletionKind::FlagName);
    assert!(p2.match_count >= 5);
    let pred2 = compute_predictions_in_session(
        "settings.set ",
        &cat,
        &hist,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert!(pred2.ghost_suffix().starts_with("--"));

    // State 3 (FlagValue): trailing space after `--theme ` predicts value hints & inline ghost.
    let p3 = compute_schema_completion(
        "settings.set --theme ",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert_eq!(p3.kind, CompletionKind::FlagValue);
    assert_eq!(p3.match_count, 3);
    let pred3 = compute_predictions_in_session(
        "settings.set --theme ",
        &cat,
        &hist,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert!(!pred3.ghost_suffix().is_empty());

    // State 4 (PipeStage): after `|>` includes `human` and `raw`.
    let p4 =
        compute_schema_completion("drv.list |> ", &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, true);
    assert_eq!(p4.kind, CompletionKind::PipeStage);
    assert!(p4.match_count >= 6);
    assert!(plan_has_item(&p4, "human"));

    // State 5 (PipeArg): column names after `|> where `, operators after column, flags after `human `.
    let p5_col = compute_schema_completion(
        "drv.list |> where ",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert_eq!(p5_col.kind, CompletionKind::PipeArg);
    assert!(p5_col.match_count >= 4);
    assert!(plan_has_item(&p5_col, "cluster"));

    let p5_op = compute_schema_completion(
        "drv.list |> where state ",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert_eq!(p5_op.kind, CompletionKind::PipeArg);
    assert!(p5_op.match_count >= 4);
    assert!(plan_has_item(&p5_op, "=="));

    let p5_hum = compute_schema_completion(
        "mem.stats |> human ",
        &cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        true,
    );
    assert_eq!(p5_hum.kind, CompletionKind::PipeArg);
    assert!(p5_hum.match_count >= 2);
    assert!(plan_has_item(&p5_hum, "--si"));
}

#[test]
fn syntax_highlighting_recognizes_human_raw_and_validates_param_bounds() {
    let cat = full_catalog();
    let mut spans = [StyledTokenSpan::default(); 24];

    // `human` and `raw` after `|>` MUST be highlighted as PAL_TOK_COMMAND, NEVER PAL_TOK_ERROR.
    let line = "mem.stats |> human --si";
    let n = highlight_input_line(line, &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, &mut spans);
    let h_span = spans[..n]
        .iter()
        .find(|s| &line[usize::from(s.start)..usize::from(s.start + s.len)] == "human");
    assert!(h_span.is_some_and(|s| s.pal_fg == PAL_TOK_COMMAND));

    let line_raw = "disk.list |> raw";
    let nr = highlight_input_line(line_raw, &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, &mut spans);
    let r_span = spans[..nr]
        .iter()
        .find(|s| &line_raw[usize::from(s.start)..usize::from(s.start + s.len)] == "raw");
    assert!(r_span.is_some_and(|s| s.pal_fg == PAL_TOK_COMMAND));

    // Out-of-bounds parameter value (`9999` outside 500..=1000) MUST highlight as PAL_TOK_ERROR.
    let bad = "settings.set --canvas-ratio 9999";
    let nb = highlight_input_line(bad, &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, &mut spans);
    let b_span = spans[..nb]
        .iter()
        .find(|s| &bad[usize::from(s.start)..usize::from(s.start + s.len)] == "9999");
    assert!(b_span.is_some_and(|s| s.pal_fg == PAL_TOK_ERROR));

    // In-bounds parameter value (`900` inside 500..=1000) MUST NOT be PAL_TOK_ERROR.
    let good = "settings.set --canvas-ratio 900";
    let ng = highlight_input_line(good, &cat, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, &mut spans);
    let g_span = spans[..ng]
        .iter()
        .find(|s| &good[usize::from(s.start)..usize::from(s.start + s.len)] == "900");
    assert!(g_span.is_some_and(|s| s.pal_fg != PAL_TOK_ERROR));
}
