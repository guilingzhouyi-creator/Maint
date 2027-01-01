//! Wave A0 / CONSOLE_PROJECTION.md P0 contracts:
//! - MissingFlagValue keeps safe draft, positions cursor after `--flag `, and prints exact flag+hints
//! - Leading whitespace and pipeline offsets stay accurate; sensitive/overflow lines clear draft & skip history
//! - Non-zero status with attached table finishes active job with exact non-zero exit code (never 0)
//! - Zero-row process/sched table emits explicit `running = executing, runnable = ready` sample hint
//! - `console.help` renders explicit `Legend:` line explaining T0/T1/T2/DISC/*/+N badges

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX};
use os_abi::idl::{IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::stream_abi::StreamOriginBadge;
use os_console::parse::command::ConsoleParseErrorKind;
use os_console::{ConsoleLoopEvent, InteractiveConsole};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

fn make_console() -> Box<InteractiveConsole<160, 45, 7200>> {
    let mut reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut cat = CatalogProjectionView::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut cat);
    let scope = UserSessionScope {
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
    .seal();
    let mut c = Box::new(InteractiveConsole::<160, 45, 7200>::new_const());
    assert!(
        c.init_in_place_ref(1280, 720, ConsoleThemePreset::SlateDark, scope, &cat)
            .is_ok()
    );
    c
}

fn submit_text(c: &mut InteractiveConsole<160, 45, 7200>, line: &str) -> ConsoleLoopEvent {
    let mut tick = 100u64;
    for &b in line.as_bytes() {
        tick += 1;
        let _ = c.feed_serial_byte(b, tick);
    }
    c.feed_serial_byte(b'\n', tick + 1)
}

fn all_visible_text(c: &InteractiveConsole<160, 45, 7200>) -> String {
    let mut out = String::new();
    for r in 0..c.grid.visible_rows() {
        let mut row_s = String::new();
        for col in 0..c.grid.visible_cols() {
            let ch = c
                .grid
                .cell_at(r, col)
                .and_then(|(g, _, _)| char::from_u32(u32::from(g)))
                .unwrap_or(' ');
            row_s.push(ch);
        }
        out.push_str(row_s.trim_end());
        out.push('\n');
    }
    out
}

#[test]
fn missing_flag_value_preserves_safe_draft_and_prints_exact_flag_hints() {
    let mut c = make_console();
    let ev = submit_text(&mut c, "  mem.stats --detail");
    let ConsoleLoopEvent::ParseRejected(err) = ev else {
        assert!(
            matches!(ev, ConsoleLoopEvent::ParseRejected(_)),
            "got {ev:?}"
        );
        return;
    };
    assert_eq!(err.kind, ConsoleParseErrorKind::MissingFlagValue);
    assert_eq!(err.offset, 12);
    assert_eq!(err.len, 8);
    assert_eq!(c.draft.as_str(), "  mem.stats --detail ");
    assert_eq!(c.draft.cursor, c.draft.len);
    let screen = all_visible_text(&c);
    assert!(
        screen.contains("ERR: --detail requires a value"),
        "screen missing exact --detail hint:\n{screen}"
    );
    assert!(
        screen.contains("true") && screen.contains("false"),
        "screen missing bool value hints:\n{screen}"
    );

    // Clear draft, test second real screenshot case: `proc.list --state running --ring`
    c.draft.clear();
    let ev2 = submit_text(&mut c, "proc.list --state running --ring");
    assert!(matches!(
        ev2,
        ConsoleLoopEvent::ParseRejected(e) if e.kind == ConsoleParseErrorKind::MissingFlagValue
    ));
    assert_eq!(c.draft.as_str(), "proc.list --state running --ring ");
    let screen2 = all_visible_text(&c);
    assert!(
        screen2.contains("ERR: --ring requires a value"),
        "screen missing --ring hint:\n{screen2}"
    );
}

#[test]
fn non_zero_table_status_records_failed_job_and_zero_row_proc_table_explains_sample() {
    let mut c = make_console();
    let ev = submit_text(&mut c, "proc.list --state running --ring 1");
    assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));

    // 1. Zero-row OK process table must print running vs runnable sample hint and succeed.
    let mut empty_proc = IdlResultTable::new("LIVE PROCESS TABLE (proc.list)");
    empty_proc.reset_with_columns(
        b"LIVE PROCESS TABLE (proc.list)",
        &[IdlColumnDesc::new("PID", 4), IdlColumnDesc::new("STATE", 9)],
    );
    c.render_table_with_status_and_provenance(
        &empty_proc,
        0,
        DataFreshness::Live,
        StreamOriginBadge::new(1, ProcessRealm::GovernanceControl, DataFreshness::Live, 6),
    );
    let screen = all_visible_text(&c);
    assert!(
        screen.contains("0 matches in this sample (running = executing, runnable = ready to run)"),
        "missing zero-row sample hint:\n{screen}"
    );

    // 2. Non-zero status with attached diagnostic table must record Failed (never exit 0).
    let ev2 = submit_text(&mut c, "workspace.activate --name prod");
    assert!(matches!(ev2, ConsoleLoopEvent::IdlDispatched(_)));
    let mut diag_tbl = IdlResultTable::new("WORKSPACE DEPENDENCIES");
    diag_tbl.reset_with_columns(
        b"WORKSPACE DEPENDENCIES",
        &[
            IdlColumnDesc::new("DEP", 10),
            IdlColumnDesc::new("STATE", 10),
        ],
    );
    c.render_table_with_status_and_provenance(
        &diag_tbl,
        42,
        DataFreshness::Live,
        StreamOriginBadge::new(1, ProcessRealm::GovernanceControl, DataFreshness::Live, 14),
    );
    let mut saw_failed_42 = false;
    c.user_procmgr.for_each_session_job_record(1, |r, st| {
        if r.label_str().contains("workspace.activate") && st == "failed" && r.exit_code == 42 {
            saw_failed_42 = true;
        }
    });
    assert!(
        saw_failed_42,
        "non-zero table status must finish job as failed(42), not 0"
    );

    // 3. Help table emits Legend explaining badges.
    let _ = submit_text(&mut c, "console.help");
    let help_screen = all_visible_text(&c);
    assert!(
        help_screen.contains("Legend: T0=RO  T1=MUT  T2=GATE"),
        "missing console.help legend:\n{help_screen}"
    );
}
