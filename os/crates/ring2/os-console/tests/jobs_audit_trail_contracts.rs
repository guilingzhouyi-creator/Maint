//! M3 regression contracts for full `jobs.list` audit trail:
//! redacted full arguments, multi-stage `|>` stage counts, Ring 1 `receipt_id` correlation,
//! and schema-driven secret redaction (`--approval-id` / `--data`).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::InteractiveConsole;
use os_console::parse::idl_codec::format_redacted_command_summary;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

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

#[test]
fn jobs_list_records_full_redacted_args_pipeline_stages_and_receipt_id() {
    let cat = build_catalog();
    let mut red = [0u8; 96];
    let n = format_redacted_command_summary(
        "storage.disk.format --device-id 1 --approval-id 998877 |> limit 5",
        &cat,
        &mut red,
    );
    let summary = core::str::from_utf8(&red[..n]).unwrap_or("");
    assert_eq!(
        summary,
        "storage.disk.format --device-id 1 --approval-id *** |> limit 5"
    );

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
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
    assert!(
        c.init_in_place(1280, 720, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );

    // 1. Run `console.theme --name high-contrast` -> job label keeps full args.
    for &b in b"console.theme --name high-contrast\n" {
        let _ = c.feed_serial_byte(b, 10);
    }
    let j1 = c.user_procmgr.job(1);
    assert!(j1.is_some());
    assert_eq!(
        j1.map(|r| r.label_str()),
        Some("console.theme --name high-contrast")
    );

    // 2. Run multi-stage pipeline `storage.list --parent-id 1 |> where kind == collection |> limit 5`.
    for &b in b"storage.list --parent-id 1 |> where kind == collection |> limit 5\n" {
        let _ = c.feed_serial_byte(b, 20);
    }
    c.bind_active_job_receipt(77);
    c.finish_active_job(0);
    let j2 = c.user_procmgr.job(2);
    assert!(j2.is_some());
    let Some(r2) = j2 else {
        return;
    };
    assert_eq!(r2.stage_count, 3);
    assert_eq!(r2.completed_stages, 3);
    assert_eq!(r2.receipt_id, 77);
    assert!(r2.label_str().contains("--parent-id 1 |> where"));
}
