//! M2 regression contracts: numeric `max_inline_len == 0` (zero `max: 32B`), normalized
//! storage/catalog CLI flags with zero legacy aliases, dynamic `idl.inspect --name` completion,
//! and multi-line color-coded `F1` help panel.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{KERN_CAP_RIGHT_ALL, KEY_F1, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::InteractiveConsole;
use os_console::completion::ConsoleAccessContext;
use os_console::completion::schema_complete::{CompletionKind, compute_schema_completion};
use os_console::parse::idl_codec::parse_idl_command;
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

#[test]
fn numeric_params_never_show_max_32b_and_renamed_flags_reject_legacy_names() {
    let cat = build_catalog();

    // 1. `storage.list --` must expose `--parent-id`, NEVER `--parent`, and NEVER `max: 32B`.
    let plan = compute_schema_completion(
        "storage.list ",
        &cat,
        ConsoleAccessContext::standalone(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL),
        false,
    );
    assert_eq!(plan.kind, CompletionKind::FlagName);
    let mut saw_parent_id = false;
    for i in 0..usize::from(plan.list_count) {
        let item = core::str::from_utf8(&plan.list_items[i][..usize::from(plan.list_lens[i])])
            .unwrap_or("");
        let meta = core::str::from_utf8(&plan.list_meta[i][..usize::from(plan.list_meta_lens[i])])
            .unwrap_or("");
        assert_ne!(item, "--parent", "legacy --parent flag must not exist");
        assert!(
            !meta.contains("max: 32B") && !meta.contains("max:32B"),
            "numeric flag {item} must not display bogus byte length: {meta}"
        );
        if item == "--parent-id" {
            saw_parent_id = true;
            assert!(
                meta.contains(">=1"),
                "--parent-id should show >=1 bound: {meta}"
            );
            assert!(
                meta.contains("Parent collection ID"),
                "--parent-id should include desc: {meta}"
            );
        }
    }
    assert!(saw_parent_id, "storage.list must advertise --parent-id");

    // 2. Old legacy flag names must fail closed at the IDL parser.
    let mut wire = [0u8; 256];
    assert!(parse_idl_command("storage.list --parent 1", &cat, &mut wire).is_err());
    assert!(parse_idl_command("storage.list --parent-id 1", &cat, &mut wire).is_ok());
    assert!(parse_idl_command("storage.stat --id 1", &cat, &mut wire).is_err());
    assert!(parse_idl_command("storage.stat --entry-id 1", &cat, &mut wire).is_ok());
    assert!(parse_idl_command("disk.partitions --device 1", &cat, &mut wire).is_err());
    assert!(parse_idl_command("disk.partitions --device-id 1", &cat, &mut wire).is_ok());
    assert!(parse_idl_command("storage.delete --id 2", &cat, &mut wire).is_err());
    assert!(parse_idl_command("storage.delete --entry-id 2", &cat, &mut wire).is_ok());
}

#[test]
fn idl_inspect_name_completes_verbs_dynamically_and_f1_renders_multiline_param_table() {
    let cat = build_catalog();

    // 1. Dynamic `idl.inspect --name storage.` completion pulls live verbs from catalog.
    let plan = compute_schema_completion(
        "idl.inspect --name storage.d",
        &cat,
        ConsoleAccessContext::standalone(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL),
        false,
    );
    assert_eq!(plan.kind, CompletionKind::FlagValue);
    assert!(
        plan.match_count >= 2,
        "expected storage.delete & storage.disk.format"
    );
    let mut items = Vec::new();
    for i in 0..usize::from(plan.list_count) {
        let item = core::str::from_utf8(&plan.list_items[i][..usize::from(plan.list_lens[i])])
            .unwrap_or("");
        items.push(item.to_owned());
    }
    assert!(
        items.iter().any(|s| s == "storage.delete"),
        "items={items:?}"
    );
    assert!(
        items.iter().any(|s| s == "storage.disk.format"),
        "items={items:?}"
    );

    // 2. Multi-line color-coded F1 help drawer for `storage.mount`.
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
    for &b in b"storage.mount" {
        let _ = c.feed_serial_byte(b, 10);
    }
    let _ = c.feed_key_event(
        KeyEvent::new(KeyCode(KEY_F1), KeyAction::Press, KeyModifiers(0), 0, 1, 11),
        11,
    );
    let screen: String = (0..12)
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        screen.contains("[F1] storage.mount [T1:MUT]"),
        "missing F1 header: {screen}"
    );
    assert!(
        screen.contains("--volume-id") && screen.contains("[REQ]"),
        "missing --volume-id row: {screen}"
    );
    assert!(
        screen.contains("--target") && screen.contains("Target mount path"),
        "missing --target desc: {screen}"
    );
    assert!(
        screen.contains("--mode") && screen.contains("ro|rw"),
        "missing --mode choices: {screen}"
    );
}
