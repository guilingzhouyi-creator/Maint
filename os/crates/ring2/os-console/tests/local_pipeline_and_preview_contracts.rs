//! Stage F1 Ring 2 local pipeline (`console.help |> where / limit / count`), local `Ctrl+P`
//! preview (0 hang), and integer natural-width bounds enforcement contracts.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{KERN_CAP_RIGHT_ALL, KEY_MOD_CTRL, SVC_TIER_MAX};
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::{ActiveDrawer, InteractiveConsole};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

fn make_console() -> InteractiveConsole<160, 45, 7200> {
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
    let mut c: InteractiveConsole<160, 45, 7200> = InteractiveConsole::new_const();
    let _ = c.init_in_place_ref(1280, 720, ConsoleThemePreset::SlateDark, scope, &view);
    c
}

fn grid_contains(c: &InteractiveConsole<160, 45, 7200>, needle: &str) -> bool {
    let vr = c.grid.visible_rows();
    let vc = c.grid.visible_cols();
    for r in 0..vr {
        let mut line = [0u8; 160];
        let mut len = 0usize;
        for col in 0..vc.min(160) {
            if let Some((g, _, _)) = c.grid.cell_at(r, col)
                && g < 128
            {
                line[len] = g as u8;
                len += 1;
            }
        }
        if core::str::from_utf8(&line[..len])
            .unwrap_or("")
            .contains(needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn f1_local_catalog_help_supports_where_limit_count_and_local_ctrl_p_preview() {
    let mut c = make_console();

    // 1. `console.help |> where VERB contains storage |> limit 3 |> count` prints `COUNT: 3`.
    for (i, &b) in b"console.help |> where VERB contains storage |> limit 3 |> count\r"
        .iter()
        .enumerate()
    {
        let _ = c.feed_serial_byte(b, i as u64 + 1);
    }
    assert!(
        grid_contains(&c, "COUNT: 3"),
        "expected local pipe count output on grid"
    );

    // 2. Local `Ctrl+P` on `console.clear` prints LOCAL PREVIEW without hanging PreviewConfirm.
    for (i, &b) in b"console.clear".iter().enumerate() {
        let _ = c.feed_serial_byte(b, 100 + i as u64);
    }
    let ctrl_p = KeyEvent {
        keycode: 0,
        action: KeyAction::Press as u8,
        modifiers: KEY_MOD_CTRL,
        utf8_scalar: u32::from(b'p'),
        focus_generation: 1,
        timestamp_ticks: 200,
        ..KeyEvent::default()
    };
    let _ = c.feed_key_event(ctrl_p, 200);
    assert_eq!(c.draft.drawer, ActiveDrawer::None);
    assert!(
        grid_contains(&c, "LOCAL PREVIEW (0 Ring 1 IPC): console.clear"),
        "expected non-blocking local preview line"
    );
}
