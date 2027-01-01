//! Regression contracts for flicker-free upward drawer overlay, dirty-rect coverage checks,
//! and compact multi-column adaptive table layout.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KEY_ESC, KEY_TAB, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, UI_GLYPH_HEIGHT_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pipeline_abi::UserSessionScope;
use os_console::InteractiveConsole;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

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
fn upward_drawer_zero_scroll_and_compact_storage_table_layout() {
    let cat = build_projected_catalog();
    let scope = human_scope();
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
    assert!(
        c.init_in_place(1280, 720, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );

    // 1. Compact 5-col `storage.list` table on 156-col viewport must keep VER tightly adjacent.
    let mut st = IdlResultTable::new("STORAGE CATALOG");
    assert!(st.add_column(IdlColumnDesc::new("ID", 4)).is_ok());
    assert!(st.add_column(IdlColumnDesc::new("NAME", 12)).is_ok());
    assert!(st.add_column(IdlColumnDesc::new("KIND", 10)).is_ok());
    assert!(st.add_column(IdlColumnDesc::new("SIZE", 8)).is_ok());
    assert!(st.add_column(IdlColumnDesc::new("VER", 4)).is_ok());
    assert!(
        st.push_row(&[
            IdlCell::U64(2),
            IdlCell::text("system"),
            IdlCell::text("collection"),
            IdlCell::Bytes(4096),
            IdlCell::U64(1),
        ])
        .is_ok()
    );
    c.render_result_table(&st);
    let hdr_row = (0..c.grid.scroll_rows())
        .find(|&r| row_text(&c, r).contains("ID") && row_text(&c, r).contains("VER"));
    assert!(hdr_row.is_some(), "storage header row must be rendered");
    let hdr_str = row_text(&c, hdr_row.unwrap_or(0));
    let ver_col = hdr_str.find("VER");
    assert!(ver_col.is_some(), "VER column header must be rendered");
    let ver_col = ver_col.unwrap_or(usize::MAX);
    assert!(
        ver_col < 72,
        "VER column must stay compact (<72), got col {ver_col}: {hdr_str:?}"
    );

    // 2. Drive prompt to the bottom scroll row and verify upward overlay causes ZERO scroll & restores cells.
    let sr = c.grid.scroll_rows();
    while c.grid.cursor_row as usize + 1 < sr {
        c.render_result_table(&st);
    }
    let marker_row = c.grid.cursor_row as usize - 2;
    let saved_before = row_text(&c, marker_row);
    let sb_before = c.scrollback_len();
    for &b in b"storage." {
        let _ = c.feed_serial_byte(b, 200);
    }
    let _ = c.feed_key_event(
        KeyEvent::new(
            KeyCode(KEY_TAB),
            KeyAction::Press,
            KeyModifiers(0),
            u32::from(b'\t'),
            1,
            201,
        ),
        201,
    );
    assert_eq!(
        c.scrollback_len(),
        sb_before,
        "Upward drawer overlay must NOT scroll screen or evict rows into scrollback"
    );
    let overlay_block: String = (c.grid.cursor_row as usize - 6..c.grid.cursor_row as usize)
        .map(|r| row_text(&c, r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        overlay_block.contains("storage.list") || overlay_block.contains("storage.disk.format"),
        "Upward overlay must render candidates above prompt row"
    );

    // Press Esc -> overlay closes and original cells above prompt are restored verbatim.
    let _ = c.feed_key_event(
        KeyEvent::new(
            KeyCode(KEY_ESC),
            KeyAction::Press,
            KeyModifiers(0),
            0x1B,
            1,
            202,
        ),
        202,
    );
    assert_eq!(
        row_text(&c, marker_row),
        saved_before,
        "Closing upward overlay must restore underlying grid rows cell-for-cell"
    );

    // 3. Verify `dirty_covers_pixel_rect` accurately detects full vs partial row coverage.
    c.grid.clear_dirty();
    let test_rect = DirtyRect {
        x: c.theme.pad_x_px,
        y: c.theme.pad_y_px,
        width: 80,
        height: UI_GLYPH_HEIGHT_PX,
    };
    assert!(!c.dirty_covers_pixel_rect(test_rect, 1280, 720));
    c.grid.mark_row_dirty(0);
    assert!(c.dirty_covers_pixel_rect(test_rect, 1280, 720));
}
