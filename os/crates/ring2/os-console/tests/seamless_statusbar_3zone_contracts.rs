//! M5-B contracts: Fullscreen 3-zone status bar (Left resources | Center scroll/job/error |
//! Right session/workspace), edge-to-edge seamless vertical gradient with zero dark cell cutouts,
//! 64px band bit-identity, and strict 0 bottom bar in windowed `UserApplication` mode.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    ConsoleThemePreset, PAL_BG, PAL_CONTEXT_FG, PAL_FG, PAL_LIST_SEL_BG, PAL_PATH_FG,
    PAL_TOK_COMMAND,
};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp, encode_pixel};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::pipeline_abi::UserSessionScope;
use os_console::InteractiveConsole;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

fn init_console(windowed: bool) -> Box<InteractiveConsole<160, 50, 8000>> {
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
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
    let mut reg: IdlSchemaRegistry<{ os_abi::constants::CONSOLE_CATALOG_CAP }> =
        IdlSchemaRegistry::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut cat = CatalogProjectionView::new();
    assert!(
        project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut cat) > 0
    );
    assert!(
        c.init_in_place(1280, 720, ConsoleThemePreset::SlateDark, scope, cat)
            .is_ok()
    );
    if windowed {
        c.set_windowed(true);
    }
    let snap = KernelFastStatusSnapshot {
        policy_epoch: 1,
        mem_committed_pages: 435,
        mem_total_pages: 52_941,
        active_procs: 4,
        online_cpus: 1,
        disks_online: 1,
        ..KernelFastStatusSnapshot::default()
    };
    c.update_fast_status(1, snap);
    c
}

#[test]
fn fullscreen_status_bar_renders_seamless_edge_to_edge_gradient_without_dark_cell_cutouts() {
    let mut c = init_console(false);
    c.paint_pinned_status_bar();

    let (fb_w, fb_h, stride) = (1280u16, 720u16, 1280usize);
    let bg_px = encode_pixel(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let bar_bg_px = encode_pixel(c.theme.color(PAL_LIST_SEL_BG), UI_PIXEL_FMT_BGRX8888);
    let div_px = encode_pixel(c.theme.color(PAL_CONTEXT_FG), UI_PIXEL_FMT_BGRX8888);

    let mut full_fb = vec![bg_px; stride * usize::from(fb_h)];
    let mut rects = [DirtyRect::ZERO; 64];
    c.grid.mark_all_dirty();
    let (n, _) = c.rasterize_viewport_band(
        fb_w,
        fb_h,
        stride,
        0,
        fb_h,
        UI_PIXEL_FMT_BGRX8888,
        ScrollbarDrawOp::None,
        &mut full_fb,
        &mut rects,
    );
    assert!(n > 0);

    // 1. Hairline y=698 and bottom anchor y=719 span full 0..1280 edge-to-edge.
    for x in 0..stride {
        assert_eq!(full_fb[698 * stride + x], div_px, "top hairline at x={x}");
        assert_eq!(full_fb[719 * stride + x], bar_bg_px, "bottom edge at x={x}");
    }

    // 2. Seamless vertical gradient: no cell in status bar [699..719] reverts to flat dark PAL_BG,
    //    and blank middle pixels at y=700..718 match the exact scanline gradient at x=0 and x=1279!
    for y in 699..719usize {
        let edge_l = full_fb[y * stride];
        let edge_r = full_fb[y * stride + stride - 1];
        assert_eq!(edge_l, edge_r, "left/right edge gradient symmetry at y={y}");
        assert_ne!(
            edge_l, bg_px,
            "gradient must lift smoothly above canvas bg at y={y}"
        );
        // Blank gap in middle (x=640) must seamlessly equal the edge gradient (0 dark box cutout!).
        assert_eq!(
            full_fb[y * stride + 640],
            edge_l,
            "zero dark cell cutout in status bar gap at y={y}"
        );
    }

    // 3. 64px band straddling y=698..720 must match full_fb bit-for-bit!
    let mut band = vec![0xDEAD_BEEFu32; stride * 64];
    let mut brects = [DirtyRect::ZERO; 16];
    let (bn, _) = c.rasterize_viewport_band(
        fb_w,
        fb_h,
        stride,
        656,
        64,
        UI_PIXEL_FMT_BGRX8888,
        ScrollbarDrawOp::None,
        &mut band,
        &mut brects,
    );
    assert!(bn > 0);
    for y in 698..720usize {
        let b_row = &band[(y - 656) * stride..(y - 656 + 1) * stride];
        let f_row = &full_fb[y * stride..(y + 1) * stride];
        assert_eq!(b_row, f_row, "band mismatch on status bar scanline y={y}");
    }
}

#[test]
fn fullscreen_status_bar_3zone_center_scroll_and_windowed_zero_bar() {
    let mut c = init_console(false);
    // Populate scrollback via repeated lines & scroll up 5 lines to activate Center zone.
    for _ in 0..80 {
        c.scrollback.push_row(c.grid.row_cells(0), PAL_BG);
    }
    assert!(c.set_scroll_offset(5));
    c.paint_pinned_status_bar();

    let bar_row = c.grid.visible_rows() - 1;
    let mut bar_str = String::new();
    let vc = c.grid.visible_cols();
    for col in 0..vc {
        let ch = c
            .grid
            .cell_at(bar_row, col)
            .and_then(|(g, _, _)| char::from_u32(u32::from(g)))
            .unwrap_or(' ');
        bar_str.push(ch);
    }

    // Left zone (resources), Center zone (SCROLL), Right zone (s1/workspace) must not collide.
    let left_idx = bar_str.find("MEM ");
    let center_idx = bar_str.find("SCROLL -5/");
    let right_idx = bar_str.find("s1/workspace");
    assert!(left_idx.is_some() && center_idx.is_some() && right_idx.is_some());
    if let (Some(l), Some(m), Some(r)) = (left_idx, center_idx, right_idx) {
        assert!(
            l < m && m < r,
            "3 zones must appear strictly Left < Center < Right: {bar_str:?}"
        );
        // Verify Center zone uses PAL_TOK_COMMAND accent and Right uses PAL_PATH_FG.
        assert_eq!(
            c.grid.cell_at(bar_row, m).map(|(_, fg, _)| fg),
            Some(PAL_TOK_COMMAND)
        );
        assert_eq!(
            c.grid.cell_at(bar_row, r).map(|(_, fg, _)| fg),
            Some(PAL_PATH_FG)
        );
        assert_eq!(
            c.grid.cell_at(bar_row, l + 4).map(|(_, fg, _)| fg),
            Some(PAL_FG)
        );
    }

    // Windowed UserApplication terminal MUST have 0 bottom status bar!
    let mut win = init_console(true);
    assert_eq!(win.grid.reserved_bottom_rows(), 0);
    win.paint_pinned_status_bar();
    let last_r = win.grid.visible_rows() - 1;
    let mut last_str = String::new();
    for col in 0..win.grid.visible_cols() {
        let ch = win
            .grid
            .cell_at(last_r, col)
            .and_then(|(g, _, _)| char::from_u32(u32::from(g)))
            .unwrap_or(' ');
        last_str.push(ch);
    }
    assert!(
        !last_str.contains("MEM ") && !last_str.contains("s1/workspace"),
        "windowed UserApplication terminal must render 0 bottom bar, got: {last_str:?}"
    );
}
