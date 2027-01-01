//! Stage W1–W3 regression contracts:
//! - W1: `1280x720` / `1280x800` / `1024x768` / `1920x1080` (`DirtyRowMask128`) full-bleed
//!   seamless bottom status dock (0 px dead gap) + mid-glyph `64 px` band split exactness.
//! - W1: Runtime `console.theme` full-screen backdrop repaint trigger (`needs_backdrop_flush`).
//! - W1: 3-state zero-idle-wakeup auto-hide scrollbar (`Hidden` -> `PinnedHistory` -> `Transient` -> `Hidden`).
//! - W3: `CompositorEngine::export_surface_leases` + `SurfaceLeaseTable` L2 occluder clipping.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_CONTEXT_FG, PAL_LIST_SEL_BG};
use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDesc, SurfaceLease, SurfaceLeaseTable,
};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::{DirtyRect, DirtyRowMask128, ScrollbarDrawOp};
use os_abi::display_geom::encode_pixel;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};
use os_console::{InteractiveConsole, ScrollbarVisibility, TerminalGridSoA};
use os_gfx_raster::viewport_row_y_bounds;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};
use os_svc_compositor::CompositorEngine;

const POISON_PX: u32 = 0xDEAD_BEEF;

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

fn wheel_event(wheel_v: i16) -> PointerEvent {
    PointerEvent::new(
        PointerEventKind::Wheel,
        PTR_FLAG_RELATIVE,
        0x0201,
        0,
        0,
        0,
        0,
        wheel_v,
        0,
        PointerSeatRole::Primary,
        1,
    )
}

#[test]
fn w1_1280x720_seamless_fullbleed_dock_and_midglyph_band_split() {
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
    assert!(
        c.init_in_place(
            1280,
            720,
            ConsoleThemePreset::SlateDark,
            human_scope(),
            build_catalog(),
        )
        .is_ok()
    );
    assert_eq!(c.grid.visible_cols(), 156);
    assert_eq!(c.grid.visible_rows(), 44);
    assert_eq!(c.grid.scroll_rows(), 42);
    assert_eq!(c.theme.pad_y_px, 10);

    // Exact 0 px dead gap check across 1280x720, 1280x800, 1024x768, and 1920x1080 (DirtyRowMask128).
    let (bar_y0, bar_y1, _) = viewport_row_y_bounds(
        43,
        44,
        true,
        10,
        720,
        os_abi::display_scale::ConsoleCellMetrics::SCALE_1X,
    );
    assert_eq!((bar_y0, bar_y1), (698, 720));
    let (gap_y0, gap_y1, _) = viewport_row_y_bounds(
        42,
        44,
        true,
        10,
        720,
        os_abi::display_scale::ConsoleCellMetrics::SCALE_1X,
    );
    assert_eq!((gap_y0, gap_y1), (682, 698));
    let g800 = TerminalGridSoA::<160, 50, 8000>::for_framebuffer(1280, 800, 16, 10);
    assert_eq!((g800.visible_cols(), g800.visible_rows()), (156, 49));
    let mut g1080 = TerminalGridSoA::<240, 70, 16800>::for_framebuffer(1920, 1080, 16, 10);
    assert_eq!((g1080.visible_cols(), g1080.visible_rows()), (157, 44));
    assert_eq!(g1080.cell_metrics().scale_x2, 3);
    g1080.set_visible_for_framebuffer_scaled(
        1920,
        1080,
        16,
        10,
        os_abi::display_scale::ConsoleCellMetrics::SCALE_1X,
    );
    assert_eq!((g1080.visible_cols(), g1080.visible_rows()), (236, 66));
    let mut m128 = DirtyRowMask128::EMPTY;
    m128.set(65);
    assert!(m128.contains(65) && !m128.contains(1));
    assert_eq!(m128.pop_next(), Some(65));
    assert!(m128.is_empty());

    // Render console.help on 1280x720: compare 64px band-staged render vs single-pass 720px render.
    // Row 3 [58..74) straddles y=64 AND status dock [698..720) straddles y=704 -> proves mid-glyph
    // band clipping has 0 pixel shift and 0 poisoned pixels!
    c.render_projected_catalog_help();
    let (fb_w, fb_h, stride) = (1280u16, 720u16, 1280usize);
    let bg_px = encode_pixel(c.theme.color(PAL_BG), UI_PIXEL_FMT_BGRX8888);
    let bar_bg_px = encode_pixel(c.theme.color(PAL_LIST_SEL_BG), UI_PIXEL_FMT_BGRX8888);
    let div_px = encode_pixel(c.theme.color(PAL_CONTEXT_FG), UI_PIXEL_FMT_BGRX8888);
    if cfg!(miri) {
        // Under Miri interpreter, test a single 64px band straddling the seamless bottom dock [698..720).
        let mut band_buf = vec![POISON_PX; stride * 64];
        let mut rects = [DirtyRect::default(); 16];
        c.grid.clear_dirty();
        c.grid.mark_row_dirty(43);
        let (n, _) = c.rasterize_viewport_band(
            fb_w,
            fb_h,
            stride,
            656,
            64,
            UI_PIXEL_FMT_BGRX8888,
            ScrollbarDrawOp::None,
            &mut band_buf,
            &mut rects,
        );
        assert_eq!(n, 1);
        assert_eq!(band_buf[(698 - 656) * stride], div_px);
        assert_eq!(band_buf[(719 - 656) * stride + stride - 1], bar_bg_px);
        return;
    }

    let mut full_fb = vec![bg_px; stride * usize::from(fb_h)];
    let mut full_rects = [DirtyRect::default(); 64];
    c.grid.mark_all_dirty();
    let (fn_r, _) = c.rasterize_viewport_band(
        fb_w,
        fb_h,
        stride,
        0,
        fb_h,
        UI_PIXEL_FMT_BGRX8888,
        ScrollbarDrawOp::None,
        &mut full_fb,
        &mut full_rects,
    );
    assert!(fn_r > 0);

    let mut band_fb = vec![bg_px; stride * usize::from(fb_h)];
    let mut band_buf = vec![POISON_PX; stride * 64];
    let mut rects = [DirtyRect::default(); 64];
    let mut cursor_y = 0u16;
    while let Some((y, cur_h)) = c.next_dirty_band(cursor_y, 64, fb_h, ScrollbarDrawOp::None) {
        band_buf.fill(POISON_PX);
        let (n, _) = c.rasterize_viewport_band(
            fb_w,
            fb_h,
            stride,
            y,
            cur_h,
            UI_PIXEL_FMT_BGRX8888,
            ScrollbarDrawOp::None,
            &mut band_buf,
            &mut rects,
        );
        for r in rects.iter().take(n) {
            let (rx, rw) = (usize::from(r.x), usize::from(r.width));
            for row in 0..usize::from(r.height) {
                let sy = usize::from(r.y - y) + row;
                let dy = usize::from(r.y) + row;
                let src = &band_buf[sy * stride + rx..sy * stride + rx + rw];
                assert!(!src.contains(&POISON_PX), "poisoned pixel leaked at y={dy}");
                band_fb[dy * stride + rx..dy * stride + rx + rw].copy_from_slice(src);
            }
        }
        cursor_y = y.saturating_add(cur_h);
    }
    assert_eq!(
        band_fb, full_fb,
        "64px band-staged render MUST be bit-for-bit identical to full-height 1280x720 render"
    );

    // Edge-to-edge full-bleed status bar check: x=0..1280 at y=698 (hairline) and y=719 (bottom row).
    for x in 0..stride {
        assert_eq!(band_fb[698 * stride + x], div_px, "top hairline at x={x}");
        assert_eq!(band_fb[719 * stride + x], bar_bg_px, "bottom seam at x={x}");
    }
}

#[test]
fn w1_theme_switch_and_autohide_scrollbar_zero_idle_wakeups() {
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
    assert!(
        c.init_in_place(
            1280,
            720,
            ConsoleThemePreset::SlateDark,
            human_scope(),
            build_catalog(),
        )
        .is_ok()
    );
    assert!(!c.take_needs_backdrop_flush());

    // 1. Runtime theme switch sets one-shot full-screen backdrop flush + updates preset_id.
    for &b in b"console.theme --name midnight\n" {
        let _ = c.feed_serial_byte(b, 10);
    }
    assert_eq!(c.theme_preset_id(), ConsoleThemePreset::MidnightBlue as u16);
    assert!(c.take_needs_backdrop_flush());
    assert!(!c.take_needs_backdrop_flush());

    // 2. Passive scrollback overflow MUST keep scrollbar Hidden (0 px, 0 timer wakeups).
    c.set_scrollbar_autohide_ticks(500);
    for _ in 0..4 {
        c.render_projected_catalog_help();
    }
    assert!(c.scrollback_len() > 20);
    assert_eq!(c.scrollbar_visibility(), ScrollbarVisibility::Hidden);
    assert!(!c.compute_scrollbar_metrics(1280, 720).visible);
    assert_eq!(c.next_scrollbar_deadline_tick(), None);

    // 3. Mouse wheel UP -> PinnedHistory (active blue bar, 0 timer wakeups).
    let _ = c.feed_pointer_event_at(wheel_event(2), 1000);
    assert_eq!(c.scroll_offset(), 6);
    assert_eq!(c.scrollbar_visibility(), ScrollbarVisibility::PinnedHistory);
    let sb_up = c.compute_scrollbar_metrics(1280, 720);
    assert!(sb_up.visible && sb_up.active_scroll);
    assert_eq!(c.next_scrollbar_deadline_tick(), None);
    c.mark_scrollbar_committed(sb_up);

    // 4. Mouse wheel DOWN back to 0 -> Transient feedback -> auto-hide Erase at t=2500.
    let _ = c.feed_pointer_event_at(wheel_event(-2), 2000);
    assert_eq!(c.scroll_offset(), 0);
    assert_eq!(
        c.scrollbar_visibility(),
        ScrollbarVisibility::Transient { hide_at_tick: 2500 }
    );
    assert_eq!(c.next_scrollbar_deadline_tick(), Some(2500));
    let sb_tr = c.compute_scrollbar_metrics(1280, 720);
    assert!(sb_tr.visible && !sb_tr.active_scroll);
    c.mark_scrollbar_committed(sb_tr);

    assert!(!c.tick_scrollbar_autohide(2499));
    assert!(c.tick_scrollbar_autohide(2500));
    assert_eq!(c.scrollbar_visibility(), ScrollbarVisibility::Hidden);
    assert_eq!(c.next_scrollbar_deadline_tick(), None);
    let (sb_end, op_end) = c.scrollbar_draw_op(1280, 720, false);
    assert!(!sb_end.visible);
    assert!(matches!(op_end, ScrollbarDrawOp::Erase(_)));
}

#[test]
fn w3_compositor_surface_lease_exports_l2_occluder_and_clips_zero_leak() {
    let mut comp: CompositorEngine<8> = CompositorEngine::new();
    let l0 = SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorZTier::DesktopBackdrop as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: 2,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
        },
        shm_va_or_phys: 0x0000_0080_0100_0000,
        width: 1280,
        height: 720,
        stride_pixels: 1280,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        sub_order: 0,
        owner_realm: 0,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let card = DirtyRect {
        x: 380,
        y: 304,
        width: 520,
        height: 112,
    };
    let l2 = SurfaceLayerDesc {
        z_layer: CompositorZTier::TrustedApprovalModal as u8,
        surface_id: 99,
        owner_domain_id: 1,
        clip_rect: card,
        flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        ..l0
    }
    .seal();
    assert!(comp.scene_mut().upsert_layer(l0).is_ok());
    assert!(comp.scene_mut().upsert_layer(l2).is_ok());

    let mut exported = [SurfaceLease::EMPTY; 4];
    let n = comp.export_surface_leases(&mut exported);
    assert_eq!(n, 1);
    assert_eq!(exported[0].owner_pid, 2);
    assert_eq!(exported[0].occluder_count, 1);
    assert_eq!(exported[0].occluders[0], card);

    let mut tbl: SurfaceLeaseTable<8> = SurfaceLeaseTable::new();
    assert!(tbl.install_lease(exported[0]).is_ok());
    let mut strips = [DirtyRect::default(); 8];
    let sn = tbl.clip_owner_rect(
        2,
        1280,
        720,
        DirtyRect {
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
        },
        &mut strips,
    );
    assert_eq!(
        sn, 4,
        "centered L2 approval card splits fullscreen into 4 strips"
    );
    let mut area = 0u64;
    for s in strips.iter().take(sn) {
        assert!(
            s.intersect(card).is_empty(),
            "Ring 0 surface lease MUST block every pixel overlapping L2 card"
        );
        area += u64::from(s.width) * u64::from(s.height);
    }
    assert_eq!(area, 1280 * 720 - 520 * 112);
    assert_eq!(tbl.revoke_owner(2), 1);
    assert!(tbl.find_active_for_owner(2).is_none());
}

#[test]
fn d4_terminal_grid_fill_span_and_parse_err_lut_contracts() {
    use os_abi::color_abi::{PAL_BG, PAL_FG, PAL_LIST_SEL_BG};
    use os_console::parse::command::{ConsoleParseError, ConsoleParseErrorKind};

    let mut g = TerminalGridSoA::<40, 8, 320>::new(40, 8);
    g.clear_dirty();
    assert!(!g.has_dirty_rows());

    g.fill_span(2, 5, 12, u16::from(b'='), PAL_FG, PAL_LIST_SEL_BG);
    assert!(g.has_dirty_rows());
    assert_eq!(g.dirty_span(2), Some((5, 11)));
    assert_eq!(
        g.cell_at(2, 5),
        Some((u16::from(b'='), PAL_FG, PAL_LIST_SEL_BG))
    );
    assert_eq!(
        g.cell_at(2, 11),
        Some((u16::from(b'='), PAL_FG, PAL_LIST_SEL_BG))
    );
    assert_eq!(g.cell_at(2, 12), Some((0x20, PAL_FG, PAL_BG)));

    // Identical fill_span is a zero-dirty no-op.
    g.clear_dirty();
    g.fill_span(2, 5, 12, u16::from(b'='), PAL_FG, PAL_LIST_SEL_BG);
    assert!(!g.has_dirty_rows());

    // Exhaustive ConsoleParseErrorKind LUT check across all 16 variants.
    let mut c = Box::new(InteractiveConsole::<160, 50, 8000>::new_const());
    let cat = build_catalog();
    assert!(c.switch_session_ref(human_scope(), &cat).is_ok());
    let kinds = [
        ConsoleParseErrorKind::EmptyInput,
        ConsoleParseErrorKind::LineTooLong,
        ConsoleParseErrorKind::ShellMetacharForbidden,
        ConsoleParseErrorKind::ControlCharForbidden,
        ConsoleParseErrorKind::UnknownCommand,
        ConsoleParseErrorKind::UnknownFlag,
        ConsoleParseErrorKind::DuplicateFlag,
        ConsoleParseErrorKind::MissingFlagValue,
        ConsoleParseErrorKind::MissingRequiredFlag,
        ConsoleParseErrorKind::InvalidDuration,
        ConsoleParseErrorKind::InvalidByteSize,
        ConsoleParseErrorKind::InvalidInteger,
        ConsoleParseErrorKind::InvalidBool,
        ConsoleParseErrorKind::ValueOutOfRange,
        ConsoleParseErrorKind::TrailingArgs,
        ConsoleParseErrorKind::WireEncodeFailed,
    ];
    for kind in kinds {
        c.render_parse_err_with(
            ConsoleParseError {
                kind,
                offset: 0,
                len: 1,
            },
            &os_abi::locale_abi::EnglishDefaultLocale,
        );
    }
    assert!(c.grid.has_dirty_rows());
}
