//! Zero-telemetry desktop bottom dock bar (`SystemBarDock`, Tier 3) rasterizer for
//! `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_gfx_raster::OpticalIconKind;
use os_user_rt::app::FrameBandContext;

use crate::DesktopShellApp;
use crate::pointer::compute_bottom_bar_zones;
use crate::render::{DesktopPx, blend_ctx, fill_ctx, fill_xywh, icon_ctx, stroke_ctx, text_ctx};

pub(crate) fn draw_bottom_bar_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    p: &DesktopPx,
) {
    let br = view.layout.bottom_bar_rect;
    blend_ctx(ctx, br, p.bar, p);
    fill_xywh(ctx, br.x, br.y, br.width, 1, p.border);
    let zones = compute_bottom_bar_zones(&view.layout, view.active_console_count);
    let badge_rect = zones.badge_rect;
    let badge_bg = if view.quick_menu_open { p.sel } else { p.bar };
    fill_ctx(ctx, badge_rect, badge_bg);
    stroke_ctx(
        ctx,
        badge_rect,
        1,
        if view.quick_menu_open {
            p.accent
        } else {
            p.border
        },
    );
    let icon_sz = os_gfx_raster::snap_optical_icon_size(20 * s);
    let badge_y = badge_rect.y + badge_rect.height.saturating_sub(icon_sz) / 2;
    icon_ctx(
        ctx,
        badge_rect.x + 8 * s,
        badge_y,
        icon_sz,
        OpticalIconKind::DesktopBadge,
        view.quick_menu_open,
        p,
    );
    text_ctx(
        ctx,
        badge_rect.x + 32 * s,
        zones.text_y,
        badge_rect.x + badge_rect.width,
        b"GateOS",
        if view.quick_menu_open { p.accent } else { p.fg },
        badge_bg,
        s,
    );

    if !zones.pill_rect.is_empty() {
        let pr = zones.pill_rect;
        fill_ctx(ctx, pr, p.sel);
        fill_xywh(
            ctx,
            pr.x + pr.width / 4,
            pr.y + pr.height.saturating_sub(2 * s),
            pr.width / 2,
            2 * s,
            p.accent,
        );
        let mut tbuf = *b"Terminal x0";
        let tlen = if view.active_console_count > 1 {
            tbuf[10] = b'0' + view.active_console_count.min(9);
            11
        } else {
            8
        };
        icon_ctx(
            ctx,
            pr.x + 8 * s,
            badge_y,
            icon_sz,
            OpticalIconKind::Terminal,
            false,
            p,
        );
        text_ctx(
            ctx,
            pr.x + 32 * s,
            zones.text_y,
            pr.x + pr.width,
            &tbuf[..tlen],
            p.fg,
            p.sel,
            s,
        );
    }
}
