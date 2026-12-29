//! Zero-telemetry desktop bottom dock bar (`SystemBarDock`, Tier 3) rasterizer for
//! `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_gfx_raster::OpticalIconKind;

use crate::DesktopShellApp;
use crate::pointer::compute_bottom_bar_zones;
use crate::render::{DrawEnv, PX_ACCENT, PX_BAR, PX_BORDER, PX_FG, PX_NO_BORDER, PX_SEL};

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn draw_bottom_bar_band(view: &DesktopShellApp, env: &mut DrawEnv<'_, '_>) {
    let s = env.s;
    let br = view.layout.bottom_bar_rect;
    env.panel(br, PX_BAR, PX_BAR, PX_NO_BORDER);
    env.fill_xywh(br.x, br.y, br.width, 1, PX_BORDER);
    let zones = compute_bottom_bar_zones(&view.layout, view.active_console_count);
    let badge_rect = zones.badge_rect;
    let open = view.quick_menu_open;
    let badge_bg = if open { PX_SEL } else { PX_BAR };
    env.box_rect(
        badge_rect,
        badge_bg,
        if open { PX_ACCENT } else { PX_BORDER },
    );
    let icon_sz = if s > 1 { 32 } else { 20 };
    if badge_rect.height < icon_sz {
        return;
    }
    let badge_y = badge_rect.y + ((badge_rect.height - icon_sz) >> 1);
    env.icon(
        badge_rect.x + 8 * s,
        badge_y,
        icon_sz,
        OpticalIconKind::DesktopBadge,
        open,
    );
    env.text(
        badge_rect.x + 32 * s,
        zones.text_y,
        badge_rect.x + badge_rect.width,
        b"GateOS",
        if open { PX_ACCENT } else { PX_FG },
        badge_bg,
    );

    if !zones.pill_rect.is_empty() && zones.pill_rect.height >= 2 * s {
        let pr = zones.pill_rect;
        env.fill(pr, PX_SEL);
        env.fill_xywh(
            pr.x + (pr.width >> 2),
            pr.y + pr.height - 2 * s,
            pr.width >> 1,
            2 * s,
            PX_ACCENT,
        );
        let mut tbuf = *b"Terminal x0";
        let tlen = if view.active_console_count > 1 {
            tbuf[10] = b'0' + view.active_console_count.min(9);
            11
        } else {
            8
        };
        env.icon(
            pr.x + 8 * s,
            badge_y,
            icon_sz,
            OpticalIconKind::Terminal,
            false,
        );
        env.text(
            pr.x + 32 * s,
            zones.text_y,
            pr.x + pr.width,
            &tbuf[..tlen],
            PX_FG,
            PX_SEL,
        );
    }
}
