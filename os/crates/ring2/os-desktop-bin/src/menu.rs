//! Bottom-left `SystemPopup` (Tier 5) 3-item `Win+X` quick-link menu rasterizer for
//! `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap), aligned with
//! `gateos-menu.svg`.

use os_gfx_raster::OpticalIconKind;

use crate::render::{
    DrawEnv, PX_ACCENT, PX_BORDER, PX_CAP_BG, PX_CAP_BORDER, PX_FG, PX_MENU, PX_MENU_BOT, PX_SEL,
};
use crate::{DesktopShellApp, QUICK_MENU_ITEM_COUNT};

const MENU_TEXT: &[u8] = b"TerminalExit DesktopShut Down";
const MENU_META: [(u8, u8, u8, OpticalIconKind); QUICK_MENU_ITEM_COUNT] = [
    (0, 8, b'I', OpticalIconKind::Terminal),
    (8, 12, b'E', OpticalIconKind::ExitDesktop),
    (20, 9, b'U', OpticalIconKind::PowerOff),
];

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn draw_quick_menu_band(view: &DesktopShellApp, env: &mut DrawEnv<'_, '_>) {
    let s = env.s;
    let mr = view.layout.quick_menu_rect;
    env.panel(mr, PX_MENU, PX_MENU_BOT, PX_BORDER as u8);
    let pad = 8 * s;
    let icon_sz = if s > 1 { 32 } else { 20 };
    let cap_sz = 21 * s;
    if mr.width < 41 * s || mr.height < 81 * s {
        return;
    }
    let row_h = (mr.height - pad * 2) / (QUICK_MENU_ITEM_COUNT as u16);
    let ix = mr.x + pad;
    let iw = mr.width - pad * 2;
    let ih = row_h - 2;
    let cap_x = ix + iw - cap_sz - 8 * s;
    let icon_dy = (ih - icon_sz) >> 1;
    let text_dy = (ih - 16 * s) >> 1;
    let cap_dy = (ih - cap_sz) >> 1;
    let mut row_y = mr.y + pad;
    for (i, &(off, len, key, kind)) in MENU_META.iter().enumerate() {
        let is_sel = usize::from(view.menu_selected) == i;
        let row_bg = if is_sel { PX_SEL } else { PX_MENU };
        if is_sel {
            env.fill_xywh(ix, row_y, iw, ih, row_bg);
            env.fill_xywh(ix, row_y + 4 * s, 3 * s, ih - 8 * s, PX_ACCENT);
        }
        env.icon(ix + 10 * s, row_y + icon_dy, icon_sz, kind, is_sel);
        let label = MENU_TEXT
            .get(usize::from(off)..usize::from(off + len))
            .unwrap_or(b"");
        env.text(
            ix + 36 * s,
            row_y + text_dy,
            cap_x - 4 * s,
            label,
            PX_FG,
            row_bg,
        );
        let cy = row_y + cap_dy;
        env.box_xywh(cap_x, cy, cap_sz, cap_sz, PX_CAP_BG, PX_CAP_BORDER);
        env.text(
            cap_x + 6 * s,
            cy + 2 * s,
            cap_x + cap_sz,
            &[key],
            PX_FG,
            PX_CAP_BG,
        );
        row_y += row_h;
    }
}
