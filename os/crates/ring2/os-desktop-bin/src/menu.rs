//! Bottom-left `SystemPopup` (Tier 5) 3-item `Win+X` quick-link menu rasterizer for
//! `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::display_abi::DirtyRect;
use os_user_rt::app::FrameBandContext;

use crate::render::{DesktopPx, blend_ctx, fill_ctx, fill_xywh, stroke_ctx, text_ctx};
use crate::{DesktopShellApp, QUICK_MENU_ITEM_COUNT};

const MENU_LABELS: [&str; QUICK_MENU_ITEM_COUNT] = [
    "Terminal          [I]",
    "Exit Desktop      [E]",
    "Shut Down         [U]",
];

pub(crate) fn draw_quick_menu_band(
    view: &DesktopShellApp,
    ctx: &mut FrameBandContext<'_>,
    s: u16,
    p: &DesktopPx,
) {
    let mr = view.layout.quick_menu_rect;
    blend_ctx(ctx, mr, p.menu, p);
    stroke_ctx(ctx, mr, s, p.border);
    let pad = 8 * s;
    let row_h = (mr.height.saturating_sub(pad * 2)) / (QUICK_MENU_ITEM_COUNT as u16);
    for (i, label) in MENU_LABELS.iter().enumerate() {
        let ry = mr.y + pad + row_h * (i as u16);
        let ir = DirtyRect {
            x: mr.x + pad / 2,
            y: ry,
            width: mr.width.saturating_sub(pad),
            height: row_h.saturating_sub(2),
        };
        let is_sel = usize::from(view.menu_selected) == i;
        let row_bg = if is_sel { p.sel } else { p.menu };
        if is_sel {
            fill_ctx(ctx, ir, row_bg);
            fill_xywh(
                ctx,
                ir.x,
                ir.y + 4,
                3 * s,
                ir.height.saturating_sub(8),
                p.accent,
            );
        }
        text_ctx(
            ctx,
            ir.x + 12 * s,
            ry + ir.height.saturating_sub(16 * s) / 2,
            ir.x + ir.width,
            label.as_bytes(),
            if is_sel { p.accent } else { p.fg },
            row_bg,
            s,
        );
    }
}
