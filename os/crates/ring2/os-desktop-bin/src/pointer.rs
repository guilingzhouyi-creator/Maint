//! Software cursor state and SSOT hit-testing geometry for `DesktopShellApp`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::{
    KEY_DOWN, KEY_E, KEY_ENTER, KEY_ESC, KEY_I, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SUPER,
    KEY_U, KEY_UP, KEY_X,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::DesktopViewportLayout;
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pointer_abi::{PTR_BTN_LEFT, PTR_FLAG_RELATIVE, PointerEvent};
use os_abi::{UiActionIntent, UiActionSource, UiLayoutEpoch, UiNodeId};
use os_gfx_raster::{BreakpointClass, CaptureCancelReason, PointerCaptureFsm};

use crate::{QUICK_MENU_ITEM_COUNT, QuickMenuAction};

pub(crate) const CURSOR_BASE_W: u16 = 10;
pub(crate) const CURSOR_BASE_H: u16 = 14;

const CURSOR_OUTLINE: [u16; 14] = [
    0x001, 0x003, 0x007, 0x00F, 0x01F, 0x03F, 0x07F, 0x0FF, 0x1FF, 0x03F, 0x06B, 0x0C3, 0x180,
    0x180,
];
const CURSOR_FILL: [u16; 14] = [
    0x000, 0x000, 0x002, 0x006, 0x00E, 0x01E, 0x03E, 0x07E, 0x0FE, 0x01E, 0x022, 0x040, 0x000,
    0x000,
];

// ALLOW_REASON: zero-heap bare-metal band rasterizer passes explicit surface bounds and pixels.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_pointer_cursor_band(
    cursor_x: u16,
    cursor_y: u16,
    surface: &mut [u32],
    fb_w: u16,
    fb_stride: usize,
    band_y_origin: u16,
    band_height_px: u16,
    s: u16,
    outline_px: u32,
    fill_px: u32,
) {
    let band_y0 = usize::from(band_y_origin);
    let band_y1 = band_y0.saturating_add(usize::from(band_height_px));
    let (cy, cx, scale, fb_wu) = (
        usize::from(cursor_y),
        usize::from(cursor_x),
        usize::from(s),
        usize::from(fb_w),
    );
    if cy >= band_y1 || cy.saturating_add(14 * scale) <= band_y0 {
        return;
    }
    for (row, (&omask, &fmask)) in CURSOR_OUTLINE.iter().zip(CURSOR_FILL.iter()).enumerate() {
        for sy in 0..scale {
            let py = cy.saturating_add(row * scale + sy);
            if py < band_y0 || py >= band_y1 {
                continue;
            }
            let row_off = (py - band_y0).saturating_mul(fb_stride);
            for col in 0..10usize {
                let bit = 1u16 << col;
                let px_val = if (fmask & bit) != 0 {
                    fill_px
                } else if (omask & bit) != 0 {
                    outline_px
                } else {
                    continue;
                };
                for sx in 0..scale {
                    let px = cx.saturating_add(col * scale + sx);
                    if px < fb_wu
                        && let Some(dst) = surface.get_mut(row_off + px)
                    {
                        *dst = px_val;
                    }
                }
            }
        }
    }
}

/// Shared hit-test target identifier (`1`=badge, `2`=terminal pill, `10+i`=quick menu item).
pub(crate) fn hit_test_desktop_target(
    layout: &DesktopViewportLayout,
    quick_menu_open: bool,
    bottom_bar_visible: bool,
    active_console_count: u8,
    px: u16,
    py: u16,
) -> Option<u32> {
    if quick_menu_open {
        hit_test_menu_item(layout, px, py).map(|idx| 10 + u32::from(idx))
    } else if bottom_bar_visible {
        let zones = compute_bottom_bar_zones(layout, active_console_count);
        if rect_contains(zones.badge_rect, px, py) {
            Some(1)
        } else if rect_contains(zones.pill_rect, px, py) {
            Some(2)
        } else {
            None
        }
    } else {
        None
    }
}

/// Shared bottom-bar button geometry (`[GateOS]` badge + optional `[Terminal]` pill).
#[derive(Clone, Copy)]
pub(crate) struct BottomBarHitZones {
    pub badge_rect: DirtyRect,
    pub pill_rect: DirtyRect,
    pub text_y: u16,
}

#[must_use]
pub(crate) fn compute_bottom_bar_zones(
    layout: &DesktopViewportLayout,
    active_console_count: u8,
) -> BottomBarHitZones {
    let s = layout.scale_factor.clamp(1, 2);
    let br = layout.bottom_bar_rect;
    let badge_w = 108u16.saturating_mul(s);
    let pill_w = if active_console_count > 0 {
        140u16.saturating_mul(s)
    } else {
        0
    };
    let gap = if pill_w > 0 {
        10u16.saturating_mul(s)
    } else {
        0
    };
    let total_w = badge_w.saturating_add(gap).saturating_add(pill_w);
    let bp = BreakpointClass::from_width(br.width);
    let start_x = if bp.dock_align_left() {
        br.x.saturating_add(8u16.saturating_mul(s))
    } else {
        br.x.saturating_add(br.width.saturating_sub(total_w) / 2)
    };
    let pad_v = 5u16.saturating_mul(s);
    let btn_h = br.height.saturating_sub(pad_v.saturating_mul(2)).max(16);
    let btn_y = br.y.saturating_add(pad_v);
    let text_y = btn_y.saturating_add(btn_h.saturating_sub(16u16.saturating_mul(s)) / 2);
    let badge_rect = DirtyRect {
        x: start_x,
        y: btn_y,
        width: badge_w,
        height: btn_h,
    };
    let pill_rect = if pill_w > 0 {
        DirtyRect {
            x: start_x.saturating_add(badge_w).saturating_add(gap),
            y: btn_y,
            width: pill_w,
            height: btn_h,
        }
    } else {
        DirtyRect::default()
    };
    BottomBarHitZones {
        badge_rect,
        pill_rect,
        text_y,
    }
}

#[inline]
#[must_use]
pub(crate) fn rect_contains(r: DirtyRect, px: u16, py: u16) -> bool {
    px >= r.x && py >= r.y && u32::from(px) < r.right() && u32::from(py) < r.bottom()
}

/// Hit-test `(px, py)` against the 3-item `Win+X` menu; returns `Some(0 | 1 | 2)`.
#[must_use]
pub(crate) fn hit_test_menu_item(layout: &DesktopViewportLayout, px: u16, py: u16) -> Option<u8> {
    let mr = layout.quick_menu_rect;
    if !rect_contains(mr, px, py) {
        return None;
    }
    let s = layout.scale_factor.clamp(1, 2);
    let pad = 8u16.saturating_mul(s);
    let inner_y = py.saturating_sub(mr.y.saturating_add(pad));
    let row_h = (mr.height.saturating_sub(pad.saturating_mul(2))) / (QUICK_MENU_ITEM_COUNT as u16);
    if row_h == 0 {
        return None;
    }
    let idx = inner_y / row_h;
    (usize::from(idx) < QUICK_MENU_ITEM_COUNT).then_some(idx as u8)
}

/// Software cursor state tracked by `DesktopShellApp` (lives in `.bss`).
#[derive(Clone, Copy)]
pub(crate) struct DesktopPointerState {
    pub x: u16,
    pub y: u16,
    pub visible: bool,
    pub prev_buttons: u8,
    pub capture: PointerCaptureFsm,
}

impl DesktopPointerState {
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        visible: false,
        prev_buttons: 0,
        capture: PointerCaptureFsm::ZERO,
    };

    #[inline]
    pub fn cancel_capture(&mut self, reason: CaptureCancelReason) {
        self.capture.cancel(reason);
    }

    #[must_use]
    pub fn cursor_rect(&self, scale: u16) -> DirtyRect {
        let s = scale.clamp(1, 3);
        DirtyRect {
            x: self.x,
            y: self.y,
            width: CURSOR_BASE_W.saturating_mul(s),
            height: CURSOR_BASE_H.saturating_mul(s),
        }
    }

    /// Update pointer position and return `(old_rect, new_rect, left_click_edge)`.
    pub fn apply_event(
        &mut self,
        ev: PointerEvent,
        fb_w: u16,
        fb_h: u16,
        scale: u16,
    ) -> (DirtyRect, DirtyRect, bool) {
        let old_rect = if self.visible {
            self.cursor_rect(scale)
        } else {
            DirtyRect::default()
        };
        if !self.visible {
            self.x = fb_w / 2;
            self.y = fb_h / 2;
            self.visible = true;
        }
        let max_x = fb_w.saturating_sub(1);
        let max_y = fb_h.saturating_sub(1);
        let step_coord = |cur: u16, d: i16, dim: u16, hi: u16, rel: bool| -> u16 {
            if rel {
                i32::from(cur)
                    .saturating_add(i32::from(d))
                    .clamp(0, i32::from(hi)) as u16
            } else {
                ((u32::from(d.max(0) as u16).saturating_mul(u32::from(dim))) >> 15)
                    .min(u32::from(hi)) as u16
            }
        };
        let rel = (ev.flags & PTR_FLAG_RELATIVE) != 0;
        self.x = step_coord(self.x, ev.dx, fb_w, max_x, rel);
        self.y = step_coord(self.y, ev.dy, fb_h, max_y, rel);
        let left_now = (ev.buttons & PTR_BTN_LEFT) != 0;
        let left_prev = (self.prev_buttons & PTR_BTN_LEFT) != 0;
        self.prev_buttons = ev.buttons;
        (old_rect, self.cursor_rect(scale), left_now && !left_prev)
    }

    /// Full capture-aware pointer step (`flags`: bit0=menu_open, bit1=bar_vis, bit2=focused, bit3=enabled).
    // ALLOW_REASON: zero-alloc desktop pointer step avoids wrapper struct.
    #[allow(clippy::too_many_arguments)]
    pub fn step_pointer_fsm(
        &mut self,
        ev: PointerEvent,
        layout: &DesktopViewportLayout,
        fb_w: u16,
        fb_h: u16,
        scale: u16,
        active_console_count: u8,
        flags: u8,
        layout_epoch: UiLayoutEpoch,
        pending_intent: &mut UiActionIntent,
    ) -> (DirtyRect, DirtyRect, Option<u8>, bool, QuickMenuAction) {
        let quick_menu_open = (flags & 1) != 0;
        let bottom_bar_visible = (flags & 2) != 0;
        let session_active = (flags & 4) != 0;
        let target_enabled = (flags & 8) != 0;
        let left_prev = (self.prev_buttons & PTR_BTN_LEFT) != 0;
        let (old_r, new_r, pressed_edge) = self.apply_event(ev, fb_w, fb_h, scale);
        let released_edge = left_prev && (self.prev_buttons & PTR_BTN_LEFT) == 0;
        let hit = hit_test_desktop_target(
            layout,
            quick_menu_open,
            bottom_bar_visible,
            active_console_count,
            self.x,
            self.y,
        );
        let hover = hit.and_then(|t| (t >= 10).then_some((t - 10) as u8));
        let (mut toggle, mut act) = (false, QuickMenuAction::None);
        if pressed_edge {
            *pending_intent = UiActionIntent::ZERO;
            if let Some(tid) = hit {
                if self
                    .capture
                    .on_press(tid, false, session_active, target_enabled)
                {
                    *pending_intent = UiActionIntent::new(
                        UiNodeId(tid),
                        layout_epoch,
                        tid as u16,
                        UiActionSource::Pointer,
                        0,
                    );
                }
            } else {
                toggle = quick_menu_open;
            }
        } else if released_edge {
            let intent = core::mem::replace(pending_intent, UiActionIntent::ZERO);
            let tid = self
                .capture
                .on_release(hit)
                .filter(|_| intent.matches_layout(layout_epoch))
                .unwrap_or(0);
            toggle = tid == 1;
            act = match tid {
                2 => QuickMenuAction::FocusConsole,
                10..=12 => menu_idx_to_action((tid - 10) as u8),
                _ => QuickMenuAction::None,
            };
        }
        (old_r, new_r, hover, toggle, act)
    }
}

#[inline]
#[must_use]
pub(crate) const fn menu_idx_to_action(idx: u8) -> QuickMenuAction {
    match idx {
        0 => QuickMenuAction::LaunchConsole,
        1 => QuickMenuAction::LeaveDesktop,
        2 => QuickMenuAction::PowerHalt,
        _ => QuickMenuAction::None,
    }
}

pub(crate) enum MenuKeyEffect {
    None,
    ToggleMenu,
    Select(u8),
    Activate(u8),
}

/// Pure keyboard decoder for the 3-item `Win+X` / `Alt+X` quick-link menu.
#[must_use]
pub(crate) fn decode_menu_key(
    quick_menu_open: bool,
    menu_selected: u8,
    ev: KeyEvent,
) -> MenuKeyEffect {
    if ev.action != KeyAction::Press as u8 {
        return MenuKeyEffect::None;
    }
    let has_alt_or_super =
        (ev.modifiers & (KEY_MOD_ALT | KEY_MOD_SUPER)) != 0 && (ev.modifiers & KEY_MOD_CTRL) == 0;
    if ev.keycode == KEY_MENU || (ev.keycode == KEY_X && has_alt_or_super) {
        return MenuKeyEffect::ToggleMenu;
    }
    if !quick_menu_open {
        return MenuKeyEffect::None;
    }
    match ev.keycode {
        KEY_ESC => MenuKeyEffect::ToggleMenu,
        KEY_UP => MenuKeyEffect::Select((menu_selected + 2) % 3),
        KEY_DOWN => MenuKeyEffect::Select((menu_selected + 1) % 3),
        KEY_I => MenuKeyEffect::Activate(0),
        KEY_E => MenuKeyEffect::Activate(1),
        KEY_U => MenuKeyEffect::Activate(2),
        KEY_ENTER => MenuKeyEffect::Activate(menu_selected),
        _ => match ev.utf8_scalar | 0x20 {
            0x69 => MenuKeyEffect::Activate(0),
            0x65 => MenuKeyEffect::Activate(1),
            0x75 => MenuKeyEffect::Activate(2),
            _ => MenuKeyEffect::None,
        },
    }
}
