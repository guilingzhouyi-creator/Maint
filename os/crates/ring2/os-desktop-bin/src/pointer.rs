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

use crate::{QUICK_MENU_ITEM_COUNT, QuickMenuAction};

pub(crate) const CURSOR_BASE_W: u16 = 10;
pub(crate) const CURSOR_BASE_H: u16 = 14;

/// Shared bottom-bar button geometry (`[GateOS]` badge + optional `[Terminal]` pill).
#[derive(Clone, Copy)]
pub(crate) struct BottomBarHitZones {
    pub badge_rect: DirtyRect,
    pub pill_rect: DirtyRect,
    pub text_y: u16,
}

#[must_use]
pub(crate) fn compute_bottom_bar_zones(
    layout: DesktopViewportLayout,
    active_console_count: u8,
) -> BottomBarHitZones {
    let s = layout.scale_factor.clamp(1, 2);
    let br = layout.bottom_bar_rect;
    let badge_w = 88u16.saturating_mul(s);
    let pill_w = if active_console_count > 0 {
        116u16.saturating_mul(s)
    } else {
        0
    };
    let gap = if pill_w > 0 {
        10u16.saturating_mul(s)
    } else {
        0
    };
    let total_w = badge_w.saturating_add(gap).saturating_add(pill_w);
    let start_x = br.x.saturating_add(br.width.saturating_sub(total_w) / 2);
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
    !r.is_empty()
        && u32::from(px) >= u32::from(r.x)
        && u32::from(px) < r.right()
        && u32::from(py) >= u32::from(r.y)
        && u32::from(py) < r.bottom()
}

/// Hit-test `(px, py)` against the 3-item `Win+X` menu; returns `Some(0 | 1 | 2)`.
#[must_use]
pub(crate) fn hit_test_menu_item(layout: DesktopViewportLayout, px: u16, py: u16) -> Option<u8> {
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
}

impl DesktopPointerState {
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        visible: false,
        prev_buttons: 0,
    };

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
        if (ev.flags & PTR_FLAG_RELATIVE) != 0 {
            let nx = i32::from(self.x).saturating_add(i32::from(ev.dx));
            let ny = i32::from(self.y).saturating_add(i32::from(ev.dy));
            self.x = nx.clamp(0, i32::from(max_x)) as u16;
            self.y = ny.clamp(0, i32::from(max_y)) as u16;
        } else {
            let ax = u32::from(ev.dx.max(0) as u16);
            let ay = u32::from(ev.dy.max(0) as u16);
            self.x = ((ax.saturating_mul(u32::from(fb_w))) / 32_768).min(u32::from(max_x)) as u16;
            self.y = ((ay.saturating_mul(u32::from(fb_h))) / 32_768).min(u32::from(max_y)) as u16;
        }
        let left_now = (ev.buttons & PTR_BTN_LEFT) != 0;
        let left_prev = (self.prev_buttons & PTR_BTN_LEFT) != 0;
        self.prev_buttons = ev.buttons;
        (old_rect, self.cursor_rect(scale), left_now && !left_prev)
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
        KEY_UP => MenuKeyEffect::Select(if menu_selected == 0 {
            (QUICK_MENU_ITEM_COUNT - 1) as u8
        } else {
            menu_selected - 1
        }),
        KEY_DOWN => {
            MenuKeyEffect::Select(((usize::from(menu_selected) + 1) % QUICK_MENU_ITEM_COUNT) as u8)
        }
        KEY_I => MenuKeyEffect::Activate(0),
        KEY_E => MenuKeyEffect::Activate(1),
        KEY_U => MenuKeyEffect::Activate(2),
        KEY_ENTER => MenuKeyEffect::Activate(menu_selected),
        _ => match ev.utf8_scalar {
            0x69 | 0x49 => MenuKeyEffect::Activate(0),
            0x65 | 0x45 => MenuKeyEffect::Activate(1),
            0x75 | 0x55 => MenuKeyEffect::Activate(2),
            _ => MenuKeyEffect::None,
        },
    }
}
