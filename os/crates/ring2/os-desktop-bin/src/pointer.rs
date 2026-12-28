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
use os_gfx_raster::{
    BreakpointClass, CaptureCancelReason, CursorShape, PointerBallisticsQ16, PointerCaptureFsm,
};

use crate::{QUICK_MENU_ITEM_COUNT, QuickMenuAction};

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

#[cfg_attr(target_os = "none", inline(never))]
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

#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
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
    pub visible: bool,
    pub prev_buttons: u8,
    pub shape: CursorShape,
    pub ballistics: PointerBallisticsQ16,
    pub capture: PointerCaptureFsm,
}

impl DesktopPointerState {
    pub const ZERO: Self = Self {
        visible: false,
        prev_buttons: 0,
        shape: CursorShape::Arrow,
        ballistics: PointerBallisticsQ16::ZERO,
        capture: PointerCaptureFsm::ZERO,
    };

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn cancel_capture(&mut self, reason: CaptureCancelReason) {
        self.capture.cancel(reason);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn cursor_rect(&self, scale: u16) -> DirtyRect {
        let (x, y) = self.ballistics.pixel_pos();
        self.shape.bounds_rect(x, y, scale)
    }

    /// Update pointer position via Q16.16 ballistics and return `(old_rect, left_click_edge)`.
    fn apply_event(
        &mut self,
        ev: PointerEvent,
        fb_w: u16,
        fb_h: u16,
        scale: u16,
    ) -> (DirtyRect, bool) {
        let old_rect = if self.visible {
            self.cursor_rect(scale)
        } else {
            DirtyRect::default()
        };
        self.visible = true;
        let rel = (ev.flags & PTR_FLAG_RELATIVE) != 0;
        let _ = self.ballistics.apply_delta(ev.dx, ev.dy, rel, fb_w, fb_h);
        let left_now = (ev.buttons & PTR_BTN_LEFT) != 0;
        let left_prev = (self.prev_buttons & PTR_BTN_LEFT) != 0;
        self.prev_buttons = ev.buttons;
        (old_rect, left_now && !left_prev)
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
        let (old_r, pressed_edge) = self.apply_event(ev, fb_w, fb_h, scale);
        let released_edge = left_prev && (self.prev_buttons & PTR_BTN_LEFT) == 0;
        let (px, py) = self.ballistics.pixel_pos();
        let hit = hit_test_desktop_target(
            layout,
            quick_menu_open,
            bottom_bar_visible,
            active_console_count,
            px,
            py,
        );
        self.shape = if hit.is_some() {
            CursorShape::PointerHand
        } else {
            CursorShape::Arrow
        };
        let new_r = self.cursor_rect(scale);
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
