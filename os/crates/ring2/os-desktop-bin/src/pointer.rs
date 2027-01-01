//! Software cursor state and SSOT hit-testing geometry for `DesktopShellApp`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::{
    KEY_DOWN, KEY_E, KEY_ENTER, KEY_ESC, KEY_I, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SUPER,
    KEY_U, KEY_UP, KEY_X,
};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::{DesktopBottomBarZones, DesktopViewportLayout};
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pointer_abi::{PTR_BTN_LEFT, PTR_FLAG_RELATIVE, PointerEvent};
use os_abi::{UiActionIntent, UiActionSource, UiNodeId};
use os_gfx_raster::{CaptureCancelReason, CursorShape, PointerBallisticsQ16, PointerCaptureFsm};

use crate::{DesktopShellApp, QuickMenuAction};

/// Shared hit-test target identifier (`1`=badge, `2`=terminal pill, `10+i`=quick menu item).
pub(crate) fn hit_test_desktop_target(
    layout: &DesktopViewportLayout,
    quick_menu_open: bool,
    bottom_bar_visible: bool,
    active_console_count: u8,
    px: u16,
    py: u16,
) -> Option<u32> {
    if quick_menu_open && let Some(idx) = layout.hit_test_quick_menu_item(px, py) {
        return Some(10 + u32::from(idx));
    }
    if bottom_bar_visible {
        let zones = layout.bottom_bar_zones(active_console_count);
        if DesktopViewportLayout::rect_contains(zones.badge_rect, px, py) {
            return Some(1);
        }
        if DesktopViewportLayout::rect_contains(zones.pill_rect, px, py) {
            return Some(2);
        }
    }
    None
}

#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub(crate) fn compute_bottom_bar_zones(
    layout: &DesktopViewportLayout,
    active_console_count: u8,
) -> DesktopBottomBarZones {
    layout.bottom_bar_zones(active_console_count)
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
}

impl DesktopShellApp {
    /// Process one pointer event (global cursor plane, menu hover, and capture-safe click).
    /// Remains live even when an app window holds keyboard focus so Tier 3/5 shell chrome stays responsive.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn handle_pointer_event(&mut self, ev: PointerEvent) -> QuickMenuAction {
        let scale = self.metrics.pointer_scale_px();
        let old_r = if self.pointer.visible && !self.hw_cursor_active {
            self.pointer.cursor_rect(scale)
        } else {
            DirtyRect::default()
        };
        self.pointer.visible = true;
        let _ = self.pointer.ballistics.apply_delta(
            ev.dx,
            ev.dy,
            (ev.flags & PTR_FLAG_RELATIVE) != 0,
            self.metrics.fb_width,
            self.metrics.fb_height,
        );
        let left_prev = (self.pointer.prev_buttons & PTR_BTN_LEFT) != 0;
        let left_now = (ev.buttons & PTR_BTN_LEFT) != 0;
        self.pointer.prev_buttons = ev.buttons;
        let (px, py) = self.pointer.ballistics.pixel_pos();
        let hit = hit_test_desktop_target(
            &self.layout,
            self.quick_menu_open,
            self.bottom_bar_visible,
            self.active_console_count,
            px,
            py,
        );
        self.pointer.shape = if hit.is_some() {
            CursorShape::PointerHand
        } else {
            CursorShape::Arrow
        };
        if !self.hw_cursor_active {
            self.union_dirty(old_r);
            self.union_dirty(self.pointer.cursor_rect(scale));
        }
        if let Some(tid) = hit
            && tid >= 10
        {
            let idx = (tid - 10) as u8;
            if idx != self.menu_selected {
                self.menu_selected = idx;
                self.union_dirty(self.layout.quick_menu_rect);
            }
        }
        let mut action = QuickMenuAction::None;
        if left_now && !left_prev {
            self.pending_intent = UiActionIntent::ZERO;
            if let Some(tid) = hit {
                if self
                    .pointer
                    .capture
                    .on_press(tid, false, true, !self.launch_inflight)
                {
                    self.pending_intent = UiActionIntent::new(
                        UiNodeId(tid),
                        self.layout_epoch,
                        tid as u16,
                        UiActionSource::Pointer,
                        0,
                    );
                }
            } else if self.quick_menu_open && self.fp_desktop_menu == 0 {
                // Under live Ring 1 supervision (`fp_desktop_menu != 0`), Ring 1 `PointerClick`
                // upcall dismisses `SystemPopup` authoritatively on outside clicks.
                self.toggle_quick_menu();
            }
        } else if left_prev && !left_now {
            let intent = core::mem::replace(&mut self.pending_intent, UiActionIntent::ZERO);
            let tid = self
                .pointer
                .capture
                .on_release(hit)
                .filter(|_| intent.matches_layout(self.layout_epoch))
                .unwrap_or(0);
            if tid == 1 {
                // Under live Ring 1 supervision (`fp_desktop_menu != 0`), Ring 1 `PointerClick`
                // upcall toggles `[GateOS]` menu authoritatively — never double-toggle locally.
                if self.fp_desktop_menu == 0 {
                    self.toggle_quick_menu();
                }
            } else if tid == 2 {
                action = QuickMenuAction::FocusConsole;
            } else if tid >= 10 {
                action = menu_idx_to_action((tid - 10) as u8);
            }
        }
        if action != QuickMenuAction::None
            && !matches!(
                action,
                QuickMenuAction::CloseMenu | QuickMenuAction::ToggleMenu
            )
            && (self.quick_menu_open
                || matches!(
                    action,
                    QuickMenuAction::LeaveDesktop | QuickMenuAction::PowerHalt
                ))
        {
            self.close_menu_dirty();
        }
        action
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
    CloseMenu,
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
        KEY_ESC => MenuKeyEffect::CloseMenu,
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
