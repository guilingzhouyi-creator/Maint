//! Physical input ergonomics & nested-border geometry hygiene (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! 0 heap, 0 FPU): `4px` pointer drag deadzone, `150ms` scroll-lock cooldown, CJK IME composition
//! guard, and single-stroke nested container border stripping.

use os_abi::display_abi::DirtyRect;

/// Minimum pointer displacement (in pixels) required before a press promotes to a drag gesture.
pub const POINTER_DRAG_DEADZONE_PX: u16 = 4;

/// Cooldown window (in milliseconds) during which wheel scrolling suppresses accidental hover/drag.
pub const SCROLL_LOCK_COOLDOWN_MS: u64 = 150;

/// Stateful `4px` deadzone filter preventing accidental micro-drags during pointer clicks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PointerDeadzoneFilter {
    anchor_x: u16,
    anchor_y: u16,
    pressed: bool,
    dragging: bool,
}

impl PointerDeadzoneFilter {
    pub const ZERO: Self = Self {
        anchor_x: 0,
        anchor_y: 0,
        pressed: false,
        dragging: false,
    };

    #[inline]
    pub fn on_press(&mut self, x: u16, y: u16) {
        self.anchor_x = x;
        self.anchor_y = y;
        self.pressed = true;
        self.dragging = false;
    }

    /// Update pointer position; returns `true` iff motion has crossed the `4px` drag deadzone.
    #[inline]
    pub fn on_move(&mut self, x: u16, y: u16) -> bool {
        if !self.pressed {
            return false;
        }
        if !self.dragging {
            let dx = x.abs_diff(self.anchor_x);
            let dy = y.abs_diff(self.anchor_y);
            if dx >= POINTER_DRAG_DEADZONE_PX || dy >= POINTER_DRAG_DEADZONE_PX {
                self.dragging = true;
            }
        }
        self.dragging
    }

    #[inline]
    pub fn on_release(&mut self) -> bool {
        let was_drag = self.dragging;
        self.pressed = false;
        self.dragging = false;
        was_drag
    }

    #[inline]
    #[must_use]
    pub const fn is_dragging(&self) -> bool {
        self.dragging
    }
}

/// `150ms` scroll-lock cooldown guard suppressing spurious hover/click jitter during wheel scroll.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrollLockGuard {
    last_scroll_tick: u64,
    active: bool,
}

impl ScrollLockGuard {
    pub const ZERO: Self = Self {
        last_scroll_tick: 0,
        active: false,
    };

    #[inline]
    pub fn record_scroll(&mut self, now_tick: u64) {
        self.last_scroll_tick = now_tick;
        self.active = true;
    }

    /// Returns `true` while `now_tick - last_scroll_tick < cooldown_ticks`.
    #[inline]
    #[must_use]
    pub const fn is_locked(&self, now_tick: u64, cooldown_ticks: u64) -> bool {
        self.active && now_tick.saturating_sub(self.last_scroll_tick) < cooldown_ticks
    }

    #[inline]
    pub fn expire_if_elapsed(&mut self, now_tick: u64, cooldown_ticks: u64) {
        if self.active && now_tick.saturating_sub(self.last_scroll_tick) >= cooldown_ticks {
            self.active = false;
        }
    }
}

/// CJK IME pre-edit composition guard preventing premature command submission or shortcut hijack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImeCompositionGuard {
    composing: bool,
    preedit_chars: u16,
}

impl ImeCompositionGuard {
    pub const ZERO: Self = Self {
        composing: false,
        preedit_chars: 0,
    };

    #[inline]
    pub fn begin_or_update(&mut self, preedit_chars: u16) {
        self.composing = preedit_chars > 0;
        self.preedit_chars = preedit_chars;
    }

    #[inline]
    pub fn commit_or_cancel(&mut self) {
        self.composing = false;
        self.preedit_chars = 0;
    }

    /// While composing, single-key console actions (`Enter`, `Tab`, `Ctrl+P`, `Ctrl+K`) must defer.
    #[inline]
    #[must_use]
    pub const fn suppresses_shortcuts(&self) -> bool {
        self.composing
    }

    #[inline]
    #[must_use]
    pub const fn preedit_chars(&self) -> u16 {
        self.preedit_chars
    }
}

/// Inset an inner container rect by `border_px` so nested containers never draw double borders.
#[inline]
#[must_use]
pub const fn strip_nested_border_rect(outer: DirtyRect, border_px: u16) -> DirtyRect {
    let double = border_px.saturating_mul(2);
    if outer.width <= double || outer.height <= double {
        return DirtyRect {
            x: outer.x,
            y: outer.y,
            width: 0,
            height: 0,
        };
    }
    DirtyRect {
        x: outer.x.saturating_add(border_px),
        y: outer.y.saturating_add(border_px),
        width: outer.width - double,
        height: outer.height - double,
    }
}
