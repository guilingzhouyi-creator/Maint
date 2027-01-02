//! Bounded disjoint dirty-rectangle set (`DirtyRectSet<4>`) and deduplicated post-input action
//! queue (`PendingActionQueue<4>`) for `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, `0 B` `.data`).

use os_abi::UiLayoutEpoch;
use os_abi::display_abi::DirtyRect;

use crate::QuickMenuAction;

/// Fixed-capacity disjoint dirty-rectangle tracker (`N <= 8`, all-zero `.bss` friendly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRectSet<const N: usize = 4> {
    rects: [DirtyRect; N],
    len: u8,
}

#[cfg_attr(target_os = "none", inline(never))]
fn rect_union_into(dst: &mut DirtyRect, b: &DirtyRect) {
    let x0 = dst.x.min(b.x);
    let y0 = dst.y.min(b.y);
    let x1 = dst
        .x
        .saturating_add(dst.width)
        .max(b.x.saturating_add(b.width));
    let y1 = dst
        .y
        .saturating_add(dst.height)
        .max(b.y.saturating_add(b.height));
    dst.x = x0;
    dst.y = y0;
    dst.width = x1 - x0;
    dst.height = y1 - y0;
}

#[inline(always)]
fn rect_touches_local(a: &DirtyRect, b: &DirtyRect) -> bool {
    u32::from(a.x) <= b.right()
        && u32::from(b.x) <= a.right()
        && u32::from(a.y) <= b.bottom()
        && u32::from(b.y) <= a.bottom()
}

impl<const N: usize> DirtyRectSet<N> {
    pub const ZERO: Self = {
        assert!(N > 0 && N <= 8);
        Self {
            rects: [DirtyRect::ZERO; N],
            len: 0,
        }
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Replace all entries with one full-viewport dirty rectangle.
    #[inline]
    pub fn set_full(&mut self, fb_w: u16, fb_h: u16) {
        if fb_w == 0 || fb_h == 0 {
            self.len = 0;
            return;
        }
        self.rects[0] = DirtyRect {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        };
        self.len = 1;
    }

    /// Insert `rect`, coalescing overlapping/touching rectangles or merging into the last slot
    /// when all `N` slots are full (compact zero-panic O(N) path for `-Oz`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn insert(&mut self, mut cur: DirtyRect) {
        if cur.is_empty() {
            return;
        }
        let mut len = usize::from(self.len).min(N);
        let mut i = 0usize;
        while i < len {
            let r = self.rects[i];
            if rect_touches_local(&r, &cur) {
                rect_union_into(&mut cur, &r);
                len -= 1;
                if let Some(&last) = self.rects.get(len)
                    && let Some(slot) = self.rects.get_mut(i)
                {
                    *slot = last;
                }
            } else {
                i += 1;
            }
        }
        if let Some(slot) = self.rects.get_mut(len) {
            *slot = cur;
            len += 1;
        } else if let Some(last) = self.rects.last_mut() {
            rect_union_into(last, &cur);
        }
        self.len = len as u8;
    }

    /// Yield the next dirty horizontal band `(band_y0, band_h)` at or after `after_y`.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        let len = usize::from(self.len).min(N);
        if len == 0 || band_h == 0 || after_y >= fb_height {
            return None;
        }
        let mut min_y0 = fb_height;
        let mut max_y1 = 0u16;
        let mut i = 0usize;
        while i < len {
            let r = self.rects[i];
            let y1 = r.y.saturating_add(r.height).min(fb_height);
            if y1 > after_y {
                min_y0 = min_y0.min(r.y.max(after_y));
                max_y1 = max_y1.max(y1);
            }
            i += 1;
        }
        (min_y0 < max_y1).then(|| (min_y0, band_h.min(max_y1 - min_y0)))
    }

    /// Clip active dirty rectangles against `[0..fb_w, band_y0..band_y0+band_h)` into `out`
    /// and return `(written_count, band_clip_rect)`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn collect_band_rects_with_clip(
        &self,
        band_y0: u16,
        band_h: u16,
        fb_w: u16,
        out: &mut [DirtyRect],
    ) -> (usize, DirtyRect) {
        let len = usize::from(self.len).min(N);
        let band_y1 = band_y0.saturating_add(band_h);
        let mut written = 0usize;
        let (mut min_x, mut max_x) = (fb_w, 0u16);
        let mut i = 0usize;
        while i < len && written < out.len() {
            let r = self.rects[i];
            let x0 = r.x;
            let x1 = r.x.saturating_add(r.width).min(fb_w);
            let y0 = r.y.max(band_y0);
            let y1 = r.y.saturating_add(r.height).min(band_y1);
            if x1 > x0 && y1 > y0 {
                out[written] = DirtyRect {
                    x: x0,
                    y: y0,
                    width: x1 - x0,
                    height: y1 - y0,
                };
                min_x = min_x.min(x0);
                max_x = max_x.max(x1);
                written += 1;
            }
            i += 1;
        }
        let (cx, cw) = if written > 0 {
            (min_x, max_x - min_x)
        } else {
            (0, fb_w)
        };
        (
            written,
            DirtyRect {
                x: cx,
                y: band_y0,
                width: cw,
                height: band_h,
            },
        )
    }

    /// Clip active dirty rectangles against `[0..fb_w, band_y0..band_y0+band_h)` into `out`.
    #[inline]
    pub fn collect_band_rects(
        &self,
        band_y0: u16,
        band_h: u16,
        fb_w: u16,
        out: &mut [DirtyRect],
    ) -> usize {
        self.collect_band_rects_with_clip(band_y0, band_h, fb_w, out)
            .0
    }
}

/// Bounded FIFO post-input desktop action queue deduplicating identical `(action, layout_epoch)`.
#[derive(Debug, Clone, Copy)]
pub struct PendingActionQueue<const N: usize = 4> {
    items: [(QuickMenuAction, UiLayoutEpoch); N],
    len: u8,
}

impl<const N: usize> PendingActionQueue<N> {
    pub const ZERO: Self = {
        assert!(N > 0 && N <= 8);
        Self {
            items: [(QuickMenuAction::None, UiLayoutEpoch::ZERO); N],
            len: 0,
        }
    };

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Enqueue `(action, epoch)` unless `action == None`, duplicate exists, or queue is full.
    pub fn push(&mut self, action: QuickMenuAction, epoch: UiLayoutEpoch) -> bool {
        let n = usize::from(self.len);
        if action == QuickMenuAction::None || n >= N {
            return false;
        }
        let mut i = 0usize;
        while i < n {
            if self.items[i].0 == action && self.items[i].1 == epoch {
                return false;
            }
            i += 1;
        }
        self.items[n] = (action, epoch);
        self.len = (n + 1) as u8;
        true
    }

    /// Pop the next pending `(action, layout_epoch)` in FIFO order.
    pub fn pop(&mut self) -> Option<(QuickMenuAction, UiLayoutEpoch)> {
        let n = usize::from(self.len);
        if n == 0 {
            return None;
        }
        let item = self.items[0];
        let mut i = 1usize;
        while i < n {
            self.items[i - 1] = self.items[i];
            i += 1;
        }
        self.len = (n - 1) as u8;
        Some(item)
    }
}

// ── Consolidated Submodule: `pointer` ─────────────────────────────────────
/// Software cursor state and SSOT hit-testing geometry for `DesktopShellApp`
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub(super) mod pointer {
    use os_abi::constants::{
        KEY_DOWN, KEY_E, KEY_ENTER, KEY_ESC, KEY_I, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL,
        KEY_MOD_SUPER, KEY_U, KEY_UP, KEY_X,
    };
    use os_abi::display_abi::DirtyRect;
    use os_abi::display_scale::{DesktopBottomBarZones, DesktopViewportLayout};
    use os_abi::input_abi::{KeyAction, KeyEvent};
    use os_abi::pointer_abi::{PTR_BTN_LEFT, PTR_FLAG_RELATIVE, PointerEvent};
    use os_abi::{UiActionIntent, UiActionSource, UiNodeId};
    use os_gfx_raster::{
        CaptureCancelReason, CursorShape, PointerBallisticsQ16, PointerCaptureFsm,
    };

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
        let has_alt_or_super = (ev.modifiers & (KEY_MOD_ALT | KEY_MOD_SUPER)) != 0
            && (ev.modifiers & KEY_MOD_CTRL) == 0;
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
}

// ── Consolidated Submodule: `bar` ─────────────────────────────────────
/// Zero-telemetry desktop bottom dock bar (`SystemBarDock`, Tier 3) rasterizer for
/// `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub(super) mod bar {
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
}

// ── Consolidated Submodule: `menu` ─────────────────────────────────────
/// Bottom-left `SystemPopup` (Tier 5) 3-item `Win+X` quick-link menu rasterizer for
/// `os-desktop-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap), aligned with
/// `gateos-menu.svg`.
pub(super) mod menu {
    use os_gfx_raster::OpticalIconKind;

    use crate::render::{
        DrawEnv, PX_ACCENT, PX_BORDER, PX_CAP_BG, PX_CAP_BORDER, PX_FG, PX_MENU, PX_MENU_BOT,
        PX_SEL,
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
}
