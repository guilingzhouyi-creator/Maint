//! Half-open shared-edge geometry, 3-breakpoint responsive rules, chrome sizing tokens, and
//! deterministic capture/focus arbitration FSM (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
//!
//! Aligns Ring 2 layout and input handling strictly with `GUI_DESIGN_SYSTEM.md` and
//! `GUI_REFERENCE_IMPLEMENTATIONS.md`:
//! - Half-open integer rectangles `[x0, x1) × [y0, y1)` with shared-edge single-rounding splits.
//! - Breakpoints: `<= 640` (`Compact`), `641..=1007` (`Medium`), `>= 1008` (`Expanded`).
//! - Capture loss on focus loss, theme change, disabled control, modal, or hot-unplug yields `0` actions.

use os_abi::display_abi::DirtyRect;

/// Maximum readable command-table width (in character columns) on expanded viewports.
pub const COMMAND_TABLE_MAX_COLS: usize = 68;

/// Canonical responsive viewport breakpoint class.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointClass {
    /// `<= 640` px: single column, hide secondary columns, left-aligned Dock.
    Compact = 0,
    /// `641..=1007` px: dual column, centered Dock.
    Medium = 1,
    /// `>= 1008` px: expanded layout (three columns only when space permits; table capped `<= 68ch`).
    Expanded = 2,
}

impl BreakpointClass {
    #[inline]
    #[must_use]
    pub const fn from_width(width_px: u16) -> Self {
        if width_px <= 640 {
            Self::Compact
        } else if width_px <= 1007 {
            Self::Medium
        } else {
            Self::Expanded
        }
    }

    /// True iff bottom Dock aligns to the left safe edge instead of centering.
    #[inline]
    #[must_use]
    pub const fn dock_align_left(self) -> bool {
        matches!(self, Self::Compact)
    }

    /// Maximum column count permitted for primary content splits.
    #[inline]
    #[must_use]
    pub const fn max_pane_count(self) -> u8 {
        match self {
            Self::Compact => 1,
            Self::Medium => 2,
            Self::Expanded => 3,
        }
    }

    /// Recommended table column cap (always `<= 68ch` on wide viewports for scanability).
    #[inline]
    #[must_use]
    pub const fn recommended_table_max_cols(self, visible_cols: usize) -> usize {
        match self {
            Self::Expanded if visible_cols > COMMAND_TABLE_MAX_COLS => COMMAND_TABLE_MAX_COLS,
            _ => visible_cols,
        }
    }
}

/// Surface attachment mode driving window corner radius (`8 / 4 / 0` discipline).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowEdgeMode {
    /// Floating independent window (`8px` outer radius, `4px` inner control radius).
    Floating = 0,
    /// Snapped, maximized, or fullscreen (`0px` outer radius; sharp screen edge alignment).
    TiledOrFullscreen = 1,
}

/// Scaled chrome & hit-target dimensions (`title=36`, `dock=48`, `control=32`, `touch>=44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromeSizeMetrics {
    pub title_bar_h: u16,
    pub dock_h: u16,
    pub control_h: u16,
    pub touch_min_px: u16,
    pub outer_radius_px: u8,
    pub inner_radius_px: u8,
}

impl ChromeSizeMetrics {
    #[inline]
    #[must_use]
    pub const fn for_scale(scale: u16, mode: WindowEdgeMode, safe_clip_proven: bool) -> Self {
        let s = if scale == 0 {
            1
        } else if scale > 2 {
            2
        } else {
            scale
        };
        let (outer_r, inner_r) = match mode {
            WindowEdgeMode::Floating if safe_clip_proven => (8u8.saturating_mul(s as u8), 4),
            WindowEdgeMode::Floating | WindowEdgeMode::TiledOrFullscreen => (0, 4),
        };
        Self {
            title_bar_h: 36u16.saturating_mul(s),
            dock_h: 48u16.saturating_mul(s),
            control_h: 32u16.saturating_mul(s),
            touch_min_px: 44u16.saturating_mul(s),
            outer_radius_px: outer_r,
            inner_radius_px: inner_r,
        }
    }
}

/// Half-open signed rectangle `[x0, x1) × [y0, y1)` preventing negative-coord wrap and seams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RectI32 {
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
}

impl RectI32 {
    #[inline]
    #[must_use]
    pub const fn from_dirty(r: DirtyRect) -> Self {
        let x0 = r.x as i32;
        let y0 = r.y as i32;
        Self {
            x0,
            y0,
            x1: x0.saturating_add(r.width as i32),
            y1: y0.saturating_add(r.height as i32),
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.x1 <= self.x0 || self.y1 <= self.y0
    }

    #[inline]
    #[must_use]
    pub const fn width(self) -> i32 {
        if self.x1 > self.x0 {
            self.x1 - self.x0
        } else {
            0
        }
    }

    #[inline]
    #[must_use]
    pub const fn height(self) -> i32 {
        if self.y1 > self.y0 {
            self.y1 - self.y0
        } else {
            0
        }
    }

    /// Strict half-open intersection `[max(a0,b0), min(a1,b1))`.
    #[inline]
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        let x0 = if self.x0 > other.x0 {
            self.x0
        } else {
            other.x0
        };
        let y0 = if self.y0 > other.y0 {
            self.y0
        } else {
            other.y0
        };
        let x1 = if self.x1 < other.x1 {
            self.x1
        } else {
            other.x1
        };
        let y1 = if self.y1 < other.y1 {
            self.y1
        } else {
            other.y1
        };
        if x1 <= x0 || y1 <= y0 {
            Self {
                x0: 0,
                y0: 0,
                x1: 0,
                y1: 0,
            }
        } else {
            Self { x0, y0, x1, y1 }
        }
    }

    /// Half-open hit-test: `x0 <= px < x1 && y0 <= py < y1` (inverse-transform safe).
    #[inline]
    #[must_use]
    pub const fn contains(self, px: i32, py: i32) -> bool {
        !self.is_empty() && px >= self.x0 && px < self.x1 && py >= self.y0 && py < self.y1
    }

    /// Convert to unsigned [`DirtyRect`] rounding outward and clamping cleanly to `[0..fb_w, 0..fb_h)`.
    #[inline]
    #[must_use]
    pub const fn clip_outward_dirty(self, fb_w: u16, fb_h: u16) -> DirtyRect {
        if self.is_empty() {
            return DirtyRect::ZERO;
        }
        let max_x = fb_w as i32;
        let max_y = fb_h as i32;
        let x0 = if self.x0 < 0 {
            0
        } else if self.x0 > max_x {
            max_x
        } else {
            self.x0
        };
        let y0 = if self.y0 < 0 {
            0
        } else if self.y0 > max_y {
            max_y
        } else {
            self.y0
        };
        let x1 = if self.x1 < 0 {
            0
        } else if self.x1 > max_x {
            max_x
        } else {
            self.x1
        };
        let y1 = if self.y1 < 0 {
            0
        } else if self.y1 > max_y {
            max_y
        } else {
            self.y1
        };
        if x1 <= x0 || y1 <= y0 {
            DirtyRect::ZERO
        } else {
            DirtyRect {
                x: x0 as u16,
                y: y0 as u16,
                width: (x1 - x0) as u16,
                height: (y1 - y0) as u16,
            }
        }
    }
}

/// Compute `N + 1` shared horizontal edge coordinates for `weights` inside `[x0, x1)`.
/// Each sibling span is strictly `[edges[i], edges[i + 1])`, guaranteeing zero gaps and zero overlaps.
#[must_use]
pub fn compute_shared_edges(x0: i32, x1: i32, weights: &[u32], out_edges: &mut [i32]) -> usize {
    let n = weights.len();
    if n == 0 || out_edges.len() < n + 1 || x1 <= x0 {
        return 0;
    }
    let span = (x1 - x0) as u64;
    let total_w: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    if total_w == 0 {
        return 0;
    }
    out_edges[0] = x0;
    let mut cum = 0u64;
    for (i, &w) in weights.iter().enumerate() {
        cum = cum.saturating_add(u64::from(w));
        let edge = if i + 1 == n {
            x1
        } else {
            x0.saturating_add(((span.saturating_mul(cum)) / total_w) as i32)
        };
        out_edges[i + 1] = edge.max(out_edges[i]).min(x1);
    }
    n + 1
}

/// Position a popover of size `(pop_w, pop_h)` relative to `anchor` strictly inside `viewport`:
/// prefers opening below `anchor`, flips above on bottom collision, and clamps horizontally
/// (`RING2_VISUAL_COMPONENTS.md §1`: anchor-first -> flip -> clip).
#[must_use]
pub const fn anchor_popover_rect(
    anchor: DirtyRect,
    pop_w: u16,
    pop_h: u16,
    viewport: DirtyRect,
) -> DirtyRect {
    if viewport.is_empty() || pop_w == 0 || pop_h == 0 {
        return DirtyRect::ZERO;
    }
    let w = if pop_w > viewport.width {
        viewport.width
    } else {
        pop_w
    };
    let h = if pop_h > viewport.height {
        viewport.height
    } else {
        pop_h
    };
    let vp_r = (viewport.x as u32).saturating_add(viewport.width as u32);
    let vp_b = (viewport.y as u32).saturating_add(viewport.height as u32);
    let anc_b = (anchor.y as u32).saturating_add(anchor.height as u32);
    let y = if anc_b.saturating_add(h as u32) <= vp_b {
        anc_b as u16
    } else if (anchor.y as u32) >= (viewport.y as u32).saturating_add(h as u32) {
        anchor.y.saturating_sub(h)
    } else {
        vp_b.saturating_sub(h as u32) as u16
    };
    let max_x = vp_r.saturating_sub(w as u32) as u16;
    let x = if anchor.x < viewport.x {
        viewport.x
    } else if anchor.x > max_x {
        max_x
    } else {
        anchor.x
    };
    DirtyRect {
        x,
        y,
        width: w,
        height: h,
    }
}

/// Stable object identity for restoring focus across layout/list reorders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FocusIdentity {
    pub domain_id: u16,
    pub instance_gen: u32,
    pub item_id: u32,
}

/// Reason a live pointer capture was invalidated (always cancels pending click/drag action).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureCancelReason {
    TrustedModal = 1,
    SessionInvalid = 2,
    ControlDisabled = 3,
    FocusLost = 4,
    ThemeChanged = 5,
    DeviceUnplugged = 6,
    LayoutChanged = 7,
}

/// Deterministic pointer-capture arbitration state machine.
///
/// Guarantees: if a press begins on `target_id` and ANY interruption occurs before release
/// (focus loss, theme switch, modal overlay, disabled control, hot-unplug, layout change),
/// [`Self::on_release`] returns `None` (`0` actions fired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PointerCaptureFsm {
    captured_target: Option<u32>,
    last_cancel: Option<CaptureCancelReason>,
    cancelled_count: u32,
}

impl PointerCaptureFsm {
    pub const ZERO: Self = Self {
        captured_target: None,
        last_cancel: None,
        cancelled_count: 0,
    };

    #[inline]
    pub fn on_press(
        &mut self,
        target_id: u32,
        trusted_modal_active: bool,
        session_valid: bool,
        control_enabled: bool,
    ) -> bool {
        if trusted_modal_active || !session_valid || !control_enabled {
            self.captured_target = None;
            return false;
        }
        self.captured_target = Some(target_id);
        self.last_cancel = None;
        true
    }

    #[inline]
    pub fn cancel(&mut self, reason: CaptureCancelReason) {
        if self.captured_target.take().is_some() {
            self.last_cancel = Some(reason);
            self.cancelled_count = self.cancelled_count.saturating_add(1);
        }
    }

    /// Complete a pointer press-release sequence; returns the captured `target_id` ONLY if the
    /// release occurred over the same target with zero intervening cancellations.
    #[inline]
    pub fn on_release(&mut self, release_target: Option<u32>) -> Option<u32> {
        let cap = self.captured_target.take()?;
        if release_target == Some(cap) {
            Some(cap)
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn captured_target(&self) -> Option<u32> {
        self.captured_target
    }

    #[inline]
    #[must_use]
    pub const fn last_cancel_reason(&self) -> Option<CaptureCancelReason> {
        self.last_cancel
    }

    #[inline]
    #[must_use]
    pub const fn cancelled_count(&self) -> u32 {
        self.cancelled_count
    }
}
