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

// ── M22-A: Critically-Damped Q16.16 Scroll Physics (`WheelGlideQ16`, 0 FPU) ──

/// Zero-float Q16.16 critically-damped scroll glide integrator (`16 B`, `.bss`-safe).
///
/// Converts discrete wheel/scroll impulses into smooth sub-row motion while guaranteeing:
/// - Exact integer convergence (`pos_q16 -> target_q16` with zero residual drift);
/// - Instant deterministic snap when `reduced_motion == true` or `|target - pos| < SNAP_Q16`;
/// - Zero FPU/SIMD instructions (safe across Ring 2 CPL3 and bare-metal host contracts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WheelGlideQ16 {
    pos_q16: i32,
    vel_q16: i32,
    target_q16: i32,
    emitted_rows: i32,
}

impl WheelGlideQ16 {
    /// All-zero `.bss` sentinel.
    pub const ZERO: Self = Self {
        pos_q16: 0,
        vel_q16: 0,
        target_q16: 0,
        emitted_rows: 0,
    };

    /// Residual snap threshold (`1/8` row in Q16.16 = `8192`).
    const SNAP_EPS_Q16: i32 = 1 << 13;

    /// Inject a discrete scroll impulse in rows (`> 0` up into history, `< 0` down toward live).
    #[inline]
    pub fn add_impulse_rows(&mut self, delta_rows: i16) {
        let delta_q16 = i32::from(delta_rows).saturating_mul(1 << 16);
        self.target_q16 = self.target_q16.saturating_add(delta_q16);
    }

    /// True when residual glide motion remains active.
    #[inline]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.pos_q16 != self.target_q16 || self.vel_q16 != 0
    }

    /// Reset position, velocity, and target cleanly (e.g. on `snap_to_bottom` or session switch).
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::ZERO;
    }

    /// Advance the critically-damped Q16.16 spring-damper by `dt_ms` milliseconds and return
    /// the whole-row delta to apply to the viewport this frame.
    ///
    /// Uses pure integer arithmetic (`omega = 16 rad/s`, `zeta = 1.0` critical damping,
    /// `dt_ms` clamped to `1..=50 ms` for unconditional numerical stability).
    pub fn step_frame(&mut self, dt_ms: u16, reduced_motion: bool) -> i16 {
        if !self.is_active() {
            return 0;
        }
        if reduced_motion {
            self.pos_q16 = self.target_q16;
            self.vel_q16 = 0;
        } else {
            let dt = i64::from(dt_ms.clamp(1, 50));
            // Critically damped discrete Euler-symplectic step:
            // omega = 16/s => a = omega^2*(target - pos) - 2*omega*vel
            // In ms: dv = (256*(target - pos) - 32*vel) * dt / 1000
            let disp = i64::from(self.target_q16) - i64::from(self.pos_q16);
            let vel = i64::from(self.vel_q16);
            let accel = disp.saturating_mul(256) - vel.saturating_mul(32);
            let next_vel = vel.saturating_add((accel.saturating_mul(dt)) / 1000);
            let next_pos =
                i64::from(self.pos_q16).saturating_add((next_vel.saturating_mul(dt)) / 1000);
            let clamped_pos = next_pos.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            let clamped_vel = next_vel.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            let rem = self.target_q16.saturating_sub(clamped_pos);
            if rem.unsigned_abs() <= (Self::SNAP_EPS_Q16 as u32)
                && clamped_vel.unsigned_abs() <= (1u32 << 15)
            {
                self.pos_q16 = self.target_q16;
                self.vel_q16 = 0;
            } else {
                self.pos_q16 = clamped_pos;
                self.vel_q16 = clamped_vel;
            }
        }
        let p64 = i64::from(self.pos_q16);
        let cur_rows = if p64 >= 0 {
            ((p64 + (1i64 << 15)) >> 16) as i32
        } else {
            -((-p64 + (1i64 << 15)) >> 16) as i32
        };
        let delta = cur_rows
            .saturating_sub(self.emitted_rows)
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        self.emitted_rows = self.emitted_rows.saturating_add(i32::from(delta));
        if !self.is_active() {
            self.pos_q16 = 0;
            self.target_q16 = 0;
            self.emitted_rows = 0;
        }
        delta
    }
}

// ── M22-A: Separated Measure vs Final Layout Cache (Taffy Mechanism, 1/64 px Deadzone) ──

/// Fractional-scale jitter deadzone (`1/64 px` in Q6 fixed-point).
pub const LAYOUT_SCALE_DEADZONE_Q6: u16 = 1;

/// Cached intrinsic measurement result keyed by `(node_id, avail_w_q6, avail_h_q6, scale_q6)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeasureCacheEntry {
    pub node_id: u32,
    pub font_epoch: u32,
    pub avail_w_q6: u32,
    pub avail_h_q6: u32,
    pub scale_q6: u16,
    pub measured_w: u16,
    pub measured_h: u16,
    pub valid: bool,
}

/// Cached final positioned rectangle decoupled from intrinsic measurement queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FinalLayoutEntry {
    pub node_id: u32,
    pub font_epoch: u32,
    pub bounds: DirtyRect,
    pub scale_q6: u16,
    pub valid: bool,
}

/// Zero-heap separated Measure/Final layout cache (`CAP` slots, O(1) font-epoch invalidation).
///
/// Decoupling intrinsic measure lookups from final positioned rects prevents parent flex/grid
/// sizing probes from evicting final node placements, while the `1/64 px` Q6 scale deadzone
/// prevents micro-jitter rebuilds across fractional DPI rounding boundaries.
#[derive(Debug, Clone, Copy)]
pub struct SeparatedLayoutCache<const CAP: usize = 32> {
    font_epoch: u32,
    measure: [MeasureCacheEntry; CAP],
    final_layout: [FinalLayoutEntry; CAP],
    pub measure_hits: u32,
    pub measure_misses: u32,
    pub final_hits: u32,
    pub final_misses: u32,
}

impl<const CAP: usize> SeparatedLayoutCache<CAP> {
    pub const ZERO: Self = Self {
        font_epoch: 0,
        measure: [MeasureCacheEntry {
            node_id: 0,
            font_epoch: 0,
            avail_w_q6: 0,
            avail_h_q6: 0,
            scale_q6: 0,
            measured_w: 0,
            measured_h: 0,
            valid: false,
        }; CAP],
        final_layout: [FinalLayoutEntry {
            node_id: 0,
            font_epoch: 0,
            bounds: DirtyRect::ZERO,
            scale_q6: 0,
            valid: false,
        }; CAP],
        measure_hits: 0,
        measure_misses: 0,
        final_hits: 0,
        final_misses: 0,
    };

    /// O(1) invalidation when font atlas epoch changes (old entries automatically miss).
    #[inline]
    pub fn sync_font_epoch(&mut self, epoch: u32) {
        self.font_epoch = epoch;
    }

    #[inline]
    const fn scale_within_deadzone(a_q6: u16, b_q6: u16) -> bool {
        a_q6.abs_diff(b_q6) <= LAYOUT_SCALE_DEADZONE_Q6
    }

    /// Look up a cached intrinsic measurement `(measured_w, measured_h)`.
    pub fn lookup_measure(
        &mut self,
        node_id: u32,
        avail_w_q6: u32,
        avail_h_q6: u32,
        scale_q6: u16,
    ) -> Option<(u16, u16)> {
        if CAP == 0 {
            return None;
        }
        let slot = (node_id as usize) % CAP;
        let e = self.measure[slot];
        if e.valid
            && e.node_id == node_id
            && e.font_epoch == self.font_epoch
            && e.avail_w_q6.abs_diff(avail_w_q6) <= u32::from(LAYOUT_SCALE_DEADZONE_Q6)
            && e.avail_h_q6.abs_diff(avail_h_q6) <= u32::from(LAYOUT_SCALE_DEADZONE_Q6)
            && Self::scale_within_deadzone(e.scale_q6, scale_q6)
        {
            self.measure_hits = self.measure_hits.saturating_add(1);
            return Some((e.measured_w, e.measured_h));
        }
        self.measure_misses = self.measure_misses.saturating_add(1);
        None
    }

    /// Store an intrinsic measurement result without touching [`FinalLayoutEntry`].
    pub fn store_measure(
        &mut self,
        node_id: u32,
        avail_w_q6: u32,
        avail_h_q6: u32,
        scale_q6: u16,
        measured_w: u16,
        measured_h: u16,
    ) {
        if CAP == 0 {
            return;
        }
        let slot = (node_id as usize) % CAP;
        self.measure[slot] = MeasureCacheEntry {
            node_id,
            font_epoch: self.font_epoch,
            avail_w_q6,
            avail_h_q6,
            scale_q6,
            measured_w,
            measured_h,
            valid: true,
        };
    }

    /// Look up a cached final positioned bounding rect.
    pub fn lookup_final(&mut self, node_id: u32, scale_q6: u16) -> Option<DirtyRect> {
        if CAP == 0 {
            return None;
        }
        let slot = (node_id as usize) % CAP;
        let e = self.final_layout[slot];
        if e.valid
            && e.node_id == node_id
            && e.font_epoch == self.font_epoch
            && Self::scale_within_deadzone(e.scale_q6, scale_q6)
        {
            self.final_hits = self.final_hits.saturating_add(1);
            return Some(e.bounds);
        }
        self.final_misses = self.final_misses.saturating_add(1);
        None
    }

    /// Store a final positioned bounding rect without disturbing intrinsic measure cache.
    pub fn store_final(&mut self, node_id: u32, scale_q6: u16, bounds: DirtyRect) {
        if CAP == 0 {
            return;
        }
        let slot = (node_id as usize) % CAP;
        self.final_layout[slot] = FinalLayoutEntry {
            node_id,
            font_epoch: self.font_epoch,
            bounds,
            scale_q6,
            valid: true,
        };
    }
}

// ── M22-A: Single Immutable Scene-Generation 3-Projection (Draw / HitTest / A11y) ──

/// Semantic UI role exported by the read-only Accessibility projection (`AccessKit`-aligned).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SceneSemanticRole {
    #[default]
    Container = 0,
    Window = 1,
    Button = 2,
    MenuItem = 3,
    TerminalViewport = 4,
    Scrollbar = 5,
    StatusBanner = 6,
    TrustedModal = 7,
}

/// Bitmask flags on [`SceneNodeHot::flags`].
pub const SCENE_NODE_VISIBLE: u8 = 1 << 0;
pub const SCENE_NODE_HIT_ENABLED: u8 = 1 << 1;
pub const SCENE_NODE_FOCUSED: u8 = 1 << 2;
pub const SCENE_NODE_DISABLED: u8 = 1 << 3;

/// Compact 32-byte DOD hot scene node separating visual `paint_rect` (incl. shadow/AA)
/// from strict `hit_rect` so drop shadows and AA halos NEVER inflate pointer hitboxes.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SceneNodeHot {
    pub node_id: u32,
    pub parent_id: u32,
    pub paint_rect: DirtyRect,
    pub hit_rect: DirtyRect,
    pub z_order: u16,
    pub role: u8,
    pub flags: u8,
    pub fg_token_idx: u16,
    pub bg_token_idx: u16,
}

const _: () = {
    assert!(core::mem::size_of::<SceneNodeHot>() == 32);
};

/// Projection 1: back-to-front draw command emitted from an immutable scene generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SceneDrawCmd {
    pub scene_gen: u32,
    pub node_id: u32,
    pub paint_rect: DirtyRect,
    pub z_order: u16,
    pub role: u8,
    pub flags: u8,
    pub fg_token_idx: u16,
    pub bg_token_idx: u16,
}

/// Projection 3: read-only semantic node for assistive inspection (`AccessKit`-aligned).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct A11ySemanticNode {
    pub scene_gen: u32,
    pub node_id: u32,
    pub parent_id: u32,
    pub bounds: DirtyRect,
    pub role: SceneSemanticRole,
    pub focused: bool,
    pub disabled: bool,
}

/// Fixed-capacity immutable-generation scene tree exporting Draw, HitTest, and A11y projections
/// from ONE authoritative data source (`0` heap, `0` unsafe, `0` FPU).
#[derive(Debug, Clone, Copy)]
pub struct SingleSourceScene<const MAX_NODES: usize = 32> {
    scene_gen: u32,
    count: usize,
    nodes: [SceneNodeHot; MAX_NODES],
}

impl<const MAX_NODES: usize> SingleSourceScene<MAX_NODES> {
    pub const ZERO: Self = Self {
        scene_gen: 0,
        count: 0,
        nodes: [SceneNodeHot {
            node_id: 0,
            parent_id: 0,
            paint_rect: DirtyRect::ZERO,
            hit_rect: DirtyRect::ZERO,
            z_order: 0,
            role: 0,
            flags: 0,
            fg_token_idx: 0,
            bg_token_idx: 0,
        }; MAX_NODES],
    };

    /// Begin a new immutable scene generation, clearing previous nodes.
    #[inline]
    pub fn begin_generation(&mut self, scene_gen: u32) {
        self.scene_gen = scene_gen;
        self.count = 0;
    }

    #[inline]
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.scene_gen
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Append one scene node into the active generation (`false` if capacity exhausted).
    pub fn push_node(&mut self, node: SceneNodeHot) -> bool {
        if self.count >= MAX_NODES {
            return false;
        }
        self.nodes[self.count] = node;
        self.count += 1;
        true
    }

    /// Projection 1: export visible nodes sorted stably back-to-front by `(z_order, tree_order)`.
    pub fn project_draw_list(&self, out: &mut [SceneDrawCmd]) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < self.count && n < out.len() {
            let nd = self.nodes[i];
            if (nd.flags & SCENE_NODE_VISIBLE) != 0 && !nd.paint_rect.is_empty() {
                out[n] = SceneDrawCmd {
                    scene_gen: self.scene_gen,
                    node_id: nd.node_id,
                    paint_rect: nd.paint_rect,
                    z_order: nd.z_order,
                    role: nd.role,
                    flags: nd.flags,
                    fg_token_idx: nd.fg_token_idx,
                    bg_token_idx: nd.bg_token_idx,
                };
                n += 1;
            }
            i += 1;
        }
        // Stable insertion sort by `z_order` (preserves tree order for equal `z_order`).
        let mut k = 1usize;
        while k < n {
            let cur = out[k];
            let mut j = k;
            while j > 0 && out[j - 1].z_order > cur.z_order {
                out[j] = out[j - 1];
                j -= 1;
            }
            out[j] = cur;
            k += 1;
        }
        n
    }

    /// Projection 2: exact reverse front-to-back rational-coordinate hit test (`px_num/denom`,
    /// `py_num/denom`) strictly against `hit_rect` (shadows/AA in `paint_rect` NEVER inflate hit).
    #[must_use]
    pub fn hit_test_rational(&self, px_num: i64, py_num: i64, denom: i64) -> Option<u32> {
        if denom <= 0 || self.count == 0 {
            return None;
        }
        let mut best_id: Option<u32> = None;
        let mut best_z = 0u16;
        let mut best_order = 0usize;
        let mut i = 0usize;
        while i < self.count {
            let nd = self.nodes[i];
            let interactive = (nd.flags & (SCENE_NODE_VISIBLE | SCENE_NODE_HIT_ENABLED))
                == (SCENE_NODE_VISIBLE | SCENE_NODE_HIT_ENABLED)
                && (nd.flags & SCENE_NODE_DISABLED) == 0;
            if interactive && !nd.hit_rect.is_empty() {
                let x0 = i64::from(nd.hit_rect.x).saturating_mul(denom);
                let y0 = i64::from(nd.hit_rect.y).saturating_mul(denom);
                let x1 = i64::from(nd.hit_rect.right()).saturating_mul(denom);
                let y1 = i64::from(nd.hit_rect.bottom()).saturating_mul(denom);
                if px_num >= x0 && px_num < x1 && py_num >= y0 && py_num < y1 {
                    let beats = best_id.is_none()
                        || nd.z_order > best_z
                        || (nd.z_order == best_z && i > best_order);
                    if beats {
                        best_id = Some(nd.node_id);
                        best_z = nd.z_order;
                        best_order = i;
                    }
                }
            }
            i += 1;
        }
        best_id
    }

    /// Projection 3: export read-only `AccessKit`-aligned semantic tree from the same generation.
    pub fn project_a11y_tree(&self, out: &mut [A11ySemanticNode]) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < self.count && n < out.len() {
            let nd = self.nodes[i];
            if (nd.flags & SCENE_NODE_VISIBLE) != 0 {
                let role = match nd.role {
                    1 => SceneSemanticRole::Window,
                    2 => SceneSemanticRole::Button,
                    3 => SceneSemanticRole::MenuItem,
                    4 => SceneSemanticRole::TerminalViewport,
                    5 => SceneSemanticRole::Scrollbar,
                    6 => SceneSemanticRole::StatusBanner,
                    7 => SceneSemanticRole::TrustedModal,
                    _ => SceneSemanticRole::Container,
                };
                out[n] = A11ySemanticNode {
                    scene_gen: self.scene_gen,
                    node_id: nd.node_id,
                    parent_id: nd.parent_id,
                    bounds: nd.hit_rect,
                    role,
                    focused: (nd.flags & SCENE_NODE_FOCUSED) != 0,
                    disabled: (nd.flags & SCENE_NODE_DISABLED) != 0,
                };
                n += 1;
            }
            i += 1;
        }
        n
    }
}
