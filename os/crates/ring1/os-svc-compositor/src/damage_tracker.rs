//! Smithay-inspired Buffer-Age & top-down opaque occlusion `OutputDamageTracker`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, `0 B` `.data`).
//!
//! Tracks up to `RING` frames of clipped output damage (supporting single-, double-, and
//! triple-buffered swapchains via `buffer_age`), subtracts opaque upper-layer occluders before
//! unioning historical damage, and coalesces overflow rects into a tight bounding box so
//! compositor damage output stays strictly bounded (`<= MAX_RECTS`).

use os_abi::display_abi::DirtyRect;

use crate::clip::subtract_occluder_rect;

/// Bounded fixed-capacity list of non-empty clipped damage rectangles (`0` heap, `Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRectList<const MAX_RECTS: usize = 8> {
    rects: [DirtyRect; MAX_RECTS],
    count: usize,
}

impl<const MAX_RECTS: usize> Default for DamageRectList<MAX_RECTS> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<const MAX_RECTS: usize> DamageRectList<MAX_RECTS> {
    pub const EMPTY: Self = Self {
        rects: [DirtyRect::ZERO; MAX_RECTS],
        count: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[DirtyRect] {
        &self.rects[..self.count]
    }

    /// Push one non-empty rectangle, merging overlapping/contained entries or collapsing into a
    /// tight union bounding box when capacity is saturated.
    pub fn push_coalesced(&mut self, rect: DirtyRect) {
        if rect.is_empty() || MAX_RECTS == 0 {
            return;
        }
        let mut i = 0usize;
        while i < self.count {
            let cur = self.rects[i];
            if rect_contains(cur, rect) {
                return;
            }
            if rect_contains(rect, cur) || !cur.intersect(rect).is_empty() {
                self.rects[i] = cur.union(rect);
                return;
            }
            i += 1;
        }
        if self.count < MAX_RECTS {
            self.rects[self.count] = rect;
            self.count += 1;
        } else {
            let mut merged = rect;
            let mut j = 0usize;
            while j < self.count {
                merged = merged.union(self.rects[j]);
                j += 1;
            }
            self.rects[0] = merged;
            self.count = 1;
        }
    }

    /// Subtract one opaque occluder rectangle from every entry in the list (`0` heap).
    pub fn subtract_opaque_occluder(&mut self, occ: DirtyRect) -> u64 {
        if occ.is_empty() || self.count == 0 {
            return 0;
        }
        let mut next = Self::EMPTY;
        let mut culled = 0u64;
        let mut i = 0usize;
        while i < self.count {
            let src = self.rects[i];
            if src.intersect(occ).is_empty() {
                next.push_coalesced(src);
            } else {
                let (strips, n) = subtract_occluder_rect(src, occ);
                if n == 0 {
                    culled = culled.saturating_add(1);
                } else {
                    let mut s = 0usize;
                    while s < n {
                        next.push_coalesced(strips[s]);
                        s += 1;
                    }
                }
            }
            i += 1;
        }
        *self = next;
        culled
    }
}

#[inline(always)]
const fn rect_contains(outer: DirtyRect, inner: DirtyRect) -> bool {
    let out_x1 = (outer.x as u32) + (outer.width as u32);
    let out_y1 = (outer.y as u32) + (outer.height as u32);
    let in_x1 = (inner.x as u32) + (inner.width as u32);
    let in_y1 = (inner.y as u32) + (inner.height as u32);
    inner.x >= outer.x && inner.y >= outer.y && in_x1 <= out_x1 && in_y1 <= out_y1
}

/// Zero-heap Buffer-Age output damage tracker with opaque layer occlusion culling (`0 B` `.data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputDamageTracker<const RING: usize = 4, const MAX_RECTS: usize = 8> {
    output_w: u16,
    output_h: u16,
    head: usize,
    valid_frames: u32,
    total_frames: u64,
    full_resets: u64,
    rects_culled: u64,
    history: [DamageRectList<MAX_RECTS>; RING],
}

impl<const RING: usize, const MAX_RECTS: usize> Default for OutputDamageTracker<RING, MAX_RECTS> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const RING: usize, const MAX_RECTS: usize> OutputDamageTracker<RING, MAX_RECTS> {
    pub const ZERO: Self = Self {
        output_w: 0,
        output_h: 0,
        head: 0,
        valid_frames: 0,
        total_frames: 0,
        full_resets: 0,
        rects_culled: 0,
        history: [DamageRectList::EMPTY; RING],
    };

    #[must_use]
    pub const fn new(output_w: u16, output_h: u16) -> Self {
        Self {
            output_w,
            output_h,
            ..Self::ZERO
        }
    }

    /// Update active output geometry; invalidates historical ring when dimensions change.
    pub fn set_output_size(&mut self, output_w: u16, output_h: u16) {
        if self.output_w != output_w || self.output_h != output_h {
            self.output_w = output_w;
            self.output_h = output_h;
            self.valid_frames = 0;
            self.head = 0;
        }
    }

    /// Force the next presentation to perform a full output repaint (e.g., mode switch or wake).
    pub fn reset_history(&mut self) {
        self.valid_frames = 0;
    }

    /// Argus-inspired exact-once `omit_repair`: subtract a newly painted opaque region from all
    /// retained historical repair frames so prior-frame damage under it is never re-repaired.
    pub fn omit_repair(&mut self, covered: DirtyRect) -> u64 {
        if covered.is_empty() || self.valid_frames == 0 || RING == 0 {
            return 0;
        }
        let mut culled = 0u64;
        let limit = (self.valid_frames as usize).min(RING);
        let mut back = 1usize;
        while back <= limit {
            let idx = (self.head + RING - back) % RING;
            culled = culled.saturating_add(self.history[idx].subtract_opaque_occluder(covered));
            back += 1;
        }
        self.rects_culled = self.rects_culled.saturating_add(culled);
        culled
    }

    /// Compute effective output damage for the current frame given swapchain `buffer_age`
    /// (`0` = fresh/unknown buffer, `1` = single buffer, `2` = double-buffered ping-pong, `3` = triple),
    /// raw `current_damage`, and top-down `opaque_occluders`.
    pub fn plan_damage(
        &mut self,
        buffer_age: usize,
        current_damage: &[DirtyRect],
        opaque_occluders: &[DirtyRect],
    ) -> DamageRectList<MAX_RECTS> {
        let mut cur = DamageRectList::<MAX_RECTS>::EMPTY;
        if self.output_w == 0 || self.output_h == 0 {
            return cur;
        }
        let full = DirtyRect {
            x: 0,
            y: 0,
            width: self.output_w,
            height: self.output_h,
        };
        for &r in current_damage {
            let clipped = r.intersect(full);
            if !clipped.is_empty() {
                cur.push_coalesced(clipped);
            }
        }
        for &occ in opaque_occluders {
            let clipped_occ = occ.intersect(full);
            if !clipped_occ.is_empty() {
                let culled = cur.subtract_opaque_occluder(clipped_occ);
                self.rects_culled = self.rects_culled.saturating_add(culled);
            }
        }

        self.total_frames = self.total_frames.saturating_add(1);
        let prev_valid = self.valid_frames;
        let prev_head = self.head;

        if RING > 0 {
            self.history[self.head] = cur;
            self.head = (self.head + 1) % RING;
            if (self.valid_frames as usize) < RING {
                self.valid_frames = self.valid_frames.saturating_add(1);
            }
        }

        // `buffer_age == 0` (new/uninitialized swapchain buffer) or age beyond ring history -> full repaint.
        if buffer_age == 0 || buffer_age > RING || (buffer_age - 1) > prev_valid as usize {
            self.full_resets = self.full_resets.saturating_add(1);
            let mut full_list = DamageRectList::EMPTY;
            full_list.push_coalesced(full);
            return full_list;
        }

        let mut out = cur;
        let mut back = 1usize;
        while back < buffer_age && RING > 0 {
            let idx = (prev_head + RING - back) % RING;
            let hist = &self.history[idx];
            let mut k = 0usize;
            while k < hist.len() {
                out.push_coalesced(hist.rects[k]);
                k += 1;
            }
            back += 1;
        }
        out
    }

    #[inline]
    #[must_use]
    pub const fn total_frames(&self) -> u64 {
        self.total_frames
    }

    #[inline]
    #[must_use]
    pub const fn full_resets(&self) -> u64 {
        self.full_resets
    }

    #[inline]
    #[must_use]
    pub const fn rects_culled(&self) -> u64 {
        self.rects_culled
    }
}

/// Argus/Weston whole-output flip warmup count on output mode switch or swapchain reset (`WHOLE_FLIPS = 4`).
pub const COMPD_WHOLE_FLIPS: u8 = 4;

/// Per-swapchain-slot generation damage planner merging `(h, n]` frame damage across swapchain
/// slots (`SLOTS = 2` for double-buffered ping-pong) with explicit `empty_damage => zero-write`.
#[derive(Debug, Clone, Copy)]
pub struct SlotDamagePlanner<
    const SLOTS: usize = 2,
    const RING: usize = 4,
    const MAX_RECTS: usize = 8,
> {
    tracker: OutputDamageTracker<RING, MAX_RECTS>,
    slot_last_gen: [u64; SLOTS],
    current_gen: u64,
    whole_flips_remaining: u8,
    zero_write_skips: u64,
}

impl<const SLOTS: usize, const RING: usize, const MAX_RECTS: usize>
    SlotDamagePlanner<SLOTS, RING, MAX_RECTS>
{
    pub const ZERO: Self = Self {
        tracker: OutputDamageTracker::ZERO,
        slot_last_gen: [0; SLOTS],
        current_gen: 0,
        whole_flips_remaining: 0,
        zero_write_skips: 0,
    };

    /// Reconfigure output dimensions and arm `COMPD_WHOLE_FLIPS` full repaints across slots.
    pub fn set_output_geometry(&mut self, width: u16, height: u16) {
        self.tracker.set_output_size(width, height);
        self.reset_swapchain();
    }

    /// Force `COMPD_WHOLE_FLIPS` full repaints (e.g. mode change, wake, or buffer rebalance).
    pub fn reset_swapchain(&mut self) {
        self.tracker.reset_history();
        self.slot_last_gen = [0; SLOTS];
        self.whole_flips_remaining = COMPD_WHOLE_FLIPS;
    }

    /// Subtract newly painted opaque coverage from retained history (`omit_repair`).
    pub fn omit_repair(&mut self, covered: DirtyRect) -> u64 {
        self.tracker.omit_repair(covered)
    }

    /// Plan effective damage for target swapchain `slot_idx` by computing buffer age `(h, n]`.
    /// Returns `(damage_list, is_zero_write_skip)` — when `current_damage` is empty and
    /// `whole_flips_remaining == 0`, returns `zero_write = true` so backend performs 0 writes!
    pub fn plan_for_slot(
        &mut self,
        slot_idx: usize,
        current_damage: &[DirtyRect],
        opaque_occluders: &[DirtyRect],
    ) -> (DamageRectList<MAX_RECTS>, bool) {
        let has_input = current_damage.iter().any(|r| !r.is_empty());
        if !has_input && self.whole_flips_remaining == 0 {
            self.zero_write_skips = self.zero_write_skips.saturating_add(1);
            return (DamageRectList::EMPTY, true);
        }
        let s = if SLOTS == 0 { 0 } else { slot_idx % SLOTS };
        let h = if SLOTS == 0 { 0 } else { self.slot_last_gen[s] };
        let age = if self.whole_flips_remaining > 0 || h == 0 || self.current_gen < h {
            0usize
        } else {
            ((self.current_gen - h) as usize).saturating_add(1)
        };
        let planned = self
            .tracker
            .plan_damage(age, current_damage, opaque_occluders);
        self.current_gen = self.current_gen.saturating_add(1);
        if SLOTS > 0 {
            self.slot_last_gen[s] = self.current_gen;
        }
        if self.whole_flips_remaining > 0 {
            self.whole_flips_remaining -= 1;
        }
        let zero_write = planned.is_empty();
        if zero_write {
            self.zero_write_skips = self.zero_write_skips.saturating_add(1);
        }
        (planned, zero_write)
    }

    #[inline]
    #[must_use]
    pub const fn whole_flips_remaining(&self) -> u8 {
        self.whole_flips_remaining
    }

    #[inline]
    #[must_use]
    pub const fn zero_write_skips(&self) -> u64 {
        self.zero_write_skips
    }

    #[inline]
    #[must_use]
    pub const fn rects_culled(&self) -> u64 {
        self.tracker.rects_culled()
    }

    #[inline]
    #[must_use]
    pub const fn full_resets(&self) -> u64 {
        self.tracker.full_resets()
    }

    #[inline]
    #[must_use]
    pub const fn total_frames(&self) -> u64 {
        self.tracker.total_frames()
    }
}

/// Argus late-completion race guard tracking 4-stage fence progression (`SUBMITTED -> FLUSH_ACKED ->
/// PRESENTED -> RELEASED`) strictly scoped to monotonic `frame_gen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceStageTracker {
    in_flight_gen: u64,
    stage_mask: u8,
    late_completions_rejected: u32,
    completed_frames: u64,
}

impl FenceStageTracker {
    pub const ZERO: Self = Self {
        in_flight_gen: 0,
        stage_mask: 0,
        late_completions_rejected: 0,
        completed_frames: 0,
    };

    /// Begin a new submitted frame fence (`stage_mask = FRAME_STAGE_SUBMITTED`).
    pub fn begin_submit(&mut self, frame_gen: u64, submitted_bit: u8) -> bool {
        if frame_gen <= self.in_flight_gen {
            return false;
        }
        self.in_flight_gen = frame_gen;
        self.stage_mask = submitted_bit;
        true
    }

    /// Record a stage completion for `frame_gen`; rejects stale/late completions from prior frames!
    pub fn ack_stage(&mut self, frame_gen: u64, stage_bits: u8, released_bit: u8) -> bool {
        if frame_gen != self.in_flight_gen || self.in_flight_gen == 0 {
            self.late_completions_rejected = self.late_completions_rejected.saturating_add(1);
            return false;
        }
        let was_released = (self.stage_mask & released_bit) != 0;
        self.stage_mask |= stage_bits;
        if !was_released && (self.stage_mask & released_bit) != 0 {
            self.completed_frames = self.completed_frames.saturating_add(1);
        }
        true
    }

    #[inline]
    #[must_use]
    pub const fn in_flight_gen(&self) -> u64 {
        self.in_flight_gen
    }

    #[inline]
    #[must_use]
    pub const fn stage_mask(&self) -> u8 {
        self.stage_mask
    }

    #[inline]
    #[must_use]
    pub const fn late_completions_rejected(&self) -> u32 {
        self.late_completions_rejected
    }

    #[inline]
    #[must_use]
    pub const fn completed_frames(&self) -> u64 {
        self.completed_frames
    }
}
