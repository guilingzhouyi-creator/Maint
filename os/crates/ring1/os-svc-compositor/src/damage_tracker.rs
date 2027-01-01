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

// ── Consolidated Submodule: `frame_pacer` ─────────────────────────────────────
/// Frame-deadline pacer, multi-window occlusion subtraction pass, and dual-backend
/// scanout coordinator (`FramePacer`, `RenderGraphCoordinator`, `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Eliminates idle wakeups when surfaces are clean, coalesces backpressured commits to the
/// next vblank deadline, subtracts upper opaque occluders before raster/upload, and dispatches
/// scanout cleanly across `RenderBackendPort` (GOP WC-RAM or isolated VirtIO-GPU 2D).
pub mod frame_pacer {
    use os_abi::display_abi::DirtyRect;
    use os_abi::error::KernelErrorCode;
    use os_abi::ports::RenderBackendPort;

    use crate::clip::OcclusionClipper;

    /// Explicit 5-state frame commit progression flags for [`FramePacer::record_commit_stages`].
    pub const FRAME_STAGE_SUBMITTED: u8 = 1 << 0;
    pub const FRAME_STAGE_FLUSH_ACKED: u8 = 1 << 1;
    pub const FRAME_STAGE_PRESENTED: u8 = 1 << 2;
    pub const FRAME_STAGE_RELEASED: u8 = 1 << 3;

    /// Decision emitted by `FramePacer::evaluate_tick` on each compositor tick.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FramePaceDecision {
        /// No pending dirty surfaces; stay asleep (0 CPU wakeup, 0 blit).
        SleepClean,
        /// Pending damage exists, waiting for the target vblank deadline window.
        DeferToDeadline { remaining_ticks: u64 },
        /// Deadline reached or urgent Layer 2 trusted overlay requires immediate present.
        PresentNow {
            frame_seq: u64,
            deadline_missed: bool,
        },
    }

    /// Zero-heap TSC-tick frame deadline pacer with coalesced backpressure telemetry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FramePacer {
        frame_period_ticks: u64,
        next_deadline_tick: u64,
        frame_seq: u64,
        pending_commits: u32,
        urgent_overlay: bool,
        pace_decisions: u64,
        frames_submitted: u64,
        frames_flush_acked: u64,
        frames_presented: u64,
        buffers_released: u64,
        failed_submits: u64,
        coalesced_commits: u64,
        deadline_misses: u64,
        occluded_pixels_saved: u64,
    }

    impl FramePacer {
        /// All-zero `.bss` sentinel (`0 B` ELF `.data`). Call `set_frame_period` at runtime.
        pub const ZERO: Self = Self {
            frame_period_ticks: 0,
            next_deadline_tick: 0,
            frame_seq: 0,
            pending_commits: 0,
            urgent_overlay: false,
            pace_decisions: 0,
            frames_submitted: 0,
            frames_flush_acked: 0,
            frames_presented: 0,
            buffers_released: 0,
            failed_submits: 0,
            coalesced_commits: 0,
            deadline_misses: 0,
            occluded_pixels_saved: 0,
        };

        /// Construct a pacer with `frame_period_ticks` (e.g. calibrated 60/120/144 Hz in us/ticks).
        #[must_use]
        pub const fn new(frame_period_ticks: u64) -> Self {
            Self {
                frame_period_ticks: if frame_period_ticks == 0 {
                    1
                } else {
                    frame_period_ticks
                },
                next_deadline_tick: 0,
                frame_seq: 0,
                pending_commits: 0,
                urgent_overlay: false,
                pace_decisions: 0,
                frames_submitted: 0,
                frames_flush_acked: 0,
                frames_presented: 0,
                buffers_released: 0,
                failed_submits: 0,
                coalesced_commits: 0,
                deadline_misses: 0,
                occluded_pixels_saved: 0,
            }
        }

        /// Reconfigure target display refresh cadence (`60`, `120`, `144`, or any `30..=240` Hz)
        /// without dropping pending dirty state (`FRAME_PACER_{60,120,144}HZ_US`).
        pub fn set_refresh_hz(&mut self, hz: u16) -> Result<u64, KernelErrorCode> {
            if !(30..=240).contains(&hz) {
                return Err(KernelErrorCode::InvalidField);
            }
            let period = match hz {
                60 => os_abi::constants::FRAME_PACER_60HZ_US,
                120 => os_abi::constants::FRAME_PACER_120HZ_US,
                144 => os_abi::constants::FRAME_PACER_144HZ_US,
                other => 1_000_000u64 / u64::from(other),
            };
            self.frame_period_ticks = period.max(1);
            Ok(self.frame_period_ticks)
        }

        #[inline(always)]
        #[must_use]
        pub const fn frame_period_ticks(&self) -> u64 {
            self.frame_period_ticks
        }

        /// Record a surface commit arrival; multiple commits before vblank coalesce cleanly.
        #[inline]
        pub fn mark_surface_dirty(&mut self, now_tick: u64, is_trusted_overlay: bool) {
            if self.pending_commits > 0 {
                self.coalesced_commits = self.coalesced_commits.wrapping_add(1);
            } else {
                self.next_deadline_tick = now_tick.saturating_add(self.frame_period_ticks);
            }
            self.pending_commits = self.pending_commits.wrapping_add(1);
            if is_trusted_overlay {
                self.urgent_overlay = true;
            }
        }

        /// Evaluate whether the compositor should sleep, defer, or present at `now_tick`.
        #[inline]
        pub fn evaluate_tick(&mut self, now_tick: u64) -> FramePaceDecision {
            if self.pending_commits == 0 {
                return FramePaceDecision::SleepClean;
            }
            if !self.urgent_overlay && now_tick < self.next_deadline_tick {
                return FramePaceDecision::DeferToDeadline {
                    remaining_ticks: self.next_deadline_tick.saturating_sub(now_tick),
                };
            }
            let missed = !self.urgent_overlay
                && now_tick.saturating_sub(self.next_deadline_tick) >= self.frame_period_ticks;
            if missed {
                self.deadline_misses = self.deadline_misses.wrapping_add(1);
            }
            self.frame_seq = self.frame_seq.wrapping_add(1);
            self.pace_decisions = self.pace_decisions.wrapping_add(1);
            self.next_deadline_tick = now_tick.saturating_add(self.frame_period_ticks);
            FramePaceDecision::PresentNow {
                frame_seq: self.frame_seq,
                deadline_missed: missed,
            }
        }

        /// Clip `damage` against an ordered list of upper opaque `occluders` (Z-order subtraction),
        /// writing visible dirty rectangles into `out_visible` and accounting saved pixels.
        pub fn clip_damage_against_occluders(
            &mut self,
            damage: &[DirtyRect],
            occluders: &[DirtyRect],
            out_visible: &mut [DirtyRect],
        ) -> usize {
            let mut raw_px = 0u64;
            for d in damage {
                raw_px = raw_px.saturating_add(u64::from(d.width) * u64::from(d.height));
            }
            let mut cur_buf = [DirtyRect::default(); 32];
            let mut next_buf = [DirtyRect::default(); 32];
            let mut cur_len = 0usize;
            for d in damage {
                if !d.is_empty() && cur_len < cur_buf.len() {
                    cur_buf[cur_len] = *d;
                    cur_len += 1;
                }
            }
            for occ in occluders {
                if occ.is_empty() || cur_len == 0 {
                    continue;
                }
                let mut next_len = 0usize;
                let mut i = 0usize;
                while i < cur_len {
                    let (frags, n) = OcclusionClipper::subtract_occluder(cur_buf[i], *occ);
                    for f in &frags[..n] {
                        if !f.is_empty() && next_len < next_buf.len() {
                            next_buf[next_len] = *f;
                            next_len += 1;
                        }
                    }
                    i += 1;
                }
                cur_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
                cur_len = next_len;
            }
            let take = cur_len.min(out_visible.len());
            out_visible[..take].copy_from_slice(&cur_buf[..take]);
            let mut vis_px = 0u64;
            for v in &out_visible[..take] {
                vis_px = vis_px.saturating_add(u64::from(v.width) * u64::from(v.height));
            }
            self.occluded_pixels_saved = self
                .occluded_pixels_saved
                .saturating_add(raw_px.saturating_sub(vis_px));
            take
        }

        /// Execute the 4-stage render graph present step over any `RenderBackendPort` (GOP or VirtIO-GPU).
        // ALLOW_REASON: zero-heap bare-metal render graph passes band slices directly without heap structs.
        #[allow(clippy::too_many_arguments)]
        pub fn present_band_if_due<B: RenderBackendPort>(
            &mut self,
            now_tick: u64,
            band_y_origin: u16,
            stride_px: u16,
            pixels: &[u32],
            damage: &[DirtyRect],
            occluders: &[DirtyRect],
            backend: &mut B,
        ) -> Result<u64, KernelErrorCode> {
            let FramePaceDecision::PresentNow { frame_seq, .. } = self.evaluate_tick(now_tick)
            else {
                return Ok(0);
            };
            let mut visible = [DirtyRect::default(); 32];
            let n = self.clip_damage_against_occluders(damage, occluders, &mut visible);
            if n == 0 {
                return Ok(0);
            }
            let px =
                backend.present_dirty_rects(band_y_origin, stride_px, pixels, &visible[..n])?;
            self.frames_submitted = self.frames_submitted.saturating_add(1);
            backend.flush_frame(frame_seq)?;
            self.frames_flush_acked = self.frames_flush_acked.saturating_add(1);
            self.frames_presented = self.frames_presented.saturating_add(1);
            self.pending_commits = 0;
            self.urgent_overlay = false;
            Ok(px)
        }

        /// Record explicit 5-state commit outcome flags (`FRAME_STAGE_*`) from an external
        /// syscall/backend (`COMPD.ELF`). Dirty state (`pending_commits > 0`) is cleared ONLY when
        /// `FRAME_STAGE_PRESENTED` is set, preventing false `SleepClean` after a failed commit.
        #[inline]
        pub fn record_commit_stages(&mut self, stage_mask: u8) {
            let submitted = (stage_mask & FRAME_STAGE_SUBMITTED) != 0;
            let flush_acked = (stage_mask & FRAME_STAGE_FLUSH_ACKED) != 0;
            let presented = (stage_mask & FRAME_STAGE_PRESENTED) != 0;
            let released = (stage_mask & FRAME_STAGE_RELEASED) != 0;
            if submitted {
                self.frames_submitted = self.frames_submitted.saturating_add(1);
            }
            if !submitted || !flush_acked || !presented {
                self.failed_submits = self.failed_submits.saturating_add(1);
                self.next_deadline_tick = 0;
                if self.pending_commits == 0 {
                    self.pending_commits = 1;
                }
            }
            if flush_acked {
                self.frames_flush_acked = self.frames_flush_acked.saturating_add(1);
            }
            if presented {
                self.frames_presented = self.frames_presented.saturating_add(1);
                self.pending_commits = 0;
                self.urgent_overlay = false;
            }
            if released {
                self.buffers_released = self.buffers_released.saturating_add(1);
            }
        }

        /// Clear dirty/urgent commit flags after a verified zero-write empty-damage skip
        /// without falsely inflating `frames_submitted` / `frames_presented` / `buffers_released`.
        #[inline(always)]
        pub fn clear_clean_skip(&mut self) {
            self.pending_commits = 0;
            self.urgent_overlay = false;
        }

        /// Record explicit scanout buffer release confirmation from the presentation backend.
        #[inline(always)]
        pub fn record_buffer_released(&mut self) {
            self.buffers_released = self.buffers_released.saturating_add(1);
        }

        #[inline(always)]
        #[must_use]
        pub const fn pending_commits(&self) -> u32 {
            self.pending_commits
        }

        #[inline(always)]
        #[must_use]
        pub const fn pace_decisions(&self) -> u64 {
            self.pace_decisions
        }

        #[inline(always)]
        #[must_use]
        pub const fn frames_submitted(&self) -> u64 {
            self.frames_submitted
        }

        #[inline(always)]
        #[must_use]
        pub const fn frames_flush_acked(&self) -> u64 {
            self.frames_flush_acked
        }

        #[inline(always)]
        #[must_use]
        pub const fn frames_presented(&self) -> u64 {
            self.frames_presented
        }

        #[inline(always)]
        #[must_use]
        pub const fn buffers_released(&self) -> u64 {
            self.buffers_released
        }

        #[inline(always)]
        #[must_use]
        pub const fn failed_submits(&self) -> u64 {
            self.failed_submits
        }

        #[inline(always)]
        #[must_use]
        pub const fn coalesced_commits(&self) -> u64 {
            self.coalesced_commits
        }

        #[inline(always)]
        #[must_use]
        pub const fn deadline_misses(&self) -> u64 {
            self.deadline_misses
        }

        #[inline(always)]
        #[must_use]
        pub const fn occluded_pixels_saved(&self) -> u64 {
            self.occluded_pixels_saved
        }
    }
}
