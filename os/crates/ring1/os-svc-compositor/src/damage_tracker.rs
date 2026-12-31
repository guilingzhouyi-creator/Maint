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
