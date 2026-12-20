//! Bounded dirty-rectangle damage coalescer (`DamageCoalescer`, `0` unsafe, `0` alloc).
//!
//! Clips every submitted rect against `(screen_w, screen_h)`, merges overlapping/adjacent
//! rectangles via `os_abi::display_geom::DirtyRectV2`, and smoothly degrades to bounding-box
//! union on saturation so every output rectangle is mechanically guaranteed in-bounds.

use os_abi::constants::UI_MAX_DIRTY_RECTS;
use os_abi::display_abi::DirtyRectV2;

/// Zero-heap dirty-rectangle damage coalescer bounded to `N <= UI_MAX_DIRTY_RECTS`.
#[derive(Debug, Clone, Copy)]
pub struct DamageCoalescer<const N: usize = UI_MAX_DIRTY_RECTS> {
    screen_w: u16,
    screen_h: u16,
    rects: [DirtyRectV2; N],
    len: usize,
    total_merged: u64,
}

impl<const N: usize> DamageCoalescer<N> {
    #[must_use]
    pub const fn new(screen_w: u16, screen_h: u16) -> Self {
        assert!(N > 0 && N <= UI_MAX_DIRTY_RECTS);
        Self {
            screen_w,
            screen_h,
            rects: [DirtyRectV2 {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; N],
            len: 0,
            total_merged: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_merged(&self) -> u64 {
        self.total_merged
    }

    #[must_use]
    pub fn as_slice(&self) -> &[DirtyRectV2] {
        &self.rects[..self.len]
    }

    /// Clip `raw` to screen bounds and coalesce into the pending damage set.
    pub fn push(&mut self, raw: DirtyRectV2) {
        let clipped = raw.clip(self.screen_w, self.screen_h);
        if clipped.is_empty() {
            return;
        }
        if self.len > 0 {
            let last = self.len - 1;
            if self.rects[last].touches_or_overlaps(clipped) {
                self.rects[last] = self.rects[last].union(clipped);
                self.total_merged = self.total_merged.saturating_add(1);
                return;
            }
            let mut i = 0usize;
            while i < last {
                if self.rects[i].touches_or_overlaps(clipped) {
                    self.rects[i] = self.rects[i].union(clipped);
                    self.total_merged = self.total_merged.saturating_add(1);
                    return;
                }
                i += 1;
            }
        }
        if self.len < N {
            self.rects[self.len] = clipped;
            self.len += 1;
        } else {
            // Saturated: collapse into bounding box of slot 0..N to prevent unbounded lists.
            let mut bbox = clipped;
            let mut j = 0usize;
            while j < self.len {
                bbox = bbox.union(self.rects[j]);
                j += 1;
            }
            self.rects[0] = bbox;
            self.len = 1;
            self.total_merged = self.total_merged.saturating_add(1);
        }
    }

    /// Drain all pending coalesced dirty rectangles into `out`, returning the count copied.
    pub fn drain_into(&mut self, out: &mut [DirtyRectV2]) -> usize {
        let take = self.len.min(out.len());
        out[..take].copy_from_slice(&self.rects[..take]);
        self.len = 0;
        take
    }
}
