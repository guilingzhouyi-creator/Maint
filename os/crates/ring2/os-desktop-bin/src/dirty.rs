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
