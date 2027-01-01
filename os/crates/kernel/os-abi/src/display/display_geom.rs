//! Canonical 2D dirty-rectangle geometry & 24-bit RGB pixel encoding SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, shared by `os-drv-display`, `os-svc-compositor`,
//! `os-console`, and `os-kernel`).

use crate::constants::UI_PIXEL_FMT_RGBX8888;

/// Zero-alloc 128-row dirty bitset supporting high-resolution viewports up to `1920x1080`+ (`<= 128` rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRowMask128(pub [u64; 2]);

impl DirtyRowMask128 {
    pub const EMPTY: Self = Self([0, 0]);

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1]) == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn count_ones(self) -> u32 {
        self.0[0].count_ones() + self.0[1].count_ones()
    }

    #[inline(always)]
    #[must_use]
    pub const fn single(row: usize) -> Self {
        let mut m = Self::EMPTY;
        if row < 64 {
            m.0[0] = 1u64 << row;
        } else if row < 128 {
            m.0[1] = 1u64 << (row - 64);
        }
        m
    }

    #[inline(always)]
    pub const fn set(&mut self, row: usize) {
        if row < 64 {
            self.0[0] |= 1u64 << row;
        } else if row < 128 {
            self.0[1] |= 1u64 << (row - 64);
        }
    }

    #[inline(always)]
    pub const fn clear(&mut self, row: usize) {
        if row < 64 {
            self.0[0] &= !(1u64 << row);
        } else if row < 128 {
            self.0[1] &= !(1u64 << (row - 64));
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn contains(self, row: usize) -> bool {
        if row < 64 {
            (self.0[0] & (1u64 << row)) != 0
        } else if row < 128 {
            (self.0[1] & (1u64 << (row - 64))) != 0
        } else {
            false
        }
    }

    #[inline(always)]
    pub fn pop_next(&mut self) -> Option<usize> {
        if self.0[0] != 0 {
            let r = self.0[0].trailing_zeros() as usize;
            self.0[0] &= self.0[0] - 1;
            return Some(r);
        }
        if self.0[1] != 0 {
            let r = self.0[1].trailing_zeros() as usize;
            self.0[1] &= self.0[1] - 1;
            return Some(64 + r);
        }
        None
    }
}

/// Pixel-coordinate dirty rectangle for zero-VRAM-readback incremental blits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl DirtyRect {
    /// Zero-initialized `.bss` sentinel.
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    #[inline]
    #[must_use]
    pub const fn right(self) -> u32 {
        self.x as u32 + self.width as u32
    }

    #[inline]
    #[must_use]
    pub const fn bottom(self) -> u32 {
        self.y as u32 + self.height as u32
    }

    /// Clip this rectangle cleanly against `(max_w, max_h)` without overflow.
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn clip(self, max_w: u16, max_h: u16) -> Self {
        if self.x >= max_w || self.y >= max_h || self.width == 0 || self.height == 0 {
            return Self::ZERO;
        }
        let rw = max_w - self.x;
        let rh = max_h - self.y;
        Self {
            x: self.x,
            y: self.y,
            width: if self.width < rw { self.width } else { rw },
            height: if self.height < rh { self.height } else { rh },
        }
    }

    /// Exact intersection of two rectangles (empty if disjoint).
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        let ax0 = self.x as u32;
        let ay0 = self.y as u32;
        let bx0 = other.x as u32;
        let by0 = other.y as u32;
        let ar = ax0 + self.width as u32;
        let ab = ay0 + self.height as u32;
        let br = bx0 + other.width as u32;
        let bb = by0 + other.height as u32;
        let x0 = if ax0 > bx0 { ax0 } else { bx0 };
        let y0 = if ay0 > by0 { ay0 } else { by0 };
        let x1 = if ar < br { ar } else { br };
        let y1 = if ab < bb { ab } else { bb };
        if x1 <= x0 || y1 <= y0 {
            return Self::ZERO;
        }
        Self {
            x: x0 as u16,
            y: y0 as u16,
            width: (x1 - x0) as u16,
            height: (y1 - y0) as u16,
        }
    }

    /// True iff `self` and `other` touch along an edge or overlap in area.
    #[inline]
    #[must_use]
    pub const fn touches_or_overlaps(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        (self.x as u32) <= other.right()
            && (other.x as u32) <= self.right()
            && (self.y as u32) <= other.bottom()
            && (other.y as u32) <= self.bottom()
    }

    #[inline(always)]
    #[must_use]
    pub const fn area_u32(self) -> u32 {
        (self.width as u32) * (self.height as u32)
    }

    /// True iff `self` and `other` have non-empty interior overlap.
    #[inline(always)]
    #[must_use]
    pub const fn overlaps_strict(self, other: Self) -> bool {
        (self.x as u32) < other.right()
            && (other.x as u32) < self.right()
            && (self.y as u32) < other.bottom()
            && (other.y as u32) < self.bottom()
    }

    /// Minimum bounding rectangle covering both `self` and `other`.
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = if self.x < other.x { self.x } else { other.x };
        let y0 = if self.y < other.y { self.y } else { other.y };
        let ar = self.right();
        let br = other.right();
        let ab = self.bottom();
        let bb = other.bottom();
        let w = (if ar > br { ar } else { br }) - (x0 as u32);
        let h = (if ab > bb { ab } else { bb }) - (y0 as u32);
        Self {
            x: x0,
            y: y0,
            width: if w > u16::MAX as u32 {
                u16::MAX
            } else {
                w as u16
            },
            height: if h > u16::MAX as u32 {
                u16::MAX
            } else {
                h as u16
            },
        }
    }

    /// Subtract `occluder` from `self`, yielding up to 4 non-overlapping visible strips (`0..=4`).
    /// Clips `self` to `[0..=u16::MAX]` first so `u32 -> u16` coordinates never wrap on raw inputs.
    #[inline]
    #[must_use]
    pub const fn subtract_occluder(self, occluder: Self) -> ([Self; 4], usize) {
        let empty = Self {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        let mut out = [empty; 4];
        let src = self.clip(u16::MAX, u16::MAX);
        if src.is_empty() {
            return (out, 0);
        }
        let inter = src.intersect(occluder);
        if inter.is_empty() {
            out[0] = src;
            return (out, 1);
        }
        let mut count = 0usize;
        let sx0 = src.x as u32;
        let sy0 = src.y as u32;
        let sx1 = src.right();
        let sy1 = src.bottom();
        let ix0 = inter.x as u32;
        let inter_y0 = inter.y as u32;
        let ix1 = inter.right();
        let inter_y1 = inter.bottom();
        if inter_y0 > sy0 {
            out[count] = Self {
                x: sx0 as u16,
                y: sy0 as u16,
                width: (sx1 - sx0) as u16,
                height: (inter_y0 - sy0) as u16,
            };
            count += 1;
        }
        if sy1 > inter_y1 {
            out[count] = Self {
                x: sx0 as u16,
                y: inter_y1 as u16,
                width: (sx1 - sx0) as u16,
                height: (sy1 - inter_y1) as u16,
            };
            count += 1;
        }
        if ix0 > sx0 {
            out[count] = Self {
                x: sx0 as u16,
                y: inter_y0 as u16,
                width: (ix0 - sx0) as u16,
                height: (inter_y1 - inter_y0) as u16,
            };
            count += 1;
        }
        if sx1 > ix1 {
            out[count] = Self {
                x: ix1 as u16,
                y: inter_y0 as u16,
                width: (sx1 - ix1) as u16,
                height: (inter_y1 - inter_y0) as u16,
            };
            count += 1;
        }
        (out, count)
    }
}

/// Canonical 4-slot capped dirty-rectangle coalescer (zero-bounds-panic SSOT for Ring 0
/// `ShadowScanout`, `os-drv-display`, and `os-svc-compositor`).
#[cfg_attr(target_os = "none", inline(never))]
pub fn push_capped_dirty_rect_4(rects: &mut [DirtyRect; 4], count: &mut u8, mut rect: DirtyRect) {
    if rect.is_empty() {
        return;
    }
    let mut n = usize::from(*count).min(4);
    let mut i = 0usize;
    while i < n {
        let cur = rects[i & 3];
        let merged = cur.union(rect);
        if merged == cur {
            return;
        }
        if cur.overlaps_strict(rect) {
            rect = merged;
            n -= 1;
            rects[i & 3] = rects[n & 3];
            i = 0;
            continue;
        }
        i += 1;
    }
    if n < 4 {
        rects[n & 3] = rect;
        *count = (n + 1) as u8;
        return;
    }
    *count = 4;
    let mut best = 0usize;
    let mut best_u = rect;
    let mut best_waste = u32::MAX;
    let mut a = 0usize;
    while a < 4 {
        let ra = rects[a & 3];
        let u = ra.union(rect);
        let waste = u.area_u32().wrapping_sub(ra.area_u32());
        if waste < best_waste {
            best_waste = waste;
            best = a;
            best_u = u;
        }
        a += 1;
    }
    rects[best & 3] = best_u;
}

/// General capped dirty-rectangle coalescer for variable-capacity Ring 1/2 damage lists.
pub fn push_capped_dirty_rect(rects: &mut [DirtyRect], count: &mut u8, mut rect: DirtyRect) {
    let cap = rects.len().min(usize::from(u8::MAX));
    if rect.is_empty() || cap == 0 {
        return;
    }
    let mut n = usize::from(*count).min(cap);
    let mut i = 0usize;
    while i < n {
        let cur = rects[i];
        let merged = cur.union(rect);
        if merged == cur {
            return;
        }
        if cur.overlaps_strict(rect) {
            rect = merged;
            n -= 1;
            rects[i] = rects[n];
            i = 0;
            continue;
        }
        i += 1;
    }
    if n < cap {
        rects[n] = rect;
        *count = (n + 1) as u8;
        return;
    }
    *count = n as u8;
    let mut best = 0usize;
    let mut best_u = rect;
    let mut best_waste = u32::MAX;
    let mut a = 0usize;
    while a < cap {
        let ra = rects[a];
        let u = ra.union(rect);
        let waste = u.area_u32().wrapping_sub(ra.area_u32());
        if waste < best_waste {
            best_waste = waste;
            best = a;
            best_u = u;
        }
        a += 1;
    }
    rects[best] = best_u;
}

/// Canonical 24-bit `0x00RRGGBB` -> framebuffer `u32` pixel encoder (SSOT for display & compositor).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn encode_pixel(rgb: u32, pixel_format: u16) -> u32 {
    if pixel_format == UI_PIXEL_FMT_RGBX8888 {
        rgb.swap_bytes() >> 8
    } else {
        rgb & 0x00FF_FFFF
    }
}

/// Compute exact non-overlapping buffer-age=2 repair strips (`prev \ cur`) for zero-copy
/// dual-IOVA ping-pong scanout (`omit_repair` + exact `subtract_occluder`).
///
/// Every returned strip in `out[..count]` is guaranteed 100% disjoint from every rectangle in
/// `cur`, so copying `front -> back` over `out[..count]` NEVER overwrites newly staged pixels.
/// Returns `(count, overflowed)` where `overflowed == true` only if `> 16` residual fragments
/// were produced (caller falls back safely to non-overlapping row/pixel filtering).
/// When `cur` completely covers `prev` (e.g. full-screen flip or same-row typing), returns
/// `(0, false)` (zero bytes copied, completely eliminating whole-screen `rep movsq`).
#[cfg_attr(target_os = "none", inline(never))]
pub fn compute_age2_repair_rects(
    prev: &[DirtyRect],
    cur: &[DirtyRect],
    out: &mut [DirtyRect; 16],
) -> (usize, bool) {
    let mut work = [DirtyRect::ZERO; 16];
    let mut n = 0usize;
    let mut pi = 0usize;
    while pi < prev.len() && n < 16 {
        if !prev[pi].is_empty() {
            work[n] = prev[pi];
            n += 1;
        }
        pi += 1;
    }
    if n == 0 {
        return (0, false);
    }
    let mut overflowed = false;
    let mut ci = 0usize;
    while ci < cur.len() && n > 0 {
        let occ = cur[ci];
        ci += 1;
        if occ.is_empty() {
            continue;
        }
        let mut next = [DirtyRect::ZERO; 16];
        let mut next_n = 0usize;
        let mut wi = 0usize;
        while wi < n {
            let r = work[wi];
            wi += 1;
            let (strips, sc) = r.subtract_occluder(occ);
            let mut si = 0usize;
            while si < sc {
                if !strips[si].is_empty() {
                    if next_n < 16 {
                        next[next_n] = strips[si];
                        next_n += 1;
                    } else {
                        overflowed = true;
                    }
                }
                si += 1;
            }
        }
        work = next;
        n = next_n;
    }
    let mut k = 0usize;
    while k < n {
        out[k] = work[k];
        k += 1;
    }
    (n, overflowed)
}
