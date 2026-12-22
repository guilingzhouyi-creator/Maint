//! Canonical 2D dirty-rectangle geometry & 24-bit RGB pixel encoding SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, shared by `os-drv-display`, `os-svc-compositor`,
//! `os-console`, and `os-kernel`).

use crate::constants::{
    UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX, UI_PIXEL_FMT_RGBX8888, UI_STATUS_BAR_HEIGHT_PX,
    UI_STATUS_BAR_TEXT_OFF_Y,
};
pub use crate::display_packed_raster::{
    BandPaletteCache, CONTRAST_OK_MASK, ENCODED_CLIENT_PALETTES, encode_palette_lut,
    rasterize_packed_grid_band, rasterize_packed_grid_band_with_cache,
};
pub use crate::display_raster::{
    coalesce_dirty_rects, coalesce_dirty_rects_exact, draw_ascii_clipped, erase_rect_band,
    rasterize_scrollbar_band, rasterize_soa_grid_diff_raw, write_glyph_row_8px,
};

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

/// Symmetrical horizontal text-grid padding inside a framebuffer of width `fb_width`.
#[inline(always)]
#[must_use]
pub const fn viewport_pad_x(fb_width: u16, visible_cols: usize, fallback_pad_x: u16) -> usize {
    let text_w = visible_cols.saturating_mul(UI_GLYPH_WIDTH_PX as usize);
    let fb_w = fb_width as usize;
    if text_w < fb_w {
        (fb_w - text_w) / 2
    } else {
        fallback_pad_x as usize
    }
}

/// Canonical `(y0, y1, text_y0)` pixel bounds for `vis_row`, anchoring the status bar seamlessly
/// to the framebuffer bottom (`fb_height - UI_STATUS_BAR_HEIGHT_PX .. fb_height`, 0 px dead gap).
#[inline(always)]
#[must_use]
pub const fn viewport_row_y_bounds(
    vis_row: usize,
    visible_rows: usize,
    has_status_bar: bool,
    pad_y: u16,
    fb_height: u16,
) -> (u16, u16, u16) {
    if has_status_bar && vis_row + 1 == visible_rows && fb_height >= UI_STATUS_BAR_HEIGHT_PX {
        let y0 = fb_height - UI_STATUS_BAR_HEIGHT_PX;
        return (y0, fb_height, y0 + UI_STATUS_BAR_TEXT_OFF_Y);
    }
    let max_y = if has_status_bar && fb_height >= UI_STATUS_BAR_HEIGHT_PX {
        fb_height - UI_STATUS_BAR_HEIGHT_PX
    } else {
        fb_height
    };
    let raw_y0 = pad_y.saturating_add((vis_row as u16).saturating_mul(UI_GLYPH_HEIGHT_PX));
    let y0 = if raw_y0 > max_y { max_y } else { raw_y0 };
    let y1 = y0.saturating_add(UI_GLYPH_HEIGHT_PX);
    (y0, if y1 > max_y { max_y } else { y1 }, y0)
}

/// Pixel-coordinate dirty rectangle for zero-VRAM-readback incremental blits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRectV2 {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl DirtyRectV2 {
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
    #[must_use]
    pub const fn clip(self, max_w: u16, max_h: u16) -> Self {
        if self.is_empty() || self.x >= max_w || self.y >= max_h {
            return Self {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
        }
        let avail_w = max_w - self.x;
        let avail_h = max_h - self.y;
        Self {
            x: self.x,
            y: self.y,
            width: if self.width < avail_w {
                self.width
            } else {
                avail_w
            },
            height: if self.height < avail_h {
                self.height
            } else {
                avail_h
            },
        }
    }

    /// Exact intersection of two rectangles (empty if disjoint).
    #[inline]
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
        }
        let x0 = if self.x > other.x { self.x } else { other.x } as u32;
        let y0 = if self.y > other.y { self.y } else { other.y } as u32;
        let x1 = if self.right() < other.right() {
            self.right()
        } else {
            other.right()
        };
        let y1 = if self.bottom() < other.bottom() {
            self.bottom()
        } else {
            other.bottom()
        };
        if x1 <= x0 || y1 <= y0 {
            return Self {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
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

    /// Minimum bounding rectangle covering both `self` and `other`.
    #[inline]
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
        let r = if self.right() > other.right() {
            self.right()
        } else {
            other.right()
        };
        let b = if self.bottom() > other.bottom() {
            self.bottom()
        } else {
            other.bottom()
        };
        let w = r.saturating_sub(x0 as u32);
        let h = b.saturating_sub(y0 as u32);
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

/// Canonical 24-bit `0x00RRGGBB` -> framebuffer `u32` pixel encoder (SSOT for display & compositor).
#[inline(always)]
#[must_use]
pub const fn encode_pixel_v2(rgb: u32, pixel_format: u16) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    if pixel_format == UI_PIXEL_FMT_RGBX8888 {
        r | (g << 8) | (b << 16)
    } else {
        b | (g << 8) | (r << 16)
    }
}
