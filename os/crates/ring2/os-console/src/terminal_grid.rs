//! SoA O(1)-scroll Layer 0 terminal character grid (`TerminalGridSoA`, `#![no_std]`, zero unsafe, zero alloc).
//!
//! Stores 5 bytes per cell (`u16` Unicode glyph + `u8` client fg slot + `u8` client bg slot + `u8` attr),
//! performs O(1) zero-copy scrolling via `ring_top`, sanitizes control bytes, clamps all color indices
//! to `ClientColorSlot` (`0..=20`), and tracks exact per-row `(min_col, max_col)` dirty spans.

use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientPaletteV2, PAL_BG, PAL_FG, sanitize_display_byte,
};
use os_abi::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use os_abi::display_abi::RasterGridParams;
use os_abi::utf8::is_ascii_swar;

/// Default grid geometry fitting `1024x768` with `16px x 12px` padding (`124 x 46`).
pub const DEFAULT_GRID_COLS: usize = 124;
pub const DEFAULT_GRID_ROWS: usize = 46;
pub const DEFAULT_GRID_CELLS: usize = DEFAULT_GRID_COLS * DEFAULT_GRID_ROWS;

#[inline(always)]
const fn clamp_pal(slot: u8, fallback: u8) -> u8 {
    if (slot as usize) < CLIENT_COLOR_COUNT {
        slot
    } else {
        fallback
    }
}

#[inline(always)]
const fn clamp_u16(v: u16, hi: u16) -> u16 {
    if v == 0 {
        1
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// Fixed-capacity SoA terminal grid (`COLS * ROWS == CELLS`, `ROWS <= 64`, 0 heap).
#[derive(Debug, Clone)]
pub struct TerminalGridSoA<
    const COLS: usize = DEFAULT_GRID_COLS,
    const ROWS: usize = DEFAULT_GRID_ROWS,
    const CELLS: usize = DEFAULT_GRID_CELLS,
> {
    ring_top: u16,
    visible_cols: u16,
    visible_rows: u16,
    reserved_bottom_rows: u8,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_visible: bool,
    dirty_rows: u64,
    dirty_spans: [(u8, u8); ROWS],
    committed_row_hashes: [u32; ROWS],
    row_hash_skips: u64,
    cells_glyph: [u16; CELLS],
    cells_fg: [u8; CELLS],
    cells_bg: [u8; CELLS],
    cells_attr: [u8; CELLS],
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> Default
    for TerminalGridSoA<COLS, ROWS, CELLS>
{
    fn default() -> Self {
        Self::new(COLS as u16, ROWS as u16)
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> TerminalGridSoA<COLS, ROWS, CELLS> {
    #[must_use]
    pub const fn new(visible_cols: u16, visible_rows: u16) -> Self {
        assert!(COLS > 0 && COLS <= 255);
        assert!(ROWS > 0 && ROWS <= 64);
        assert!(COLS * ROWS == CELLS);
        let vc = clamp_u16(visible_cols, COLS as u16);
        let vr = clamp_u16(visible_rows, ROWS as u16);
        Self {
            ring_top: 0,
            visible_cols: vc,
            visible_rows: vr,
            reserved_bottom_rows: 0,
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: true,
            dirty_rows: 0,
            dirty_spans: [(0xFF, 0); ROWS],
            committed_row_hashes: [0u32; ROWS],
            row_hash_skips: 0,
            cells_glyph: [0x20u16; CELLS],
            cells_fg: [PAL_FG; CELLS],
            cells_bg: [PAL_BG; CELLS],
            cells_attr: [0u8; CELLS],
        }
    }

    /// Derive dynamic terminal columns and rows from live framebuffer dimensions & theme padding.
    #[must_use]
    pub const fn for_framebuffer(fb_w: u16, fb_h: u16, pad_x: u16, pad_y: u16) -> Self {
        let usable_w = fb_w.saturating_sub(pad_x.saturating_mul(2));
        let usable_h = fb_h.saturating_sub(pad_y.saturating_mul(2));
        let cols = usable_w / UI_GLYPH_WIDTH_PX;
        let rows = usable_h / UI_GLYPH_HEIGHT_PX;
        Self::new(cols, rows)
    }

    /// Resize visible viewport dimensions in place (zero stack copy).
    pub fn set_visible_for_framebuffer(&mut self, fb_w: u16, fb_h: u16, pad_x: u16, pad_y: u16) {
        let usable_w = fb_w.saturating_sub(pad_x.saturating_mul(2));
        let usable_h = fb_h.saturating_sub(pad_y.saturating_mul(2));
        let cols = (usable_w / UI_GLYPH_WIDTH_PX).clamp(1, COLS as u16);
        let rows = (usable_h / UI_GLYPH_HEIGHT_PX).clamp(1, ROWS as u16);
        self.visible_cols = cols;
        self.visible_rows = rows;
    }

    #[inline(always)]
    #[must_use]
    pub const fn visible_cols(&self) -> usize {
        self.visible_cols as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn visible_rows(&self) -> usize {
        self.visible_rows as usize
    }

    /// Reserve `rows` pinned bottom status rows excluded from scrolling (`0..visible_rows-1`).
    pub fn set_reserved_bottom_rows(&mut self, rows: u8) {
        let max_res = self.visible_rows.saturating_sub(1).min(4) as u8;
        self.reserved_bottom_rows = rows.min(max_res);
    }

    /// Height of the scrollable output region above any pinned bottom status bar.
    #[inline(always)]
    #[must_use]
    pub const fn scroll_rows(&self) -> usize {
        let s = (self.visible_rows as usize).saturating_sub(self.reserved_bottom_rows as usize);
        if s == 0 { 1 } else { s }
    }

    #[inline(always)]
    #[must_use]
    pub const fn ring_top(&self) -> usize {
        self.ring_top as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn dirty_rows(&self) -> u64 {
        self.dirty_rows
    }

    #[inline(always)]
    #[must_use]
    pub const fn row_hash_skips(&self) -> u64 {
        self.row_hash_skips
    }

    #[inline(always)]
    #[must_use]
    pub fn dirty_span(&self, vis_row: usize) -> Option<(u8, u8)> {
        self.dirty_spans.get(vis_row).copied()
    }

    /// Compute a fast 32-bit FNV-1a content fingerprint over visible row `vis_row`
    /// (glyph + fg + bg + attr); maps 0 to 1 so `0` stays the uncommitted sentinel.
    #[must_use]
    pub fn compute_row_hash(&self, vis_row: usize) -> u32 {
        if vis_row >= self.visible_rows() {
            return 1;
        }
        let base = ((usize::from(self.ring_top) + vis_row) % ROWS) * COLS;
        let vc = self.visible_cols().min(CELLS.saturating_sub(base));
        let mut h = 0x811C_9DC5u32;
        for idx in base..base + vc {
            let packed = u32::from(self.cells_glyph[idx])
                | (u32::from(self.cells_fg[idx]) << 16)
                | (u32::from(self.cells_bg[idx]) << 24);
            h = (h ^ packed).wrapping_mul(0x0100_0193);
            let a = u32::from(self.cells_attr[idx]);
            if a != 0 {
                h = (h ^ a).wrapping_mul(0x0100_0193);
            }
        }
        if h == 0 { 1 } else { h }
    }

    /// Row-Hash dirty-rect pruning: clears dirty bits for any repainted row whose content hash
    /// still matches the last flushed framebuffer hash, avoiding redundant GOP WC redraws.
    pub fn prune_unchanged_dirty_rows(&mut self) -> usize {
        let mut skipped = 0usize;
        let mut m = self.dirty_rows;
        while m != 0 {
            let r = m.trailing_zeros() as usize;
            m &= m - 1;
            if r < ROWS {
                let prev = self.committed_row_hashes[r];
                if prev != 0 && self.compute_row_hash(r) == prev {
                    self.dirty_rows &= !(1u64 << r);
                    self.dirty_spans[r] = (0xFF, 0);
                    self.row_hash_skips = self.row_hash_skips.saturating_add(1);
                    skipped += 1;
                }
            }
        }
        skipped
    }

    /// Mark an entire visible row dirty (e.g., on clear or theme repaint).
    pub fn mark_row_dirty(&mut self, vis_row: usize) {
        if vis_row >= self.visible_rows() {
            return;
        }
        self.dirty_rows |= 1u64 << vis_row;
        self.dirty_spans[vis_row] = (0, self.visible_cols.saturating_sub(1) as u8);
    }

    /// Mark every visible row dirty (used after runtime theme switch or scroll).
    pub fn mark_all_dirty(&mut self) {
        let last_col = self.visible_cols.saturating_sub(1) as u8;
        for r in 0..self.visible_rows() {
            self.dirty_rows |= 1u64 << r;
            self.dirty_spans[r] = (0, last_col);
            self.committed_row_hashes[r] = 0;
        }
    }

    /// Reset dirty tracking after compositor flush and latch committed row hashes.
    pub fn clear_dirty(&mut self) {
        let mut m = self.dirty_rows;
        while m != 0 {
            let r = m.trailing_zeros() as usize;
            m &= m - 1;
            if r < ROWS {
                self.committed_row_hashes[r] = self.compute_row_hash(r);
            }
        }
        self.dirty_rows = 0;
        self.dirty_spans.fill((0xFF, 0));
    }

    /// Put a single glyph cell at `(vis_row, col)`, updating only its exact dirty column span.
    #[inline]
    pub fn put_cell(&mut self, vis_row: usize, col: usize, glyph: u16, fg: u8, bg: u8, attr: u8) {
        if vis_row >= self.visible_rows() || col >= self.visible_cols() {
            return;
        }
        let phys_row = (usize::from(self.ring_top) + vis_row) % ROWS;
        let idx = phys_row * COLS + col;
        if idx < CELLS {
            self.cells_glyph[idx] = glyph;
            self.cells_fg[idx] = clamp_pal(fg, PAL_FG);
            self.cells_bg[idx] = clamp_pal(bg, PAL_BG);
            self.cells_attr[idx] = attr;
            self.mark_dirty_span(vis_row, col, col);
        }
    }

    /// Read cell glyph & foreground palette index at `(vis_row, col)`.
    #[must_use]
    pub fn cell_at(&self, vis_row: usize, col: usize) -> Option<(u16, u8, u8)> {
        if vis_row >= self.visible_rows() || col >= self.visible_cols() {
            return None;
        }
        let idx = ((usize::from(self.ring_top) + vis_row) % ROWS) * COLS + col;
        Some((
            self.cells_glyph[idx],
            self.cells_fg[idx],
            self.cells_bg[idx],
        ))
    }

    #[inline]
    fn mark_dirty_span(&mut self, vis_row: usize, lo: usize, hi: usize) {
        if vis_row >= self.visible_rows() || lo > hi {
            return;
        }
        let max_c = self.visible_cols().saturating_sub(1);
        let (lo_c, hi_c) = (lo.min(max_c) as u8, hi.min(max_c) as u8);
        let bit = 1u64 << vis_row;
        if (self.dirty_rows & bit) == 0 {
            self.dirty_rows |= bit;
            self.dirty_spans[vis_row] = (lo_c, hi_c);
        } else {
            let (cur_lo, cur_hi) = self.dirty_spans[vis_row];
            self.dirty_spans[vis_row] = (cur_lo.min(lo_c), cur_hi.max(hi_c));
        }
    }

    /// Write a UTF-8 string starting at `(vis_row, start_col)`, returning the ending column.
    pub fn write_str_at(
        &mut self,
        vis_row: usize,
        start_col: usize,
        text: &str,
        fg: u8,
        bg: u8,
    ) -> usize {
        let max_c = self.visible_cols();
        if vis_row >= self.visible_rows() || start_col >= max_c || text.is_empty() {
            return start_col;
        }
        let phys_row = (usize::from(self.ring_top) + vis_row) % ROWS;
        let base = phys_row * COLS;
        let safe_fg = clamp_pal(fg, PAL_FG);
        let safe_bg = clamp_pal(bg, PAL_BG);
        let bytes = text.as_bytes();
        if is_ascii_swar(bytes) {
            let n = bytes.len().min(max_c - start_col);
            let start = base + start_col;
            let end = start + n;
            if end <= CELLS {
                for (dst, &b) in self.cells_glyph[start..end].iter_mut().zip(&bytes[..n]) {
                    *dst = u16::from(sanitize_display_byte(b));
                }
                self.cells_fg[start..end].fill(safe_fg);
                self.cells_bg[start..end].fill(safe_bg);
                self.cells_attr[start..end].fill(0);
                if n > 0 {
                    self.mark_dirty_span(vis_row, start_col, start_col + n - 1);
                }
            }
            return start_col + n;
        }
        let mut col = start_col;
        for ch in text.chars() {
            if col >= max_c {
                break;
            }
            let idx = base + col;
            if idx >= CELLS {
                break;
            }
            let cp = u32::from(ch);
            let glyph = if cp < 0x80 {
                u16::from(sanitize_display_byte(cp as u8))
            } else if cp <= u32::from(u16::MAX) {
                cp as u16
            } else {
                0x3F
            };
            self.cells_glyph[idx] = glyph;
            self.cells_fg[idx] = safe_fg;
            self.cells_bg[idx] = safe_bg;
            self.cells_attr[idx] = 0;
            col += 1;
        }
        if col > start_col {
            self.mark_dirty_span(vis_row, start_col, col - 1);
        }
        col
    }

    /// Clear a single visible row to spaces using `bg`.
    pub fn clear_row(&mut self, vis_row: usize, bg: u8) {
        if vis_row >= self.visible_rows() {
            return;
        }
        let phys_row = (usize::from(self.ring_top) + vis_row) % ROWS;
        let base = phys_row * COLS;
        let end = (base + self.visible_cols()).min(CELLS);
        self.cells_glyph[base..end].fill(0x20);
        self.cells_fg[base..end].fill(PAL_FG);
        self.cells_bg[base..end].fill(bg);
        self.cells_attr[base..end].fill(0);
        self.mark_row_dirty(vis_row);
    }

    /// Clear entire visible grid and reset cursor to `(0, 0)`.
    pub fn clear_all(&mut self, bg: u8) {
        self.ring_top = 0;
        self.cursor_row = 0;
        self.cursor_col = 0;
        for r in 0..self.visible_rows() {
            self.clear_row(r, bg);
        }
    }

    /// O(1) zero-copy ring scroll upward by 1 visible row while preserving any pinned bottom rows.
    pub fn scroll_up_one(&mut self, bg: u8) {
        let old_top = usize::from(self.ring_top);
        let new_top = (old_top + 1) % ROWS;
        let reserved = usize::from(self.reserved_bottom_rows);
        let scroll_h = self.scroll_rows();
        let vc = self.visible_cols();
        for k in (0..reserved).rev() {
            let src = ((old_top + scroll_h + k) % ROWS) * COLS;
            let dst = ((new_top + scroll_h + k) % ROWS) * COLS;
            if src + vc <= CELLS && dst + vc <= CELLS {
                for c in 0..vc {
                    self.cells_glyph[dst + c] = self.cells_glyph[src + c];
                    self.cells_fg[dst + c] = self.cells_fg[src + c];
                    self.cells_bg[dst + c] = self.cells_bg[src + c];
                    self.cells_attr[dst + c] = self.cells_attr[src + c];
                }
            }
        }
        self.ring_top = new_top as u16;
        self.clear_row(scroll_h.saturating_sub(1), bg);
        self.mark_all_dirty();
    }

    /// Advance to the next line within the scrollable region, scrolling in O(1) at `scroll_rows - 1`.
    pub fn newline(&mut self, bg: u8) -> usize {
        let limit = self.scroll_rows();
        let next = usize::from(self.cursor_row) + 1;
        if next >= limit {
            self.scroll_up_one(bg);
            self.cursor_row = limit.saturating_sub(1) as u16;
        } else {
            self.cursor_row = next as u16;
        }
        self.cursor_col = 0;
        usize::from(self.cursor_row)
    }

    /// Borrow a zero-copy [`RasterGridParams`] view for L0 client grid rasterization.
    #[must_use]
    pub fn raster_params(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        pixel_format: u16,
        theme: ClientPaletteV2,
    ) -> RasterGridParams<'_> {
        RasterGridParams {
            cols: COLS,
            rows: self.visible_rows(),
            ring_top: usize::from(self.ring_top),
            dirty_rows: self.dirty_rows,
            dirty_spans: &self.dirty_spans,
            cells_glyph: &self.cells_glyph,
            cells_fg: &self.cells_fg,
            cells_bg: &self.cells_bg,
            cursor_col: usize::from(self.cursor_col),
            cursor_row: usize::from(self.cursor_row),
            cursor_visible: self.cursor_visible,
            fb_width,
            fb_height,
            fb_stride,
            pixel_format,
            theme,
        }
    }
}
