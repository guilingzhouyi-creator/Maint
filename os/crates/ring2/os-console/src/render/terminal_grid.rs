//! Packed-cell O(1)-scroll Layer 0 terminal grid (`TerminalGridSoA`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, 4 B/cell `PackedCell`, decoupled status bar,
//! cell-level diffing, and frame-level cursor damage closure).

//! # Consolidated Domain Module (`terminal_grid`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `help_drawer`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::color_abi::{PAL_BG, PAL_FG, PAL_LIST_SEL_BG, sanitize_display_byte};
use os_abi::constants::{UI_GRID_DEFAULT_CELLS, UI_GRID_DEFAULT_COLS, UI_GRID_DEFAULT_ROWS};
use os_abi::display_abi::{DirtyRowMask128, PackedCell};
use os_abi::display_scale::ConsoleCellMetrics;
use os_abi::utf8::is_ascii_swar;

/// Default grid geometry fitting `1280x720` (`156x44`) and `1280x800` (`156x49`) with
/// `10px` top margin and a `22px` full-bleed docked bottom status bar (`160 x 50`, SSOT in `os-abi`).
pub const DEFAULT_GRID_COLS: usize = UI_GRID_DEFAULT_COLS;

pub const DEFAULT_GRID_ROWS: usize = UI_GRID_DEFAULT_ROWS;

pub const DEFAULT_GRID_CELLS: usize = UI_GRID_DEFAULT_CELLS;

/// Branchless ring-row wrap helper (single bitmask `& (ROWS - 1)` when `ROWS` is power-of-2;
/// subtraction wrap when `idx < 2 * ROWS`, zero integer division on hot paths).
#[inline(always)]
pub(crate) const fn wrap_ring_row<const ROWS: usize>(idx: usize) -> usize {
    if ROWS.is_power_of_two() {
        idx & (ROWS - 1)
    } else if idx < ROWS {
        idx
    } else if idx < ROWS * 2 {
        idx - ROWS
    } else {
        idx % ROWS
    }
}

#[inline(always)]
const fn clamp1(v: u16, hi: u16) -> u16 {
    if v == 0 {
        1
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// Fixed-capacity packed-cell terminal grid (`COLS * ROWS == CELLS`, `ROWS <= 128`, 0 heap).
#[derive(Debug, Clone)]
pub struct TerminalGridSoA<
    const COLS: usize = DEFAULT_GRID_COLS,
    const ROWS: usize = DEFAULT_GRID_ROWS,
    const CELLS: usize = DEFAULT_GRID_CELLS,
> {
    pub(crate) ring_top: u16,
    pub(crate) visible_cols: u16,
    pub(crate) visible_rows: u16,
    pub(crate) reserved_bottom_rows: u8,
    pub(crate) cell_scale_x2: u8,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_visible: bool,
    pub(crate) last_committed_cursor: Option<(u16, u16)>,
    pub(crate) dirty_rows: DirtyRowMask128,
    pub(crate) dirty_spans: [(u8, u8); ROWS],
    pub(crate) row_used_len: [u8; ROWS],
    pub(crate) committed_row_hashes: [u32; ROWS],
    pub(crate) staged_row_hashes: [u32; ROWS],
    pub(crate) row_hash_skips: u64,
    pub(crate) status_bar: [PackedCell; COLS],
    pub(crate) cells: [PackedCell; CELLS],
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> Default
    for TerminalGridSoA<COLS, ROWS, CELLS>
{
    fn default() -> Self {
        Self::new(COLS as u16, ROWS as u16)
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> TerminalGridSoA<COLS, ROWS, CELLS> {
    /// All-zero const initializer for zero-copy in-place stack placement (`0` `.rodata` bytes).
    pub(crate) const ZERO: Self = Self {
        ring_top: 0,
        visible_cols: 0,
        visible_rows: 0,
        reserved_bottom_rows: 0,
        cell_scale_x2: 0,
        cursor_col: 0,
        cursor_row: 0,
        cursor_visible: false,
        last_committed_cursor: None,
        dirty_rows: DirtyRowMask128::EMPTY,
        dirty_spans: [(0, 0); ROWS],
        row_used_len: [0u8; ROWS],
        committed_row_hashes: [0u32; ROWS],
        staged_row_hashes: [0u32; ROWS],
        row_hash_skips: 0,
        status_bar: [PackedCell(0); COLS],
        cells: [PackedCell(0); CELLS],
    };

    #[must_use]
    pub const fn new(visible_cols: u16, visible_rows: u16) -> Self {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        Self {
            visible_cols: clamp1(visible_cols, COLS as u16),
            visible_rows: clamp1(visible_rows, ROWS as u16),
            cursor_visible: true,
            dirty_spans: [(0xFF, 0); ROWS],
            status_bar: [PackedCell::new(0x20, PAL_FG, PAL_LIST_SEL_BG, 0); COLS],
            cells: [PackedCell::SPACE_DEFAULT; CELLS],
            ..Self::ZERO
        }
    }

    #[must_use]
    pub const fn for_framebuffer(fb_w: u16, fb_h: u16, pad_x: u16, pad_y: u16) -> Self {
        let cm = ConsoleCellMetrics::for_viewport(fb_w, fb_h, 0);
        let (c, r) = cm.grid_dims(fb_w, fb_h, pad_x, pad_y);
        let mut this = Self::new(c, r);
        this.cell_scale_x2 = cm.scale_x2;
        this
    }

    pub fn set_visible_for_framebuffer_scaled(
        &mut self,
        fb_w: u16,
        fb_h: u16,
        pad_x: u16,
        pad_y: u16,
        cm: ConsoleCellMetrics,
    ) {
        let (c, r) = cm.grid_dims(fb_w, fb_h, pad_x, pad_y);
        self.cell_scale_x2 = cm.scale_x2;
        self.visible_cols = c.clamp(1, COLS as u16);
        self.visible_rows = r.clamp(1, ROWS as u16);
    }

    pub fn set_visible_for_framebuffer(&mut self, fb_w: u16, fb_h: u16, pad_x: u16, pad_y: u16) {
        let cm = ConsoleCellMetrics::for_viewport(fb_w, fb_h, 0);
        self.set_visible_for_framebuffer_scaled(fb_w, fb_h, pad_x, pad_y, cm);
    }

    #[inline(always)]
    #[must_use]
    pub const fn cell_metrics(&self) -> ConsoleCellMetrics {
        ConsoleCellMetrics::from_scale_x2(self.cell_scale_x2)
    }

    pub const fn visible_cols(&self) -> usize {
        self.visible_cols as usize
    }

    pub const fn visible_rows(&self) -> usize {
        self.visible_rows as usize
    }

    pub const fn reserved_bottom_rows(&self) -> u8 {
        self.reserved_bottom_rows
    }

    pub const fn ring_top(&self) -> usize {
        self.ring_top as usize
    }

    pub const fn dirty_rows(&self) -> DirtyRowMask128 {
        self.dirty_rows
    }

    pub const fn has_dirty_rows(&self) -> bool {
        !self.dirty_rows.is_empty()
    }

    pub const fn row_hash_skips(&self) -> u64 {
        self.row_hash_skips
    }

    pub fn dirty_span(&self, r: usize) -> Option<(u8, u8)> {
        self.dirty_spans.get(r).copied()
    }

    pub const fn last_committed_cursor(&self) -> Option<(u16, u16)> {
        self.last_committed_cursor
    }

    pub fn set_reserved_bottom_rows(&mut self, rows: u8) {
        self.reserved_bottom_rows = rows.min(self.visible_rows.saturating_sub(1).min(4) as u8);
    }

    #[inline(always)]
    #[must_use]
    pub const fn scroll_rows(&self) -> usize {
        let s = (self.visible_rows as usize).saturating_sub(self.reserved_bottom_rows as usize);
        if s == 0 { 1 } else { s }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_status_bar_row(&self, vis_row: usize) -> bool {
        self.reserved_bottom_rows >= 1 && vis_row + 1 == self.visible_rows()
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_breathing_gap_row(&self, vis_row: usize) -> bool {
        self.reserved_bottom_rows >= 2
            && vis_row >= self.scroll_rows()
            && vis_row + 1 < self.visible_rows()
    }

    #[inline]
    #[must_use]
    pub fn row_cells(&self, vis_row: usize) -> &[PackedCell] {
        let vc = self.visible_cols();
        if self.is_status_bar_row(vis_row) {
            return &self.status_bar[..vc];
        }
        let base = wrap_ring_row::<ROWS>(usize::from(self.ring_top) + vis_row) * COLS;
        &self.cells[base..(base + vc).min(CELLS)]
    }

    #[inline]
    #[must_use]
    pub fn status_bar_cells(&self) -> &[PackedCell] {
        &self.status_bar[..self.visible_cols()]
    }

    pub fn mark_row_dirty(&mut self, vis_row: usize) {
        if vis_row < self.visible_rows() {
            self.dirty_rows.set(vis_row);
            self.dirty_spans[vis_row] = (0, self.visible_cols.saturating_sub(1) as u8);
        }
    }

    fn mark_range_dirty(&mut self, rows: usize) {
        let last_col = self.visible_cols.saturating_sub(1) as u8;
        for r in 0..rows {
            self.dirty_rows.set(r);
            self.dirty_spans[r] = (0, last_col);
            self.committed_row_hashes[r] = 0;
            self.staged_row_hashes[r] = 0;
        }
    }

    pub fn mark_all_dirty(&mut self) {
        self.mark_range_dirty(self.visible_rows());
    }

    pub fn mark_scroll_region_dirty(&mut self) {
        self.mark_range_dirty(self.scroll_rows());
    }

    /// Clear dirty tracking after flush, latching staged row hashes in a single pass and clearing
    /// only popped `dirty_spans` slots.
    pub fn clear_dirty(&mut self) {
        let mut m = self.dirty_rows;
        while let Some(r) = m.pop_next() {
            if r < ROWS {
                let staged = self.staged_row_hashes[r];
                self.committed_row_hashes[r] = if staged != 0 {
                    staged
                } else {
                    self.compute_row_hash(r)
                };
                self.staged_row_hashes[r] = 0;
                self.dirty_spans[r] = (0xFF, 0);
            }
        }
        self.last_committed_cursor = self.active_cursor_pos();
        self.dirty_rows = DirtyRowMask128::EMPTY;
    }

    #[inline]
    pub(crate) fn mark_dirty_span(&mut self, vis_row: usize, lo: usize, hi: usize) {
        if vis_row >= self.visible_rows() || lo > hi {
            return;
        }
        let max_c = self.visible_cols().saturating_sub(1);
        let (lo_c, hi_c) = (lo.min(max_c) as u8, hi.min(max_c) as u8);
        if !self.dirty_rows.contains(vis_row) {
            self.dirty_rows.set(vis_row);
            self.dirty_spans[vis_row] = (lo_c, hi_c);
        } else {
            let (cur_lo, cur_hi) = self.dirty_spans[vis_row];
            self.dirty_spans[vis_row] = (cur_lo.min(lo_c), cur_hi.max(hi_c));
        }
    }

    #[inline(always)]
    pub(crate) fn row_cells_mut(&mut self, vis_row: usize) -> Option<&mut [PackedCell]> {
        let vc = self.visible_cols();
        if vis_row >= self.visible_rows() || self.is_breathing_gap_row(vis_row) {
            return None;
        }
        if self.is_status_bar_row(vis_row) {
            return Some(&mut self.status_bar[..vc]);
        }
        let base = wrap_ring_row::<ROWS>(usize::from(self.ring_top) + vis_row) * COLS;
        Some(&mut self.cells[base..(base + vc).min(CELLS)])
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn put_cell(&mut self, vis_row: usize, col: usize, glyph: u16, fg: u8, bg: u8, attr: u8) {
        let new_cell = PackedCell::new(glyph, fg, bg, attr);
        if let Some(slot) = self.row_cells_mut(vis_row).and_then(|r| r.get_mut(col))
            && *slot != new_cell
        {
            *slot = new_cell;
            self.bump_row_used(vis_row, col + 1);
            self.mark_dirty_span(vis_row, col, col);
        }
    }

    #[inline(always)]
    pub(crate) fn bump_row_used(&mut self, vis_row: usize, end_col: usize) {
        if vis_row < self.scroll_rows() {
            let phys = wrap_ring_row::<ROWS>(usize::from(self.ring_top) + vis_row);
            self.row_used_len[phys] =
                self.row_used_len[phys].max(end_col.min(self.visible_cols()) as u8);
        }
    }

    #[must_use]
    pub fn cell_at(&self, vis_row: usize, col: usize) -> Option<(u16, u8, u8)> {
        if vis_row >= self.visible_rows() || col >= self.visible_cols() {
            return None;
        }
        let c = if self.is_breathing_gap_row(vis_row) {
            PackedCell::SPACE_DEFAULT
        } else if self.is_status_bar_row(vis_row) {
            self.status_bar[col]
        } else {
            self.cells[wrap_ring_row::<ROWS>(usize::from(self.ring_top) + vis_row) * COLS + col]
        };
        Some((c.glyph(), c.fg(), c.bg()))
    }

    /// Write a UTF-8 string starting at `(vis_row, start_col)`, marking ONLY changed cells dirty.
    #[cfg_attr(target_os = "none", inline(never))]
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
        let Some(row_slice) = self.row_cells_mut(vis_row) else {
            return start_col;
        };
        let (mut lo, mut hi) = (usize::MAX, 0usize);
        #[cfg(not(target_os = "none"))]
        if is_ascii_swar(text.as_bytes()) {
            let bytes = text.as_bytes();
            let n = bytes.len().min(row_slice.len().saturating_sub(start_col));
            for (i, &b) in bytes[..n].iter().enumerate() {
                let col = start_col + i;
                let cell = PackedCell::new(u16::from(sanitize_display_byte(b)), fg, bg, 0);
                if row_slice[col] != cell {
                    row_slice[col] = cell;
                    lo = lo.min(col);
                    hi = hi.max(col);
                }
            }
            if lo <= hi {
                self.bump_row_used(vis_row, hi + 1);
                self.mark_dirty_span(vis_row, lo, hi);
            }
            return start_col + n;
        }
        #[cfg(target_os = "none")]
        let _ = is_ascii_swar;
        let mut col = start_col;
        for ch in text.chars() {
            if col >= row_slice.len() {
                break;
            }
            let g = match u32::from(ch) {
                cp @ 0..=0x7F => u16::from(sanitize_display_byte(cp as u8)),
                cp @ 0x80..=0xFFFF => cp as u16,
                _ => 0x3F,
            };
            let cell = PackedCell::new(g, fg, bg, 0);
            if row_slice[col] != cell {
                row_slice[col] = cell;
                lo = lo.min(col);
                hi = hi.max(col);
            }
            col += 1;
        }
        let end_col = col;
        if lo <= hi {
            self.bump_row_used(vis_row, hi + 1);
            self.mark_dirty_span(vis_row, lo, hi);
        }
        end_col
    }

    /// Clear `from_col..visible_cols` to spaces using `bg`, marking ONLY changed cells dirty.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn clear_row_tail(&mut self, vis_row: usize, from_col: usize, bg: u8) {
        let is_status = self.is_status_bar_row(vis_row);
        let phys = wrap_ring_row::<ROWS>(usize::from(self.ring_top) + vis_row);
        let lim = if !is_status && bg == PAL_BG {
            usize::from(self.row_used_len[phys]).min(self.visible_cols())
        } else {
            self.visible_cols()
        };
        if from_col < lim {
            self.fill_span(vis_row, from_col, lim, 0x20, PAL_FG, bg);
            if !is_status {
                self.row_used_len[phys] = if bg == PAL_BG { from_col } else { lim } as u8;
            }
        }
    }

    pub fn clear_row(&mut self, vis_row: usize, bg: u8) {
        self.clear_row_tail(vis_row, 0, bg);
    }

    pub fn clear_all(&mut self, bg: u8) {
        self.ring_top = 0;
        self.cursor_row = 0;
        self.cursor_col = 0;
        self.last_committed_cursor = None;
        let used = if bg == PAL_BG {
            0
        } else {
            self.visible_cols as u8
        };
        self.row_used_len.fill(used);
        self.cells.fill(PackedCell::new(0x20, PAL_FG, bg, 0));
        self.mark_all_dirty();
    }

    /// True O(1) zero-copy scroll upward by 1 row, passing evicted top row to `on_evict`.
    pub fn scroll_up_one_with<F: FnOnce(&[PackedCell])>(&mut self, bg: u8, on_evict: F) {
        let old_top = usize::from(self.ring_top);
        let vc = self.visible_cols();
        on_evict(&self.cells[old_top * COLS..old_top * COLS + vc]);
        self.ring_top = wrap_ring_row::<ROWS>(old_top + 1) as u16;
        let bottom = self.scroll_rows().saturating_sub(1);
        let bottom_phys = wrap_ring_row::<ROWS>(usize::from(self.ring_top) + bottom);
        let dst = bottom_phys * COLS;
        self.cells[dst..dst + vc].fill(PackedCell::new(0x20, PAL_FG, bg, 0));
        self.row_used_len[bottom_phys] = if bg == PAL_BG { 0 } else { vc as u8 };
        self.mark_scroll_region_dirty();
    }

    pub fn scroll_up_one(&mut self, bg: u8) {
        self.scroll_up_one_with(bg, |_| {});
    }

    pub fn newline_with<F: FnOnce(&[PackedCell])>(&mut self, bg: u8, on_evict: F) -> usize {
        let limit = self.scroll_rows();
        let next = usize::from(self.cursor_row) + 1;
        if next >= limit {
            self.scroll_up_one_with(bg, on_evict);
            self.cursor_row = limit.saturating_sub(1) as u16;
        } else {
            self.cursor_row = next as u16;
        }
        self.cursor_col = 0;
        usize::from(self.cursor_row)
    }

    pub fn newline(&mut self, bg: u8) -> usize {
        self.newline_with(bg, |_| {})
    }
}

// ── Consolidated Submodule: `help_drawer` ─────────────────────────────────────
/// Multi-line color-coded `F1` schema help panel and color-split `Tab` flag metadata
/// renderer for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Layout & contrast guarantees:
/// - Resolves foreground colors via `resolve_accessible_fg` for WCAG AA legibility.
/// - Bounds vertical expansion to 1..=6 rows so the prompt never overflows the viewport.
/// - Uses zero heap buffers (fixed stack scratch slices only).
pub mod help_drawer {
    use os_abi::ascii_fmt::copy_ascii_at;
    use os_abi::color_abi::{
        PAL_BG, PAL_LIST_SEL_BG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
        PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
    };
    use os_abi::constants::IDL_PARAM_REQUIRED;
    use os_abi::locale_abi::{MSG_F1_DEFAULT_HELP, english_default_message};
    use os_abi::utf8::str_from_fixed;
    use os_gfx_raster::resolve_accessible_fg;

    use crate::completion::schema_complete::format_param_constraint;
    use crate::render::table::{access_badge_for_entry, write_fitted};
    use crate::session::interactive_console::InteractiveConsole;

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        pub(crate) fn field_help_needed_rows(&self) -> usize {
            let verb = self
                .draft
                .as_str()
                .split_ascii_whitespace()
                .next()
                .unwrap_or("");
            let Some(cat) = self.catalog.as_ref() else {
                return 1;
            };
            let Some(entry) = cat.lookup_by_name(verb) else {
                return 1;
            };
            (1 + cat.entry_params(entry).len().clamp(1, 5)).min(6)
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn paint_colored_flag_meta(
            &mut self,
            row: usize,
            start_col: usize,
            vc: usize,
            meta: &str,
            bg: u8,
        ) {
            let (head, desc) = match meta.as_bytes().windows(3).position(|w| w == b" | ") {
                Some(i) => (&meta[..i], &meta[i + 3..]),
                None => (meta, ""),
            };
            let mut col = start_col;
            let (badge, bpal, rest) = if let Some(r) = head.strip_prefix("[REQ] ") {
                ("[REQ] ", PAL_TOK_ERROR, r)
            } else if let Some(r) = head.strip_prefix("[OPT] ") {
                ("[OPT] ", PAL_TOK_MUTED, r)
            } else {
                ("", PAL_TOK_MUTED, head)
            };
            if !badge.is_empty() && col + badge.len() < vc {
                col = self.grid.write_str_at(row, col, badge, bpal, bg);
            }
            let (ty, constraint) = rest.split_once(' ').map_or((rest, ""), |(t, c)| (t, c));
            if !ty.is_empty() && col < vc {
                col = self.grid.write_str_at(row, col, ty, PAL_TOK_TYPE, bg);
                if col + 1 < vc {
                    col = self.grid.write_str_at(row, col, " ", PAL_TOK_MUTED, bg);
                }
            }
            if !constraint.is_empty() && col < vc {
                let cpal = if constraint.contains('|') {
                    PAL_TOK_STRING
                } else {
                    PAL_TOK_NUMBER
                };
                let max_c = vc.saturating_sub(col).min(24);
                write_fitted(&mut self.grid, row, col, max_c, constraint, cpal, bg);
                col = col
                    .saturating_add(crate::render::table::utf8_char_count(constraint).min(max_c));
            }
            if !desc.is_empty() && col + 4 < vc {
                col = self.grid.write_str_at(row, col, " | ", PAL_TOK_MUTED, bg);
                let rem = vc.saturating_sub(col);
                write_fitted(&mut self.grid, row, col, rem, desc, PAL_TOK_MUTED, bg);
            }
        }

        pub(crate) fn paint_field_help_drawer(&mut self, base_row: usize, row_end: usize) -> usize {
            if base_row >= row_end {
                return 0;
            }
            let vc = self.grid.visible_cols();
            let verb = self
                .draft
                .as_str()
                .split_ascii_whitespace()
                .next()
                .unwrap_or("");
            let Some(entry) = self
                .catalog
                .as_ref()
                .and_then(|cat| cat.lookup_by_name(verb))
                .copied()
            else {
                self.grid.clear_row(base_row, PAL_BG);
                let msg = english_default_message(MSG_F1_DEFAULT_HELP);
                let _ = self
                    .grid
                    .write_str_at(base_row, 2, msg, PAL_TOK_TYPE, PAL_BG);
                return 1;
            };
            self.grid.clear_row(base_row, PAL_LIST_SEL_BG);
            let mut c = self.grid.write_str_at(
                base_row,
                2,
                "[F1] ",
                resolve_accessible_fg(PAL_PROMPT_OK, PAL_LIST_SEL_BG),
                PAL_LIST_SEL_BG,
            );
            c = self.grid.write_str_at(
                base_row,
                c,
                entry.name_str(),
                resolve_accessible_fg(PAL_TOK_COMMAND, PAL_LIST_SEL_BG),
                PAL_LIST_SEL_BG,
            );
            let (badge, bpal) = access_badge_for_entry(&entry);
            let mut bbuf = [0u8; 12];
            let mut bp = copy_ascii_at(&mut bbuf, 0, " [");
            bp = copy_ascii_at(&mut bbuf, bp, badge);
            bp = copy_ascii_at(&mut bbuf, bp, "]  ");
            c = self.grid.write_str_at(
                base_row,
                c,
                str_from_fixed(&bbuf, bp),
                resolve_accessible_fg(bpal, PAL_LIST_SEL_BG),
                PAL_LIST_SEL_BG,
            );
            if c + 6 < vc {
                write_fitted(
                    &mut self.grid,
                    base_row,
                    c,
                    vc - c,
                    entry.summary_str(),
                    resolve_accessible_fg(PAL_TOK_MUTED, PAL_LIST_SEL_BG),
                    PAL_LIST_SEL_BG,
                );
            }
            let mut drawn = 1usize;
            let pcount = usize::from(entry.param_count).min(os_abi::constants::IDL_MAX_PARAMS);
            if pcount == 0 {
                if base_row + 1 < row_end {
                    self.grid.clear_row(base_row + 1, PAL_BG);
                    let _ = self.grid.write_str_at(
                        base_row + 1,
                        4,
                        "(no parameters -- press Enter to execute)",
                        PAL_TOK_MUTED,
                        PAL_BG,
                    );
                    drawn += 1;
                }
                return drawn;
            }
            let Self { catalog, grid, .. } = self;
            let Some(cat) = catalog.as_ref() else {
                return drawn;
            };
            for spec in cat.entry_params(&entry).iter().take(pcount) {
                if base_row + drawn >= row_end {
                    break;
                }
                let row = base_row + drawn;
                grid.clear_row(row, PAL_BG);
                let mut fbuf = [0u8; 28];
                let mut fp = copy_ascii_at(&mut fbuf, 0, "--");
                fp = copy_ascii_at(&mut fbuf, fp, spec.name_str());
                write_fitted(
                    grid,
                    row,
                    4,
                    18,
                    str_from_fixed(&fbuf, fp),
                    PAL_TOK_PARAM,
                    PAL_BG,
                );
                let req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
                let _ = grid.write_str_at(
                    row,
                    23,
                    if req { "[REQ]" } else { "[OPT]" },
                    if req { PAL_TOK_ERROR } else { PAL_TOK_MUTED },
                    PAL_BG,
                );
                write_fitted(
                    grid,
                    row,
                    30,
                    9,
                    spec.prim_type.type_label(),
                    PAL_TOK_TYPE,
                    PAL_BG,
                );
                let mut cbuf = [0u8; 40];
                let (clen, is_choice) = format_param_constraint(cat, &entry, spec, &mut cbuf);
                if clen > 0 && 40 < vc {
                    write_fitted(
                        grid,
                        row,
                        40,
                        vc.saturating_sub(40).min(24),
                        str_from_fixed(&cbuf, clen),
                        if is_choice {
                            PAL_TOK_STRING
                        } else {
                            PAL_TOK_NUMBER
                        },
                        PAL_BG,
                    );
                }
                let desc = cat.param_description(&entry, spec);
                if !desc.is_empty() && 66 < vc {
                    write_fitted(
                        grid,
                        row,
                        66,
                        vc.saturating_sub(66),
                        desc,
                        PAL_TOK_MUTED,
                        PAL_BG,
                    );
                }
                drawn += 1;
            }
            drawn
        }
    }
}
