//! Data-oriented zero-heap 3-region console screen model (`ConsoleScreenModel`, `0` unsafe).
//!
//! Renders trusted status chrome, structured [`IdlResultTableV2`] viewports, byte-span parse
//! diagnostics, completion drawers, and trusted approval overlays identically for both GOP
//! graphical surfaces and Zero-ANSI COM1 serial streams.

use os_abi::ascii_fmt::write_u64_dec;
use os_abi::constants::{
    UI_COLOR_ACCENT, UI_COLOR_BG, UI_COLOR_DANGER_FG, UI_COLOR_FG, UI_COLOR_MUTED,
    UI_COLOR_STATUS_BG, UI_COLOR_STATUS_FG, UI_CONSOLE_BANNER, UI_CONSOLE_PROMPT,
};
use os_abi::idl::IdlResultTableV2;
use os_abi::utf8::{copy_bytes_at, copy_utf8_at, floor_char_boundary, str_from_fixed};

use crate::console::ConsoleParseError;

/// One styled text row stored inside [`ConsoleScreenModel`] (zero heap).
#[derive(Debug, Clone, Copy)]
pub struct StyledRow<const COLS: usize> {
    pub bytes: [u8; COLS],
    pub len: u16,
    pub fg_rgb: u32,
    pub bg_rgb: u32,
    pub dirty: bool,
}

impl<const COLS: usize> StyledRow<COLS> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [b' '; COLS],
            len: 0,
            fg_rgb: UI_COLOR_FG,
            bg_rgb: UI_COLOR_BG,
            dirty: false,
        }
    }

    pub fn write_str(&mut self, text: &str, fg_rgb: u32, bg_rgb: u32) {
        let raw = text.as_bytes();
        let n = floor_char_boundary(raw, COLS);
        self.bytes[..n].copy_from_slice(&raw[..n]);
        self.bytes[n..].fill(b' ');
        self.len = n as u16;
        self.fg_rgb = fg_rgb;
        self.bg_rgb = bg_rgb;
        self.dirty = true;
    }

    pub fn finalize_inline(&mut self, written: usize, fg_rgb: u32, bg_rgb: u32) {
        let n = written.min(COLS);
        self.bytes[n..].fill(b' ');
        self.len = n as u16;
        self.fg_rgb = fg_rgb;
        self.bg_rgb = bg_rgb;
        self.dirty = true;
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        str_from_fixed(&self.bytes, usize::from(self.len))
    }
}

/// Fixed-capacity 3-region screen model (Status Bar + Structured Viewport + Input/Completion).
#[derive(Debug, Clone)]
pub struct ConsoleScreenModel<const COLS: usize = 80, const ROWS: usize = 24> {
    rows: [StyledRow<COLS>; ROWS],
    viewport_cursor: usize,
}

impl<const COLS: usize, const ROWS: usize> Default for ConsoleScreenModel<COLS, ROWS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const COLS: usize, const ROWS: usize> ConsoleScreenModel<COLS, ROWS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(ROWS >= 10 && COLS >= 40);
        Self {
            rows: [const { StyledRow::empty() }; ROWS],
            viewport_cursor: 2,
        }
    }

    #[must_use]
    pub fn row(&self, idx: usize) -> Option<&StyledRow<COLS>> {
        self.rows.get(idx)
    }

    #[must_use]
    pub const fn viewport_end(&self) -> usize {
        ROWS - 3
    }

    pub fn clear_viewport(&mut self) {
        for r in 2..self.viewport_end() {
            self.rows[r].write_str("", UI_COLOR_FG, UI_COLOR_BG);
        }
        self.viewport_cursor = 2;
    }

    /// Update the Ring 1/Compositor-owned top trusted status bar (Row 0..1).
    pub fn render_status_bar(&mut self, principal: &str, policy_epoch: u64, focus_gen: u64) {
        self.rows[0].write_str(UI_CONSOLE_BANNER, UI_COLOR_STATUS_FG, UI_COLOR_STATUS_BG);
        let row = &mut self.rows[1];
        let mut pos = copy_bytes_at(&mut row.bytes, 0, b"PRINCIPAL=");
        pos = copy_utf8_at(&mut row.bytes, pos, principal);
        pos = copy_bytes_at(&mut row.bytes, pos, b"  EPOCH=");
        pos = write_u64_dec(&mut row.bytes, pos, policy_epoch);
        pos = copy_bytes_at(&mut row.bytes, pos, b"  FOCUS_GEN=");
        pos = write_u64_dec(&mut row.bytes, pos, focus_gen);
        row.finalize_inline(pos, UI_COLOR_ACCENT, UI_COLOR_STATUS_BG);
    }

    #[inline]
    fn alloc_viewport_row_mut(&mut self) -> &mut StyledRow<COLS> {
        let end = self.viewport_end();
        if self.viewport_cursor >= end {
            for r in 2..end - 1 {
                self.rows[r] = self.rows[r + 1];
                self.rows[r].dirty = true;
            }
            self.viewport_cursor = end - 1;
        }
        let idx = self.viewport_cursor;
        self.viewport_cursor += 1;
        &mut self.rows[idx]
    }

    /// Append one styled line into the center viewport ring (scrolls in RAM, zero VRAM read).
    pub fn push_viewport_line(&mut self, text: &str, fg_rgb: u32) {
        self.alloc_viewport_row_mut()
            .write_str(text, fg_rgb, UI_COLOR_BG);
    }

    /// Render a strongly-typed [`IdlResultTableV2`] cleanly into the center viewport.
    pub fn render_table(&mut self, table: &IdlResultTableV2) {
        self.push_viewport_line(table.title_str(), UI_COLOR_STATUS_FG);
        {
            let row = self.alloc_viewport_row_mut();
            let mut pos = 0usize;
            for col in table.columns() {
                pos = copy_bytes_at(&mut row.bytes, pos, col.title_bytes());
                pos = copy_bytes_at(&mut row.bytes, pos, b" | ");
            }
            row.finalize_inline(pos, UI_COLOR_ACCENT, UI_COLOR_BG);
        }

        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let row = self.alloc_viewport_row_mut();
            let mut rpos = 0usize;
            for cell in cells {
                rpos = cell.format_plain_into(&mut row.bytes, rpos);
                rpos = copy_bytes_at(&mut row.bytes, rpos, b" | ");
            }
            row.finalize_inline(rpos, UI_COLOR_FG, UI_COLOR_BG);
        }
    }

    /// Render a precise byte-span parse diagnostic into the viewport.
    pub fn render_parse_error(&mut self, input: &str, err: ConsoleParseError) {
        self.push_viewport_line(input, UI_COLOR_MUTED);
        let row = self.alloc_viewport_row_mut();
        let start = err.offset.min(COLS.saturating_sub(1));
        let span = err.len.max(1).min(COLS.saturating_sub(start));
        row.bytes[..start].fill(b' ');
        row.bytes[start..start + span].fill(b'^');
        row.finalize_inline(start + span, UI_COLOR_DANGER_FG, UI_COLOR_BG);
    }

    /// Update the bottom command prompt & completion drawer (`ROWS-3..ROWS`).
    pub fn render_input_bar(&mut self, input_line: &str, completions_hint: &str) {
        self.rows[ROWS - 3].write_str(completions_hint, UI_COLOR_MUTED, UI_COLOR_BG);
        let row = &mut self.rows[ROWS - 2];
        let mut p = copy_bytes_at(&mut row.bytes, 0, UI_CONSOLE_PROMPT.as_bytes());
        p = copy_utf8_at(&mut row.bytes, p, input_line);
        row.finalize_inline(p, UI_COLOR_FG, UI_COLOR_STATUS_BG);
    }

    /// Visit every dirty row since last flush (and clear dirty flags).
    pub fn flush_dirty_rows(&mut self, mut emit: impl FnMut(usize, &str, u32, u32)) -> usize {
        let mut count = 0usize;
        for (idx, row) in self.rows.iter_mut().enumerate() {
            if row.dirty {
                emit(idx, row.as_str(), row.fg_rgb, row.bg_rgb);
                row.dirty = false;
                count += 1;
            }
        }
        count
    }
}
