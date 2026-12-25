//! Command-output block fold index (`CommandFoldIndex<64>`, `Ctrl+O` toggling, `.bss`-safe)
//! with deterministic Token-compact AI-agent summary headers (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::PAL_TOK_PARAM;
use os_abi::display_abi::PackedCell;
use os_abi::utf8::{floor_char_boundary, str_from_fixed};

use crate::session::interactive_console::InteractiveConsole;

/// Command-output fold metadata entry (`64 B`, `.bss`-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandFoldEntry {
    pub block_id: u32,
    pub start_abs_line: u64,
    pub line_count: u16,
    pub exit_code: i16,
    pub folded: bool,
    pub cmd_len: u8,
    pub cmd_head: [u8; 40],
}

impl CommandFoldEntry {
    pub const ZERO: Self = Self {
        block_id: 0,
        start_abs_line: 0,
        line_count: 0,
        exit_code: 0,
        folded: false,
        cmd_len: 0,
        cmd_head: [0u8; 40],
    };

    #[must_use]
    pub fn cmd_str(&self) -> &str {
        str_from_fixed(&self.cmd_head, usize::from(self.cmd_len))
    }
}

/// Bounded zero-heap circular command-block fold index (`64` entries in `.bss`).
#[derive(Debug, Clone)]
pub struct CommandFoldIndex<const CAP: usize = 64> {
    entries: [CommandFoldEntry; CAP],
    head: u32,
    tail: u32,
    next_id: u32,
}

impl<const CAP: usize> Default for CommandFoldIndex<CAP> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const CAP: usize> CommandFoldIndex<CAP> {
    pub const ZERO: Self = Self {
        entries: [CommandFoldEntry::ZERO; CAP],
        head: 0,
        tail: 0,
        next_id: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tail == self.head
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
    }

    pub fn begin_command(&mut self, start_abs_line: u64, cmd: &str) -> u32 {
        if CAP == 0 {
            return 0;
        }
        if self.len() >= CAP {
            self.head = self.head.wrapping_add(1);
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let slot = (self.tail as usize) % CAP;
        let mut head_buf = [0u8; 40];
        let b = cmd.as_bytes();
        let n = floor_char_boundary(b, head_buf.len());
        head_buf[..n].copy_from_slice(&b[..n]);
        self.entries[slot] = CommandFoldEntry {
            block_id: self.next_id,
            start_abs_line,
            line_count: 0,
            exit_code: 0,
            folded: false,
            cmd_len: n as u8,
            cmd_head: head_buf,
        };
        self.tail = self.tail.wrapping_add(1);
        self.next_id
    }

    pub fn finish_latest(&mut self, end_abs_line: u64, exit_code: i32) {
        if self.is_empty() || CAP == 0 {
            return;
        }
        let slot = (self.tail.wrapping_sub(1) as usize) % CAP;
        let e = &mut self.entries[slot];
        e.line_count = end_abs_line
            .saturating_sub(e.start_abs_line)
            .min(u64::from(u16::MAX)) as u16;
        e.exit_code = exit_code.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }

    #[must_use]
    pub fn latest(&self) -> Option<&CommandFoldEntry> {
        if self.is_empty() || CAP == 0 {
            return None;
        }
        Some(&self.entries[(self.tail.wrapping_sub(1) as usize) % CAP])
    }

    #[must_use]
    pub fn get_by_id(&self, block_id: u32) -> Option<&CommandFoldEntry> {
        let cnt = self.len();
        for i in (0..cnt).rev() {
            let slot = (self.head.wrapping_add(i as u32) as usize) % CAP;
            if self.entries[slot].block_id == block_id {
                return Some(&self.entries[slot]);
            }
        }
        None
    }

    #[must_use]
    pub fn folded_count(&self) -> usize {
        let mut n = 0usize;
        for i in 0..self.len() {
            let slot = (self.head.wrapping_add(i as u32) as usize) % CAP;
            if self.entries[slot].folded {
                n += 1;
            }
        }
        n
    }

    /// Toggle the most recent command block with `line_count >= min_lines` (fallback to latest).
    pub fn toggle_latest_fold(&mut self, min_lines: u16) -> Option<(u32, bool)> {
        if self.is_empty() || CAP == 0 {
            return None;
        }
        let cnt = self.len();
        for i in (0..cnt).rev() {
            let slot = (self.head.wrapping_add(i as u32) as usize) % CAP;
            if self.entries[slot].line_count >= min_lines {
                self.entries[slot].folded = !self.entries[slot].folded;
                return Some((self.entries[slot].block_id, self.entries[slot].folded));
            }
        }
        let slot = (self.tail.wrapping_sub(1) as usize) % CAP;
        self.entries[slot].folded = !self.entries[slot].folded;
        Some((self.entries[slot].block_id, self.entries[slot].folded))
    }

    /// Format deterministic AI-agent-readable summary: `▸ [#<id> ok|err:<code> <N>L] <cmd>`.
    #[must_use]
    pub fn format_summary(entry: &CommandFoldEntry, dst: &mut [u8; 96]) -> usize {
        let glyph = if entry.folded {
            "\u{25B8} [#"
        } else {
            "\u{25BE} [#"
        };
        let mut p = copy_ascii_at(dst, 0, glyph);
        p = write_u64_dec(dst, p, u64::from(entry.block_id));
        if entry.exit_code == 0 {
            p = copy_ascii_at(dst, p, " ok ");
        } else {
            p = copy_ascii_at(dst, p, " err:");
            p = write_u64_dec(dst, p, u64::from(entry.exit_code.unsigned_abs()));
            p = copy_ascii_at(dst, p, " ");
        }
        p = write_u64_dec(dst, p, u64::from(entry.line_count));
        p = copy_ascii_at(dst, p, "L] ");
        copy_ascii_at(dst, p, entry.cmd_str())
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Mark whether this console runs as a windowed Desktop child vs standalone System Console.
    pub fn set_windowed(&mut self, windowed: bool) {
        self.is_windowed = windowed;
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_windowed(&self) -> bool {
        self.is_windowed
    }

    /// True iff Ring 1's live `KernelFastStatus` reports the `dev` diagnostics profile is active.
    #[inline(always)]
    #[must_use]
    pub const fn dev_profile_active(&self) -> bool {
        self.last_fast_status.dev_profile_active()
    }

    /// Decode unified logical history line `0..scrollback_len()` across cold LZ77 + hot RLE tiers.
    pub fn decode_history_line(&self, logical_idx: usize, out: &mut [PackedCell]) -> bool {
        let cold_len = self.cold_history.total_lines();
        if logical_idx < cold_len {
            self.cold_history.decode_line(logical_idx, out)
        } else {
            self.scrollback.decode_line(logical_idx - cold_len, out)
        }
    }

    /// Pre-warm the 2-slot cold LZ77 LRU cache for the visible viewport window on `&mut self`.
    pub(crate) fn warm_cold_history_for_viewport(&mut self) {
        if self.scroll_offset == 0 {
            return;
        }
        let cold_len = self.cold_history.total_lines();
        if cold_len == 0 {
            return;
        }
        let total = self.scrollback_len();
        let sr = self.grid.scroll_rows();
        let top = total.saturating_sub(self.scroll_offset);
        if top < cold_len {
            self.cold_history.warm_line(top);
            let bot = top.saturating_add(sr).min(cold_len);
            if bot > top + 1 {
                self.cold_history.warm_line(bot - 1);
            }
        }
    }

    /// `Ctrl+O` handler: toggle fold state on the most recent command block and emit summary line.
    pub(crate) fn toggle_latest_fold_ui(&mut self) -> bool {
        let Some((block_id, _)) = self.fold_index.toggle_latest_fold(2) else {
            return false;
        };
        if let Some(entry) = self.fold_index.get_by_id(block_id).copied() {
            let mut sbuf = [0u8; 96];
            let slen = CommandFoldIndex::<64>::format_summary(&entry, &mut sbuf);
            self.fold_prompt_transient(true);
            self.push_status_line(str_from_fixed(&sbuf, slen), PAL_TOK_PARAM);
            self.advance_to_new_prompt();
        }
        self.grid.mark_scroll_region_dirty();
        true
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> os_abi::HistoryArchivePort
    for InteractiveConsole<COLS, ROWS, CELLS>
{
    fn total_retained_lines(&self) -> usize {
        self.scrollback_len()
    }

    fn cold_archived_lines(&self) -> usize {
        self.cold_history.total_lines()
    }

    fn folded_block_count(&self) -> usize {
        self.fold_index.folded_count()
    }

    fn toggle_latest_fold(&mut self) -> Option<(u32, bool)> {
        self.fold_index.toggle_latest_fold(2)
    }
}
