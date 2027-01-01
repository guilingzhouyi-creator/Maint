//! Full-viewport dynamic table layout, zero-truncation catalog help, and pinned engineering
//! status bar rendering for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

//! # Consolidated Domain Module (`table`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `history_fold`, `table_layout`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::catalog_view::CatalogProjectionEntry;
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED,
    PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::IDL_CONTRACT_LOCAL_RING2;
use os_abi::idl::{IdlCell, IdlResultTable};
use os_abi::operation_abi::{CatalogEntryState, DataFreshness};
use os_abi::stream_abi::StreamOriginBadge;
use os_abi::units::{ByteFormatStyle, format_bytes_dual_parts, format_duration_human};
use os_abi::utf8::str_from_fixed;

use crate::render::terminal_grid::TerminalGridSoA;
use crate::session::interactive_console::InteractiveConsole;

pub use crate::render::table_layout::ViewportColumnLayout;

/// Semantic colored access badge replacing repetitive `STATE = exec` in `console.help` & `Tab` drawer.
#[must_use]
pub const fn access_badge_for_entry(entry: &CatalogProjectionEntry) -> (&'static str, u8) {
    let base = if (entry.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
        ("T0:LOC", PAL_TOK_TYPE)
    } else {
        match entry.required_tier {
            0 => ("T0:RO", PAL_PROMPT_OK),
            1 => ("T1:MUT", PAL_TOK_PARAM),
            _ => ("T2:GATE", PAL_TOK_ERROR),
        }
    };

    match entry.entry_state {
        CatalogEntryState::ExecutableNow => base,
        CatalogEntryState::ProviderAvailable => ("PROV", PAL_TOK_TYPE),
        CatalogEntryState::Discoverable => ("DISC", PAL_TOK_MUTED),
        CatalogEntryState::Declared => ("DECL", PAL_TOK_MUTED),
    }
}

/// Format compact `--flag* --opt` parameter signature for a projected catalog entry,
/// collapsing overflow optional flags into `+N` so long multi-flag specs never clip mid-word.
#[must_use]
pub fn format_entry_params<const CAP: usize>(
    catalog: &os_abi::catalog_view::CatalogProjectionView<CAP>,
    entry: &CatalogProjectionEntry,
    dst: &mut [u8],
) -> usize {
    crate::render::help_grouped::format_help_params(catalog, entry, false, dst).0
}

/// Exact UTF-8 character count without pulling `core::str::count::do_count_chars` into bare metal.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn utf8_char_count(s: &str) -> usize {
    let mut n = 0usize;
    for &b in s.as_bytes() {
        if (b & 0xC0) != 0x80 {
            n += 1;
        }
    }
    n
}

/// Write `|`-delimited column header labels into `grid` using `layout`.
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn write_pipe_headers<const COLS: usize, const ROWS: usize, const CELLS: usize>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    row: usize,
    layout: &ViewportColumnLayout,
    headers_pipe: &str,
) {
    let bytes = headers_pipe.as_bytes();
    let (mut i, mut start) = (0usize, 0usize);
    while start <= bytes.len() && i < layout.col_count {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'|' {
            end += 1;
        }
        let label = headers_pipe.get(start..end).unwrap_or("");
        let (st, wd) = (layout.starts[i], layout.widths[i]);
        write_fitted(grid, row, st, wd, label, PAL_TOK_TYPE, PAL_BG);
        i += 1;
        start = end + 1;
    }
}

/// Write `text` clipped cleanly to `max_cols`, emitting `..` ONLY when genuine truncation occurs.
#[inline(never)]
pub fn write_fitted<const COLS: usize, const ROWS: usize, const CELLS: usize>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    row: usize,
    col: usize,
    max_cols: usize,
    text: &str,
    fg: u8,
    bg: u8,
) {
    if max_cols == 0 {
        return;
    }
    let char_cnt = utf8_char_count(text);
    if char_cnt <= max_cols {
        let _ = grid.write_str_at(row, col, text, fg, bg);
        return;
    }
    if max_cols <= 2 {
        let _ = grid.write_str_at(row, col, "..", fg, bg);
        return;
    }
    let keep = max_cols - 2;
    let mut end_byte = 0usize;
    for (seen, (bi, ch)) in text.char_indices().enumerate() {
        if seen >= keep {
            break;
        }
        end_byte = bi + ch.len_utf8();
    }
    let c2 = grid.write_str_at(row, col, &text[..end_byte], fg, bg);
    let _ = grid.write_str_at(row, c2, "..", PAL_TOK_MUTED, bg);
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn cell_display_width(cell: IdlCell, style: ByteFormatStyle) -> usize {
    let mut tmp = [0u8; 48];
    let (s, _) = format_cell_colored(cell, style, &mut tmp);
    utf8_char_count(s)
}

#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn format_cell_colored(
    cell: IdlCell,
    style: ByteFormatStyle,
    buf: &mut [u8; 48],
) -> (&str, u8) {
    let pal = match cell {
        IdlCell::Empty => PAL_TOK_MUTED,
        IdlCell::Bool(_) | IdlCell::Status(_) => PAL_TOK_TYPE,
        IdlCell::U64(_) | IdlCell::Bytes(_) | IdlCell::Hex32(_) => PAL_TOK_NUMBER,
        IdlCell::DurationSecs(_) => PAL_TOK_DURATION,
        IdlCell::Text(_, _) => PAL_TOK_STRING,
    };
    let n = match cell {
        IdlCell::Bytes(v) => format_bytes_dual_parts(v, style, buf, 0).1,
        IdlCell::DurationSecs(v) if style != ByteFormatStyle::Raw => {
            format_duration_human(v, buf, 0)
        }
        _ => cell.format_plain_into(buf, 0),
    };
    (str_from_fixed(buf, n), pal)
}

#[cfg_attr(target_os = "none", inline(never))]
fn write_cell_styled<const COLS: usize, const ROWS: usize, const CELLS: usize>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    row: usize,
    col: usize,
    max_cols: usize,
    cell: IdlCell,
    style: ByteFormatStyle,
) {
    let mut tmp = [0u8; 48];
    let (s, pal) = if let IdlCell::Bytes(v) = cell {
        let (mut prim_end, mut total_end) = format_bytes_dual_parts(v, style, &mut tmp, 0);
        if style.is_dual() && total_end > max_cols {
            (prim_end, total_end) =
                format_bytes_dual_parts(v, style.compact_fallback(), &mut tmp, 0);
        }
        if total_end > prim_end && total_end <= max_cols {
            let c2 = grid.write_str_at(
                row,
                col,
                str_from_fixed(&tmp, prim_end),
                PAL_TOK_NUMBER,
                PAL_BG,
            );
            let tail = core::str::from_utf8(&tmp[prim_end..total_end]).unwrap_or("");
            let _ = grid.write_str_at(row, c2, tail, PAL_TOK_MUTED, PAL_BG);
            return;
        }
        (str_from_fixed(&tmp, total_end), PAL_TOK_NUMBER)
    } else {
        format_cell_colored(cell, style, &mut tmp)
    };
    write_fitted(grid, row, col, max_cols, s, pal, PAL_BG);
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render a live `IdlResultTable` aligned dynamically across the full viewport width.
    pub fn render_result_table(&mut self, table: &IdlResultTable) {
        self.render_table_inner(table, None);
        self.advance_to_new_prompt();
    }

    /// Render a Ring 1-delivered [`IdlResultTable`] with a single aligned title provenance badge.
    pub fn render_table_with_provenance(
        &mut self,
        table: &IdlResultTable,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        self.render_table_with_status_and_provenance(table, 0, freshness, badge);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn finish_ring1_render(&mut self, status: u16) {
        if status != 0 {
            self.render_error_card_for_status(status);
        }
        self.set_last_cmd_ok(status == 0);
        self.finish_active_job(i32::from(status));
        self.advance_to_new_prompt();
    }

    /// Render a Ring 1-delivered [`IdlResultTable`] preserving exact wire `status` on active job
    /// completion and emitting explicit zero-row sample semantics when `table.row_count == 0`.
    pub fn render_table_with_status_and_provenance(
        &mut self,
        table: &IdlResultTable,
        status: u16,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        self.render_table_inner(table, Some((freshness, badge)));
        if status == 0 {
            if table.row_count > 0 {
                self.render_table_chart_addon(table);
            } else {
                let title = table.title_str().as_bytes();
                let hint = if os_abi::utf8::contains_ascii_ci(title, b"PROCESS")
                    || os_abi::utf8::contains_ascii_ci(title, b"SCHED")
                {
                    "0 matches in this sample (running = executing, runnable = ready to run)"
                } else {
                    "0 matches in this sample"
                };
                self.push_status_line(hint, PAL_TOK_MUTED);
            }
        }
        self.finish_ring1_render(status);
    }

    /// Render a Ring 1-delivered single-line notice or error with its provenance badge.
    pub fn render_notice_with_provenance(
        &mut self,
        text: &str,
        status: u16,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        let row = self.newline_scrolled();
        let mut pfx = [0u8; 32];
        let pfx_len = badge.format_prefix(&mut pfx);
        let pfx_col = self.grid.write_str_at(
            row,
            0,
            str_from_fixed(&pfx, pfx_len),
            if freshness.is_computable() {
                PAL_TOK_MUTED
            } else {
                PAL_TOK_ERROR
            },
            PAL_BG,
        );
        let msg_fg = if status == 0 { PAL_FG } else { PAL_TOK_ERROR };
        let _ = self
            .grid
            .write_str_at(row, pfx_col.saturating_add(1), text, msg_fg, PAL_BG);
        self.finish_ring1_render(status);
    }

    #[inline(never)]
    fn render_table_inner(
        &mut self,
        table: &IdlResultTable,
        prov: Option<(DataFreshness, StreamOriginBadge)>,
    ) {
        let title_row = self.newline_scrolled();
        let mut c =
            self.grid
                .write_str_at(title_row, 0, table.title_str(), PAL_TOK_COMMAND, PAL_BG);
        if let Some((freshness, badge)) = prov {
            let mut tag = [0u8; 64];
            let mut pos = copy_ascii_at(&mut tag, 0, "  ");
            pos = badge.format_prefix(&mut tag[pos..]) + pos;
            pos = copy_ascii_at(&mut tag, pos, " ");
            pos = copy_ascii_at(&mut tag, pos, freshness.label());
            let pal = if freshness.is_computable() {
                PAL_TOK_MUTED
            } else {
                PAL_TOK_ERROR
            };
            c = self
                .grid
                .write_str_at(title_row, c, str_from_fixed(&tag, pos), pal, PAL_BG);
            let _ = c;
        }

        let cols = table.columns();
        let n_cols = cols.len().min(8);
        if n_cols == 0 {
            return;
        }
        let mut min_w = [4usize; 8];
        let mut nat_w = [4usize; 8];
        let mut text_mask = 0u8;
        for (i, col_desc) in cols.iter().enumerate().take(n_cols) {
            let title_len = utf8_char_count(col_desc.title_str());
            min_w[i] = usize::from(col_desc.min_width).max(title_len).max(4);
            nat_w[i] = min_w[i];
            if col_desc.min_width >= 16 {
                text_mask |= 1u8 << i;
            }
        }
        let byte_style = if self.active_byte_format == ByteFormatStyle::Compact
            || self.last_fast_status.compact_agent_output()
        {
            ByteFormatStyle::Compact
        } else {
            self.active_byte_format
        };
        if byte_style == ByteFormatStyle::Compact {
            self.render_table_compact(table, n_cols);
            return;
        }
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            for (i, cell) in cells.iter().enumerate().take(n_cols) {
                if matches!(cell, IdlCell::Text(_, _)) {
                    text_mask |= 1u8 << i;
                }
                let chars = cell_display_width(*cell, byte_style);
                if chars > nat_w[i] {
                    nat_w[i] = chars;
                }
            }
        }
        let vc = self.grid.visible_cols();
        let layout = if n_cols == 3 {
            ViewportColumnLayout::compute_kv_three_col(
                vc,
                2,
                [min_w[0], min_w[1], min_w[2]],
                [nat_w[0], nat_w[1], nat_w[2]],
            )
        } else {
            let mut total_nat = 2 * n_cols.saturating_sub(1);
            for &w in &nat_w[..n_cols] {
                total_nat = total_nat.saturating_add(w);
            }
            let last = n_cols - 1;
            let fallback_mask = if text_mask != 0 {
                text_mask
            } else {
                1u8 << last
            };
            let (eff_vc, mask) = if total_nat >= vc {
                (vc, fallback_mask)
            } else if (text_mask & (1u8 << last)) != 0
                && (nat_w[last] >= 18 || cols[last].min_width >= 16)
            {
                (vc, 1u8 << last)
            } else {
                (total_nat.saturating_add(n_cols * 2).min(vc), text_mask)
            };
            ViewportColumnLayout::compute(eff_vc, 2, &min_w[..n_cols], &nat_w[..n_cols], mask)
        };

        let hdr_row = self.newline_scrolled();
        for (i, col_desc) in cols.iter().enumerate().take(n_cols) {
            write_fitted(
                &mut self.grid,
                hdr_row,
                layout.starts[i],
                layout.widths[i],
                col_desc.title_str(),
                PAL_TOK_TYPE,
                PAL_BG,
            );
        }
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let vr = self.newline_scrolled();
            for (i, cell) in cells.iter().enumerate().take(n_cols) {
                write_cell_styled(
                    &mut self.grid,
                    vr,
                    layout.starts[i],
                    layout.widths[i],
                    *cell,
                    byte_style,
                );
            }
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn render_table_compact(&mut self, table: &IdlResultTable, n_cols: usize) {
        let hdr_row = self.newline_scrolled();
        let mut cx = 0usize;
        for (i, col_desc) in table.columns().iter().enumerate().take(n_cols) {
            if i > 0 {
                cx = self
                    .grid
                    .write_str_at(hdr_row, cx, " ", PAL_TOK_MUTED, PAL_BG);
            }
            cx = self
                .grid
                .write_str_at(hdr_row, cx, col_desc.title_str(), PAL_TOK_TYPE, PAL_BG);
        }
        let mut tmp = [0u8; 48];
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let vr = self.newline_scrolled();
            let mut x = 0usize;
            for (i, cell) in cells.iter().enumerate().take(n_cols) {
                if i > 0 {
                    x = self.grid.write_str_at(vr, x, " ", PAL_TOK_MUTED, PAL_BG);
                }
                let (s, pal) = format_cell_colored(*cell, ByteFormatStyle::Compact, &mut tmp);
                x = self.grid.write_str_at(vr, x, s, pal, PAL_BG);
            }
        }
    }

    /// Render capability-scoped `console.help` / `idl.list` directly from [`CatalogProjectionView`].
    pub fn render_projected_catalog_help(&mut self) {
        self.render_projected_catalog_help_filtered(&os_abi::pipe_stage_abi::PipeStageList::new());
    }
}

// ── Consolidated Submodule: `history_fold` ─────────────────────────────────────
/// Command-output block fold index (`CommandFoldIndex<64>`, `Ctrl+O` toggling, `.bss`-safe)
/// with deterministic Token-compact AI-agent summary headers (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod history_fold {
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
}

// ── Consolidated Submodule: `table_layout` ─────────────────────────────────────
/// Two-pass zero-heap viewport column width allocator (`<= 8` columns, `#![no_std]`).
pub mod table_layout {
    /// Two-pass zero-heap viewport column width allocator (`<= 8` columns).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ViewportColumnLayout {
        pub col_count: usize,
        pub widths: [usize; 8],
        pub starts: [usize; 8],
    }

    impl ViewportColumnLayout {
        /// Allocate widths across `viewport_cols` using natural column widths and elastic expansion/shrinking.
        #[must_use]
        pub fn compute(
            viewport_cols: usize,
            gap: usize,
            min_w: &[usize],
            nat_w: &[usize],
            elastic_mask: u8,
        ) -> Self {
            let n = min_w.len().min(nat_w.len()).min(8);
            let mut widths = [0usize; 8];
            let mut starts = [0usize; 8];
            if n == 0 {
                return Self {
                    col_count: 0,
                    widths,
                    starts,
                };
            }
            let total_gaps = gap.saturating_mul(n.saturating_sub(1));
            let budget = viewport_cols.saturating_sub(total_gaps).max(n);
            let mut used = 0usize;
            for i in 0..n {
                let w = nat_w[i].max(min_w[i]).max(2);
                widths[i] = w;
                used = used.saturating_add(w);
            }
            let effective_mask = if elastic_mask != 0 {
                elastic_mask
            } else {
                1u8 << (n - 1)
            };
            if used < budget {
                let mut rem = budget - used;
                let mut e_cnt = 0usize;
                for i in 0..n {
                    if (effective_mask & (1u8 << i)) != 0 {
                        e_cnt += 1;
                    }
                }
                if let Some(share) = rem.checked_div(e_cnt) {
                    for (i, w) in widths.iter_mut().enumerate().take(n) {
                        if (effective_mask & (1u8 << i)) != 0 {
                            let add = if e_cnt == 1 { rem } else { share };
                            *w = w.saturating_add(add);
                            rem = rem.saturating_sub(add);
                            e_cnt -= 1;
                        }
                    }
                }
            } else if used > budget {
                let mut over = used - budget;
                for elastic_only in [true, false] {
                    while over > 0 {
                        let mut best = None;
                        let mut best_slack = 0usize;
                        for i in 0..n {
                            if elastic_only && (effective_mask & (1u8 << i)) == 0 {
                                continue;
                            }
                            let floor = if elastic_only { min_w[i].max(4) } else { 4 };
                            let slack = widths[i].saturating_sub(floor);
                            if slack > best_slack {
                                best_slack = slack;
                                best = Some(i);
                            }
                        }
                        let Some(idx) = best else {
                            break;
                        };
                        let cut = if elastic_only {
                            over.min(best_slack)
                        } else {
                            1
                        };
                        widths[idx] -= cut;
                        over -= cut;
                    }
                }
            }
            let mut cursor = 0usize;
            for i in 0..n {
                starts[i] = cursor;
                cursor = cursor.saturating_add(widths[i]).saturating_add(gap);
            }
            Self {
                col_count: n,
                widths,
                starts,
            }
        }

        /// Compact 3-column KV table allocator (`METRIC / VALUE / DOMAIN`), capping column drift so
        /// wide terminals stay tightly scanable without giant mid-row voids or narrow clipping.
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub fn compute_kv_three_col(
            viewport_cols: usize,
            gap: usize,
            min_w: [usize; 3],
            nat_w: [usize; 3],
        ) -> Self {
            let max_table_w = viewport_cols.min(os_gfx_raster::COMMAND_TABLE_MAX_COLS);
            let eff_budget = max_table_w.saturating_sub(gap.saturating_mul(2)).max(6);
            let mut w = [
                nat_w[0].max(min_w[0]).max(4).saturating_add(2).min(28),
                nat_w[1].max(min_w[1]).max(4).saturating_add(2).min(32),
                nat_w[2].max(min_w[2]).clamp(4, 24),
            ];
            let sum = w[0].saturating_add(w[1]).saturating_add(w[2]);
            if sum > eff_budget {
                let mut over = sum - eff_budget;
                for i in (0..3).rev() {
                    let cut = over.min(w[i].saturating_sub(min_w[i].max(4)));
                    w[i] -= cut;
                    over -= cut;
                }
            } else if sum < eff_budget && eff_budget - sum <= 20 {
                let rem = eff_budget - sum;
                let add1 = (rem / 2).min(8);
                w[1] = w[1].saturating_add(add1);
                w[2] = w[2].saturating_add(rem.saturating_sub(add1).min(8));
            }
            let s1 = w[0].saturating_add(gap);
            let s2 = s1.saturating_add(w[1]).saturating_add(gap);
            Self {
                col_count: 3,
                widths: [w[0], w[1], w[2], 0, 0, 0, 0, 0],
                starts: [0, s1, s2, 0, 0, 0, 0, 0],
            }
        }
    }
}
