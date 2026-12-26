//! Full-viewport dynamic table layout, zero-truncation catalog help, and pinned engineering
//! status bar rendering for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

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
