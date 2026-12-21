//! Full-viewport dynamic table layout, zero-truncation catalog help, and pinned engineering
//! status bar rendering for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::CatalogProjectionEntry;
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED,
    PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::{IDL_CONTRACT_LOCAL_RING2, IDL_PARAM_REQUIRED};
use os_abi::idl::{IdlCellV2, IdlResultTableV2};
use os_abi::operation_abi::{CatalogEntryState, DataFreshness};
use os_abi::stream_abi::StreamOriginBadge;
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::interactive_console::InteractiveConsole;
use crate::terminal_grid::TerminalGridSoA;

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
            // First shrink elastic columns down to their floor `min_w[i]`.
            while over > 0 {
                let mut best = None;
                let mut best_slack = 0usize;
                for i in 0..n {
                    if (effective_mask & (1u8 << i)) != 0 {
                        let slack = widths[i].saturating_sub(min_w[i].max(4));
                        if slack > best_slack {
                            best_slack = slack;
                            best = Some(i);
                        }
                    }
                }
                let Some(idx) = best else {
                    break;
                };
                let cut = over.min(best_slack);
                widths[idx] -= cut;
                over -= cut;
            }
            // If still over budget on narrow viewports, trim widest remaining columns to >= 4.
            while over > 0 {
                let mut best = None;
                let mut best_w = 4usize;
                for (i, &w) in widths.iter().enumerate().take(n) {
                    if w > best_w {
                        best_w = w;
                        best = Some(i);
                    }
                }
                let Some(idx) = best else {
                    break;
                };
                widths[idx] -= 1;
                over -= 1;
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
}

/// Semantic colored access badge replacing repetitive `STATE = exec` in `console.help` & `Tab` drawer.
#[must_use]
pub fn access_badge_for_entry(entry: &CatalogProjectionEntry) -> (&'static str, u8) {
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
pub fn format_entry_params(entry: &CatalogProjectionEntry, dst: &mut [u8]) -> usize {
    let params = entry.active_params();
    if params.is_empty() {
        return copy_ascii_at(dst, 0, "-");
    }
    let cap = dst.len().min(25);
    let mut pos = 0usize;
    for (idx, spec) in params.iter().enumerate() {
        let req = (spec.param_flags & IDL_PARAM_REQUIRED) != 0;
        let name = spec.name_bytes();
        let need = usize::from(idx > 0) + 2 + name.len() + usize::from(req);
        let rem_after = params.len().saturating_sub(idx + 1);
        let reserve = if rem_after > 0 { 4 } else { 0 };
        if pos + need + reserve > cap && idx > 0 {
            let left = params.len() - idx;
            pos = copy_ascii_at(dst, pos, " +");
            pos = write_u64_dec(dst, pos, left as u64);
            return pos;
        }
        if idx > 0 {
            pos = copy_ascii_at(dst, pos, " ");
        }
        pos = copy_ascii_at(dst, pos, "--");
        pos = copy_bytes_at(dst, pos, name);
        if req {
            pos = copy_ascii_at(dst, pos, "*");
        }
    }
    pos
}

/// Write `text` clipped cleanly to `max_cols`, emitting `..` ONLY when genuine truncation occurs.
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
    let char_cnt = text.chars().count();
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

#[inline]
pub(crate) fn format_cell_colored(cell: IdlCellV2, buf: &mut [u8; 40]) -> (&str, u8) {
    let pal = match cell {
        IdlCellV2::Empty => PAL_TOK_MUTED,
        IdlCellV2::Bool(_) | IdlCellV2::Status(_) => PAL_TOK_TYPE,
        IdlCellV2::U64(_) | IdlCellV2::Bytes(_) | IdlCellV2::Hex32(_) => PAL_TOK_NUMBER,
        IdlCellV2::DurationSecs(_) => PAL_TOK_DURATION,
        IdlCellV2::Text(_, _) => PAL_TOK_STRING,
    };
    let n = cell.format_plain_into(buf, 0);
    (str_from_fixed(buf, n), pal)
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Render a live `IdlResultTableV2` aligned dynamically across the full viewport width.
    pub fn render_result_table(&mut self, table: &IdlResultTableV2) {
        self.render_table_inner(table, None);
        self.advance_to_new_prompt();
    }

    /// Render a Ring 1-delivered [`IdlResultTableV2`] with a single aligned title provenance badge.
    pub fn render_table_with_provenance(
        &mut self,
        table: &IdlResultTableV2,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        self.render_table_inner(table, Some((freshness, badge)));
        self.finish_active_job(0);
        self.advance_to_new_prompt();
    }

    fn render_table_inner(
        &mut self,
        table: &IdlResultTableV2,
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
        for (i, col_desc) in cols.iter().enumerate().take(n_cols) {
            let title_len = col_desc.title_str().chars().count();
            min_w[i] = usize::from(col_desc.min_width).max(title_len).max(4);
            nat_w[i] = min_w[i];
        }
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            for (i, cell) in cells.iter().enumerate().take(n_cols) {
                let mut tmp = [0u8; 40];
                let len = cell.format_plain_into(&mut tmp, 0);
                let chars = str_from_fixed(&tmp, len).chars().count();
                if chars > nat_w[i] {
                    nat_w[i] = chars;
                }
            }
        }
        // Keep 3-column KV tables visually compact instead of stretching VALUE across 45 blank cols.
        let mut layout = ViewportColumnLayout::compute(
            self.grid.visible_cols(),
            2,
            &min_w[..n_cols],
            &nat_w[..n_cols],
            if n_cols == 3 {
                0b100
            } else if n_cols >= 2 {
                (1u8 << (n_cols - 1)) | (1u8 << (n_cols - 2))
            } else {
                1u8
            },
        );
        if n_cols == 3 {
            let cap_mid = nat_w[1].max(min_w[1]).saturating_add(6).min(36);
            layout.widths[0] = nat_w[0].max(min_w[0]).saturating_add(4).min(34);
            layout.widths[1] = cap_mid;
            layout.starts[0] = 0;
            layout.starts[1] = layout.widths[0] + 2;
            layout.starts[2] = layout.starts[1] + layout.widths[1] + 2;
            layout.widths[2] = self
                .grid
                .visible_cols()
                .saturating_sub(layout.starts[2])
                .max(8);
        }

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
                let mut tmp = [0u8; 40];
                let (s, pal) = format_cell_colored(*cell, &mut tmp);
                write_fitted(
                    &mut self.grid,
                    vr,
                    layout.starts[i],
                    layout.widths[i],
                    s,
                    pal,
                    PAL_BG,
                );
            }
        }
    }

    /// Render capability-scoped `console.help` / `idl.list` directly from [`CatalogProjectionView`]
    /// across full viewport width (zero 32-byte `IdlCellV2::Text` summary truncation, semantic ACCESS badges).
    pub fn render_projected_catalog_help(&mut self) {
        let Some(cat) = self.catalog.as_ref() else {
            return;
        };
        let mut nat = [4usize, 7, 6, 7];
        cat.for_each_scoped(self.principal_max_tier, self.held_rights, "", |c| {
            nat[0] = nat[0].max(c.name_str().chars().count());
            nat[1] = nat[1].max(access_badge_for_entry(c).0.len());
            let mut pbuf = [0u8; 48];
            nat[2] = nat[2].max(format_entry_params(c, &mut pbuf).min(25));
            nat[3] = nat[3].max(c.summary_str().chars().count());
            true
        });
        let layout = ViewportColumnLayout::compute(
            self.grid.visible_cols(),
            2,
            &[12, 7, 8, 24],
            &nat,
            0b1000,
        );
        self.push_status_line("CAPABILITY-SCOPED NATIVE IDL COMMANDS", PAL_TOK_COMMAND);
        let hdr_row = self.newline_scrolled();
        for (i, label) in ["VERB", "ACCESS", "PARAMS", "SUMMARY"].iter().enumerate() {
            write_fitted(
                &mut self.grid,
                hdr_row,
                layout.starts[i],
                layout.widths[i],
                label,
                PAL_TOK_TYPE,
                PAL_BG,
            );
        }
        let Self {
            catalog,
            grid,
            scrollback,
            principal_max_tier,
            held_rights,
            ..
        } = self;
        let Some(cat) = catalog.as_ref() else {
            return;
        };
        cat.for_each_scoped(*principal_max_tier, *held_rights, "", |entry| {
            let vr = grid.newline_with(PAL_BG, |ev| scrollback.push_row(ev, PAL_BG));
            let (badge, bpal) = access_badge_for_entry(entry);
            let mut pbuf = [0u8; 48];
            let plen = format_entry_params(entry, &mut pbuf);
            let p_str = str_from_fixed(&pbuf, plen);
            let p_pal = if p_str == "-" {
                PAL_TOK_MUTED
            } else {
                PAL_TOK_PARAM
            };
            let row_cols = [
                (entry.name_str(), PAL_TOK_COMMAND),
                (badge, bpal),
                (p_str, p_pal),
                (entry.summary_str(), PAL_FG),
            ];
            for (i, (txt, pal)) in row_cols.iter().enumerate() {
                write_fitted(
                    grid,
                    vr,
                    layout.starts[i],
                    layout.widths[i],
                    txt,
                    *pal,
                    PAL_BG,
                );
            }
            true
        });
        self.finish_active_job(0);
        self.advance_to_new_prompt();
    }
}
