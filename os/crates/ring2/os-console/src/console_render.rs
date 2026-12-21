//! Prompt, transient folding, syntax coloring, and structured `IdlResultTableV2` rendering
//! helpers for [`InteractiveConsole`] (kept modular under `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec, write_u64_dec_slice};
use os_abi::color_abi::{
    PAL_BG, PAL_CONTEXT_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_OS_BADGE,
    PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR,
    PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::{
    IDL_PARAM_REQUIRED, UI_CONSOLE_DEFAULT_NS_PATH, UI_CONSOLE_GLYPH_CHEVRON,
    UI_CONSOLE_GLYPH_OS_BADGE, UI_CONSOLE_HEADER_LINE,
};
use os_abi::idl::{IdlCellV2, IdlResultTableV2};
use os_abi::utf8::str_from_fixed;

use crate::console::{ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES};
use crate::draft_drawer::{ActiveDrawer, escape_display_text};
use crate::interactive_console::InteractiveConsole;
use crate::syntax_predict::{
    PredictionViewMode, StyledTokenSpan, compute_predictions, format_compact_ns_path_fixed,
    highlight_input_line,
};

const DEFAULT_COMPACT_NS: ([u8; 48], usize) =
    format_compact_ns_path_fixed::<48>(UI_CONSOLE_DEFAULT_NS_PATH);

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Paint pure frameless header (`GateOS Native Console 0.1.0`) + initial live prompt.
    pub fn reset_fullscreen_header(&mut self) {
        self.grid.clear_all(PAL_BG);
        self.listview_drawn_rows = 0;
        let _ = self
            .grid
            .write_str_at(0, 0, UI_CONSOLE_HEADER_LINE, PAL_FG, PAL_BG);
        self.prompt_row = 1;
        self.grid.cursor_row = 1;
        self.redraw_active_prompt();
    }

    /// Render a live `IdlResultTableV2` in client semantic colors straight to the L0 grid.
    pub fn render_result_table(&mut self, table: &IdlResultTableV2) {
        self.push_status_line(table.title_str(), PAL_TOK_COMMAND);
        let row = self.grid.newline(PAL_BG);
        let mut col = 0usize;
        for c in table.columns() {
            let start = col;
            col = self
                .grid
                .write_str_at(row, col, c.title_str(), PAL_TOK_TYPE, PAL_BG);
            let target = start.saturating_add(usize::from(c.min_width).max(6));
            col = col.max(target).saturating_add(1);
        }
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let vr = self.grid.newline(PAL_BG);
            let mut cc = 0usize;
            for (ci, cell) in cells.iter().enumerate() {
                let start = cc;
                let min_w = table
                    .columns()
                    .get(ci)
                    .map_or(8, |d| usize::from(d.min_width).max(6));
                let mut tmp = [0u8; 40];
                let (s, pal) = format_cell_colored(*cell, &mut tmp);
                cc = self.grid.write_str_at(vr, cc, s, pal, PAL_BG);
                cc = cc.max(start.saturating_add(min_w)).saturating_add(1);
            }
        }
        self.advance_to_new_prompt();
    }

    pub(crate) fn push_status_line(&mut self, text: &str, fg: u8) {
        let row = self.grid.newline(PAL_BG);
        let _ = self.grid.write_str_at(row, 0, text, fg, PAL_BG);
    }

    pub(crate) fn advance_to_new_prompt(&mut self) {
        self.prompt_row = self.grid.newline(PAL_BG);
        self.redraw_active_prompt();
    }

    /// 0ms transient prompt folding: replaces multi-segment prompt on `prompt_row` with `❯ <cmd>`.
    pub(crate) fn fold_prompt_transient(&mut self, ok: bool) {
        let r = self.prompt_row;
        let prev_drawn = usize::from(self.listview_drawn_rows);
        if prev_drawn > 0 {
            let vr = self.grid.visible_rows();
            let mut i = 0usize;
            while i < prev_drawn && r + 1 + i < vr {
                self.grid.clear_row(r + 1 + i, PAL_BG);
                i += 1;
            }
            self.listview_drawn_rows = 0;
        }
        if self.theme.transient_prompt_enabled == 0 {
            return;
        }
        self.grid.clear_row(r, PAL_BG);
        let chevron_pal = if ok { PAL_PROMPT_OK } else { PAL_PROMPT_ERR };
        self.grid
            .put_cell(r, 0, UI_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        self.paint_highlighted_input(r, 2);
    }

    pub(crate) fn redraw_active_prompt(&mut self) {
        let r = self.prompt_row;
        self.grid.clear_row(r, PAL_BG);
        let mut col = 0usize;
        self.grid
            .put_cell(r, col, UI_CONSOLE_GLYPH_OS_BADGE, PAL_OS_BADGE, PAL_BG, 0);
        col += 2;
        let path_s = str_from_fixed(&DEFAULT_COMPACT_NS.0, DEFAULT_COMPACT_NS.1);
        col = self.grid.write_str_at(r, col, path_s, PAL_PATH_FG, PAL_BG);
        col += 1;
        let mut ep_buf = [0u8; 24];
        let ep_s = format_epoch_tag(self.policy_epoch, &mut ep_buf);
        col = self.grid.write_str_at(r, col, ep_s, PAL_CONTEXT_FG, PAL_BG);
        col += 1;
        let chevron_pal = if self.last_cmd_ok {
            PAL_PROMPT_OK
        } else {
            PAL_PROMPT_ERR
        };
        self.grid
            .put_cell(r, col, UI_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        col += 2;
        let end_col = self.paint_highlighted_input(r, col);
        let cur_col = col.saturating_add(self.draft.cursor_char_col());
        self.grid.cursor_row = r as u16;
        self.grid.cursor_col = cur_col.min(self.grid.visible_cols().saturating_sub(1)) as u16;
        self.grid.mark_row_dirty(r);

        let vr = self.grid.visible_rows();
        let prev_drawn = usize::from(self.listview_drawn_rows);
        let next_drawn = if self.draft.overflowed && r + 1 < vr {
            self.grid.clear_row(r + 1, PAL_BG);
            let _ = self.grid.write_str_at(
                r + 1,
                2,
                "[OVERFLOW >256B: line invalidated, press Backspace/Ctrl+C]",
                PAL_TOK_ERROR,
                PAL_BG,
            );
            1
        } else if self.draft.len > 0 {
            let pred = compute_predictions(
                self.draft.as_str(),
                &self.catalog,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            );
            let ghost = pred.ghost_suffix();
            if !ghost.is_empty() && self.draft.cursor == self.draft.len {
                let _ = self
                    .grid
                    .write_str_at(r, end_col, ghost, PAL_GHOST_PREDICT, PAL_BG);
            }
            self.paint_active_drawer(r, vr, &pred)
        } else {
            self.paint_active_drawer(r, vr, &crate::syntax_predict::PredictionResult::empty())
        };
        let mut clear_i = next_drawn;
        while clear_i < prev_drawn && r + 1 + clear_i < vr {
            self.grid.clear_row(r + 1 + clear_i, PAL_BG);
            clear_i += 1;
        }
        self.listview_drawn_rows = next_drawn as u8;
    }

    fn paint_active_drawer(
        &mut self,
        r: usize,
        vr: usize,
        pred: &crate::syntax_predict::PredictionResult,
    ) -> usize {
        match self.draft.drawer {
            ActiveDrawer::CandidateList { selected, count } => {
                let n = usize::from(count).min(6);
                let mut drawn = 0usize;
                for i in 0..n {
                    let draw_r = r + 1 + i;
                    if draw_r >= vr {
                        break;
                    }
                    self.grid.clear_row(draw_r, PAL_BG);
                    let bg = if i == usize::from(selected) {
                        PAL_LIST_SEL_BG
                    } else {
                        PAL_BG
                    };
                    let item = str_from_fixed(
                        &self.draft.cand_items[i],
                        usize::from(self.draft.cand_lens[i]),
                    );
                    let _ = self.grid.write_str_at(draw_r, 2, "> ", PAL_PROMPT_OK, bg);
                    let _ = self.grid.write_str_at(draw_r, 4, item, PAL_LIST_FG, bg);
                    drawn = i + 1;
                }
                drawn
            }
            ActiveDrawer::FieldHelp => self.paint_field_help_drawer(r, vr),
            ActiveDrawer::PreviewConfirm { req_seq } if r + 1 < vr => {
                self.grid.clear_row(r + 1, PAL_BG);
                let mut b = [0u8; 96];
                let mut p = copy_ascii_at(&mut b, 0, "[PREVIEW req=");
                p = write_u64_dec(&mut b, p, u64::from(req_seq));
                p = copy_ascii_at(&mut b, p, "] 0 writes; Enter=commit | Esc=cancel");
                let _ =
                    self.grid
                        .write_str_at(r + 1, 2, str_from_fixed(&b, p), PAL_TOK_PARAM, PAL_BG);
                1
            }
            ActiveDrawer::PasteStaging { line_count, .. } if r + 1 < vr => {
                self.grid.clear_row(r + 1, PAL_BG);
                let mut b = [0u8; 96];
                let mut p = copy_ascii_at(&mut b, 0, "[PASTE STAGED lines=");
                p = write_u64_dec(&mut b, p, u64::from(line_count));
                p = copy_ascii_at(&mut b, p, "] Enter=load line 1 | Esc=discard");
                let _ =
                    self.grid
                        .write_str_at(r + 1, 2, str_from_fixed(&b, p), PAL_TOK_PARAM, PAL_BG);
                1
            }
            _ if self.predict_mode == PredictionViewMode::ListView => {
                let count = usize::from(pred.list_count).min(6);
                let mut drawn = 0usize;
                for i in 0..count {
                    let draw_r = r + 1 + i;
                    if draw_r >= vr {
                        break;
                    }
                    self.grid.clear_row(draw_r, PAL_BG);
                    if let Some(item) = pred.list_item(i) {
                        let bg = if i == 0 { PAL_LIST_SEL_BG } else { PAL_BG };
                        let _ = self.grid.write_str_at(draw_r, 2, "> ", PAL_PROMPT_OK, bg);
                        let _ = self.grid.write_str_at(draw_r, 4, item, PAL_LIST_FG, bg);
                        drawn = i + 1;
                    }
                }
                drawn
            }
            _ => 0,
        }
    }

    fn paint_field_help_drawer(&mut self, r: usize, vr: usize) -> usize {
        if r + 1 >= vr {
            return 0;
        }
        self.grid.clear_row(r + 1, PAL_BG);
        let verb = self
            .draft
            .as_str()
            .split_ascii_whitespace()
            .next()
            .unwrap_or("");
        let Some(entry) = self.catalog.lookup_by_name(verb) else {
            let _ = self.grid.write_str_at(
                r + 1,
                2,
                "[F1 HELP] Type verb + Tab/F2/Ctrl+P; F1 toggles parameter help",
                PAL_TOK_TYPE,
                PAL_BG,
            );
            return 1;
        };
        let mut b = [0u8; 112];
        let mut p = copy_ascii_at(&mut b, 0, "[F1] ");
        p = copy_ascii_at(&mut b, p, entry.name_str());
        p = copy_ascii_at(&mut b, p, ": ");
        for spec in entry.active_params() {
            p = copy_ascii_at(&mut b, p, "--");
            p = copy_ascii_at(
                &mut b,
                p,
                core::str::from_utf8(spec.name_bytes()).unwrap_or(""),
            );
            if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 {
                p = copy_ascii_at(&mut b, p, "* ");
            } else {
                p = copy_ascii_at(&mut b, p, " ");
            }
        }
        let _ = self
            .grid
            .write_str_at(r + 1, 2, str_from_fixed(&b, p), PAL_TOK_TYPE, PAL_BG);
        1
    }

    pub(crate) fn paint_highlighted_input(&mut self, row: usize, start_col: usize) -> usize {
        let n = self.draft.len;
        if n == 0 {
            return start_col;
        }
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        copy[..n].copy_from_slice(&self.draft.buf[..n]);
        let raw_input = str_from_fixed(&copy, n);
        let mut esc_buf = [0u8; MAX_CONSOLE_LINE_BYTES * 2];
        let esc_len = escape_display_text(raw_input, &mut esc_buf);
        let display_str = str_from_fixed(&esc_buf, esc_len);
        let _ = self
            .grid
            .write_str_at(row, start_col, display_str, PAL_FG, PAL_BG);
        if esc_len == n {
            let mut spans = [StyledTokenSpan::default(); 24];
            let span_n = highlight_input_line(
                raw_input,
                &self.catalog,
                self.principal_max_tier,
                self.held_rights,
                &mut spans,
            );
            for sp in spans.iter().take(span_n) {
                let s = usize::from(sp.start);
                let e = s.saturating_add(usize::from(sp.len)).min(n);
                if s < e
                    && let Some(sub) = raw_input.get(s..e)
                {
                    let col_off = raw_input[..s].chars().count();
                    let _ =
                        self.grid
                            .write_str_at(row, start_col + col_off, sub, sp.pal_fg, PAL_BG);
                }
            }
        }
        start_col + display_str.chars().count()
    }

    pub(crate) fn render_parse_err(&mut self, err: ConsoleParseError) {
        let msg = match err.kind {
            ConsoleParseErrorKind::ShellMetacharForbidden => {
                "ERR: shell metacharacters forbidden (Zero-PTY typed IDL only)"
            }
            ConsoleParseErrorKind::UnknownCommand => {
                "ERR: unknown IDL verb (run console.help or press Tab)"
            }
            ConsoleParseErrorKind::UnknownFlag => "ERR: unknown --flag for verb",
            ConsoleParseErrorKind::MissingRequiredFlag => "ERR: missing required --flag",
            _ => "ERR: invalid typed IDL syntax (zero kernel dispatch)",
        };
        self.push_status_line(msg, PAL_TOK_ERROR);
    }
}

fn format_epoch_tag(epoch: u64, buf: &mut [u8; 24]) -> &str {
    buf[0] = b'e';
    buf[1] = b'p';
    buf[2] = b':';
    let n = write_u64_dec_slice(epoch, &mut buf[3..]);
    str_from_fixed(buf, 3 + n)
}

fn format_cell_colored(cell: IdlCellV2, buf: &mut [u8; 40]) -> (&str, u8) {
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
