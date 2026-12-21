//! Prompt, transient folding, syntax coloring, and structured `IdlResultTableV2` rendering
//! helpers for [`InteractiveConsole`] (kept modular under `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_CONTEXT_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_OS_BADGE,
    PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM,
    PAL_TOK_TYPE,
};
use os_abi::constants::{
    IDL_PARAM_REQUIRED, UI_CONSOLE_GLYPH_CHEVRON, UI_CONSOLE_GLYPH_OS_BADGE, UI_CONSOLE_HEADER_LINE,
};
use os_abi::locale_abi::{
    EnglishDefaultLocale, LocaleCatalogPort, MSG_ERR_INVALID_SYNTAX, MSG_ERR_MISSING_FLAG,
    MSG_ERR_SHELL_META, MSG_ERR_UNKNOWN_FLAG, MSG_ERR_UNKNOWN_VERB, MSG_F1_DEFAULT_HELP,
    MSG_OVERFLOW_WARN, english_default_message,
};
use os_abi::utf8::str_from_fixed;

use crate::console::{ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES};
use crate::console_table::{access_badge_for_entry, format_entry_params, write_fitted};
use crate::draft_drawer::{ActiveDrawer, escape_display_text};
use crate::interactive_console::InteractiveConsole;
use crate::syntax_predict::{
    PredictionViewMode, StyledTokenSpan, compute_predictions, highlight_input_line,
};
use crate::viewport_scroll::{format_epoch_tag, principal_label, tier_envelope_label};

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Paint pure frameless header (`GateOS Native Console 0.1.0`), pinned status bar, and prompt.
    pub fn reset_fullscreen_header(&mut self) {
        self.grid.clear_all(PAL_BG);
        self.scrollback.clear();
        self.scroll_offset = 0;
        self.last_scrollbar = os_abi::display_abi::ScrollbarMetrics::default();
        self.listview_drawn_rows = 0;
        let _ = self
            .grid
            .write_str_at(0, 0, UI_CONSOLE_HEADER_LINE, PAL_FG, PAL_BG);
        self.paint_pinned_status_bar();
        self.prompt_row = 1;
        self.grid.cursor_row = 1;
        self.grid.cursor_visible = true;
        self.redraw_active_prompt();
    }

    pub(crate) fn push_status_line(&mut self, text: &str, fg: u8) {
        let row = self.newline_scrolled();
        let end_c = self.grid.write_str_at(row, 0, text, fg, PAL_BG);
        self.grid.clear_row_tail(row, end_c, PAL_BG);
    }

    pub(crate) fn advance_to_new_prompt(&mut self) {
        self.prompt_row = self.newline_scrolled();
        self.prompt_dirty = false;
        self.redraw_active_prompt();
    }

    /// 0ms transient prompt folding: replaces multi-segment prompt on `prompt_row` with `❯ <cmd>`
    /// and hides the active cursor so intermediate flushes before Ring 1 IPC leave ZERO ghost `|`.
    pub(crate) fn fold_prompt_transient(&mut self, ok: bool) {
        self.prompt_dirty = false;
        self.grid.cursor_visible = false;
        let r = self.prompt_row;
        let prev_drawn = usize::from(self.listview_drawn_rows);
        if prev_drawn > 0 {
            let vr = self.grid.scroll_rows();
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
        let chevron_pal = if ok { PAL_PROMPT_OK } else { PAL_PROMPT_ERR };
        self.grid
            .put_cell(r, 0, UI_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        self.grid.put_cell(r, 1, 0x20, PAL_FG, PAL_BG, 0);
        let end_c = self.paint_highlighted_input(r, 2);
        self.grid.clear_row_tail(r, end_c, PAL_BG);
    }

    pub(crate) fn redraw_active_prompt(&mut self) {
        let vr = self.grid.scroll_rows();
        let pred = if !self.draft.overflowed && self.draft.len > 0 {
            compute_predictions(
                self.draft.as_str(),
                &self.catalog,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            )
        } else {
            crate::syntax_predict::PredictionResult::empty()
        };
        // Reserve viewport rows below `prompt_row` so drawers never clip at the bottom edge.
        let need_rows = if self.draft.overflowed {
            1
        } else {
            match self.draft.drawer {
                ActiveDrawer::CandidateList { count, .. } => usize::from(count).min(6),
                ActiveDrawer::FieldHelp
                | ActiveDrawer::PreviewConfirm { .. }
                | ActiveDrawer::PasteStaging { .. } => 1,
                ActiveDrawer::None if self.predict_mode == PredictionViewMode::ListView => {
                    usize::from(pred.list_count).min(6)
                }
                ActiveDrawer::None => 0,
            }
        };
        let avail = vr.saturating_sub(self.prompt_row + 1);
        if need_rows > avail && self.prompt_row > 1 {
            let shift = (need_rows - avail).min(self.prompt_row - 1);
            for _ in 0..shift {
                self.scroll_up_one_scrolled();
            }
            self.prompt_row -= shift;
        }

        let r = self.prompt_row;
        self.grid
            .put_cell(r, 0, UI_CONSOLE_GLYPH_OS_BADGE, PAL_OS_BADGE, PAL_BG, 0);
        self.grid.put_cell(r, 1, 0x20, PAL_FG, PAL_BG, 0);
        let mut col = 2usize;
        let mut who_buf = [0u8; 24];
        let mut wp = copy_ascii_at(&mut who_buf, 0, principal_label(self.principal_kind));
        wp = copy_ascii_at(&mut who_buf, wp, "@s");
        wp = write_u64_dec(&mut who_buf, wp, u64::from(self.active_session_id));
        let mut ns_buf = [0u8; 56];
        let mut np = copy_ascii_at(&mut ns_buf, 0, "kern.ns://s");
        np = write_u64_dec(&mut ns_buf, np, u64::from(self.active_session_id));
        np = copy_ascii_at(&mut ns_buf, np, "/");
        np = copy_ascii_at(&mut ns_buf, np, self.active_workspace_str());
        let (tier_s, tier_pal) = tier_envelope_label(self.principal_max_tier);
        let mut ep_buf = [0u8; 24];
        let ep_s = format_epoch_tag(self.policy_epoch, &mut ep_buf);
        for (txt, pal, sep) in [
            (str_from_fixed(&who_buf, wp), PAL_TOK_TYPE, "  "),
            (str_from_fixed(&ns_buf, np), PAL_PATH_FG, "  "),
            (tier_s, tier_pal, "  "),
            (ep_s, PAL_CONTEXT_FG, " "),
        ] {
            col = self.grid.write_str_at(r, col, txt, pal, PAL_BG);
            col = self.grid.write_str_at(r, col, sep, PAL_FG, PAL_BG);
        }
        let chevron_pal = if self.last_cmd_ok {
            PAL_PROMPT_OK
        } else {
            PAL_PROMPT_ERR
        };
        self.grid
            .put_cell(r, col, UI_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        self.grid.put_cell(r, col + 1, 0x20, PAL_FG, PAL_BG, 0);
        col += 2;
        let end_col = self.paint_highlighted_input(r, col);
        let mut tail_col = end_col;
        if !self.draft.overflowed && self.draft.len > 0 && self.draft.cursor == self.draft.len {
            let ghost = pred.ghost_suffix();
            if !ghost.is_empty() {
                tail_col = self
                    .grid
                    .write_str_at(r, end_col, ghost, PAL_GHOST_PREDICT, PAL_BG);
            }
        }
        self.grid.clear_row_tail(r, tail_col, PAL_BG);
        let cur_col = col.saturating_add(self.draft.cursor_char_col());
        self.grid.cursor_row = r as u16;
        self.grid.cursor_col = cur_col.min(self.grid.visible_cols().saturating_sub(1)) as u16;
        self.grid.cursor_visible = self.scroll_offset == 0;

        let prev_drawn = usize::from(self.listview_drawn_rows);
        let next_drawn = if self.draft.overflowed && r + 1 < vr {
            let e = self.grid.write_str_at(
                r + 1,
                2,
                english_default_message(MSG_OVERFLOW_WARN),
                PAL_TOK_ERROR,
                PAL_BG,
            );
            self.grid.clear_row_tail(r + 1, e, PAL_BG);
            1
        } else {
            self.paint_active_drawer(r, vr, &pred)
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
                    let mut item_copy = [0u8; 48];
                    let ilen = usize::from(self.draft.cand_lens[i]).min(48);
                    item_copy[..ilen].copy_from_slice(&self.draft.cand_items[i][..ilen]);
                    self.paint_enriched_candidate_row(
                        draw_r,
                        str_from_fixed(&item_copy, ilen),
                        i == usize::from(selected),
                    );
                    drawn = i + 1;
                }
                drawn
            }
            ActiveDrawer::FieldHelp => self.paint_field_help_drawer(r, vr),
            ActiveDrawer::PreviewConfirm { req_seq } if r + 1 < vr => self.paint_notice_line(
                r + 1,
                "[PREVIEW req=",
                u64::from(req_seq),
                "] 0 writes; Enter=commit | Esc=cancel",
            ),
            ActiveDrawer::PasteStaging { line_count, .. } if r + 1 < vr => self.paint_notice_line(
                r + 1,
                "[PASTE STAGED lines=",
                u64::from(line_count),
                "] Enter=load line 1 | Esc=discard",
            ),
            _ if self.predict_mode == PredictionViewMode::ListView => {
                let mut drawn = 0usize;
                for i in 0..usize::from(pred.list_count).min(6) {
                    if r + 1 + i >= vr {
                        break;
                    }
                    if let Some(item) = pred.list_item(i) {
                        self.paint_enriched_candidate_row(r + 1 + i, item, i == 0);
                        drawn = i + 1;
                    }
                }
                drawn
            }
            _ => 0,
        }
    }

    fn paint_enriched_candidate_row(&mut self, draw_r: usize, item: &str, is_selected: bool) {
        let bg = if is_selected { PAL_LIST_SEL_BG } else { PAL_BG };
        self.grid.clear_row(draw_r, bg);
        let vc = self.grid.visible_cols();
        let _ = self.grid.write_str_at(
            draw_r,
            2,
            if is_selected { "> " } else { "  " },
            PAL_PROMPT_OK,
            bg,
        );
        let verb_w = 24usize.min(vc.saturating_sub(6));
        write_fitted(&mut self.grid, draw_r, 4, verb_w, item, PAL_LIST_FG, bg);
        let Some(entry) = self.catalog.lookup_by_name(item).copied() else {
            return;
        };
        let mut col = 4 + verb_w + 2;
        if col + 10 >= vc {
            return;
        }
        let (badge, bpal) = access_badge_for_entry(&entry);
        let mut bbuf = [0u8; 12];
        let mut bp = copy_ascii_at(&mut bbuf, 0, "[");
        bp = copy_ascii_at(&mut bbuf, bp, badge);
        bp = copy_ascii_at(&mut bbuf, bp, "]");
        let _ = self
            .grid
            .write_str_at(draw_r, col, str_from_fixed(&bbuf, bp), bpal, bg);
        col += 11;
        if col + 8 >= vc {
            return;
        }
        let mut pbuf = [0u8; 40];
        let plen = format_entry_params(&entry, &mut pbuf);
        let p_str = str_from_fixed(&pbuf, plen);
        if p_str != "-" && col + 26 < vc {
            write_fitted(&mut self.grid, draw_r, col, 22, p_str, PAL_TOK_PARAM, bg);
            col += 24;
        }
        let rem = vc.saturating_sub(col + 1);
        if rem >= 8 {
            write_fitted(
                &mut self.grid,
                draw_r,
                col,
                rem,
                entry.summary_str(),
                PAL_TOK_MUTED,
                bg,
            );
        }
    }

    fn paint_notice_line(&mut self, row: usize, prefix: &str, val: u64, suffix: &str) -> usize {
        let mut b = [0u8; 96];
        let mut p = copy_ascii_at(&mut b, 0, prefix);
        p = write_u64_dec(&mut b, p, val);
        p = copy_ascii_at(&mut b, p, suffix);
        let e = self
            .grid
            .write_str_at(row, 2, str_from_fixed(&b, p), PAL_TOK_PARAM, PAL_BG);
        self.grid.clear_row_tail(row, e, PAL_BG);
        1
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
            let msg = english_default_message(MSG_F1_DEFAULT_HELP);
            let _ = self.grid.write_str_at(r + 1, 2, msg, PAL_TOK_TYPE, PAL_BG);
            return 1;
        };
        let mut b = [0u8; 112];
        let mut p = copy_ascii_at(&mut b, 0, "[F1] ");
        p = copy_ascii_at(&mut b, p, entry.name_str());
        p = copy_ascii_at(&mut b, p, ": ");
        for spec in entry.active_params() {
            let nm = core::str::from_utf8(spec.name_bytes()).unwrap_or("");
            let suf = if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 {
                "* "
            } else {
                " "
            };
            p = copy_ascii_at(&mut b, p, "--");
            p = copy_ascii_at(&mut b, p, nm);
            p = copy_ascii_at(&mut b, p, suf);
        }
        let e = self
            .grid
            .write_str_at(r + 1, 2, str_from_fixed(&b, p), PAL_TOK_TYPE, PAL_BG);
        self.grid.clear_row_tail(r + 1, e, PAL_BG);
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
        if esc_len != n {
            let _ = self
                .grid
                .write_str_at(row, start_col, display_str, PAL_FG, PAL_BG);
            return start_col + display_str.chars().count();
        }
        let mut spans = [StyledTokenSpan::default(); 24];
        let span_n = highlight_input_line(
            raw_input,
            &self.catalog,
            self.principal_max_tier,
            self.held_rights,
            &mut spans,
        );
        // Single-pass styled write prevents unchanged tokens from bouncing PAL_TOK -> PAL_FG -> PAL_TOK.
        let mut byte_pos = 0usize;
        let mut col = start_col;
        for sp in spans.iter().take(span_n) {
            let s = usize::from(sp.start).min(n);
            let e = s.saturating_add(usize::from(sp.len)).min(n);
            if s > byte_pos
                && let Some(gap) = raw_input.get(byte_pos..s)
            {
                col = self.grid.write_str_at(row, col, gap, PAL_FG, PAL_BG);
            }
            if s < e
                && s >= byte_pos
                && let Some(sub) = raw_input.get(s..e)
            {
                col = self.grid.write_str_at(row, col, sub, sp.pal_fg, PAL_BG);
                byte_pos = e;
            }
        }
        if byte_pos < n
            && let Some(tail) = raw_input.get(byte_pos..n)
        {
            col = self.grid.write_str_at(row, col, tail, PAL_FG, PAL_BG);
        }
        col
    }

    pub(crate) fn render_parse_err(&mut self, err: ConsoleParseError) {
        self.render_parse_err_with(err, &EnglishDefaultLocale);
    }

    pub fn render_parse_err_with(
        &mut self,
        err: ConsoleParseError,
        locale: &dyn LocaleCatalogPort,
    ) {
        let id = match err.kind {
            ConsoleParseErrorKind::ShellMetacharForbidden => MSG_ERR_SHELL_META,
            ConsoleParseErrorKind::UnknownCommand => MSG_ERR_UNKNOWN_VERB,
            ConsoleParseErrorKind::UnknownFlag => MSG_ERR_UNKNOWN_FLAG,
            ConsoleParseErrorKind::MissingRequiredFlag => MSG_ERR_MISSING_FLAG,
            _ => MSG_ERR_INVALID_SYNTAX,
        };
        let msg = locale.resolve(id, english_default_message(id));
        self.push_status_line(msg, PAL_TOK_ERROR);
    }
}
