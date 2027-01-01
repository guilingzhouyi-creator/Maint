//! Prompt, transient folding, syntax coloring, and structured `IdlResultTable` rendering
//! helpers for [`InteractiveConsole`] (kept modular under `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    PAL_BG, PAL_CONTEXT_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_OS_BADGE, PAL_PATH_FG, PAL_PROMPT_ERR,
    PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_NUMBER, PAL_TOK_STRING, PAL_TOK_TYPE,
};
use os_abi::constants::{
    UI_CONSOLE_GLYPH_CHEVRON, UI_CONSOLE_GLYPH_OS_BADGE, UI_CONSOLE_HEADER_LINE,
};
use os_abi::locale_abi::{
    EnglishDefaultLocale, LocaleCatalogPort, LocaleMessageId, MSG_ERR_DUPLICATE_FLAG,
    MSG_ERR_INVALID_SYNTAX, MSG_ERR_INVALID_VALUE, MSG_ERR_LINE_TOO_LONG, MSG_ERR_MISSING_FLAG,
    MSG_ERR_MISSING_VALUE, MSG_ERR_OUT_OF_RANGE, MSG_ERR_SHELL_META, MSG_ERR_TRAILING_ARGS,
    MSG_ERR_UNKNOWN_FLAG, MSG_ERR_UNKNOWN_VERB, english_default_message,
};
use os_abi::utf8::str_from_fixed;

use crate::completion::ConsoleAccessContext;
use crate::completion::draft_drawer::{ActiveDrawer, escape_display_text};
use crate::completion::schema_complete::{CompletionKind, compute_schema_completion_into};
use crate::completion::syntax_predict::{
    PredictionViewMode, StyledTokenSpan, format_epoch_tag, highlight_input_line,
    history_ghost_suffix, principal_label, tier_envelope_label,
};
use crate::parse::command::{ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES};
use crate::render::table::{ViewportColumnLayout, write_fitted};
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn reset_scroll_and_drawer_state(&mut self) {
        self.scrollback.clear();
        self.cold_history.clear();
        self.fold_index.clear();
        self.abs_line_counter = 0;
        self.scroll_offset = 0;
        self.last_committed_scroll_offset = 0;
        self.unread_live_lines = 0;
        self.wheel_hi_res_rem = 0;
        self.wheel_glide.reset();
        self.scroll_canvas = crate::ScrollCanvasRing::ZERO;
        self.scrollbar_vis = crate::render::viewport_scroll::ScrollbarVisibility::Hidden;
        self.listview_drawn_rows = 0;
        self.drawer_upward = false;
        self.drawer_overlay_start = 0;
        self.drawer_overlay_rows = 0;
    }

    /// Paint pure frameless header (`GateOS Native Console 0.1.0`), pinned status bar, and prompt.
    pub fn reset_fullscreen_header(&mut self) {
        self.grid.clear_all(PAL_BG);
        self.reset_scroll_and_drawer_state();
        let _ = self
            .grid
            .write_str_at(0, 0, UI_CONSOLE_HEADER_LINE, PAL_FG, PAL_BG);
        self.paint_pinned_status_bar();
        self.prompt_row = 1;
        self.grid.cursor_row = 1;
        self.grid.cursor_visible = true;
        self.redraw_active_prompt();
    }

    /// Push a public remote-cancel rejection/unconfirmed notice onto the console grid.
    pub fn report_cancel_unconfirmed(&mut self) {
        self.push_status_line(
            "[cancel] request rejected or unconfirmed",
            os_abi::color_abi::PAL_TOK_ERROR,
        );
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn push_status_line(&mut self, text: &str, fg: u8) {
        let row = self.newline_scrolled();
        let end_c = self.grid.write_str_at(row, 0, text, fg, PAL_BG);
        self.grid.clear_row_tail(row, end_c, PAL_BG);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn advance_to_new_prompt(&mut self) {
        self.prompt_row = self.newline_scrolled();
        self.prompt_dirty = false;
        self.redraw_active_prompt();
    }

    /// 0ms transient prompt folding: replaces multi-segment prompt on `prompt_row` with `❯ <cmd>`
    /// and hides the active cursor so intermediate flushes before Ring 1 IPC leave ZERO ghost `|`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn fold_prompt_transient(&mut self, ok: bool) {
        self.prompt_dirty = false;
        self.grid.cursor_visible = false;
        let r = self.prompt_row;
        if self.drawer_upward || self.drawer_overlay_rows > 0 {
            self.restore_drawer_overlay();
        } else {
            self.clear_downward_drawer(r);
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

    #[inline]
    pub(crate) fn access_context(&self) -> ConsoleAccessContext {
        ConsoleAccessContext::session(
            self.principal_max_tier,
            self.held_rights,
            self.last_fast_status.desktop_alive(),
            self.is_windowed,
            self.dev_profile_active(),
        )
    }

    pub(crate) fn fill_completion_scratch(&mut self, allow_empty_verb: bool) -> bool {
        let access = self.access_context();
        let Self {
            draft,
            catalog,
            completion_scratch,
            ..
        } = self;
        let Some(cat) = catalog.as_ref() else {
            completion_scratch.reset();
            return false;
        };
        compute_schema_completion_into(
            draft.as_str(),
            cat,
            access,
            allow_empty_verb,
            completion_scratch,
        );
        true
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn refresh_candidate_drawer(&mut self) {
        if self.predict_mode == PredictionViewMode::ListView
            && self.draft.len > 0
            && self.fill_completion_scratch(false)
        {
            let Self {
                draft,
                completion_scratch,
                ..
            } = self;
            draft.open_completion_plan(completion_scratch);
        } else if matches!(self.draft.drawer, ActiveDrawer::CandidateList { .. }) {
            self.draft.drawer = ActiveDrawer::None;
        }
    }

    pub(crate) fn resolve_ghost_suffix<'a>(
        draft: &crate::completion::draft_drawer::DraftState,
        history: &'a crate::session::history::ConsoleHistory<16>,
        scratch: &'a crate::completion::schema_complete::CompletionPlan,
    ) -> &'a str {
        if scratch.kind == CompletionKind::Verb {
            let hg = history_ghost_suffix(draft.as_str(), history);
            if !hg.is_empty() {
                return hg;
            }
        }
        scratch.ghost_suffix()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn write_prompt_seg(&mut self, r: usize, col: usize, s: &str, fg: u8, gap: usize) -> usize {
        let end = self.grid.write_str_at(r, col, s, fg, PAL_BG);
        if gap > 0 {
            self.grid.fill_span(r, end, end + gap, 0x20, PAL_FG, PAL_BG);
        }
        end + gap
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn redraw_active_prompt(&mut self) {
        let vr = self.grid.scroll_rows();
        if !self.draft.overflowed && self.draft.len > 0 {
            let _ = self.fill_completion_scratch(false);
        } else {
            self.completion_scratch.reset();
        }
        // Reserve viewport rows below `prompt_row` so drawers never clip at the bottom edge.
        let need_rows = if self.cmd_palette.open {
            self.cmd_palette_needed_rows()
        } else if self.draft.overflowed {
            1
        } else {
            match self.draft.drawer {
                ActiveDrawer::CandidateList { count, .. } => usize::from(count).min(6),
                ActiveDrawer::FieldHelp => self.field_help_needed_rows(),
                ActiveDrawer::PreviewConfirm { .. } | ActiveDrawer::PasteStaging { .. } => 1,
                ActiveDrawer::None if self.predict_mode == PredictionViewMode::ListView => {
                    usize::from(self.completion_scratch.list_count).min(6)
                }
                ActiveDrawer::None => 0,
            }
        };
        let avail = vr.saturating_sub(self.prompt_row + 1);
        let use_upward = need_rows > avail && self.prompt_row >= 1;

        let r = self.prompt_row;
        self.grid
            .put_cell(r, 0, UI_CONSOLE_GLYPH_OS_BADGE, PAL_OS_BADGE, PAL_BG, 0);
        self.grid.put_cell(r, 1, 0x20, PAL_FG, PAL_BG, 0);
        let mut who_buf = [0u8; 24];
        let mut wp = copy_ascii_at(&mut who_buf, 0, principal_label(self.principal_kind));
        wp = copy_ascii_at(&mut who_buf, wp, "@s");
        wp = write_u64_dec(&mut who_buf, wp, u64::from(self.active_session_id));
        let mut col = self.write_prompt_seg(r, 2, str_from_fixed(&who_buf, wp), PAL_TOK_TYPE, 2);
        if self.is_windowed {
            let mut ns_buf = [0u8; 32];
            let mut np = copy_ascii_at(&mut ns_buf, 0, "../");
            np = copy_ascii_at(&mut ns_buf, np, self.active_workspace_str());
            col = self.write_prompt_seg(r, col, str_from_fixed(&ns_buf, np), PAL_PATH_FG, 2);
        }
        let (tier_s, tier_pal) = tier_envelope_label(self.principal_max_tier);
        let mut ep_buf = [0u8; 24];
        let ep_s = format_epoch_tag(self.policy_epoch, &mut ep_buf);
        col = self.write_prompt_seg(r, col, tier_s, tier_pal, 2);
        col = self.write_prompt_seg(r, col, ep_s, PAL_CONTEXT_FG, 1);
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
            let Self {
                draft,
                history,
                completion_scratch,
                grid,
                ..
            } = self;
            let ghost = Self::resolve_ghost_suffix(draft, history, completion_scratch);
            if !ghost.is_empty() {
                tail_col = grid.write_str_at(r, end_col, ghost, PAL_GHOST_PREDICT, PAL_BG);
            }
        }
        self.grid.clear_row_tail(r, tail_col, PAL_BG);
        let cur_col = col.saturating_add(self.draft.cursor_char_col());
        self.grid.cursor_row = r as u16;
        self.grid.cursor_col = cur_col.min(self.grid.visible_cols().saturating_sub(1)) as u16;
        self.grid.cursor_visible = self.scroll_offset == 0;

        self.paint_prompt_drawer_overlay(r, vr, need_rows, use_upward);
    }

    #[cold]
    #[inline(never)]
    fn paint_escaped_input(
        &mut self,
        row: usize,
        start_col: usize,
        raw_input: &str,
    ) -> Option<usize> {
        let mut esc_buf = [0u8; MAX_CONSOLE_LINE_BYTES * 2];
        let esc_len = escape_display_text(raw_input, &mut esc_buf);
        if esc_len == raw_input.len() {
            return None;
        }
        let display_str = str_from_fixed(&esc_buf, esc_len);
        let _ = self
            .grid
            .write_str_at(row, start_col, display_str, PAL_FG, PAL_BG);
        Some(start_col + crate::render::table::utf8_char_count(display_str))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn paint_highlighted_input(&mut self, row: usize, start_col: usize) -> usize {
        let n = self.draft.len;
        if n == 0 {
            return start_col;
        }
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        copy[..n].copy_from_slice(&self.draft.buf[..n]);
        let raw_input = str_from_fixed(&copy, n);
        let all_printable_ascii = copy[..n].iter().all(|&b| (0x20..=0x7E).contains(&b));
        if !all_printable_ascii
            && let Some(end_col) = self.paint_escaped_input(row, start_col, raw_input)
        {
            return end_col;
        }
        let mut spans = [StyledTokenSpan::default(); 24];
        let access = self.access_context();
        let span_n = self.catalog.as_ref().map_or(0, |cat| {
            highlight_input_line(raw_input, cat, access, &mut spans)
        });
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

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn render_parse_err(&mut self, err: ConsoleParseError) {
        self.render_parse_err_with(err, &EnglishDefaultLocale);
    }

    pub fn render_parse_err_with(
        &mut self,
        err: ConsoleParseError,
        locale: &dyn LocaleCatalogPort,
    ) {
        const PARSE_ERR_MSG_IDS: [LocaleMessageId; 16] = [
            MSG_ERR_INVALID_SYNTAX, // 0: EmptyInput
            MSG_ERR_LINE_TOO_LONG,  // 1: LineTooLong
            MSG_ERR_SHELL_META,     // 2: ShellMetacharForbidden
            MSG_ERR_SHELL_META,     // 3: ControlCharForbidden
            MSG_ERR_UNKNOWN_VERB,   // 4: UnknownCommand
            MSG_ERR_UNKNOWN_FLAG,   // 5: UnknownFlag
            MSG_ERR_DUPLICATE_FLAG, // 6: DuplicateFlag
            MSG_ERR_MISSING_VALUE,  // 7: MissingFlagValue
            MSG_ERR_MISSING_FLAG,   // 8: MissingRequiredFlag
            MSG_ERR_INVALID_VALUE,  // 9: InvalidDuration
            MSG_ERR_INVALID_VALUE,  // 10: InvalidByteSize
            MSG_ERR_INVALID_VALUE,  // 11: InvalidInteger
            MSG_ERR_INVALID_VALUE,  // 12: InvalidBool
            MSG_ERR_OUT_OF_RANGE,   // 13: ValueOutOfRange
            MSG_ERR_TRAILING_ARGS,  // 14: TrailingArgs
            MSG_ERR_INVALID_SYNTAX, // 15: WireEncodeFailed
        ];
        const _: () = assert!(ConsoleParseErrorKind::WireEncodeFailed as usize == 15);
        let id = PARSE_ERR_MSG_IDS[err.kind as usize];
        let msg = locale.resolve(id, english_default_message(id));
        self.push_status_line(msg, PAL_TOK_ERROR);
    }

    /// Stream live Ring 2 session jobs directly onto `TerminalGridSoA` (zero 7.7 KiB stack table).
    #[inline(never)]
    pub(crate) fn render_local_jobs_stream(&mut self) {
        let mut nat = [6usize, 10, 6, 4, 7, 16];
        self.user_procmgr
            .for_each_session_job_record(self.active_session_id, |r, st| {
                nat[1] = nat[1].max(st.len());
                nat[5] = nat[5].max(crate::render::table::utf8_char_count(r.label_str()));
            });
        let layout = ViewportColumnLayout::compute(
            self.grid.visible_cols(),
            2,
            &[6, 10, 6, 4, 7, 24],
            &nat,
            0b10_0000,
        );
        self.push_status_line("RING 2 USER JOBS (os-user-procmgr)", PAL_TOK_COMMAND);
        let hdr_row = self.newline_scrolled();
        crate::render::table::write_pipe_headers(
            &mut self.grid,
            hdr_row,
            &layout,
            "JOB_ID|STATE|STAGES|EXIT|RECEIPT|COMMAND",
        );
        let (procmgr, grid, sb, cold, sid) = (
            &self.user_procmgr,
            &mut self.grid,
            &mut self.scrollback,
            &mut self.cold_history,
            self.active_session_id,
        );
        procmgr.for_each_session_job_record(sid, |r, st| {
            let vr = crate::render::viewport_scroll::newline_scrolled_parts(grid, sb, cold);
            let (st0, wd0) = (&layout.starts, &layout.widths);
            let mut w_num = |ci: usize, v: u64, fg: u8, dash: bool| {
                let mut buf = [0u8; 24];
                let s = if dash && v == 0 {
                    "-"
                } else {
                    let n = write_u64_dec(&mut buf, 0, v);
                    str_from_fixed(&buf, n)
                };
                write_fitted(grid, vr, st0[ci], wd0[ci], s, fg, PAL_BG);
            };
            w_num(0, u64::from(r.job_id), PAL_TOK_NUMBER, false);
            w_num(2, u64::from(r.stage_count), PAL_TOK_NUMBER, false);
            w_num(3, r.exit_code.unsigned_abs() as u64, PAL_TOK_NUMBER, false);
            w_num(4, r.receipt_id, PAL_TOK_TYPE, true);
            write_fitted(grid, vr, st0[1], wd0[1], st, PAL_TOK_STRING, PAL_BG);
            write_fitted(
                grid,
                vr,
                st0[5],
                wd0[5],
                r.label_str(),
                PAL_TOK_STRING,
                PAL_BG,
            );
        });
        self.advance_to_new_prompt();
    }
}
