//! Prompt, transient folding, syntax coloring, and structured `IdlResultTable` rendering
//! helpers for [`InteractiveConsole`] (kept modular under `<= 450` lines).

//! # Consolidated Domain Module (`prompt`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `chart_render`, `unit_fmt`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `chart_render` ─────────────────────────────────────
/// Live `InteractiveConsole` wiring for honest same-source diagnostic chart addons
/// (`PoolBarLayout`, `ProcCommitBar`, `CompositorStatsTruth`), `DagLaneGraph` (`OpDagRing 0x1003`
/// vs `PlanDag`), `ErrorRecoveryCard`, and `DraftDiffPreview` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod chart_render {
    use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
    use os_abi::color_abi::{PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlCell, IdlResultTable};
    use os_abi::utf8::{contains_ascii_ci, str_from_fixed};

    use crate::render::chart_truth::{PoolBarLayout, ProcCommitBar};
    use crate::render::dag_lane::{DagLaneGraph, DagSourceKind, render_dag_lanes_to_grid};
    use crate::render::error_card::ErrorRecoveryCard;
    use crate::render::help_grouped::entry_domain_prefix;
    use crate::session::interactive_console::InteractiveConsole;

    fn cell_as_u64(cell: IdlCell) -> Option<u64> {
        match cell {
            IdlCell::Bytes(v) | IdlCell::U64(v) => Some(v),
            _ => None,
        }
    }

    fn row_col_u64(table: &IdlResultTable, r: usize, col: usize) -> Option<u64> {
        table
            .row_slice(r)
            .and_then(|c| c.get(col).copied())
            .and_then(cell_as_u64)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn find_kv_u64(table: &IdlResultTable, key: &[u8]) -> Option<u64> {
        for r in 0..usize::from(table.row_count) {
            let cells = table.row_slice(r)?;
            if cells.len() >= 2
                && let Some(k) = cells[0].as_text()
                && k.as_bytes().eq_ignore_ascii_case(key)
            {
                return cell_as_u64(cells[1]);
            }
        }
        None
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn write_bar_ascii(
        dst: &mut [u8],
        mut p: usize,
        fill: usize,
        total: usize,
        empty_ch: u8,
    ) -> usize {
        p = copy_ascii_at(dst, p, "[");
        let f = fill.min(total);
        for i in 0..total {
            if p < dst.len() {
                dst[p] = if i < f { b'#' } else { empty_ch };
                p += 1;
            }
        }
        copy_ascii_at(dst, p, "]")
    }

    fn write_tag_u64(dst: &mut [u8], p: usize, tag: &str, v: u64) -> usize {
        let p = copy_ascii_at(dst, p, tag);
        write_u64_dec(dst, p, v)
    }

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        /// Render a structured [`ErrorRecoveryCard`] for any non-zero wire `status` using live catalog.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn render_error_card_for_status(&mut self, status: u16) {
            let Some(code) = KernelErrorCode::from_u16(status) else {
                return;
            };
            let mut buf = [0u8; 96];
            let mut p = copy_ascii_at(&mut buf, 0, "[ERR #");
            p = write_u64_dec(&mut buf, p, u64::from(status));
            p = copy_ascii_at(&mut buf, p, "] ");
            let vlen = usize::from(self.last_verb_len);
            if vlen > 0 {
                let vb = self.last_verb;
                p = copy_ascii_at(&mut buf, p, str_from_fixed(&vb, vlen));
                p = copy_ascii_at(&mut buf, p, ": ");
            }
            p = copy_ascii_at(&mut buf, p, ErrorRecoveryCard::recovery_hint_for(code));
            self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_ERROR);

            let mut sp = 0usize;
            let mut cnt = 0u8;
            if let Some(cat) = self.catalog.as_ref() {
                let verb = str_from_fixed(&self.last_verb, vlen);
                let dom = entry_domain_prefix(verb);
                for i in 0..cat.len() {
                    if cnt >= 3 {
                        break;
                    }
                    let Some(e) = cat.entry(i) else { break };
                    let en = e.name_str();
                    if e.required_tier == os_abi::constants::SVC_TIER_T0_READ_ONLY
                        && en != verb
                        && entry_domain_prefix(en).eq_ignore_ascii_case(dom)
                    {
                        sp = copy_ascii_at(
                            &mut buf,
                            sp,
                            if cnt == 0 { "  Inspect: " } else { " | " },
                        );
                        sp = copy_ascii_at(&mut buf, sp, en);
                        cnt += 1;
                    }
                }
            }
            if cnt > 0 {
                self.push_status_line(str_from_fixed(&buf, sp), PAL_TOK_COMMAND);
            }
        }

        /// Render a zero-write `[DRAFT]` preview diff for an operator-triggered `Ctrl+P` invocation.
        pub fn render_preview_diff_notice(&mut self, verb: &str, mode_label: &str) {
            let mut b = [0u8; 96];
            let mut p = copy_ascii_at(&mut b, 0, "[DRAFT] ~ ");
            p = copy_ascii_at(&mut b, p, verb);
            p = copy_ascii_at(&mut b, p, ": live -> ");
            p = copy_ascii_at(&mut b, p, mode_label);
            self.push_status_line(str_from_fixed(&b, p), PAL_TOK_PARAM);
        }

        /// Render a bounded [`DagLaneGraph`] explicitly labeled with its semantic source (`OpDagRing`
        /// `0x1003` vs `PlanDag`) and back-edge count.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn render_dag_graph_view(&mut self, graph: &DagLaneGraph, max_rows: usize) {
            let mut buf = [0u8; 80];
            let mut p = copy_ascii_at(&mut buf, 0, "[SOURCE: ");
            p = copy_ascii_at(&mut buf, p, graph.source_kind.label());
            p = write_tag_u64(&mut buf, p, "] nodes=", u64::from(graph.node_count));
            p = write_tag_u64(
                &mut buf,
                p,
                " back_edges=",
                u64::from(graph.back_edge_count),
            );
            self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_PARAM);
            let start = self.newline_scrolled();
            let drawn = render_dag_lanes_to_grid(&mut self.grid, start, max_rows, graph);
            for _ in 1..drawn {
                let _ = self.newline_scrolled();
            }
        }

        /// Append an honest same-source read-only bar/note strictly derived from `table` (zero extra IPC).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn render_table_chart_addon(&mut self, table: &IdlResultTable) {
            let title = table.title_str().as_bytes();
            if contains_ascii_ci(title, b"MEM") {
                if let (Some(t), Some(u), Some(f)) = (
                    find_kv_u64(table, b"pool_total_bytes"),
                    find_kv_u64(table, b"pool_used_bytes"),
                    find_kv_u64(table, b"pool_free_bytes"),
                ) {
                    let avail_w = self.grid.visible_cols.saturating_sub(24).min(40);
                    let mut b = [0u8; 72];
                    let (msg, fg) = match PoolBarLayout::compute(
                        t,
                        u,
                        f,
                        if avail_w < 8 { 0 } else { avail_w },
                    ) {
                        Ok(lay) => {
                            let mut p = copy_ascii_at(&mut b, 0, "POOL ");
                            p = write_bar_ascii(
                                &mut b,
                                p,
                                usize::from(lay.used_edge_px),
                                usize::from(lay.width_px),
                                b'-',
                            );
                            if lay.used_sub_pixel_text_only {
                                p = copy_ascii_at(&mut b, p, " (<1px used)");
                            }
                            (str_from_fixed(&b, p), PAL_TOK_COMMAND)
                        }
                        Err(_) => ("POOL BAR omitted (mismatch)", PAL_TOK_ERROR),
                    };
                    self.push_status_line(msg, fg);
                }
                return;
            }
            if contains_ascii_ci(title, b"PROC") {
                let (mut pid_col, mut gen_col, mut mem_col) = (usize::MAX, usize::MAX, usize::MAX);
                for (i, c) in table.columns().iter().enumerate() {
                    let t = c.title_str();
                    if t.eq_ignore_ascii_case("PID") {
                        pid_col = i;
                    } else if t.eq_ignore_ascii_case("GEN") {
                        gen_col = i;
                    } else if t.eq_ignore_ascii_case("MEM") {
                        mem_col = i;
                    }
                }
                if mem_col == usize::MAX {
                    return;
                }
                let rows = usize::from(table.row_count);
                // Fuse generation-bound selection guard (reading real `GEN` when projected)
                // with `max_b` scan in a single pass.
                let mut live_pids = [(0u16, 0u32); 16];
                let mut live_n = 0usize;
                let mut max_b = 0u64;
                for r in 0..rows {
                    if let Some(pid) = row_col_u64(table, r, pid_col)
                        && live_n < 16
                    {
                        let inst_gen = row_col_u64(table, r, gen_col).unwrap_or(0) as u32;
                        live_pids[live_n] = (pid as u16, inst_gen);
                        live_n += 1;
                    }
                    if let Some(b) = row_col_u64(table, r, mem_col) {
                        max_b = max_b.max(b);
                    }
                }
                if !self
                    .proc_sel_guard
                    .apply_snapshot(self.active_req_seq, &live_pids[..live_n])
                    || max_b == 0
                {
                    return;
                }
                let mut drawn = 0usize;
                for r in 0..rows {
                    if drawn >= 6 {
                        break;
                    }
                    let Some(b) = row_col_u64(table, r, mem_col) else {
                        continue;
                    };
                    let bar = ProcCommitBar::compute(b, max_b, 20);
                    let pid = row_col_u64(table, r, pid_col).unwrap_or(r as u64);
                    let mut buf = [0u8; 64];
                    let mut p = copy_ascii_at(&mut buf, 0, "  pid=");
                    p = write_u64_dec(&mut buf, p, pid);
                    p = copy_ascii_at(&mut buf, p, " ");
                    p = write_bar_ascii(&mut buf, p, usize::from(bar.bar_px), 20, b'.');
                    if bar.sub_pixel_text_only {
                        p = copy_ascii_at(&mut buf, p, " (<1px)");
                    }
                    self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_MUTED);
                    drawn += 1;
                }
                return;
            }
            if contains_ascii_ci(title, b"COMPOSITOR") {
                let sub = find_kv_u64(table, b"frames_submitted")
                    .or_else(|| find_kv_u64(table, b"frames_committed"))
                    .unwrap_or(0);
                let pres = find_kv_u64(table, b"frames_presented").unwrap_or(0);
                let active = find_kv_u64(table, b"active_layers").unwrap_or(0);
                let mut buf = [0u8; 80];
                let mut p = write_tag_u64(&mut buf, 0, "COMP sub=", sub);
                p = write_tag_u64(&mut buf, p, " pres=", pres);
                p = write_tag_u64(&mut buf, p, " layers=", active);
                p = copy_ascii_at(&mut buf, p, " (no FPS window)");
                self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_MUTED);
                return;
            }
            if contains_ascii_ci(title, b"OP DAG") {
                // Live `OP DAG LIVE/PERSISTED` tables omit parent/edge columns: report honest
                // node count & source without fabricating `parent_id = 0` lane graphs (keeps
                // `os-console-bin` within its 4 KiB `.text <= 0x18000` ceiling). Full multi-lane
                // rendering via `render_dag_graph_view` activates once Ring 1 exports span/parent cols.
                let mut buf = [0u8; 80];
                let mut p = copy_ascii_at(&mut buf, 0, "[SOURCE: ");
                p = copy_ascii_at(&mut buf, p, DagSourceKind::OpDagRing.label());
                p = write_tag_u64(&mut buf, p, "] nodes=", u64::from(table.row_count));
                p = copy_ascii_at(&mut buf, p, " (no edge cols)");
                self.push_status_line(str_from_fixed(&buf, p), PAL_TOK_PARAM);
            }
        }
    }
}

// ── Consolidated Submodule: `unit_fmt` ─────────────────────────────────────
/// Reusable zero-heap dual-track byte unit formatter bridging `SurfaceAppearanceSpec::UnitFormatMode`
/// (`Dual` / `Compact` / `Raw`) cleanly to `os_abi::units` without expanding `os-abi/src/codec/units.rs`.
pub mod unit_fmt {
    use os_abi::appearance_abi::UnitFormatMode;
    use os_abi::units::{
        ByteFormatStyle, bytes_styled_width, format_bytes_dual_parts, format_bytes_styled,
    };

    /// Map [`UnitFormatMode`] to canonical [`ByteFormatStyle`].
    #[inline]
    #[must_use]
    pub const fn style_for_unit_mode(mode: UnitFormatMode) -> ByteFormatStyle {
        match mode {
            UnitFormatMode::Dual => ByteFormatStyle::DualIec,
            UnitFormatMode::Compact => ByteFormatStyle::Compact,
            UnitFormatMode::Raw => ByteFormatStyle::Raw,
        }
    }

    /// Format `bytes` into `dst[pos..]` according to `mode`, returning new end offset.
    #[inline]
    #[must_use]
    pub fn format_bytes_for_mode(
        bytes: u64,
        mode: UnitFormatMode,
        dst: &mut [u8],
        pos: usize,
    ) -> usize {
        format_bytes_styled(bytes, style_for_unit_mode(mode), dst, pos)
    }

    /// Format `bytes` returning `(primary_end, total_end)` so callers can render the primary metric
    /// brightly (`PAL_TOK_NUMBER`) and the secondary parenthetical dimmed (`PAL_TOK_MUTED`).
    #[inline]
    #[must_use]
    pub fn format_dual_parts_for_mode(
        bytes: u64,
        mode: UnitFormatMode,
        dst: &mut [u8],
        pos: usize,
    ) -> (usize, usize) {
        format_bytes_dual_parts(bytes, style_for_unit_mode(mode), dst, pos)
    }

    /// Width-aware formatter: uses `mode` when it fits `max_cols`, automatically degrading `Dual`
    /// to `Compact` before clipping so numeric precision is never lost mid-unit.
    #[must_use]
    pub fn format_bytes_fit_for_mode(
        bytes: u64,
        mode: UnitFormatMode,
        max_cols: usize,
        dst: &mut [u8],
        pos: usize,
    ) -> (usize, usize) {
        let style = style_for_unit_mode(mode);
        let eff = if style.is_dual() && bytes_styled_width(bytes, style) > max_cols {
            style.compact_fallback()
        } else {
            style
        };
        format_bytes_dual_parts(bytes, eff, dst, pos)
    }
}
