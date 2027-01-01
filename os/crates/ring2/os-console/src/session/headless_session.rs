//! Slim headless Ring 2 console session loop (`HeadlessConsoleSession<COLS, ROWS>`).
//!
//! Strictly unprivileged Ring 2 frontend backed by read-only [`CatalogProjectionView<32>`]:
//! - Zero `os-svc-bus` or `os-svc-compositor` dependency.
//! - Zero Ring 2 approval overlays, zero supervisor authority, zero hardcoded dummy digests.
//! - Emits [`ConsoleLoopEvent::IdlDispatched`] for all Ring 1 / T2 operations so Ring 1 `SYSD.ELF`
//!   exclusively enforces authorization and Layer 2 human approvals.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_ENTER, KEY_MOD_CTRL, KEY_TAB, OP_CONSOLE_CLEAR,
    OP_CONSOLE_HELP, OP_IDL_SCHEMA_LIST, SVC_TIER_MAX, UI_COLOR_ACCENT, UI_COLOR_DANGER_FG,
    UI_CONSOLE_CANCEL_MSG,
};
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::input_abi::{KeyAction, KeyEvent, serial_byte_to_key_event};

use crate::completion::syntax_predict::is_sensitive_history_line;
use crate::parse::command::{
    ConsoleParseError, MAX_CONSOLE_LINE_BYTES, ParsedIdlInvocation, parse_idl_command,
};
use crate::render::screen_model::ConsoleScreenModel;
use crate::session::history::ConsoleHistory;

/// Structured outcome emitted by a Ring 2 console input step (strictly unprivileged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleLoopEvent {
    NoOp,
    Edited,
    Completed(usize),
    CancelDispatched,
    ExitRequested,
    ParseRejected(ConsoleParseError),
    IdlDispatched(ParsedIdlInvocation),
}

/// Slim headless Ring 2 session loop driven solely by Ring 1-projected [`CatalogProjectionView`].
pub struct HeadlessConsoleSession<const COLS: usize = 80, const ROWS: usize = 24> {
    pub catalog: CatalogProjectionView,
    pub screen: ConsoleScreenModel<COLS, ROWS>,
    pub history: ConsoleHistory<16>,
    input_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    input_len: usize,
    wire_scratch: [u8; 512],
    principal_max_tier: u8,
    held_rights: u32,
    policy_epoch: u64,
    next_req_seq: u32,
}

impl<const COLS: usize, const ROWS: usize> HeadlessConsoleSession<COLS, ROWS> {
    #[must_use]
    pub fn new(
        catalog: CatalogProjectionView,
        principal_label: &str,
        principal_max_tier: u8,
        held_rights: u32,
        policy_epoch: u64,
    ) -> Self {
        let mut screen = ConsoleScreenModel::new();
        screen.render_status_bar(principal_label, policy_epoch, 1);
        screen.render_input_bar("", "TAB: capability-scoped LCP completion | Ctrl+C: Cancel");
        Self {
            catalog,
            screen,
            history: ConsoleHistory::new(),
            input_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            input_len: 0,
            wire_scratch: [0u8; 512],
            principal_max_tier: principal_max_tier.min(SVC_TIER_MAX),
            held_rights: held_rights & KERN_CAP_RIGHT_ALL,
            policy_epoch: policy_epoch.max(1),
            next_req_seq: 1,
        }
    }

    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[must_use]
    pub fn input_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(&self.input_buf, self.input_len)
    }

    /// Project a typed COM1 serial byte onto [`KeyEvent`] via `os_abi` SSOT.
    pub fn feed_serial_byte(&mut self, byte: u8, now_tick: u64) -> ConsoleLoopEvent {
        let Some(ev) = serial_byte_to_key_event(byte, 1, now_tick) else {
            return ConsoleLoopEvent::NoOp;
        };
        self.feed_key_event(ev)
    }

    /// Feed one hardware-neutral [`KeyEvent`] into the unprivileged headless console session.
    pub fn feed_key_event(&mut self, ev: KeyEvent) -> ConsoleLoopEvent {
        if ev.action != KeyAction::Press as u8 {
            return ConsoleLoopEvent::NoOp;
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            self.input_len = 0;
            self.screen
                .push_viewport_line(UI_CONSOLE_CANCEL_MSG, UI_COLOR_DANGER_FG);
            self.screen.render_input_bar("", "Cancelled");
            return ConsoleLoopEvent::CancelDispatched;
        }
        if ev.keycode == KEY_BACKSPACE {
            if self.input_len > 0 {
                self.input_len -= 1;
            }
            self.refresh_input_bar("Editing...");
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_TAB {
            let mut indices = [0u8; 16];
            let mut lcp = [0u8; 48];
            let mut prefix_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
            let plen = self.input_len;
            prefix_copy[..plen].copy_from_slice(&self.input_buf[..plen]);
            let prefix = core::str::from_utf8(&prefix_copy[..plen]).unwrap_or("");
            let (n, lcp_len) = self.catalog.complete_with_lcp(
                prefix,
                self.principal_max_tier,
                self.held_rights,
                &mut indices,
                &mut lcp,
            );
            if n == 1 {
                let copy_len = lcp_len.min(MAX_CONSOLE_LINE_BYTES);
                self.input_buf[..copy_len].copy_from_slice(&lcp[..copy_len]);
                self.input_len = copy_len;
                let mut sum_buf = [0u8; 64];
                let sum_len = self.catalog.entry(usize::from(indices[0])).map_or(7, |e| {
                    let b = e.summary_str().as_bytes();
                    let len = b.len().min(sum_buf.len());
                    sum_buf[..len].copy_from_slice(&b[..len]);
                    len
                });
                let summary = core::str::from_utf8(&sum_buf[..sum_len]).unwrap_or("Matched");
                self.refresh_input_bar(summary);
            } else if n > 1 {
                // Multi-candidate Tab NEVER silently picks candidate 0: extend ONLY to LCP.
                if lcp_len > self.input_len {
                    let copy_len = lcp_len.min(MAX_CONSOLE_LINE_BYTES);
                    self.input_buf[..copy_len].copy_from_slice(&lcp[..copy_len]);
                    self.input_len = copy_len;
                }
                self.refresh_input_bar("Multiple capability-scoped matches (extended to LCP)");
            } else {
                self.refresh_input_bar("No authorized IDL operations match prefix");
            }
            return ConsoleLoopEvent::Completed(n);
        }
        if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            return self.submit_current_line();
        }
        if ev.utf8_scalar >= 0x20
            && ev.utf8_scalar < 0x7F
            && self.input_len < MAX_CONSOLE_LINE_BYTES
        {
            self.input_buf[self.input_len] = ev.utf8_scalar as u8;
            self.input_len += 1;
            self.refresh_input_bar("TAB: LCP complete | Enter: validate & dispatch");
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }

    fn refresh_input_bar(&mut self, hint: &str) {
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let n = self.input_len;
        copy[..n].copy_from_slice(&self.input_buf[..n]);
        let s = core::str::from_utf8(&copy[..n]).unwrap_or("");
        self.screen.render_input_bar(s, hint);
    }

    fn submit_current_line(&mut self) -> ConsoleLoopEvent {
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.input_len;
        line_copy[..len].copy_from_slice(&self.input_buf[..len]);
        self.input_len = 0;
        let line = core::str::from_utf8(&line_copy[..len]).unwrap_or("");

        let mut inv = match parse_idl_command(line, &self.catalog, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => {
                // Parse failures NEVER enter history.
                self.screen.render_parse_error(line, err);
                self.screen
                    .render_input_bar("", "Syntax/Policy error (zero kernel dispatch)");
                return ConsoleLoopEvent::ParseRejected(err);
            }
        };
        inv.req_seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.saturating_add(1).max(1);

        if !line.is_empty() && !is_sensitive_history_line(line) {
            self.history.record_redacted_head(inv.verb_name_str());
        }

        if inv.header.operation_id == OP_CONSOLE_CLEAR {
            self.screen.clear_viewport();
            self.screen.render_input_bar("", "Cleared");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        if matches!(
            inv.header.operation_id,
            OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST
        ) {
            self.render_scoped_help_table();
            self.screen.render_input_bar("", "IDL catalog rendered");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }

        self.screen.push_viewport_line(line, UI_COLOR_ACCENT);
        self.screen
            .render_input_bar("", "Dispatched typed IDL request -> Ring 1");
        ConsoleLoopEvent::IdlDispatched(inv)
    }

    fn render_scoped_help_table(&mut self) {
        let mut tbl = IdlResultTable::new("AUTHORIZED IDL OPERATIONS");
        let _ = tbl.add_column(IdlColumnDesc::new("OPERATION", 24));
        let _ = tbl.add_column(IdlColumnDesc::new("TIER", 6));
        let _ = tbl.add_column(IdlColumnDesc::new("OP_ID", 10));
        self.catalog
            .for_each_scoped(self.principal_max_tier, self.held_rights, "", |entry| {
                tbl.push_row(&[
                    IdlCell::text(entry.name_str()),
                    IdlCell::U64(u64::from(entry.required_tier)),
                    IdlCell::Hex32(entry.operation_id),
                ])
                .is_ok()
            });
        self.screen.render_table(&tbl);
    }
}

// ── Consolidated Submodule: `local_pipe` ─────────────────────────────────────
/// Zero-stack Plan 9 pipeline filtering (`where`, `limit`, `count`) for Ring 2 local built-in
/// tables (`console.help`, `idl.list`, `jobs.list`) without depending on Ring 1 `os-svc-bus`.
pub mod local_pipe {
    use os_abi::ascii_fmt::copy_ascii_at;
    use os_abi::idl::IdlPrimitiveType;
    use os_abi::pipe_stage_abi::{PipeStageList, PipeStageSpec};
    use os_abi::pipeline_abi::PipeCmpOp;
    use os_abi::utf8::{contains_ascii_ci, copy_bytes_at, str_from_fixed};

    use crate::parse::command::{ConsoleParseError, next_token_span};
    use crate::session::headless_session::ConsoleLoopEvent;
    use crate::session::interactive_console::InteractiveConsole;

    const fn prim_value_hint(t: IdlPrimitiveType) -> &'static str {
        match t {
            IdlPrimitiveType::Bool => "true|false",
            IdlPrimitiveType::DurationSecs => "duration, e.g. 30d",
            IdlPrimitiveType::ByteSize => "size, e.g. 10GiB",
            IdlPrimitiveType::U8
            | IdlPrimitiveType::U16
            | IdlPrimitiveType::U32
            | IdlPrimitiveType::U64 => "integer",
            _ => "value",
        }
    }

    /// Format an exact `ERR: --<flag> requires a value (<hints>)` diagnostic using catalog metadata.
    pub(crate) fn format_missing_value_diagnostic<const CAP: usize>(
        line: &str,
        err: ConsoleParseError,
        cat: &os_abi::catalog_view::CatalogProjectionView<CAP>,
        dst: &mut [u8; 128],
    ) -> usize {
        let bytes = line.as_bytes();
        let flag_end = err.offset.saturating_add(err.len).min(bytes.len());
        let flag_tok = if err.offset < flag_end {
            &bytes[err.offset..flag_end]
        } else {
            b"--flag"
        };
        let mut p = copy_ascii_at(dst, 0, "ERR: ");
        p = copy_bytes_at(dst, p, flag_tok);
        p = copy_ascii_at(dst, p, " requires a value");
        let mut cur = 0usize;
        if let Some((_, verb_b)) = next_token_span(bytes, &mut cur)
            && let Ok(verb_s) = core::str::from_utf8(verb_b)
            && let Some(entry) = cat.lookup_by_name(verb_s)
            && flag_tok.len() > 2
            && flag_tok[0] == b'-'
            && flag_tok[1] == b'-'
        {
            let fname = &flag_tok[2..];
            if let Some(spec) = cat
                .entry_params(entry)
                .iter()
                .find(|sp| sp.name_bytes() == fname)
            {
                let hints = cat.param_value_hints(entry, spec);
                let h = if !hints.is_empty() {
                    hints
                } else {
                    prim_value_hint(spec.prim_type)
                };
                p = copy_ascii_at(dst, p, " (");
                p = copy_ascii_at(dst, p, h);
                p = copy_ascii_at(dst, p, ")");
            }
        }
        p
    }

    fn text_matches_cmp(txt: &[u8], cmp: PipeCmpOp, rhs: &[u8]) -> bool {
        match cmp {
            PipeCmpOp::Eq => txt.eq_ignore_ascii_case(rhs),
            PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(rhs),
            PipeCmpOp::Prefix => {
                txt.len() >= rhs.len() && txt[..rhs.len()].eq_ignore_ascii_case(rhs)
            }
            PipeCmpOp::Contains => contains_ascii_ci(txt, rhs),
            PipeCmpOp::Lt => txt < rhs,
            PipeCmpOp::Le => txt <= rhs,
            PipeCmpOp::Gt => txt > rhs,
            PipeCmpOp::Ge => txt >= rhs,
        }
    }

    /// Evaluate all `FilterWhere` stages in `stages` against a 4-column local catalog row.
    #[must_use]
    pub(crate) fn catalog_row_matches_pipe(
        stages: &PipeStageList,
        verb: &str,
        access: &str,
        params: &str,
        summary: &str,
    ) -> bool {
        for st in stages.as_slice() {
            if let PipeStageSpec::FilterWhere {
                col,
                col_len,
                cmp,
                val_text,
                val_len,
                ..
            } = st
            {
                let cname = &col[..usize::from(*col_len).min(col.len())];
                let rhs = &val_text[..usize::from(*val_len).min(val_text.len())];
                let lhs = if cname.eq_ignore_ascii_case(b"VERB") {
                    verb.as_bytes()
                } else if cname.eq_ignore_ascii_case(b"ACCESS")
                    || cname.eq_ignore_ascii_case(b"TIER")
                {
                    access.as_bytes()
                } else if cname.eq_ignore_ascii_case(b"PARAMS") {
                    params.as_bytes()
                } else if cname.eq_ignore_ascii_case(b"SUMMARY") {
                    summary.as_bytes()
                } else {
                    return false;
                };
                if !text_matches_cmp(lhs, *cmp, rhs) {
                    return false;
                }
            }
        }
        true
    }

    /// Validate local built-in table stages strictly (`where`, `limit 1..=255`, `count`).
    /// Rejects unsupported stages (`sort`, `select`, `plumb`) and numeric ordering against text cols.
    pub(crate) fn validate_local_pipe_stages(
        stages: &PipeStageList,
    ) -> Result<(Option<usize>, bool), &'static str> {
        // Compact single-pass check: reject unsupported stages (`sort`, `select`, `plumb`, `limit 0`)
        // and numeric ordering against text cols with zero redundant codegen bloat.
        let mut limit: Option<usize> = None;
        let mut is_count = false;
        for st in stages.as_slice() {
            match st {
                PipeStageSpec::FilterWhere { cmp, val_u64, .. }
                    if val_u64.is_some()
                        && matches!(
                            cmp,
                            PipeCmpOp::Lt | PipeCmpOp::Le | PipeCmpOp::Gt | PipeCmpOp::Ge
                        ) =>
                {
                    return Err("ERR: where type");
                }
                PipeStageSpec::FilterWhere { .. } | PipeStageSpec::FormatUnits { .. } => {}
                PipeStageSpec::LimitHead { max_rows } if *max_rows > 0 => {
                    let m = usize::from(*max_rows);
                    limit = Some(limit.map_or(m, |cur| cur.min(m)));
                }
                PipeStageSpec::CountAgg => is_count = true,
                _ => return Err("ERR: stage"),
            }
        }
        Ok((limit, is_count))
    }

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        /// Render capability-scoped `console.help` / `idl.list` honoring local `where` / `limit` / `count` stages.
        pub fn render_projected_catalog_help_filtered(&mut self, stages: &PipeStageList) {
            self.render_grouped_catalog_help(None, false, stages);
        }

        /// Reject a parse error and clear the draft buffer.
        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
            self.fold_prompt_transient(false);
            self.draft.clear();
            self.last_cmd_ok = false;
            self.render_parse_err(err);
            self.advance_to_new_prompt();
            ConsoleLoopEvent::ParseRejected(err)
        }

        /// Reject `MissingFlagValue` while preserving safe draft text and placing cursor after `--flag `.
        pub(crate) fn reject_missing_value_keep_draft(
            &mut self,
            line: &str,
            err: ConsoleParseError,
        ) -> ConsoleLoopEvent {
            self.fold_prompt_transient(false);
            self.last_cmd_ok = false;
            let mut diag = [0u8; 128];
            let dlen = if let Some(cat) = self.catalog.as_ref() {
                format_missing_value_diagnostic(line, err, cat, &mut diag)
            } else {
                copy_ascii_at(&mut diag, 0, "ERR: flag requires a value")
            };
            self.push_status_line(
                str_from_fixed(&diag, dlen),
                os_abi::color_abi::PAL_TOK_ERROR,
            );
            let mut keep = [0u8; crate::parse::command::MAX_CONSOLE_LINE_BYTES];
            let mut klen = line.len().min(keep.len());
            keep[..klen].copy_from_slice(&line.as_bytes()[..klen]);
            let end_off = err.offset.saturating_add(err.len).min(klen);
            let cursor_pos = if end_off < klen && keep[end_off] == b' ' {
                end_off + 1
            } else if end_off == klen && klen < keep.len() {
                keep[klen] = b' ';
                klen += 1;
                klen
            } else {
                end_off
            };
            let _ = self.draft.set_text(str_from_fixed(&keep, klen));
            self.draft.cursor = cursor_pos.min(self.draft.len);
            self.advance_to_new_prompt();
            ConsoleLoopEvent::ParseRejected(err)
        }

        pub(crate) fn reject_or_keep_missing_value(
            &mut self,
            line: &str,
            err: ConsoleParseError,
        ) -> ConsoleLoopEvent {
            if err.kind == crate::parse::command::ConsoleParseErrorKind::MissingFlagValue
                && !crate::completion::syntax_predict::is_sensitive_history_line(line)
            {
                self.reject_missing_value_keep_draft(line, err)
            } else {
                self.reject_parse_err(err)
            }
        }
    }
}

// ── Consolidated Submodule: `palette_bind` ─────────────────────────────────────
/// Live `Ctrl+K` [`CommandPaletteState`] keyboard & drawer wiring for [`InteractiveConsole`]
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Strictly enforces stable `(domain_id, operation_id, schema_fingerprint)` selection binding:
/// selecting an entry inserts its verb into `draft` (NEVER auto-executes T1/T2 operations).
pub mod palette_bind {
    use os_abi::constants::{KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_UP};
    use os_abi::input_abi::KeyEvent;

    use crate::render::cmd_palette::render_palette_to_grid;
    use crate::session::headless_session::ConsoleLoopEvent;
    use crate::session::interactive_console::InteractiveConsole;

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        pub(crate) fn cmd_palette_needed_rows(&self) -> usize {
            if self.cmd_palette.open {
                1usize
                    .saturating_add(usize::from(self.cmd_palette.match_count))
                    .min(6)
            } else {
                0
            }
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn paint_cmd_palette_drawer(
            &mut self,
            base_row: usize,
            row_end: usize,
        ) -> usize {
            let Some(cat) = self.catalog.as_ref() else {
                return 0;
            };
            let max_rows = row_end.saturating_sub(base_row).min(6);
            render_palette_to_grid(&mut self.grid, base_row, max_rows, &self.cmd_palette, cat)
        }

        #[cfg_attr(target_os = "none", inline(never))]
        fn refresh_palette(&mut self, query_edit: bool) {
            let access = self.access_context();
            if let Some(cat) = self.catalog.as_ref() {
                if query_edit {
                    let _ = self.cmd_palette.refresh_for_query_edit(cat, access);
                } else {
                    let _ = self.cmd_palette.refresh_from_catalog(cat, access);
                }
            }
        }

        /// Intercept `Ctrl+K` toggle and active palette navigation/filter/select keys.
        /// Returns `Some(event)` when consumed by the command palette.
        pub(crate) fn try_handle_palette_key(
            &mut self,
            ev: KeyEvent,
            ctrl_ch: u8,
        ) -> Option<ConsoleLoopEvent> {
            if ctrl_ch == b'k' {
                if self.cmd_palette.open {
                    self.cmd_palette.close();
                } else {
                    self.cmd_palette.open_with_query("");
                    self.refresh_palette(false);
                }
                self.redraw_active_prompt();
                return Some(ConsoleLoopEvent::Edited);
            }
            if !self.cmd_palette.open {
                return None;
            }
            match ev.keycode {
                KEY_ESC => self.cmd_palette.close(),
                KEY_UP => self.cmd_palette.move_selection(-1),
                KEY_DOWN => self.cmd_palette.move_selection(1),
                KEY_ENTER => {
                    let verb_opt = self
                        .catalog
                        .as_ref()
                        .and_then(|cat| self.cmd_palette.selected_verb(cat));
                    let mut vbuf = [0u8; 48];
                    let n = verb_opt.map_or(0, |v| {
                        os_abi::utf8::copy_bytes_at(&mut vbuf, 0, v.as_bytes())
                    });
                    self.cmd_palette.close();
                    if n > 0 {
                        let _ = self.draft.set_text(os_abi::utf8::str_from_fixed(&vbuf, n));
                    }
                }
                KEY_BACKSPACE => {
                    if self.cmd_palette.query_len > 0 {
                        self.cmd_palette.query_len -= 1;
                        self.cmd_palette.query[usize::from(self.cmd_palette.query_len)] = 0;
                        self.refresh_palette(true);
                    }
                }
                _ if ctrl_ch == 0 && ev.utf8_scalar >= 0x20 && ev.utf8_scalar < 0x7F => {
                    let len = usize::from(self.cmd_palette.query_len);
                    if len < self.cmd_palette.query.len() {
                        self.cmd_palette.query[len] = ev.utf8_scalar as u8;
                        self.cmd_palette.query_len += 1;
                        self.refresh_palette(true);
                    }
                }
                // Modal palette trap: absorb all other navigation/control keys so they never leak to draft.
                _ => return Some(ConsoleLoopEvent::NoOp),
            }
            self.redraw_active_prompt();
            Some(ConsoleLoopEvent::Edited)
        }
    }
}

// ── Consolidated Submodule: `viewport_layout` ─────────────────────────────────────
/// Viewport geometry & strict windowed-vs-fullscreen bottom bar reservation (`os-console`).
pub mod viewport_layout {
    use crate::session::interactive_console::InteractiveConsole;

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        /// Single source of truth for bottom status bar row reservation:
        /// - Windowed Desktop child terminal (`is_windowed == true`): strictly `0` reserved rows (NO bar).
        /// - Fullscreen standalone System Console (`is_windowed == false`): `2` rows (`gap + bar`) when `vr >= 6`.
        pub fn apply_bottom_bar_reservation(&mut self) {
            let reserved = if self.is_windowed {
                0
            } else {
                let vr = self.grid.visible_rows();
                if vr >= 6 { 2 } else { u8::from(vr >= 4) }
            };
            self.grid.set_reserved_bottom_rows(reserved);
        }

        /// Mark whether this console runs as a windowed Desktop child vs fullscreen System Console.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn set_windowed(&mut self, windowed: bool) {
            let was_windowed = self.is_windowed;
            self.is_windowed = windowed;
            self.apply_bottom_bar_reservation();
            if windowed {
                self.status_bar_anim.reset_inactive();
            } else if was_windowed {
                self.status_bar_anim.start(self.last_tick);
            }
            self.grid.mark_all_dirty();
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_windowed(&self) -> bool {
            self.is_windowed
        }

        /// Start fullscreen bottom status bar modular assembly reveal animation.
        pub fn start_status_bar_assembly(&mut self, now_tick: u64) {
            self.start_status_bar_assembly_with_duration(
                now_tick,
                crate::session::status_bar_anim::DEFAULT_STATUSBAR_ANIM_TICKS,
            );
        }

        /// Start fullscreen bottom status bar assembly animation with explicit tick duration.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn start_status_bar_assembly_with_duration(
            &mut self,
            now_tick: u64,
            duration_ticks: u64,
        ) {
            if !self.is_windowed {
                self.status_bar_anim
                    .start_with_duration(now_tick, duration_ticks);
                self.paint_pinned_status_bar();
            }
        }

        /// Step fullscreen bottom status bar assembly animation; returns `true` only while animating.
        pub fn tick_status_bar_assembly(&mut self, now_tick: u64) -> bool {
            if self.is_windowed || !self.status_bar_anim.is_active() {
                return false;
            }
            if self.status_bar_anim.tick(now_tick) {
                self.paint_pinned_status_bar();
                return true;
            }
            false
        }

        /// True iff the fullscreen bottom status bar assembly animation is still running.
        #[inline(always)]
        #[must_use]
        pub const fn is_status_bar_animating(&self) -> bool {
            !self.is_windowed && self.status_bar_anim.is_active()
        }

        /// Reconfigure viewport dimensions, optional top window-chrome inset, and UI scale override.
        pub fn reconfigure_viewport_geometry(
            &mut self,
            fb_w: u16,
            fb_h: u16,
            extra_top_px: u16,
            ui_scale_x100: u16,
        ) {
            let base = os_gfx_raster::client_palette_by_preset(
                os_abi::color_abi::ConsoleThemePreset::from_u16(self.theme.preset_id)
                    .unwrap_or(os_abi::color_abi::ConsoleThemePreset::SlateDark),
            );
            self.theme.pad_y_px = base.pad_y_px.saturating_add(extra_top_px);
            let cm =
                os_abi::display_scale::ConsoleCellMetrics::for_viewport(fb_w, fb_h, ui_scale_x100);
            self.grid.set_visible_for_framebuffer_scaled(
                fb_w,
                fb_h,
                self.theme.pad_x_px,
                self.theme.pad_y_px,
                cm,
            );
            self.apply_bottom_bar_reservation();
            self.needs_backdrop_flush = true;
            self.grid.mark_all_dirty();
        }
    }
}
