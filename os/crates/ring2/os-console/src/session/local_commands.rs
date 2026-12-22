//! Local Ring 2 console built-ins, serial-to-KeyEvent projection, freshness-tagged rendering,
//! and default streaming chunk ingestion for [`InteractiveConsole`].

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::color_abi::{
    ConsoleThemePreset, PAL_CONTEXT_FG, PAL_FG, PAL_LIST_SEL_BG, PAL_TOK_COMMAND, PAL_TOK_ERROR,
    PAL_TOK_MUTED, PAL_TOK_PARAM, PAL_TOK_STRING,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_USER_PROCMGR, IDL_MSG_FLAG_PREVIEW, OP_CONSOLE_CLEAR, OP_CONSOLE_HELP,
    OP_CONSOLE_THEME, OP_IDL_SCHEMA_LIST, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::input_abi::serial_byte_to_key_event;
use os_abi::locale_abi::{
    EnglishDefaultLocale, LocaleCatalogPort, MSG_STATUS_HINTS, MSG_WATCHDOG_RERENDER,
    english_default_message,
};
use os_abi::stream_abi::{StreamChunkHeader, StreamRenderHeartbeat};
use os_abi::utf8::{copy_bytes_at, str_from_fixed};
use os_user_procmgr::{UserJobKind, UserJobSpawnSpec};

use crate::completion::draft_drawer::ActiveDrawer;
use crate::completion::syntax_predict::{PredictionViewMode, is_sensitive_history_line};
use crate::parse::command::{
    ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES, ParsedIdlInvocation,
    parse_idl_command,
};
use crate::parse::pipeline::parse_plan9_pipeline;
use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::interactive_console::InteractiveConsole;
use crate::session::stream_consumer::StreamConsumeOutcome;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Project a COM1 serial byte onto the identical hardware-neutral [`KeyEvent`] path (SSOT).
    pub fn feed_serial_byte(&mut self, byte: u8, now_tick: u64) -> ConsoleLoopEvent {
        let Some(ev) = serial_byte_to_key_event(byte, self.focus_generation, now_tick) else {
            return ConsoleLoopEvent::NoOp;
        };
        self.feed_key_event(ev, now_tick)
    }

    pub fn finish_active_job(&mut self, exit_code: i32) {
        if let Some(jid) = self.active_job_id.take() {
            let _ = self.user_procmgr.finish_job(jid, exit_code, self.last_tick);
        }
    }

    pub fn bind_active_job_receipt(&mut self, receipt_id: u64) {
        if let Some(jid) = self.active_job_id {
            self.user_procmgr.bind_job_receipt(jid, receipt_id);
        }
    }

    /// Update pinned bottom engineering status bar with an optional read-only [`LocaleCatalogPort`].
    pub fn update_fast_status_with(
        &mut self,
        seq: u32,
        snap: KernelFastStatusSnapshot,
        locale: &dyn LocaleCatalogPort,
    ) {
        if seq != 0 && seq == self.last_fast_status_seq {
            return;
        }
        self.last_fast_status_seq = seq;
        self.last_fast_status = snap;
        self.paint_pinned_status_bar_with(locale);
    }

    /// Paint the pinned 1-row bottom engineering status bar using neutral English defaults.
    pub fn paint_pinned_status_bar(&mut self) {
        self.paint_pinned_status_bar_with(&EnglishDefaultLocale);
    }

    /// Paint the pinned 1-row bottom engineering status bar (`vr - 1`, `PAL_LIST_SEL_BG` `#313244`).
    pub fn paint_pinned_status_bar_with(&mut self, locale: &dyn LocaleCatalogPort) {
        let vr = self.grid.visible_rows();
        let vc = self.grid.visible_cols();
        if vr < 4 || self.grid.scroll_rows() >= vr {
            return;
        }
        let bar_row = vr - 1;
        let snap = self.last_fast_status;
        let epoch = snap.policy_epoch.max(self.policy_epoch);
        let mut left = [0u8; 112];
        let mut p = copy_ascii_at(&mut left, 0, " GateOS 0.1.0 | ep:");
        p = write_u64_dec(&mut left, p, epoch);
        p = copy_ascii_at(&mut left, p, " | mem:");
        let used_bytes = snap
            .mem_committed_pages
            .saturating_mul(ABI_PAGE_BYTES as u64);
        let total_bytes = snap.mem_total_pages.saturating_mul(ABI_PAGE_BYTES as u64);
        p = os_abi::units::format_bytes_iec_compact(used_bytes, &mut left, p);
        if total_bytes > 0 {
            p = copy_ascii_at(&mut left, p, "/");
            p = os_abi::units::format_bytes_iec_compact(total_bytes, &mut left, p);
        }
        p = copy_ascii_at(&mut left, p, " | procs:");
        p = write_u64_dec(&mut left, p, u64::from(snap.active_procs));
        p = copy_ascii_at(&mut left, p, " | cpus:");
        p = write_u64_dec(&mut left, p, u64::from(snap.online_cpus.max(1)));
        if snap.disks_online > 0 {
            p = copy_ascii_at(&mut left, p, " | disks:");
            p = write_u64_dec(&mut left, p, u64::from(snap.disks_online));
        }
        let left_s = str_from_fixed(&left, p);
        let mut left_end = self
            .grid
            .write_str_at(bar_row, 0, left_s, PAL_FG, PAL_LIST_SEL_BG);
        if self.scroll_offset > 0 {
            let mut sb = [0u8; 32];
            let mut sp = copy_ascii_at(&mut sb, 0, " | SCROLL -");
            sp = write_u64_dec(&mut sb, sp, self.scroll_offset as u64);
            sp = copy_ascii_at(&mut sb, sp, "/");
            sp = write_u64_dec(&mut sb, sp, self.scrollback.len() as u64);
            left_end = self.grid.write_str_at(
                bar_row,
                left_end,
                str_from_fixed(&sb, sp),
                PAL_TOK_COMMAND,
                PAL_LIST_SEL_BG,
            );
        }

        let hints = locale.resolve(MSG_STATUS_HINTS, english_default_message(MSG_STATUS_HINTS));
        let hints_cols = hints.chars().count();
        if vc > left_end + hints_cols {
            let start_c = vc - hints_cols;
            self.grid
                .fill_span(bar_row, left_end, start_c, 0x20, PAL_FG, PAL_LIST_SEL_BG);
            let end_c =
                self.grid
                    .write_str_at(bar_row, start_c, hints, PAL_CONTEXT_FG, PAL_LIST_SEL_BG);
            self.grid.clear_row_tail(bar_row, end_c, PAL_LIST_SEL_BG);
        } else {
            self.grid.clear_row_tail(bar_row, left_end, PAL_LIST_SEL_BG);
        }
    }

    /// Finish active remote stream job and paint a fresh live interactive prompt row.
    pub fn finish_stream_and_prompt(&mut self, exit_code: i32) {
        self.last_cmd_ok = exit_code == 0;
        self.finish_active_job(exit_code);
        self.advance_to_new_prompt();
    }

    pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.draft.clear();
        self.last_cmd_ok = false;
        self.render_parse_err(err);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    /// Ingest one sealed Ring 1 streaming output chunk, enforcing frame pacing, origin badges,
    /// backpressure gap markers, and watchdog-forced full viewport rerenders.
    pub fn apply_stream_chunk(
        &mut self,
        header: &StreamChunkHeader,
        payload: &[u8],
        elapsed_ticks: u64,
        hb: Option<&StreamRenderHeartbeat>,
    ) -> Result<StreamConsumeOutcome, KernelErrorCode> {
        let outcome = self
            .stream_consumer
            .accept_chunk(header, elapsed_ticks, hb)?;
        match outcome {
            StreamConsumeOutcome::WatchdogRerenderRequested(_) => {
                self.grid.mark_all_dirty();
                self.push_status_line(
                    english_default_message(MSG_WATCHDOG_RERENDER),
                    PAL_TOK_PARAM,
                );
            }
            StreamConsumeOutcome::Accepted {
                dropped_gap,
                rerender_triggered,
                ..
            } => {
                if rerender_triggered {
                    self.grid.mark_all_dirty();
                }
                if dropped_gap > 0 {
                    self.push_status_line(
                        "[STREAM BACKPRESSURE: OLDEST CHUNKS SKIPPED]",
                        PAL_TOK_MUTED,
                    );
                }
                let mut line_buf = [0u8; 128];
                let mut pos = header.origin_badge().format_prefix(&mut line_buf);
                pos = copy_bytes_at(&mut line_buf, pos, b" ");
                let plen = usize::from(header.payload_len).min(payload.len());
                pos = copy_bytes_at(&mut line_buf, pos, &payload[..plen]);
                let text = str_from_fixed(&line_buf, pos);
                let pal = if rerender_triggered {
                    PAL_TOK_COMMAND
                } else {
                    PAL_TOK_STRING
                };
                self.push_status_line(text, pal);
            }
            StreamConsumeOutcome::IgnoredStaleRequest | StreamConsumeOutcome::BudgetYielded => {}
        }
        Ok(outcome)
    }

    /// Stream `jobs.list` directly into `TerminalGridSoA` (0 B `IdlResultTable` on Ring 2 stack).
    #[inline(never)]
    fn handle_local_jobs_list(&mut self) {
        self.render_local_jobs_stream();
        self.finish_active_job(0);
    }

    /// Execute Ring 2 local console / user-job built-ins by decoding validated IDL wire args
    /// (zero raw CLI string re-splitting), returning `true` if handled locally.
    #[inline(never)]
    pub(crate) fn try_handle_local_builtin(
        &mut self,
        inv: &ParsedIdlInvocation,
        now_tick: u64,
    ) -> bool {
        let op_id = inv.header.operation_id;
        if op_id == OP_CONSOLE_CLEAR {
            self.active_pipe_stages = crate::render::viewport_scroll::BssOption::None;
            self.finish_active_job(0);
            self.reset_fullscreen_header();
            return true;
        }
        if op_id == OP_CONSOLE_THEME {
            self.active_pipe_stages = crate::render::viewport_scroll::BssOption::None;
            let plen = inv.payload_len.min(self.wire_scratch.len());
            let mut preset_match = None;
            let mut saw_name = false;
            if let Ok(mut reader) = IdlWireReader::new(&inv.header, &self.wire_scratch[..plen], &[])
            {
                while let Ok(Some(f)) = reader.next_field() {
                    if f.field_id == 1
                        && let IdlFieldValue::Utf8(name) = f.value
                    {
                        saw_name = true;
                        preset_match = ConsoleThemePreset::from_name_bytes(name.trim().as_bytes());
                        break;
                    }
                }
            }
            if saw_name {
                if let Some(preset) = preset_match {
                    self.set_theme_preset(preset);
                    self.push_status_line(preset.name(), PAL_TOK_PARAM);
                } else {
                    self.push_status_line(
                        "Unknown theme (slate-dark | midnight | high-contrast)",
                        PAL_TOK_ERROR,
                    );
                }
            }
            self.finish_active_job(0);
            self.advance_to_new_prompt();
            return true;
        }
        if op_id == OP_USER_JOBS_LIST {
            self.handle_local_jobs_list();
            return true;
        }
        if op_id == OP_USER_JOB_CANCEL {
            self.active_pipe_stages = crate::render::viewport_scroll::BssOption::None;
            let plen = inv.payload_len.min(self.wire_scratch.len());
            let mut jid_opt = None;
            if let Ok(mut reader) = IdlWireReader::new(&inv.header, &self.wire_scratch[..plen], &[])
            {
                while let Ok(Some(f)) = reader.next_field() {
                    if f.field_id == 1
                        && let IdlFieldValue::U64(jid) = f.value
                    {
                        jid_opt = Some(jid);
                        break;
                    }
                }
            }
            let ok = jid_opt.is_some_and(|jid| {
                self.user_procmgr
                    .cancel_job(self.active_session_id, jid as u32, &mut (), now_tick)
                    .is_ok()
            });
            if ok {
                self.push_status_line("RING 2 USER JOB CANCELLED", PAL_TOK_PARAM);
                self.finish_active_job(0);
            } else {
                self.push_status_line("ERR: job not found or already inactive", PAL_TOK_ERROR);
                self.finish_active_job(-1);
            }
            self.advance_to_new_prompt();
            return true;
        }
        if matches!(op_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
            let stages = self.take_active_pipe_stages().unwrap_or_default();
            self.render_projected_catalog_help_filtered(&stages);
            return true;
        }
        false
    }

    pub(crate) fn navigate_history(&mut self, up: bool) -> ConsoleLoopEvent {
        let len = self.history.len();
        if len == 0 {
            return ConsoleLoopEvent::NoOp;
        }
        let next = match (self.history_nav, up) {
            (None, true) => Some(len - 1),
            (Some(i), true) => Some(i.saturating_sub(1)),
            (Some(i), false) if i + 1 < len => Some(i + 1),
            _ => None,
        };
        self.history_nav = next;
        if let Some(idx) = next
            && let Some(entry) = self.history.get(idx)
        {
            let _ = self.draft.set_text(entry);
        } else {
            self.draft.clear();
        }
        self.redraw_active_prompt();
        ConsoleLoopEvent::Edited
    }

    pub(crate) fn submit_line(&mut self, now_tick: u64, preview_only: bool) -> ConsoleLoopEvent {
        self.last_tick = now_tick;
        if self.draft.overflowed {
            return self.reject_parse_err(ConsoleParseError {
                kind: ConsoleParseErrorKind::LineTooLong,
                offset: MAX_CONSOLE_LINE_BYTES,
                len: 1,
            });
        }
        if self.draft.as_str().trim().is_empty() {
            if !preview_only {
                self.fold_prompt_transient(true);
                self.draft.clear();
                self.predict_mode = PredictionViewMode::Inline;
                self.advance_to_new_prompt();
                return ConsoleLoopEvent::Edited;
            }
            return self.reject_parse_err(ConsoleParseError {
                kind: ConsoleParseErrorKind::EmptyInput,
                offset: 0,
                len: 0,
            });
        }
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.draft.len;
        line_copy[..len].copy_from_slice(&self.draft.buf[..len]);
        let line = str_from_fixed(&line_copy, len);

        let parsed_pipe = match parse_plan9_pipeline(line) {
            Ok(p) => p,
            Err(err) => return self.reject_parse_err(err),
        };
        let source_line = line[..parsed_pipe.source_end].trim();

        let Some(cat) = self.catalog.as_ref() else {
            return ConsoleLoopEvent::NoOp;
        };
        let mut inv = match parse_idl_command(source_line, cat, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => return self.reject_parse_err(err),
        };

        self.active_req_seq = self.active_req_seq.saturating_add(1).max(1);
        inv.req_seq = self.active_req_seq;
        if preview_only {
            inv.header.flags |= IDL_MSG_FLAG_PREVIEW;
            inv.header = inv.header.seal();
            if (inv.contract_flags & os_abi::constants::IDL_CONTRACT_LOCAL_RING2) != 0 {
                let mut pbuf = [0u8; 96];
                let mut pp = copy_ascii_at(&mut pbuf, 0, "LOCAL PREVIEW (0 Ring 1 IPC): ");
                pp = copy_ascii_at(&mut pbuf, pp, inv.verb_name_str());
                self.push_status_line(str_from_fixed(&pbuf, pp), PAL_TOK_PARAM);
                self.draft.drawer = ActiveDrawer::None;
                self.advance_to_new_prompt();
                return ConsoleLoopEvent::IdlDispatched(inv);
            }
            self.draft.drawer = ActiveDrawer::PreviewConfirm {
                req_seq: inv.req_seq,
            };
            self.stream_consumer.bind_request(inv.req_seq);
            self.redraw_active_prompt();
            return ConsoleLoopEvent::IdlDispatched(inv);
        }

        let mut summary_buf = [0u8; 96];
        let summary_len =
            crate::parse::idl_codec::format_redacted_command_summary(line, cat, &mut summary_buf);
        let summary_str = if summary_len > 0 {
            str_from_fixed(&summary_buf, summary_len)
        } else {
            inv.verb_name_str()
        };

        if !line.is_empty() && !is_sensitive_history_line(line) {
            self.history.record_redacted_head(summary_str);
        }
        self.stream_consumer.bind_request(inv.req_seq);

        if let Some(prev_jid) = self.active_job_id.take() {
            let _ = self.user_procmgr.finish_job(prev_jid, 0, now_tick);
        }
        let job_kind = if parsed_pipe.stages.is_empty() {
            UserJobKind::INTERACTIVE_COMMAND
        } else {
            UserJobKind::TYPED_PIPELINE_GROUP
        };
        let req_tier = inv.required_tier.min(self.principal_max_tier);
        let spec = UserJobSpawnSpec {
            session_id: self.active_session_id,
            group_id: 0,
            kind: job_kind,
            policy_flags: 0,
            foreground: true,
            target_user_domain: u32::from(DOMAIN_USER_PROCMGR),
            requested_tier: req_tier,
            requested_rights: 0,
            mem_pages_quota: 4,
            stage_count: 1u8.saturating_add(parsed_pipe.stages.stage_count() as u8),
            label: summary_str,
        };
        self.active_job_id = self.user_procmgr.spawn_job(&spec, &mut (), now_tick).ok();
        self.active_byte_format = parsed_pipe.stages.active_byte_format();
        self.active_pipe_stages = if parsed_pipe.stages.is_empty() {
            crate::render::viewport_scroll::BssOption::None
        } else {
            crate::render::viewport_scroll::BssOption::Some(parsed_pipe.stages)
        };

        self.fold_prompt_transient(true);
        self.draft.clear();
        self.predict_mode = PredictionViewMode::Inline;
        self.last_cmd_ok = true;

        if self.try_handle_local_builtin(&inv, now_tick) {
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        ConsoleLoopEvent::IdlDispatched(inv)
    }
}
