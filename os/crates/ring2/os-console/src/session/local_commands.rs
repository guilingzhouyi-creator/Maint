//! Local Ring 2 console built-ins, serial-to-KeyEvent projection, freshness-tagged rendering,
//! and default streaming chunk ingestion for [`InteractiveConsole`].

//! # Ring 2 Interactive Local Commands & Status Bar Animation
//!
//! Co-locates built-in Ring 2 client-side console commands (`local_commands`) and
//! monotonic status-bar animation helpers (`status_bar_anim`):
//! - Handles local UI/history/help/viewport commands (`clear`, `help`, `history`,
//!   scroll navigation, and command-palette shortcuts) without unnecessary Ring 1 IPC.
//! - Rejects privileged system mutations locally or routes them strictly through
//!   the typed Ring 1 IDL channel (`SYSD` + Layer 2 T2 modal authority).
//! - Maintains strict product boundaries: zero tab-bar commands (`--mode tab`
//!   rejected), zero filesystem/settings GUI dialogs inside Ring 2.
//! - Drives status-bar elapsed indicators and progress pulses via pure integer
//!   Q16.16 tick math (`0` floats, `0` heap, `0` unsafe).
//! - Preserves exact scrollback anchoring when new output arrives while scrolled up.
//! - Validates all command arguments under strict UTF-8 and bounded lengths.
//! - Emits structured local render dirtiness so L0 direct-blit commits minimal rects.
//! - Verified by `os-console` contract suites and QEMU Mode 22 fullscreen scroll CI.

//! - Preserves monotonic viewport scroll-offset bounds across live output appends.
//! - Rejects invalid flag syntax before mutating local prompt or history state.
//! - Keeps all Ring 2 status-bar formatting strictly ASCII/UTF-8 safe and bounded.
//! - Never emits raw keystrokes or user command drafts into telemetry frames.
//! - Verified under `os-console` contract suites and Mode 22 fullscreen scroll CI.
//! - Keeps local command routing strictly decoupled from Ring 1 governance state.

use os_abi::color_abi::{
    ConsoleThemePreset, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM,
    PAL_TOK_STRING,
};
use os_abi::constants::{
    DOMAIN_USER_PROCMGR, IDL_MSG_FLAG_PREVIEW, OP_CONSOLE_CLEAR, OP_CONSOLE_EXIT, OP_CONSOLE_HELP,
    OP_CONSOLE_THEME, OP_IDL_SCHEMA_LIST, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::input_abi::serial_byte_to_key_event;
use os_abi::locale_abi::{LocaleCatalogPort, MSG_WATCHDOG_RERENDER, english_default_message};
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

/// Compact Ring 2 local built-in dispatch (single source for dispatch & syntax highlight).
#[inline(always)]
pub(crate) fn is_local_exit_verb(tok: &[u8]) -> bool {
    tok == b"exit"
}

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

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn finish_active_job(&mut self, exit_code: i32) {
        self.fold_index
            .finish_latest(self.abs_line_counter, exit_code);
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

    /// Finish active remote stream job and paint a fresh live interactive prompt row.
    pub fn finish_stream_and_prompt(&mut self, exit_code: i32) {
        self.last_cmd_ok = exit_code == 0;
        self.finish_active_job(exit_code);
        self.advance_to_new_prompt();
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

    #[inline(never)]
    pub fn read_first_wire_field<'a>(
        hdr: &os_abi::idl::IdlMessageHeader,
        wire: &'a [u8],
    ) -> Option<IdlFieldValue<'a>> {
        let mut rdr = IdlWireReader::new(hdr, wire, &[]).ok()?;
        while let Ok(Some(f)) = rdr.next_field() {
            if f.field_id == 1 {
                return Some(f.value);
            }
        }
        None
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
        if matches!(op_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
            let stages = self.take_active_pipe_stages().unwrap_or_default();
            self.render_projected_catalog_help_filtered(&stages);
            return true;
        }
        if !matches!(
            op_id,
            OP_CONSOLE_CLEAR | OP_CONSOLE_THEME | OP_USER_JOBS_LIST | OP_USER_JOB_CANCEL
        ) {
            return false;
        }
        self.active_pipe_stages = crate::render::viewport_scroll::BssOption::None;
        if op_id == OP_CONSOLE_CLEAR {
            self.finish_active_job(0);
            self.reset_fullscreen_header();
            return true;
        }
        if op_id == OP_USER_JOBS_LIST {
            self.handle_local_jobs_list();
            return true;
        }
        let plen = inv.payload_len.min(self.wire_scratch.len());
        let first_field = Self::read_first_wire_field(&inv.header, &self.wire_scratch[..plen]);
        if op_id == OP_CONSOLE_THEME {
            if let Some(IdlFieldValue::Utf8(name)) = first_field {
                if let Some(preset) =
                    ConsoleThemePreset::from_name_bytes(name.trim_ascii().as_bytes())
                {
                    self.set_theme_preset(preset);
                    self.push_status_line(preset.name(), PAL_TOK_PARAM);
                } else {
                    self.push_status_line(
                        "Unknown theme (slate-dark|midnight|high-contrast|obsidian-glass|claude-dark)",
                        PAL_TOK_ERROR,
                    );
                }
            }
            self.finish_active_job(0);
            self.advance_to_new_prompt();
            return true;
        }
        let ok = matches!(first_field, Some(IdlFieldValue::U64(jid)) if self
            .user_procmgr
            .cancel_job(self.active_session_id, jid as u32, &mut (), now_tick)
            .is_ok());
        let (msg, col, code) = if ok {
            ("RING 2 USER JOB CANCELLED", PAL_TOK_PARAM, 0)
        } else {
            ("ERR: job not found or already inactive", PAL_TOK_ERROR, -1)
        };
        self.push_status_line(msg, col);
        self.finish_active_job(code);
        self.advance_to_new_prompt();
        true
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn fold_and_reset_draft(&mut self, ok: bool) {
        self.fold_prompt_transient(ok);
        self.draft.clear();
        self.draft.drawer = ActiveDrawer::None;
        self.predict_mode = PredictionViewMode::Inline;
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn handle_local_console_exit(&mut self, now_tick: u64, preview_only: bool) -> ConsoleLoopEvent {
        if self.last_fast_status.session_mode != 0 && !self.last_fast_status.desktop_alive() {
            self.fold_and_reset_draft(true);
            self.push_status_line(
                "Standalone system console active: use session.enter-desktop or power.halt",
                PAL_TOK_PARAM,
            );
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if preview_only {
            self.push_status_line("LOCAL PREVIEW (0 Ring 1 IPC): console.exit", PAL_TOK_PARAM);
            self.draft.drawer = ActiveDrawer::None;
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::Edited;
        }
        self.active_pipe_stages = crate::render::viewport_scroll::BssOption::None;
        let _ = self
            .user_procmgr
            .interrupt_foreground(self.active_session_id, &mut (), now_tick);
        self.finish_active_job(0);
        self.fold_and_reset_draft(true);
        self.push_status_line("Closing console session...", PAL_TOK_PARAM);
        ConsoleLoopEvent::ExitRequested
    }

    #[cfg_attr(target_os = "none", inline(never))]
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
        if self.draft.as_str().trim_ascii().is_empty() {
            if !preview_only {
                self.fold_and_reset_draft(true);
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
            Err(err) => return self.reject_or_keep_missing_value(line, err),
        };
        let raw_source = &line[..parsed_pipe.source_end];
        let leading_ws = raw_source.len() - raw_source.trim_ascii_start().len();
        let source_line = raw_source.trim_ascii();
        if is_local_exit_verb(source_line.as_bytes()) && parsed_pipe.stages.is_empty() {
            return self.handle_local_console_exit(now_tick, preview_only);
        }
        if !preview_only && source_line.starts_with("console.help ") {
            match crate::render::help_grouped::parse_help_query(source_line) {
                Ok(Some(opts)) => {
                    self.history.record_redacted_head(line);
                    self.fold_and_reset_draft(true);
                    self.last_cmd_ok = true;
                    self.render_grouped_catalog_help(opts.domain, opts.detail, &parsed_pipe.stages);
                    return ConsoleLoopEvent::Edited;
                }
                Err(mut err) => {
                    err.offset = err.offset.saturating_add(leading_ws);
                    return self.reject_or_keep_missing_value(line, err);
                }
                Ok(None) => {}
            }
        }

        let Some(cat) = self.catalog.as_ref() else {
            return ConsoleLoopEvent::NoOp;
        };
        let mut inv = match parse_idl_command(source_line, cat, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(mut err) => {
                err.offset = err.offset.saturating_add(leading_ws);
                return self.reject_or_keep_missing_value(line, err);
            }
        };
        if inv.header.operation_id == OP_CONSOLE_EXIT {
            return self.handle_local_console_exit(now_tick, preview_only);
        }

        self.active_req_seq = self.active_req_seq.saturating_add(1).max(1);
        inv.req_seq = self.active_req_seq;
        self.last_verb.fill(0);
        self.last_verb_len =
            copy_bytes_at(&mut self.last_verb, 0, inv.verb_name_str().as_bytes()) as u8;
        if preview_only {
            inv.header.flags |= IDL_MSG_FLAG_PREVIEW;
            inv.header = inv.header.seal();
            let is_local = (inv.contract_flags & os_abi::constants::IDL_CONTRACT_LOCAL_RING2) != 0;
            if is_local {
                let mut pbuf = [0u8; 96];
                let mut pp = os_abi::ascii_fmt::copy_ascii_at(
                    &mut pbuf,
                    0,
                    "LOCAL PREVIEW (0 Ring 1 IPC): ",
                );
                pp = os_abi::ascii_fmt::copy_ascii_at(&mut pbuf, pp, inv.verb_name_str());
                self.push_status_line(str_from_fixed(&pbuf, pp), PAL_TOK_PARAM);
            }
            self.render_preview_diff_notice(
                inv.verb_name_str(),
                if is_local {
                    "local-preview(0-ipc)"
                } else {
                    "preview(0-writes)"
                },
            );
            if is_local {
                self.draft.drawer = ActiveDrawer::None;
                self.advance_to_new_prompt();
            } else {
                self.draft.drawer = ActiveDrawer::PreviewConfirm {
                    req_seq: inv.req_seq,
                };
                self.stream_consumer.bind_request(inv.req_seq);
                self.redraw_active_prompt();
            }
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
        let _ = self
            .fold_index
            .begin_command(self.abs_line_counter, summary_str);
        self.active_byte_format = parsed_pipe.stages.active_byte_format();
        self.active_pipe_stages = if parsed_pipe.stages.is_empty() {
            crate::render::viewport_scroll::BssOption::None
        } else {
            crate::render::viewport_scroll::BssOption::Some(parsed_pipe.stages)
        };

        self.fold_and_reset_draft(true);
        self.last_cmd_ok = true;

        let _ = self.try_handle_local_builtin(&inv, now_tick);
        ConsoleLoopEvent::IdlDispatched(inv)
    }
}

// ── Consolidated Submodule: `status_bar_anim` ─────────────────────────────────────
/// Zero-FPU, zero-heap `Q16.16` modular assembly reveal animation for the fullscreen
/// console bottom status bar (`StatusBarAssemblyAnim`, `#![no_std]`, `.bss`-safe, 0 idle wakeups).
pub mod status_bar_anim {
    use os_abi::constants::CONSOLE_STATUSBAR_ANIM_MS;
    use os_abi::display::render_partition::ANIM_Q16_ONE;

    /// Default assembly duration in monotonic ticks (`220 ms` @ ~1 GHz baseline; fast & smooth across 1–4 GHz).
    pub const DEFAULT_STATUSBAR_ANIM_TICKS: u64 = CONSOLE_STATUSBAR_ANIM_MS * 1_000_000;

    /// Number of staggered telemetry modules in the refactored fullscreen bottom status bar.
    pub const STATUSBAR_MODULE_COUNT: usize = 4;

    /// Staggered phase start offsets in `Q16.16` (`0%`, `16.7%`, `33.3%`, `50%`).
    const MODULE_DELAYS_Q16: [i32; STATUSBAR_MODULE_COUNT] = [0, 10_922, 21_845, 32_768];

    /// Compact `.bss`-safe (`0 B` `.data`) animation state for fullscreen bottom status bar assembly.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StatusBarAssemblyAnim {
        active: bool,
        start_tick: u64,
        duration_ticks: u64,
        progress_q16: i32,
    }

    impl Default for StatusBarAssemblyAnim {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl StatusBarAssemblyAnim {
        /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`active == false` yields `ANIM_Q16_ONE`).
        pub const ZERO: Self = Self {
            active: false,
            start_tick: 0,
            duration_ticks: 0,
            progress_q16: 0,
        };

        #[inline(always)]
        #[must_use]
        pub const fn is_active(&self) -> bool {
            self.active
        }

        #[inline(always)]
        #[must_use]
        pub const fn progress_q16(&self) -> i32 {
            if self.active {
                self.progress_q16
            } else {
                ANIM_Q16_ONE
            }
        }

        /// Start the modular assembly animation from `0 -> ANIM_Q16_ONE` over `DEFAULT_STATUSBAR_ANIM_TICKS`.
        pub fn start(&mut self, now_tick: u64) {
            self.start_with_duration(now_tick, DEFAULT_STATUSBAR_ANIM_TICKS);
        }

        /// Start with an explicit tick duration (deterministic for host contract tests).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn start_with_duration(&mut self, now_tick: u64, duration_ticks: u64) {
            if duration_ticks == 0 {
                self.complete_immediately();
                return;
            }
            self.active = true;
            self.start_tick = now_tick;
            self.duration_ticks = duration_ticks;
            self.progress_q16 = 0;
        }

        /// Immediately settle at full visibility (`0` wakeups).
        pub fn complete_immediately(&mut self) {
            self.active = false;
            self.progress_q16 = ANIM_Q16_ONE;
        }

        /// Disable animation cleanly (e.g., windowed Desktop terminal mode).
        pub fn reset_inactive(&mut self) {
            self.active = false;
            self.start_tick = 0;
            self.duration_ticks = 0;
            self.progress_q16 = ANIM_Q16_ONE;
        }

        /// Advance animation state at `now_tick`; returns `true` iff visual progress changed.
        /// Once settled (`ANIM_Q16_ONE`), flips `active = false` and returns `false` forever.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn tick(&mut self, now_tick: u64) -> bool {
            if !self.active {
                return false;
            }
            let elapsed = now_tick.saturating_sub(self.start_tick);
            let next = if elapsed >= self.duration_ticks || self.duration_ticks == 0 {
                self.active = false;
                ANIM_Q16_ONE
            } else {
                (elapsed.saturating_mul(ANIM_Q16_ONE as u64) / self.duration_ticks)
                    .min(ANIM_Q16_ONE as u64) as i32
            };
            let changed = next != self.progress_q16 || !self.active;
            self.progress_q16 = next;
            changed
        }

        /// Per-module eased reveal progress (`0..=ANIM_Q16_ONE`) for module `0..4`.
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub const fn module_progress_q16(&self, module_idx: usize) -> i32 {
            if !self.active {
                return ANIM_Q16_ONE;
            }
            let idx = if module_idx < STATUSBAR_MODULE_COUNT {
                module_idx
            } else {
                STATUSBAR_MODULE_COUNT - 1
            };
            let rel = self.progress_q16 - MODULE_DELAYS_Q16[idx];
            if rel <= 0 {
                return 0;
            }
            let norm = rel << 1;
            if norm >= ANIM_Q16_ONE {
                return ANIM_Q16_ONE;
            }
            let inv = ANIM_Q16_ONE - norm;
            let sq = (((inv as i64) * (inv as i64)) >> 16) as i32;
            let cb = (((sq as i64) * (inv as i64)) >> 16) as i32;
            ANIM_Q16_ONE - cb
        }
    }
}
