//! Local Ring 2 console built-ins, serial-to-KeyEvent projection, freshness-tagged rendering,
//! and default streaming chunk ingestion for [`InteractiveConsole`].

use os_abi::color_abi::{
    ConsoleThemePreset, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM,
    PAL_TOK_STRING,
};
use os_abi::constants::{
    OP_CONSOLE_CLEAR, OP_CONSOLE_HELP, OP_CONSOLE_THEME, OP_IDL_SCHEMA_LIST, OP_USER_JOB_CANCEL,
    OP_USER_JOBS_LIST,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlFieldValue, IdlResultTableV2, IdlWireReader};
use os_abi::input_abi::serial_byte_to_key_event;
use os_abi::operation_abi::{CatalogEntryState, DataFreshness};
use os_abi::stream_abi::{StreamChunkHeaderV2, StreamOriginBadge, StreamRenderHeartbeatV2};
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::console::{ConsoleParseError, ParsedIdlInvocation};
use crate::headless_session::ConsoleLoopEvent;
use crate::interactive_console::InteractiveConsole;
use crate::stream_consumer::StreamConsumeOutcome;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Project a COM1 serial byte onto the identical hardware-neutral [`KeyEventV2`] path (SSOT).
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

    /// Finish active remote stream job and paint a fresh live interactive prompt row.
    pub fn finish_stream_and_prompt(&mut self, exit_code: i32) {
        self.last_cmd_ok = exit_code == 0;
        self.finish_active_job(exit_code);
        self.advance_to_new_prompt();
    }

    pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.input_len = 0;
        self.last_cmd_ok = false;
        self.render_parse_err(err);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    /// Render a Ring 1-delivered [`IdlResultTableV2`] with explicit provenance badge and freshness tag.
    pub fn render_table_with_provenance(
        &mut self,
        table: &IdlResultTableV2,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        let mut tag_buf = [0u8; 64];
        let mut pos = badge.format_prefix(&mut tag_buf);
        pos = copy_bytes_at(&mut tag_buf, pos, b" freshness=");
        pos = copy_bytes_at(&mut tag_buf, pos, freshness.label().as_bytes());
        let header_s = str_from_fixed(&tag_buf, pos);
        let pal = if freshness.is_computable() {
            PAL_TOK_MUTED
        } else {
            PAL_TOK_ERROR
        };
        self.push_status_line(header_s, pal);
        self.render_result_table(table);
        self.finish_active_job(0);
    }

    /// Ingest one sealed Ring 1 streaming output chunk, enforcing frame pacing, origin badges,
    /// backpressure gap markers, and watchdog-forced full viewport rerenders.
    pub fn apply_stream_chunk(
        &mut self,
        header: &StreamChunkHeaderV2,
        payload: &[u8],
        elapsed_ticks: u64,
        hb: Option<&StreamRenderHeartbeatV2>,
    ) -> Result<StreamConsumeOutcome, KernelErrorCode> {
        let outcome = self
            .stream_consumer
            .accept_chunk(header, elapsed_ticks, hb)?;
        match outcome {
            StreamConsumeOutcome::WatchdogRerenderRequested(_) => {
                self.grid.mark_all_dirty();
                self.push_status_line("[WATCHDOG] FORCED FULL VIEWPORT RERENDER", PAL_TOK_PARAM);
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

    /// Render the capability-scoped read-only [`CatalogProjectionView`] for `console.help`/`idl.list`.
    pub fn render_projected_catalog_help(&mut self) {
        let mut tbl = IdlResultTableV2::new("CAPABILITY-SCOPED NATIVE IDL COMMANDS");
        let _ = tbl.add_column(IdlColumnDescV2::new("VERB", 24));
        let _ = tbl.add_column(IdlColumnDescV2::new("TIER", 5));
        let _ = tbl.add_column(IdlColumnDescV2::new("STATE", 6));
        let _ = tbl.add_column(IdlColumnDescV2::new("SUMMARY", 30));
        self.catalog
            .for_each_scoped(self.principal_max_tier, self.held_rights, "", |c| {
                let tier = match c.required_tier {
                    0 => "T0",
                    1 => "T1",
                    _ => "T2",
                };
                let state = match c.entry_state {
                    CatalogEntryState::ExecutableNow => "exec",
                    CatalogEntryState::ProviderAvailable => "prov",
                    CatalogEntryState::Discoverable => "disc",
                    CatalogEntryState::Declared => "decl",
                };
                tbl.push_row(&[
                    IdlCellV2::text(c.name_str()),
                    IdlCellV2::text(tier),
                    IdlCellV2::text(state),
                    IdlCellV2::text(c.summary_str()),
                ])
                .is_ok()
            });
        self.render_result_table(&tbl);
        self.finish_active_job(0);
    }

    /// Execute Ring 2 local console / user-job built-ins by decoding validated IDL wire args
    /// (zero raw CLI string re-splitting), returning `true` if handled locally.
    pub(crate) fn try_handle_local_builtin(
        &mut self,
        inv: &ParsedIdlInvocation,
        now_tick: u64,
    ) -> bool {
        let op_id = inv.header.operation_id;
        if op_id == OP_CONSOLE_CLEAR {
            self.active_pipe_stages = None;
            self.finish_active_job(0);
            self.reset_fullscreen_header();
            return true;
        }
        if op_id == OP_CONSOLE_THEME {
            self.active_pipe_stages = None;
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
            let tbl = self.user_procmgr.export_jobs_table(self.active_session_id);
            self.render_result_table(&tbl);
            self.finish_active_job(0);
            return true;
        }
        if op_id == OP_USER_JOB_CANCEL {
            self.active_pipe_stages = None;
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
            self.active_pipe_stages = None;
            self.render_projected_catalog_help();
            return true;
        }
        false
    }
}
