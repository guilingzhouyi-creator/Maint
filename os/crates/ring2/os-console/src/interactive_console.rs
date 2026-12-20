//! Fullscreen frameless Ring 2 interactive console (`InteractiveConsole`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly zero Ring 1 crate dependencies).
//!
//! Security & behavioral guarantees:
//! - Driven exclusively by Ring 1-projected read-only [`CatalogProjectionView<32>`] and
//!   [`UserSessionScopeV2`]; Ring 2 holds ZERO supervisor authority and ZERO approval modals.
//! - Multi-candidate Tab completion extends strictly to the longest common prefix (LCP) and
//!   never silently selects candidate 0.
//! - Parse failures never enter history; job labels use canonical `contract.name_str()`.
//! - `switch_session` wipes input draft, history, and in-flight stream/request state.
//! - Default streaming consumer honors `RenderFrameBudget`, `StreamOriginBadge`, and
//!   Ring 1 governance render-watchdog `STREAM_FLAG_RERENDER_EPOCH` redraw signals.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ClientPaletteV2, ConsoleThemePreset, PAL_TOK_ERROR};
use os_abi::constants::{
    DOMAIN_USER_PROCMGR, KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_F2,
    KEY_MOD_CTRL, KEY_RIGHT, KEY_TAB, KEY_UP, SVC_TIER_MAX, UI_CONSOLE_CANCEL_MSG,
};
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::{KeyActionV2, KeyEventV2};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_abi::stream_abi::RenderFrameBudget;
use os_abi::utf8::str_from_fixed;
use os_user_procmgr::{UserJobKind, UserJobSpawnSpec, UserProcessManager};

use crate::console::{
    ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES, parse_idl_command,
};
use crate::console_history::ConsoleHistory;
use crate::headless_session::ConsoleLoopEvent;
use crate::pipe_parse::parse_plan9_pipeline;
use crate::stream_consumer::StreamOutputConsumer;
use crate::syntax_predict::{PredictionViewMode, compute_predictions, is_sensitive_history_line};
use crate::terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};

/// Fullscreen frameless unprivileged Ring 2 interactive console engine (`0` unsafe, `0` alloc).
pub struct InteractiveConsole<
    const COLS: usize = DEFAULT_GRID_COLS,
    const ROWS: usize = DEFAULT_GRID_ROWS,
    const CELLS: usize = DEFAULT_GRID_CELLS,
> {
    pub catalog: CatalogProjectionView<32>,
    pub user_procmgr: UserProcessManager<16, 4>,
    pub grid: TerminalGridSoA<COLS, ROWS, CELLS>,
    pub theme: ClientPaletteV2,
    pub history: ConsoleHistory<16>,
    pub stream_consumer: StreamOutputConsumer,
    pub predict_mode: PredictionViewMode,
    pub(crate) input_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    pub(crate) input_len: usize,
    pub(crate) wire_scratch: [u8; 512],
    history_nav: Option<usize>,
    pub(crate) active_pipe_stages: Option<PipeStageList>,
    pub(crate) active_job_id: Option<u32>,
    pub(crate) active_session_id: u32,
    pub(crate) active_req_seq: u32,
    pub(crate) last_tick: u64,
    pub(crate) principal_max_tier: u8,
    pub(crate) held_rights: u32,
    pub(crate) policy_epoch: u64,
    pub(crate) focus_generation: u64,
    pub(crate) last_cmd_ok: bool,
    pub(crate) prompt_row: usize,
    pub(crate) listview_drawn_rows: u8,
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Construct an empty const-initialized instance (zero stack copy during bare-metal bring-up).
    #[must_use]
    pub const fn new_const() -> Self {
        Self {
            catalog: CatalogProjectionView::new(),
            user_procmgr: UserProcessManager::new(),
            grid: TerminalGridSoA::new(COLS as u16, ROWS as u16),
            theme: ClientPaletteV2::slate_dark(),
            history: ConsoleHistory::new(),
            stream_consumer: StreamOutputConsumer::new(RenderFrameBudget::DEFAULT_INTERACTIVE),
            predict_mode: PredictionViewMode::Inline,
            input_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            input_len: 0,
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: None,
            active_job_id: None,
            active_session_id: 1,
            active_req_seq: 0,
            last_tick: 0,
            principal_max_tier: 0,
            held_rights: 0,
            policy_epoch: 1,
            focus_generation: 1,
            last_cmd_ok: true,
            prompt_row: 1,
            listview_drawn_rows: 0,
        }
    }

    /// Initialize catalog projection, attenuated session scope, geometry, and header in place.
    pub fn init_in_place(
        &mut self,
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        scope: UserSessionScopeV2,
        catalog: CatalogProjectionView<32>,
    ) -> Result<(), KernelErrorCode> {
        scope.validate()?;
        self.theme = ClientPaletteV2::by_preset(preset);
        self.grid.set_visible_for_framebuffer(
            fb_width,
            fb_height,
            self.theme.pad_x_px,
            self.theme.pad_y_px,
        );
        self.switch_session(scope, catalog)?;
        self.reset_fullscreen_header();
        Ok(())
    }

    /// Construct an initialized instance from Ring 1-provisioned `scope` and `catalog`.
    pub fn new(
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        scope: UserSessionScopeV2,
        catalog: CatalogProjectionView<32>,
    ) -> Result<Self, KernelErrorCode> {
        let mut this = Self::new_const();
        this.init_in_place(fb_width, fb_height, preset, scope, catalog)?;
        Ok(this)
    }

    /// Switch active user session: wipes draft input, history, and in-flight request state
    /// so zero session-scoped history or draft tokens can leak across principals/sessions.
    pub fn switch_session(
        &mut self,
        scope: UserSessionScopeV2,
        catalog: CatalogProjectionView<32>,
    ) -> Result<(), KernelErrorCode> {
        scope.validate()?;
        self.catalog = catalog;
        self.principal_max_tier = scope.max_tier.min(SVC_TIER_MAX);
        self.held_rights = scope.max_rights_mask & KERN_CAP_RIGHT_ALL;
        self.policy_epoch = scope.ns_epoch.max(1);
        self.active_session_id = scope.session_id;
        self.active_pipe_stages = None;
        self.active_job_id = None;
        self.active_req_seq = 0;
        self.input_buf = [0u8; MAX_CONSOLE_LINE_BYTES];
        self.input_len = 0;
        self.listview_drawn_rows = 0;
        self.history = ConsoleHistory::new();
        self.history_nav = None;
        self.stream_consumer = StreamOutputConsumer::new(RenderFrameBudget::DEFAULT_INTERACTIVE);
        self.user_procmgr = UserProcessManager::new();
        let _ = self.user_procmgr.register_session(scope)?;
        self.grid.mark_all_dirty();
        Ok(())
    }

    #[must_use]
    pub const fn focus_generation(&self) -> u64 {
        self.focus_generation
    }

    #[must_use]
    pub const fn active_req_seq(&self) -> u32 {
        self.active_req_seq
    }

    #[must_use]
    pub const fn active_pipe_stages(&self) -> Option<&PipeStageList> {
        self.active_pipe_stages.as_ref()
    }

    pub fn take_active_pipe_stages(&mut self) -> Option<PipeStageList> {
        self.active_pipe_stages.take()
    }

    #[must_use]
    pub fn wire_payload(&self, len: usize) -> &[u8] {
        &self.wire_scratch[..len.min(self.wire_scratch.len())]
    }

    #[must_use]
    pub fn input_str(&self) -> &str {
        str_from_fixed(&self.input_buf, self.input_len)
    }

    /// Switch client theme preset live at runtime and mark the whole grid dirty for recolor.
    pub fn set_theme_preset(&mut self, preset: ConsoleThemePreset) {
        self.theme = ClientPaletteV2::by_preset(preset);
        self.grid.mark_all_dirty();
    }

    /// Process one [`KeyEventV2`] inside unprivileged Ring 2 (zero supervisor authority).
    pub fn feed_key_event(&mut self, ev: KeyEventV2, now_tick: u64) -> ConsoleLoopEvent {
        if ev.action != KeyActionV2::Press as u8 {
            return ConsoleLoopEvent::NoOp;
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'l') || ev.utf8_scalar == u32::from(b'L'))
        {
            self.input_len = 0;
            self.reset_fullscreen_header();
            return ConsoleLoopEvent::Edited;
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            self.active_pipe_stages = None;
            self.active_job_id = None;
            let _ =
                self.user_procmgr
                    .interrupt_foreground(self.active_session_id, &mut (), now_tick);
            self.fold_prompt_transient(false);
            self.input_len = 0;
            self.last_cmd_ok = false;
            self.push_status_line(UI_CONSOLE_CANCEL_MSG, PAL_TOK_ERROR);
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::CancelDispatched;
        }
        if ev.keycode == KEY_F2 {
            self.predict_mode = self.predict_mode.toggle();
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_RIGHT {
            if self.input_len == 0 {
                return ConsoleLoopEvent::NoOp;
            }
            let pred = compute_predictions(
                self.input_str(),
                &self.catalog,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            );
            let suf = pred.ghost_suffix().as_bytes();
            let avail = MAX_CONSOLE_LINE_BYTES.saturating_sub(self.input_len);
            let n = suf.len().min(avail);
            if n > 0 {
                self.input_buf[self.input_len..self.input_len + n].copy_from_slice(&suf[..n]);
                self.input_len += n;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Completed(1);
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == KEY_UP || ev.keycode == KEY_DOWN {
            return self.navigate_history(ev.keycode == KEY_UP);
        }
        if ev.keycode == KEY_BACKSPACE {
            if self.input_len > 0 {
                self.input_len -= 1;
            }
            self.history_nav = None;
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_TAB {
            let mut indices = [0u8; 16];
            let mut lcp = [0u8; 48];
            let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
            let plen = self.input_len;
            copy[..plen].copy_from_slice(&self.input_buf[..plen]);
            let prefix = core::str::from_utf8(&copy[..plen]).unwrap_or("");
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
                self.redraw_active_prompt();
            } else if n > 1 {
                // Multi-candidate Tab NEVER silently picks candidate 0: extend strictly to LCP
                // and display the ListView drawer so the user explicitly disambiguates.
                if lcp_len > self.input_len {
                    let copy_len = lcp_len.min(MAX_CONSOLE_LINE_BYTES);
                    self.input_buf[..copy_len].copy_from_slice(&lcp[..copy_len]);
                    self.input_len = copy_len;
                }
                self.predict_mode = PredictionViewMode::ListView;
                self.redraw_active_prompt();
            }
            return ConsoleLoopEvent::Completed(n);
        }
        if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            return self.submit_line(now_tick);
        }
        if ev.utf8_scalar >= 0x20
            && ev.utf8_scalar < 0x7F
            && self.input_len < MAX_CONSOLE_LINE_BYTES
        {
            self.input_buf[self.input_len] = ev.utf8_scalar as u8;
            self.input_len += 1;
            self.history_nav = None;
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }

    fn navigate_history(&mut self, up: bool) -> ConsoleLoopEvent {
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
            let b = entry.as_bytes();
            let n = b.len().min(MAX_CONSOLE_LINE_BYTES);
            self.input_buf[..n].copy_from_slice(&b[..n]);
            self.input_len = n;
        } else {
            self.input_len = 0;
        }
        self.redraw_active_prompt();
        ConsoleLoopEvent::Edited
    }

    fn submit_line(&mut self, now_tick: u64) -> ConsoleLoopEvent {
        self.last_tick = now_tick;
        if self.input_len == 0 {
            return self.reject_parse_err(ConsoleParseError {
                kind: ConsoleParseErrorKind::EmptyInput,
                offset: 0,
                len: 0,
            });
        }
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.input_len;
        line_copy[..len].copy_from_slice(&self.input_buf[..len]);
        let line = str_from_fixed(&line_copy, len);

        let parsed_pipe = match parse_plan9_pipeline(line) {
            Ok(p) => p,
            Err(err) => return self.reject_parse_err(err),
        };
        let source_line = line[..parsed_pipe.source_end].trim();

        let mut inv = match parse_idl_command(source_line, &self.catalog, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => return self.reject_parse_err(err),
        };

        // Record history strictly AFTER parse validation succeeds (and never for sensitive lines).
        if !line.is_empty() && !is_sensitive_history_line(line) {
            self.history.record_redacted_head(inv.verb_name_str());
        }

        self.active_req_seq = self.active_req_seq.saturating_add(1).max(1);
        inv.req_seq = self.active_req_seq;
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
            label: inv.verb_name_str(),
        };
        self.active_job_id = self.user_procmgr.spawn_job(&spec, &mut (), now_tick).ok();
        self.active_pipe_stages = if parsed_pipe.stages.is_empty() {
            None
        } else {
            Some(parsed_pipe.stages)
        };

        self.fold_prompt_transient(true);
        self.input_len = 0;
        self.last_cmd_ok = true;

        if self.try_handle_local_builtin(&inv, now_tick) {
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        // All remote queries and T2 approval operations dispatch cleanly to Ring 1 `SYSD.ELF`.
        ConsoleLoopEvent::IdlDispatched(inv)
    }
}
