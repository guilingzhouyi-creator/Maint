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
    KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_LEFT,
    KEY_MOD_CTRL, KEY_RIGHT, KEY_TAB, KEY_UP, SVC_TIER_MAX, UI_CONSOLE_CANCEL_MSG,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::{KeyActionV2, KeyEventV2};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_abi::stream_abi::RenderFrameBudget;
use os_abi::utf8::{floor_char_boundary, str_from_fixed};
use os_user_procmgr::UserProcessManager;

use crate::console::MAX_CONSOLE_LINE_BYTES;
use crate::console_history::ConsoleHistory;
use crate::draft_drawer::{ActiveDrawer, DraftState, PasteOutcome};
use crate::headless_session::ConsoleLoopEvent;
use crate::stream_consumer::StreamOutputConsumer;
use crate::syntax_predict::{PredictionViewMode, compute_predictions};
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
    pub draft: DraftState,
    pub(crate) wire_scratch: [u8; 512],
    pub(crate) history_nav: Option<usize>,
    pub(crate) active_pipe_stages: Option<PipeStageList>,
    pub(crate) active_job_id: Option<u32>,
    pub selected_job_id: Option<u32>,
    pub(crate) active_session_id: u32,
    pub(crate) active_req_seq: u32,
    pub(crate) last_tick: u64,
    pub(crate) principal_kind: u8,
    pub(crate) principal_max_tier: u8,
    pub(crate) held_rights: u32,
    pub(crate) policy_epoch: u64,
    pub(crate) focus_generation: u64,
    pub(crate) last_cmd_ok: bool,
    pub(crate) prompt_row: usize,
    pub(crate) listview_drawn_rows: u8,
    pub(crate) active_workspace: [u8; 24],
    pub(crate) active_workspace_len: u8,
    pub(crate) last_fast_status_seq: u32,
    pub(crate) last_fast_status: KernelFastStatusSnapshot,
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
            draft: DraftState::new_const(),
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: None,
            active_job_id: None,
            selected_job_id: None,
            active_session_id: 1,
            active_req_seq: 0,
            last_tick: 0,
            principal_kind: 0,
            principal_max_tier: 0,
            held_rights: 0,
            policy_epoch: 1,
            focus_generation: 1,
            last_cmd_ok: true,
            prompt_row: 1,
            listview_drawn_rows: 0,
            active_workspace: *b"workspace\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            active_workspace_len: 9,
            last_fast_status_seq: 0,
            last_fast_status: KernelFastStatusSnapshot::EMPTY,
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
        self.grid
            .set_reserved_bottom_rows(u8::from(self.grid.visible_rows() >= 4));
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
        self.principal_kind = scope.principal_kind;
        self.principal_max_tier = scope.max_tier.min(SVC_TIER_MAX);
        self.held_rights = scope.max_rights_mask & KERN_CAP_RIGHT_ALL;
        self.policy_epoch = scope.ns_epoch.max(1);
        self.active_session_id = scope.session_id;
        self.set_active_workspace("workspace");
        self.active_pipe_stages = None;
        self.active_job_id = None;
        self.selected_job_id = None;
        self.active_req_seq = 0;
        self.draft.clear();
        self.predict_mode = PredictionViewMode::Inline;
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
        self.draft.as_str()
    }

    /// Stage clipboard/paste input into `DraftState` safely (multi-line never auto-executes).
    pub fn feed_paste_text(&mut self, text: &str) -> PasteOutcome {
        let out = self.draft.stage_paste(text);
        self.redraw_active_prompt();
        out
    }

    /// Update active session workspace name displayed in the OCap prompt URI (`kern.ns://s{id}/{ws}`).
    pub fn set_active_workspace(&mut self, name: &str) {
        let trimmed = name.trim();
        let src = if trimmed.is_empty() {
            b"workspace".as_slice()
        } else {
            trimmed.as_bytes()
        };
        let n = floor_char_boundary(src, self.active_workspace.len());
        self.active_workspace.fill(0);
        self.active_workspace[..n].copy_from_slice(&src[..n]);
        self.active_workspace_len = n as u8;
    }

    #[must_use]
    pub fn active_workspace_str(&self) -> &str {
        str_from_fixed(
            &self.active_workspace,
            usize::from(self.active_workspace_len),
        )
    }

    /// Explicitly select a job owned by the active session for `Ctrl+C` cancellation.
    pub fn select_job_for_cancel(&mut self, job_id: Option<u32>) {
        self.selected_job_id = job_id;
    }

    fn refresh_candidate_drawer(&mut self) {
        if self.predict_mode == PredictionViewMode::ListView && self.draft.len > 0 {
            let pred = compute_predictions(
                self.draft.as_str(),
                &self.catalog,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            );
            self.draft.open_candidates(&pred);
        } else if matches!(self.draft.drawer, ActiveDrawer::CandidateList { .. }) {
            self.draft.drawer = ActiveDrawer::None;
        }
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
            self.draft.clear();
            self.reset_fullscreen_header();
            return ConsoleLoopEvent::Edited;
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'p') || ev.utf8_scalar == u32::from(b'P'))
        {
            return self.submit_line(now_tick, true);
        }
        if (ev.modifiers & KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            // Editing state: clear draft & close drawer without disturbing background jobs.
            if !self.draft.is_empty() || !matches!(self.draft.drawer, ActiveDrawer::None) {
                self.draft.clear();
                self.predict_mode = PredictionViewMode::Inline;
                self.history_nav = None;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            // Empty draft: cancel ONLY explicitly selected (or foreground) same-principal job.
            self.active_pipe_stages = None;
            if let Some(sel_jid) = self.selected_job_id.take() {
                if self
                    .user_procmgr
                    .cancel_job(self.active_session_id, sel_jid, &mut (), now_tick)
                    .is_err()
                {
                    self.push_status_line(
                        "ERR: cancel denied (wrong principal or inactive)",
                        PAL_TOK_ERROR,
                    );
                    self.advance_to_new_prompt();
                    return ConsoleLoopEvent::NoOp;
                }
            } else {
                self.active_job_id = None;
                let _ = self.user_procmgr.interrupt_foreground(
                    self.active_session_id,
                    &mut (),
                    now_tick,
                );
            }
            self.fold_prompt_transient(false);
            self.last_cmd_ok = false;
            self.push_status_line(UI_CONSOLE_CANCEL_MSG, PAL_TOK_ERROR);
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::CancelDispatched;
        }
        if ev.keycode == KEY_ESC {
            if !matches!(self.draft.drawer, ActiveDrawer::None)
                || self.predict_mode == PredictionViewMode::ListView
            {
                self.draft.drawer = ActiveDrawer::None;
                self.predict_mode = PredictionViewMode::Inline;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == KEY_F1 {
            self.draft.drawer = if matches!(self.draft.drawer, ActiveDrawer::FieldHelp) {
                ActiveDrawer::None
            } else {
                ActiveDrawer::FieldHelp
            };
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_F2 {
            self.predict_mode = self.predict_mode.toggle();
            self.refresh_candidate_drawer();
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_LEFT {
            if self.draft.move_left() {
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == KEY_RIGHT {
            if self.draft.cursor < self.draft.len {
                let _ = self.draft.move_right();
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            if self.draft.len == 0 {
                return ConsoleLoopEvent::NoOp;
            }
            let pred = compute_predictions(
                self.draft.as_str(),
                &self.catalog,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            );
            let n = self.draft.append_suffix(pred.ghost_suffix());
            if n > 0 {
                self.refresh_candidate_drawer();
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Completed(1);
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == KEY_UP || ev.keycode == KEY_DOWN {
            if self.draft.move_candidate_selection(ev.keycode == KEY_UP) {
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            return self.navigate_history(ev.keycode == KEY_UP);
        }
        if ev.keycode == KEY_BACKSPACE {
            let _ = self.draft.backspace_scalar();
            self.history_nav = None;
            self.refresh_candidate_drawer();
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_TAB {
            let mut indices = [0u8; 16];
            let mut lcp = [0u8; 48];
            let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
            let plen = self.draft.len;
            copy[..plen].copy_from_slice(&self.draft.buf[..plen]);
            let prefix = core::str::from_utf8(&copy[..plen]).unwrap_or("");
            let (n, lcp_len) = self.catalog.complete_with_lcp(
                prefix,
                self.principal_max_tier,
                self.held_rights,
                &mut indices,
                &mut lcp,
            );
            if n == 1 {
                let _ = self.draft.set_text(str_from_fixed(&lcp, lcp_len));
                self.draft.drawer = ActiveDrawer::None;
                self.redraw_active_prompt();
            } else if n > 1 {
                if lcp_len > self.draft.len {
                    let _ = self.draft.set_text(str_from_fixed(&lcp, lcp_len));
                }
                self.predict_mode = PredictionViewMode::ListView;
                self.refresh_candidate_drawer();
                self.redraw_active_prompt();
            }
            return ConsoleLoopEvent::Completed(n);
        }
        if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            if self.draft.apply_selected_candidate() {
                self.predict_mode = PredictionViewMode::Inline;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            if self.draft.accept_staged_paste() {
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            return self.submit_line(now_tick, false);
        }
        if ev.utf8_scalar >= 0x20 && ev.utf8_scalar != 0x7F {
            let _ = self.draft.insert_scalar(ev.utf8_scalar);
            self.history_nav = None;
            self.refresh_candidate_drawer();
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }
}
