//! Fullscreen frameless Ring 2 interactive console (`InteractiveConsole`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly zero Ring 1 crate dependencies).
//!
//! Security & behavioral guarantees:
//! - Driven exclusively by Ring 1-projected read-only [`CatalogProjectionView<32>`] and
//!   [`UserSessionScope`]; Ring 2 holds ZERO supervisor authority and ZERO approval modals.
//! - Multi-candidate Tab completion extends strictly to the longest common prefix (LCP) and
//!   never silently selects candidate 0.
//! - Parse failures never enter history; job labels use canonical `contract.name_str()`.
//! - `switch_session` wipes input draft, history, and in-flight stream/request state.
//! - Default streaming consumer honors `RenderFrameBudget`, `StreamOriginBadge`, and
//!   Ring 1 governance render-watchdog `STREAM_FLAG_RERENDER_EPOCH` redraw signals.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ClientPalette, ConsoleThemePreset, PAL_TOK_ERROR};
use os_abi::constants::{
    CONSOLE_CATALOG_CAP, KERN_CAP_RIGHT_ALL, KEY_BACKSPACE, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_F1,
    KEY_F2, KEY_LEFT, KEY_MOD_CTRL, KEY_RIGHT, KEY_TAB, KEY_UP, SVC_TIER_MAX,
    UI_CONSOLE_CANCEL_MSG,
};
use os_abi::display_abi::ScrollbarMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::stream_abi::RenderFrameBudget;
use os_abi::units::ByteFormatStyle;
use os_user_procmgr::UserProcessManager;

use crate::completion::draft_drawer::{ActiveDrawer, DraftState};
use crate::completion::schema_complete::{CompletionKind, CompletionPlan};
use crate::completion::syntax_predict::{
    PredictionViewMode, compute_predictions_in_session_profile,
};
use crate::render::history_archive::ColdHistoryArchive;
use crate::render::history_fold::CommandFoldIndex;
use crate::render::scrollback::ScrollbackRing;
use crate::render::terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};
use crate::render::viewport_scroll::{BssOption, BssSlotOption, ScrollbarVisibility};
use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::history::ConsoleHistory;
use crate::session::stream_consumer::StreamOutputConsumer;

/// Fullscreen frameless unprivileged Ring 2 interactive console engine (`0` unsafe, `0` alloc).
pub struct InteractiveConsole<
    const COLS: usize = DEFAULT_GRID_COLS,
    const ROWS: usize = DEFAULT_GRID_ROWS,
    const CELLS: usize = DEFAULT_GRID_CELLS,
> {
    pub catalog: BssSlotOption<CatalogProjectionView<CONSOLE_CATALOG_CAP>>,
    pub user_procmgr: UserProcessManager<16, 4>,
    pub grid: TerminalGridSoA<COLS, ROWS, CELLS>,
    pub scrollback: ScrollbackRing,
    pub cold_history: ColdHistoryArchive,
    pub fold_index: CommandFoldIndex<64>,
    pub theme: ClientPalette,
    pub history: ConsoleHistory<16>,
    pub stream_consumer: StreamOutputConsumer,
    pub predict_mode: PredictionViewMode,
    pub draft: DraftState,
    pub(crate) completion_scratch: CompletionPlan,
    pub(crate) wire_scratch: [u8; 512],
    pub(crate) history_nav: Option<usize>,
    pub(crate) active_pipe_stages: BssOption<PipeStageList>,
    pub(crate) active_byte_format: ByteFormatStyle,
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
    pub(crate) drawer_upward: bool,
    pub(crate) drawer_overlay_start: u16,
    pub(crate) drawer_overlay_rows: u8,
    pub(crate) saved_overlay_rows: [[os_abi::display_abi::PackedCell; COLS]; 6],
    pub(crate) active_workspace: [u8; 24],
    pub(crate) active_workspace_len: u8,
    pub(crate) last_fast_status_seq: u32,
    pub(crate) last_fast_status: KernelFastStatusSnapshot,
    pub(crate) scroll_offset: usize,
    pub(crate) last_scrollbar: ScrollbarMetrics,
    pub(crate) scrollbar_vis: ScrollbarVisibility,
    pub(crate) scrollbar_autohide_ticks: u64,
    pub(crate) needs_backdrop_flush: bool,
    pub(crate) in_input_batch: bool,
    pub(crate) prompt_dirty: bool,
    pub(crate) abs_line_counter: u64,
    pub(crate) is_windowed: bool,
    pub(crate) status_bar_anim: crate::session::status_bar_anim::StatusBarAssemblyAnim,
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Initialize catalog projection, session scope, geometry, and header in place by reference.
    #[inline(never)]
    pub fn init_in_place_ref(
        &mut self,
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        scope: UserSessionScope,
        catalog: &CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    ) -> Result<(), KernelErrorCode> {
        scope.validate()?;
        self.theme = os_gfx_raster::client_palette_by_preset(preset);
        self.focus_generation = 1;
        self.last_cmd_ok = true;
        self.last_fast_status = KernelFastStatusSnapshot::EMPTY;
        self.scrollbar_autohide_ticks =
            crate::render::viewport_scroll::DEFAULT_SCROLLBAR_AUTOHIDE_TICKS;
        self.grid.cursor_visible = true;
        self.grid.dirty_spans.fill((0xFF, 0));
        self.grid
            .status_bar
            .fill(os_abi::display_abi::PackedCell::new(
                0x20,
                os_abi::color_abi::PAL_FG,
                os_abi::color_abi::PAL_LIST_SEL_BG,
                0,
            ));
        self.grid.set_visible_for_framebuffer(
            fb_width,
            fb_height,
            self.theme.pad_x_px,
            self.theme.pad_y_px,
        );
        self.status_bar_anim.complete_immediately();
        self.apply_bottom_bar_reservation();
        self.switch_session_ref(scope, catalog)?;
        self.reset_fullscreen_header();
        Ok(())
    }

    pub fn init_in_place(
        &mut self,
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        scope: UserSessionScope,
        catalog: CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    ) -> Result<(), KernelErrorCode> {
        self.init_in_place_ref(fb_width, fb_height, preset, scope, &catalog)
    }

    pub fn new(
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        scope: UserSessionScope,
        catalog: CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    ) -> Result<Self, KernelErrorCode> {
        let mut this = Self::new_const();
        this.init_in_place_ref(fb_width, fb_height, preset, scope, &catalog)?;
        Ok(this)
    }

    /// Switch active user session by reference (zero `CatalogProjectionView` stack copy).
    pub fn switch_session_ref(
        &mut self,
        scope: UserSessionScope,
        catalog: &CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    ) -> Result<(), KernelErrorCode> {
        scope.validate()?;
        self.catalog.emplace_with(|dst| dst.copy_from_ref(catalog));
        self.principal_kind = scope.principal_kind;
        self.principal_max_tier = scope.max_tier.min(SVC_TIER_MAX);
        self.held_rights = scope.max_rights_mask & KERN_CAP_RIGHT_ALL;
        self.policy_epoch = scope.ns_epoch.max(1);
        self.active_session_id = scope.session_id;
        self.set_active_workspace("workspace");
        self.active_pipe_stages = BssOption::None;
        self.active_byte_format = ByteFormatStyle::DualIec;
        self.active_job_id = None;
        self.selected_job_id = None;
        self.active_req_seq = 0;
        self.draft.clear();
        self.predict_mode = PredictionViewMode::Inline;
        self.listview_drawn_rows = 0;
        self.drawer_upward = false;
        self.drawer_overlay_start = 0;
        self.drawer_overlay_rows = 0;
        self.history.clear();
        self.history_nav = None;
        self.scrollback.clear();
        self.cold_history.clear();
        self.fold_index.clear();
        self.abs_line_counter = 0;
        self.scroll_offset = 0;
        self.last_scrollbar = ScrollbarMetrics::EMPTY;
        self.scrollbar_vis = ScrollbarVisibility::Hidden;
        self.needs_backdrop_flush = false;
        self.prompt_dirty = false;
        self.stream_consumer = StreamOutputConsumer::new(RenderFrameBudget::DEFAULT_INTERACTIVE);
        self.user_procmgr.reset();
        let _ = self.user_procmgr.register_session(scope)?;
        self.grid.mark_all_dirty();
        Ok(())
    }

    /// Switch active user session: wipes draft input, history, and in-flight request state
    /// so zero session-scoped history or draft tokens can leak across principals/sessions.
    pub fn switch_session(
        &mut self,
        scope: UserSessionScope,
        catalog: CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    ) -> Result<(), KernelErrorCode> {
        self.switch_session_ref(scope, &catalog)
    }

    /// Process one [`KeyEvent`] inside unprivileged Ring 2 (zero supervisor authority).
    pub fn feed_key_event(&mut self, ev: KeyEvent, now_tick: u64) -> ConsoleLoopEvent {
        self.last_tick = now_tick;
        if ev.action != KeyAction::Press as u8 {
            return ConsoleLoopEvent::NoOp;
        }
        if let Some(scroll_ev) = self.try_handle_scroll_key(ev, now_tick) {
            return scroll_ev;
        }
        if self.scroll_offset > 0 {
            let _ = self.snap_to_bottom();
        }
        let ctrl_ch = if (ev.modifiers & KEY_MOD_CTRL) != 0 && ev.utf8_scalar <= 0x7F {
            (ev.utf8_scalar as u8).to_ascii_lowercase()
        } else {
            0
        };
        if ctrl_ch == b'l' {
            self.draft.clear();
            self.reset_fullscreen_header();
            return ConsoleLoopEvent::Edited;
        }
        if ctrl_ch == b'o' {
            return if self.toggle_latest_fold_ui() {
                ConsoleLoopEvent::Edited
            } else {
                ConsoleLoopEvent::NoOp
            };
        }
        if ctrl_ch == b'p' {
            return self.submit_line(now_tick, true);
        }
        if ctrl_ch == b'c' {
            // Editing state: clear draft & close drawer without disturbing background jobs.
            if !self.draft.is_empty() || !matches!(self.draft.drawer, ActiveDrawer::None) {
                self.draft.clear();
                self.predict_mode = PredictionViewMode::Inline;
                self.history_nav = None;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Edited;
            }
            // Empty draft: cancel ONLY explicitly selected (or foreground) same-principal job.
            self.active_pipe_stages = BssOption::None;
            self.active_byte_format = ByteFormatStyle::DualIec;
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
                self.schedule_prompt_redraw();
                return ConsoleLoopEvent::Edited;
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == KEY_RIGHT {
            if self.draft.cursor < self.draft.len {
                let _ = self.draft.move_right();
                self.schedule_prompt_redraw();
                return ConsoleLoopEvent::Edited;
            }
            if self.draft.len == 0 {
                return ConsoleLoopEvent::NoOp;
            }
            if !self.fill_completion_scratch(false) {
                return ConsoleLoopEvent::NoOp;
            }
            let n = {
                let desktop_alive = self.last_fast_status.desktop_alive();
                let is_windowed = self.is_windowed;
                let dev_profile = self.dev_profile_active();
                let Self {
                    draft,
                    catalog,
                    history,
                    completion_scratch,
                    principal_max_tier,
                    held_rights,
                    ..
                } = self;
                let pred = if completion_scratch.kind == CompletionKind::Verb
                    && let Some(cat) = catalog.as_ref()
                {
                    compute_predictions_in_session_profile(
                        draft.as_str(),
                        cat,
                        history,
                        *principal_max_tier,
                        *held_rights,
                        desktop_alive,
                        is_windowed,
                        dev_profile,
                    )
                } else {
                    crate::completion::syntax_predict::PredictionResult::empty()
                };
                let ghost = if !pred.ghost_suffix().is_empty() {
                    pred.ghost_suffix()
                } else {
                    completion_scratch.ghost_suffix()
                };
                draft.append_suffix(ghost)
            };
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
            self.schedule_prompt_redraw();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == KEY_TAB {
            if !self.fill_completion_scratch(true) {
                return ConsoleLoopEvent::Completed(0);
            }
            let n = usize::from(self.completion_scratch.match_count);
            if n == 1 {
                let Self {
                    draft,
                    completion_scratch: cs,
                    ..
                } = self;
                let _ = draft.replace_token(
                    usize::from(cs.replace_start),
                    cs.lcp_str(),
                    cs.unique_append_space,
                );
                draft.drawer = ActiveDrawer::None;
                self.predict_mode = PredictionViewMode::Inline;
                self.redraw_active_prompt();
            } else if n > 1 {
                let Self {
                    draft,
                    completion_scratch: cs,
                    ..
                } = self;
                let tok_len = draft.len.saturating_sub(usize::from(cs.replace_start));
                if usize::from(cs.lcp_len) > tok_len {
                    let _ = draft.replace_token(usize::from(cs.replace_start), cs.lcp_str(), false);
                }
                draft.open_completion_plan(cs);
                self.predict_mode = PredictionViewMode::ListView;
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
            self.schedule_prompt_redraw();
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }
}
