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

//! # Consolidated Domain Module (`interactive_console`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `stream_consumer`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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
use crate::completion::schema_complete::CompletionPlan;
use crate::completion::syntax_predict::PredictionViewMode;
use crate::render::appearance_bind::ConsoleAppearanceState;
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
    pub appearance: ConsoleAppearanceState,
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
    pub(crate) last_committed_scroll_offset: usize,
    pub(crate) unread_live_lines: u32,
    pub(crate) wheel_hi_res_rem: i32,
    pub wheel_glide: os_gfx_raster::WheelGlideQ16,
    pub scroll_canvas: crate::render::viewport_scroll::ScrollCanvasRing,
    pub(crate) last_scrollbar: ScrollbarMetrics,
    pub(crate) scrollbar_vis: ScrollbarVisibility,
    pub(crate) scrollbar_autohide_ticks: u64,
    pub(crate) needs_backdrop_flush: bool,
    pub(crate) in_input_batch: bool,
    pub(crate) prompt_dirty: bool,
    pub(crate) abs_line_counter: u64,
    pub(crate) is_windowed: bool,
    pub cmd_palette: crate::render::cmd_palette::CommandPaletteState<24>,
    pub proc_sel_guard: crate::render::chart_truth::ProcSelectionGuard,
    pub(crate) last_verb: [u8; 40],
    pub(crate) last_verb_len: u8,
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
        self.history.clear();
        self.history_nav = None;
        self.reset_scroll_and_drawer_state();
        self.last_scrollbar = ScrollbarMetrics::EMPTY;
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
        let is_repeat = ev.action == KeyAction::Repeat as u8;
        if ev.action != KeyAction::Press as u8 && !is_repeat {
            return ConsoleLoopEvent::NoOp;
        }
        if os_abi::input_abi::is_pure_modifier_keycode(ev.keycode) {
            return ConsoleLoopEvent::NoOp;
        }
        if let Some(scroll_ev) = self.try_handle_scroll_key(ev, now_tick) {
            return scroll_ev;
        }
        if is_repeat
            && !matches!(
                ev.keycode,
                KEY_LEFT | KEY_RIGHT | KEY_UP | KEY_DOWN | KEY_BACKSPACE
            )
            && !(ev.utf8_scalar >= 0x20 && ev.utf8_scalar != 0x7F)
        {
            return ConsoleLoopEvent::NoOp;
        }
        if self.scroll_offset > 0 {
            let _ = self.snap_to_bottom();
        }
        let ctrl_ch = if (ev.modifiers & KEY_MOD_CTRL) != 0 && ev.utf8_scalar <= 0x7F {
            (ev.utf8_scalar as u8).to_ascii_lowercase()
        } else {
            0
        };
        if let Some(pal_ev) = self.try_handle_palette_key(ev, ctrl_ch) {
            return pal_ev;
        }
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
        if ev.keycode == KEY_F1 || ev.keycode == KEY_F2 {
            if ev.keycode == KEY_F1 {
                self.draft.drawer = if matches!(self.draft.drawer, ActiveDrawer::FieldHelp) {
                    ActiveDrawer::None
                } else {
                    ActiveDrawer::FieldHelp
                };
            } else {
                self.predict_mode = self.predict_mode.toggle();
                self.refresh_candidate_drawer();
            }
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
            let Self {
                draft,
                history,
                completion_scratch,
                ..
            } = self;
            let n = draft.append_suffix(Self::resolve_ghost_suffix(
                draft,
                history,
                completion_scratch,
            ));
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
        if ev.keycode == KEY_BACKSPACE || (ev.utf8_scalar >= 0x20 && ev.utf8_scalar != 0x7F) {
            if ev.keycode == KEY_BACKSPACE {
                let _ = self.draft.backspace_scalar();
            } else {
                let _ = self.draft.insert_scalar(ev.utf8_scalar);
            }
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
        ConsoleLoopEvent::NoOp
    }
}

// ── Consolidated Submodule: `stream_consumer` ─────────────────────────────────────
/// Default Ring 2 streaming output consumer with input-first frame pacing, stale `req_seq`
/// filtering, origin-badge formatting, and governance watchdog forced-rerender handling
/// (`StreamOutputConsumer`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod stream_consumer {
    use os_abi::error::KernelErrorCode;
    use os_abi::stream_abi::{
        RenderFrameBudget, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_RERENDER_EPOCH,
        StreamChunkHeader, StreamRenderHeartbeat,
    };

    /// Result of consuming one sealed streaming chunk from Ring 1.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StreamConsumeOutcome {
        /// Chunk accepted for immediate L0 viewport rendering (`origin_badge_prefix` + sanitized line).
        Accepted {
            chunk_seq: u32,
            dropped_gap: u32,
            rerender_triggered: bool,
        },
        /// Chunk rejected because its `req_seq` belongs to a cancelled/superseded request.
        IgnoredStaleRequest,
        /// Frame budget reached (`max_chunks_per_tick` / `max_rows_per_tick`); yield back to input.
        BudgetYielded,
        /// Watchdog forced a full viewport rerender epoch bump.
        WatchdogRerenderRequested(u32),
    }

    /// Ring 2 zero-heap default streaming consumer & watchdog heartbeat tracker.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StreamOutputConsumer {
        budget: RenderFrameBudget,
        active_req_seq: u32,
        last_chunk_seq: u32,
        local_render_epoch: u32,
        last_observed_drops: u32,
        chunks_consumed_total: u64,
        stale_chunks_ignored: u64,
        rerenders_executed: u64,
        tick_chunks: u16,
        tick_rows: u16,
    }

    impl Default for StreamOutputConsumer {
        fn default() -> Self {
            Self::new(RenderFrameBudget::DEFAULT_INTERACTIVE)
        }
    }

    impl StreamOutputConsumer {
        /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement.
        pub const ZERO: Self = Self {
            budget: RenderFrameBudget::ZERO,
            active_req_seq: 0,
            last_chunk_seq: 0,
            local_render_epoch: 0,
            last_observed_drops: 0,
            chunks_consumed_total: 0,
            stale_chunks_ignored: 0,
            rerenders_executed: 0,
            tick_chunks: 0,
            tick_rows: 0,
        };

        #[must_use]
        pub const fn new(budget: RenderFrameBudget) -> Self {
            Self {
                budget,
                active_req_seq: 0,
                last_chunk_seq: 0,
                local_render_epoch: 1,
                last_observed_drops: 0,
                chunks_consumed_total: 0,
                stale_chunks_ignored: 0,
                rerenders_executed: 0,
                tick_chunks: 0,
                tick_rows: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn local_render_epoch(&self) -> u32 {
            self.local_render_epoch
        }

        #[inline(always)]
        #[must_use]
        pub const fn last_chunk_seq(&self) -> u32 {
            self.last_chunk_seq
        }

        #[inline(always)]
        #[must_use]
        pub const fn rerenders_executed(&self) -> u64 {
            self.rerenders_executed
        }

        #[inline(always)]
        #[must_use]
        pub const fn stale_chunks_ignored(&self) -> u64 {
            self.stale_chunks_ignored
        }

        pub fn bind_request(&mut self, req_seq: u32) {
            self.active_req_seq = req_seq;
            self.last_chunk_seq = 0;
        }

        pub fn reset_tick_budget(&mut self) {
            self.tick_chunks = 0;
            self.tick_rows = 0;
        }

        /// Zero-syscall check whether Ring 1 governance watchdog requested a full rerender epoch bump.
        pub fn check_watchdog_epoch(&mut self, hb: &StreamRenderHeartbeat) -> Option<u32> {
            let req = hb.requested_rerender_epoch();
            if req > self.local_render_epoch {
                self.local_render_epoch = req;
                self.rerenders_executed = self.rerenders_executed.saturating_add(1);
                Some(req)
            } else {
                None
            }
        }

        /// Validate and account for one incoming Ring 1 [`StreamChunkHeader`] under frame budget.
        pub fn accept_chunk(
            &mut self,
            header: &StreamChunkHeader,
            elapsed_ticks: u64,
            hb: Option<&StreamRenderHeartbeat>,
        ) -> Result<StreamConsumeOutcome, KernelErrorCode> {
            header.validate()?;
            if let Some(h) = hb
                && let Some(new_ep) = self.check_watchdog_epoch(h)
            {
                return Ok(StreamConsumeOutcome::WatchdogRerenderRequested(new_ep));
            }

            let is_rerender_token = (header.flags & STREAM_FLAG_RERENDER_EPOCH) != 0;
            if !is_rerender_token
                && self.active_req_seq != 0
                && header.req_seq != 0
                && header.req_seq != self.active_req_seq
            {
                self.stale_chunks_ignored = self.stale_chunks_ignored.saturating_add(1);
                return Ok(StreamConsumeOutcome::IgnoredStaleRequest);
            }

            if !is_rerender_token
                && !self
                    .budget
                    .allows_more(self.tick_chunks, self.tick_rows, elapsed_ticks)
            {
                return Ok(StreamConsumeOutcome::BudgetYielded);
            }

            let mut rerender_triggered = false;
            if is_rerender_token || header.render_epoch > self.local_render_epoch {
                self.local_render_epoch = header.render_epoch.max(self.local_render_epoch);
                self.rerenders_executed = self.rerenders_executed.saturating_add(1);
                rerender_triggered = true;
            }

            let dropped_gap = if (header.flags & STREAM_FLAG_BACKPRESSURE_DROPPED) != 0
                && header.dropped_chunks_total > self.last_observed_drops
            {
                let delta = header.dropped_chunks_total - self.last_observed_drops;
                self.last_observed_drops = header.dropped_chunks_total;
                delta
            } else {
                0
            };

            self.last_chunk_seq = header.chunk_seq;
            self.chunks_consumed_total = self.chunks_consumed_total.saturating_add(1);
            self.tick_chunks = self.tick_chunks.saturating_add(1);
            self.tick_rows = self.tick_rows.saturating_add(header.row_count.max(1));

            Ok(StreamConsumeOutcome::Accepted {
                chunk_seq: header.chunk_seq,
                dropped_gap,
                rerender_triggered,
            })
        }

        /// Synchronize local render epoch for a single-CRC32C typed table reply, honoring
        /// Ring 1 watchdog rerender requests identically to streamed chunks.
        pub fn accept_typed_table_epoch(
            &mut self,
            render_epoch: u32,
            flags: u32,
            hb: Option<&StreamRenderHeartbeat>,
        ) -> bool {
            let mut rerender = false;
            if let Some(h) = hb
                && self.check_watchdog_epoch(h).is_some()
            {
                rerender = true;
            }
            let is_token = (flags & u32::from(STREAM_FLAG_RERENDER_EPOCH)) != 0;
            if is_token || render_epoch > self.local_render_epoch {
                self.local_render_epoch = render_epoch.max(self.local_render_epoch);
                self.rerenders_executed = self.rerenders_executed.saturating_add(1);
                rerender = true;
            }
            self.last_chunk_seq = self.last_chunk_seq.saturating_add(1);
            self.chunks_consumed_total = self.chunks_consumed_total.saturating_add(1);
            rerender
        }

        /// Record a completed L0 framebuffer commit to shared [`StreamRenderHeartbeat`] (0 syscalls).
        pub fn record_frame_commit(
            &self,
            hb: &StreamRenderHeartbeat,
            now_tick: u64,
            frame_seq: u64,
        ) {
            hb.record_commit(
                now_tick,
                frame_seq,
                self.last_chunk_seq,
                self.local_render_epoch,
            );
        }
    }
}
