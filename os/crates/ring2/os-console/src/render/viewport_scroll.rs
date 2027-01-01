//! Scrollback navigation, pixel-exact right-margin scrollbar metrics, and band-staged
//! history/live viewport rasterization for [`InteractiveConsole`] (`<= 450` lines, 0 heap).

use os_abi::color_abi::PAL_BG;
use os_abi::display_abi::PackedCell;
use os_abi::pipe_stage_abi::PipeStageList;

use crate::session::headless_session::ConsoleLoopEvent;
use crate::session::interactive_console::InteractiveConsole;

/// Compact 20-byte Argus-inspired wrapped vertical scroll canvas ring (`0` heap, `0 B` `.data`).
/// Tracks physical wrapped row origin (`head_row`) and incremental scroll delta so scrolling
/// by `k` rows updates only the newly exposed `k` rows without `memmove` of unchanged rows.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrollCanvasRing {
    pub y_origin_px: u16,
    pub viewport_h_px: u16,
    pub row_h_px: u16,
    pub head_row: u16,
    pub scroll_delta_rows: i16,
    pub valid_rows: u16,
    pub generation: u32,
    pub scroll_blits: u32,
}

const _: () = assert!(core::mem::size_of::<ScrollCanvasRing>() == 20);

impl ScrollCanvasRing {
    pub const ZERO: Self = Self {
        y_origin_px: 0,
        viewport_h_px: 0,
        row_h_px: 0,
        head_row: 0,
        scroll_delta_rows: 0,
        valid_rows: 0,
        generation: 0,
        scroll_blits: 0,
    };

    /// Reset wrapped ring geometry when viewport height or cell row height changes.
    #[inline]
    pub fn reset_geometry(&mut self, y_origin_px: u16, viewport_h_px: u16, row_h_px: u16) {
        if self.y_origin_px != y_origin_px
            || self.viewport_h_px != viewport_h_px
            || self.row_h_px != row_h_px
        {
            self.y_origin_px = y_origin_px;
            self.viewport_h_px = viewport_h_px;
            self.row_h_px = row_h_px;
            self.head_row = 0;
            self.scroll_delta_rows = 0;
            self.valid_rows = 0;
            self.generation = self.generation.wrapping_add(1).max(1);
        }
    }

    /// Advance wrapped ring by `delta_rows` (`>0` scroll down/new lines at bottom, `<0` scroll up).
    /// Returns the count of newly exposed rows needing rasterization (`0..=vis_rows`).
    #[inline]
    pub fn scroll_by(&mut self, delta_rows: i16, vis_rows: u16) -> u16 {
        if vis_rows == 0 || delta_rows == 0 {
            return 0;
        }
        let abs_d = delta_rows.unsigned_abs();
        if abs_d >= vis_rows {
            self.head_row = 0;
            self.valid_rows = 0;
            self.scroll_delta_rows = 0;
            self.generation = self.generation.wrapping_add(1).max(1);
            return vis_rows;
        }
        let vr = u32::from(vis_rows);
        let head = if self.head_row >= vis_rows {
            u32::from(self.head_row % vis_rows)
        } else {
            u32::from(self.head_row)
        };
        let d = u32::from(abs_d);
        let next = if delta_rows >= 0 {
            let s = head + d;
            (if s >= vr { s - vr } else { s }) as u16
        } else if head >= d {
            (head - d) as u16
        } else {
            (head + vr - d) as u16
        };
        self.head_row = next;
        self.scroll_delta_rows = self.scroll_delta_rows.saturating_add(delta_rows);
        self.valid_rows = self.valid_rows.saturating_sub(abs_d);
        self.scroll_blits = self.scroll_blits.wrapping_add(1);
        abs_d
    }

    /// Map a logical viewport row `0..vis_rows` into its physical wrapped ring slot (division-free).
    #[inline]
    #[must_use]
    pub const fn physical_row(&self, logical_row: u16, vis_rows: u16) -> u16 {
        if vis_rows == 0 {
            return 0;
        }
        let vr = vis_rows as u32;
        let sum = (self.head_row as u32) + (logical_row as u32);
        if sum < vr {
            sum as u16
        } else if sum < (vr << 1) {
            (sum - vr) as u16
        } else {
            (sum % vr) as u16
        }
    }

    /// Mark all visible rows valid after frame commit and clear pending scroll delta.
    #[inline]
    pub fn mark_committed(&mut self, vis_rows: u16) {
        self.valid_rows = vis_rows;
        self.scroll_delta_rows = 0;
    }
}

/// Zero-copy `.bss`-safe optional slot (`present: false` + all-zero `value` stays `SHT_NOBITS`,
/// and `emplace_with` mutates `value` in place without constructing a stack temporary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssSlotOption<T> {
    present: bool,
    value: T,
}

impl<T> BssSlotOption<T> {
    #[inline(always)]
    #[must_use]
    pub const fn none(zero: T) -> Self {
        Self {
            present: false,
            value: zero,
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn is_some(&self) -> bool {
        self.present
    }
    #[inline(always)]
    #[must_use]
    pub const fn as_ref(&self) -> Option<&T> {
        if self.present {
            Some(&self.value)
        } else {
            None
        }
    }
    #[inline(always)]
    pub fn emplace_with(&mut self, f: impl FnOnce(&mut T)) {
        f(&mut self.value);
        self.present = true;
    }
}

/// `#[repr(u8)]` Option with guaranteed `0x00` `None` tag so large `.bss` statics stay `SHT_NOBITS`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BssOption<T> {
    None = 0,
    Some(T) = 1,
}

impl<T> BssOption<T> {
    #[inline(always)]
    #[must_use]
    pub const fn as_ref(&self) -> Option<&T> {
        match self {
            Self::None => None,
            Self::Some(v) => Some(v),
        }
    }
    #[inline(always)]
    pub fn take(&mut self) -> Option<T> {
        match core::mem::replace(self, Self::None) {
            Self::None => None,
            Self::Some(v) => Some(v),
        }
    }
}

/// Default transient auto-hide dwell (~1.2 s on ~1 GHz TSC) after scrolling back to live bottom.
pub const DEFAULT_SCROLLBAR_AUTOHIDE_TICKS: u64 = 1_200_000_000;

/// Zero-idle-wakeup auto-hide visibility state (`#[repr(u8)]` so `Hidden = 0` stays `.bss`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollbarVisibility {
    /// Completely hidden (`0 px` on right gutter; zero timer wakeups).
    Hidden = 0,
    /// Returned to live bottom (`scroll_offset == 0`): brief muted feedback until `hide_at_tick`.
    Transient { hide_at_tick: u64 } = 1,
    /// Actively viewing scrollback history (`scroll_offset > 0`): pinned active blue thumb.
    PinnedHistory = 2,
}

/// Single shared bare-metal newline + archive eviction helper (prevents duplicate closure monomorphizations).
#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn newline_scrolled_parts<const C: usize, const R: usize, const N: usize>(
    grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
    scrollback: &mut crate::render::scrollback::ScrollbackRing,
    cold_history: &mut crate::render::history_archive::ColdHistoryArchive,
) -> usize {
    grid.newline_with(PAL_BG, |ev| {
        scrollback.push_row_with_archive(ev, PAL_BG, Some(cold_history))
    })
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    pub fn set_last_cmd_ok(&mut self, ok: bool) {
        self.last_cmd_ok = ok;
    }

    pub fn update_fast_status(
        &mut self,
        seq: u32,
        snap: os_abi::fast_status::KernelFastStatusSnapshot,
    ) {
        self.update_fast_status_with(seq, snap, &os_abi::locale_abi::EnglishDefaultLocale);
    }

    #[must_use]
    pub const fn focus_generation(&self) -> u64 {
        self.focus_generation
    }

    /// Sync the monotonic Ring 0 focus generation observed via mailbox or incoming events.
    pub fn set_focus_generation(&mut self, gen_id: u64) {
        if gen_id > self.focus_generation {
            self.focus_generation = gen_id;
        }
    }

    /// Calibrate the 1200 ms transient scrollbar auto-hide timeout from the authoritative TSC clock.
    pub fn calibrate_scrollbar_autohide_from_clock(
        &mut self,
        clk: &os_abi::clock_abi::AuthoritativeClockSnapshot,
    ) {
        let ticks = clk.ms_to_ticks(1_200);
        if ticks > 0 {
            self.scrollbar_autohide_ticks = ticks;
        }
    }

    /// Count of new live output lines received while anchored in scrollback history.
    #[inline(always)]
    #[must_use]
    pub const fn unread_live_lines(&self) -> u32 {
        self.unread_live_lines
    }

    /// Viewport-aware dirty-row preparation replacing raw `grid.prune_unchanged_dirty_rows()`.
    /// Preserves all scroll-region dirty rows across `scroll_offset` changes (fixing the live-grid
    /// hash collision that previously suppressed scrolled frame repaints in the console main loop).
    pub fn prepare_frame_dirty_rows(&mut self) -> usize {
        if self.scroll_offset == 0 && self.last_committed_scroll_offset == 0 {
            return self.grid.prune_unchanged_dirty_rows();
        }
        if self.scroll_offset != self.last_committed_scroll_offset {
            self.grid.invalidate_committed_hashes_scroll_region();
            self.last_committed_scroll_offset = self.scroll_offset;
            return 0;
        }
        // Parked in history (`scroll_offset > 0` unchanged): keep dirty history rows intact while
        // still letting status-bar hash dedup avoid unnecessary footer repaints.
        0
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

    /// Update active session workspace name displayed in the OCap prompt URI (`kern.ns://s{id}/{ws}`).
    pub fn set_active_workspace(&mut self, name: &str) {
        let trimmed = name.trim_ascii();
        let src = if trimmed.is_empty() {
            b"workspace".as_slice()
        } else {
            trimmed.as_bytes()
        };
        let n = os_abi::utf8::floor_char_boundary(src, self.active_workspace.len());
        self.active_workspace.fill(0);
        self.active_workspace[..n].copy_from_slice(&src[..n]);
        self.active_workspace_len = n as u8;
        self.paint_pinned_status_bar();
    }

    #[must_use]
    pub fn active_workspace_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(
            &self.active_workspace,
            usize::from(self.active_workspace_len),
        )
    }

    /// Stage clipboard/paste input into `DraftState` safely (multi-line never auto-executes).
    pub fn feed_paste_text(&mut self, text: &str) -> crate::completion::draft_drawer::PasteOutcome {
        let out = self.draft.stage_paste(text);
        self.redraw_active_prompt();
        out
    }

    /// Explicitly select a job owned by the active session for `Ctrl+C` cancellation.
    pub fn select_job_for_cancel(&mut self, job_id: Option<u32>) {
        self.selected_job_id = job_id;
    }

    /// Switch client theme preset live at runtime while preserving windowed top chrome inset.
    pub fn set_theme_preset(&mut self, preset: os_abi::color_abi::ConsoleThemePreset) {
        let prev_pad_y = self.theme.pad_y_px;
        let mut next = os_gfx_raster::client_palette_by_preset(preset);
        if prev_pad_y > next.pad_y_px {
            next.pad_y_px = prev_pad_y;
        }
        self.theme = next;
        self.needs_backdrop_flush = true;
        self.grid.mark_all_dirty();
    }

    #[inline(always)]
    #[must_use]
    pub const fn theme_preset_id(&self) -> u16 {
        self.theme.preset_id
    }

    /// Consume the one-shot full-screen backdrop repaint flag (e.g. after runtime theme change).
    pub fn take_needs_backdrop_flush(&mut self) -> bool {
        core::mem::replace(&mut self.needs_backdrop_flush, false)
    }

    #[inline(always)]
    #[must_use]
    pub const fn scrollbar_visibility(&self) -> ScrollbarVisibility {
        self.scrollbar_vis
    }

    pub fn set_scrollbar_autohide_ticks(&mut self, ticks: u64) {
        self.scrollbar_autohide_ticks = ticks.max(1);
    }

    /// Optional timer deadline ONLY while `Transient` (`None` in `Hidden`/`PinnedHistory` -> 0 wakeups).
    #[inline(always)]
    #[must_use]
    pub const fn next_scrollbar_deadline_tick(&self) -> Option<u64> {
        match self.scrollbar_vis {
            ScrollbarVisibility::Transient { hide_at_tick } => Some(hide_at_tick),
            ScrollbarVisibility::Hidden | ScrollbarVisibility::PinnedHistory => None,
        }
    }

    /// Advance transient scrollbar auto-hide state; returns `true` when transitioning to `Hidden`.
    pub fn tick_scrollbar_autohide(&mut self, now_tick: u64) -> bool {
        if let ScrollbarVisibility::Transient { hide_at_tick } = self.scrollbar_vis
            && now_tick >= hide_at_tick
        {
            self.scrollbar_vis = ScrollbarVisibility::Hidden;
            return true;
        }
        false
    }

    /// Process one [`os_abi::pointer_abi::PointerEvent`] with explicit monotonic tick for auto-hide.
    pub fn feed_pointer_event_at(
        &mut self,
        ev: os_abi::pointer_abi::PointerEvent,
        now_tick: u64,
    ) -> ConsoleLoopEvent {
        self.last_tick = now_tick;
        if ev.validate().is_err()
            || (ev.focus_generation != 0 && ev.focus_generation < self.focus_generation)
        {
            return ConsoleLoopEvent::NoOp;
        }
        if ev.focus_generation > self.focus_generation {
            self.focus_generation = ev.focus_generation;
        }
        if ev.wheel_v != 0 {
            let detents: i16 = if (ev.flags & os_abi::pointer_abi::PTR_FLAG_HIGH_RES_WHEEL) != 0 {
                // Normalize Linux/VirtIO 1/120 high-res wheel units with remainder retention.
                self.wheel_hi_res_rem = self.wheel_hi_res_rem.saturating_add(i32::from(ev.wheel_v));
                let d = (self.wheel_hi_res_rem / 120).clamp(-24, 24);
                self.wheel_hi_res_rem %= 120;
                d as i16
            } else {
                self.wheel_hi_res_rem = 0;
                ev.wheel_v.clamp(-24, 24)
            };
            if detents != 0 && self.scroll_by_delta_at(detents.saturating_mul(3), now_tick) {
                return ConsoleLoopEvent::Edited;
            }
        }
        ConsoleLoopEvent::NoOp
    }

    /// Process one [`os_abi::pointer_abi::PointerEvent`] using the last observed console tick.
    pub fn feed_pointer_event(
        &mut self,
        ev: os_abi::pointer_abi::PointerEvent,
    ) -> ConsoleLoopEvent {
        self.feed_pointer_event_at(ev, self.last_tick)
    }

    /// Enqueue a critically-damped Q16.16 smooth wheel glide impulse (paired with [`Self::step_wheel_glide`]).
    pub fn enqueue_wheel_glide_rows(&mut self, delta_rows: i16) {
        self.wheel_glide.add_impulse_rows(delta_rows);
    }

    /// Advance the Q16.16 scroll glide integrator by `dt_ms` and apply any whole-row delta to viewport.
    pub fn step_wheel_glide(&mut self, dt_ms: u16, now_tick: u64, reduced_motion: bool) -> bool {
        let rows = self.wheel_glide.step_frame(dt_ms, reduced_motion);
        rows != 0 && self.scroll_by_delta_at(rows, now_tick)
    }

    /// Defer redundant per-keystroke prompt repaints while draining an `InputRing` burst.
    pub fn begin_input_batch(&mut self) {
        self.in_input_batch = true;
    }

    /// Flush any deferred prompt repaint once at the end of an `InputRing` burst.
    pub fn end_input_batch(&mut self) {
        self.in_input_batch = false;
        if self.prompt_dirty {
            self.prompt_dirty = false;
            self.redraw_active_prompt();
        }
    }

    #[inline]
    pub(crate) fn schedule_prompt_redraw(&mut self) {
        if self.in_input_batch {
            self.prompt_dirty = true;
        } else {
            self.redraw_active_prompt();
        }
    }

    /// Handle scroll navigation keys (`PageUp`/`PageDown`/`Shift+Up/Down`/`Ctrl+Home/End`).
    pub(crate) fn try_handle_scroll_key(
        &mut self,
        ev: os_abi::input_abi::KeyEvent,
        now_tick: u64,
    ) -> Option<ConsoleLoopEvent> {
        use os_abi::constants::{
            KEY_DOWN, KEY_END, KEY_HOME, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP, KEY_UP,
        };
        let half = (self.grid.scroll_rows() / 2).max(1) as i16;
        let changed = if ev.keycode == KEY_PGUP {
            self.scroll_by_delta_at(half, now_tick)
        } else if ev.keycode == KEY_PGDN {
            self.scroll_by_delta_at(-half, now_tick)
        } else if (ev.modifiers & KEY_MOD_SHIFT) != 0 && ev.keycode == KEY_UP {
            self.scroll_by_delta_at(1, now_tick)
        } else if (ev.modifiers & KEY_MOD_SHIFT) != 0 && ev.keycode == KEY_DOWN {
            self.scroll_by_delta_at(-1, now_tick)
        } else if (ev.modifiers & KEY_MOD_CTRL) != 0 && ev.keycode == KEY_HOME {
            self.set_scroll_offset_at(usize::MAX, now_tick)
        } else if ((ev.modifiers & KEY_MOD_CTRL) != 0 && ev.keycode == KEY_END)
            || (self.scroll_offset > 0 && ev.keycode == KEY_END)
        {
            self.snap_to_bottom()
        } else {
            return None;
        };
        Some(if changed {
            ConsoleLoopEvent::Edited
        } else {
            ConsoleLoopEvent::NoOp
        })
    }

    /// Current scrollback offset (`0` = live bottom view, `> 0` = lines scrolled up into history).
    #[inline(always)]
    #[must_use]
    pub const fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    /// Number of compressed lines currently retained across cold LZ77 + hot RLE tiers.
    #[inline(always)]
    #[must_use]
    pub const fn scrollback_len(&self) -> usize {
        self.cold_history
            .total_lines()
            .saturating_add(self.scrollback.len())
    }

    /// Advance the live grid by one line, archiving evicted top rows through hot RLE -> cold LZ77.
    /// While anchored in scrollback history (`scroll_offset > 0`), preserves the user's current
    /// reading position (`scroll_offset += 1` whenever a live line enters scrollback) and ALWAYS
    /// clamps `scroll_offset <= scrollback_len()` even if `ColdHistoryArchive` evicted an old block.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn newline_scrolled(&mut self) -> usize {
        self.abs_line_counter = self.abs_line_counter.saturating_add(1);
        let prev_tail = self.scrollback.tail;
        let Self {
            grid,
            scrollback,
            cold_history,
            ..
        } = self;
        let row = newline_scrolled_parts(grid, scrollback, cold_history);
        let new_sb = self.scrollback_len();
        if self.scroll_offset > 0 {
            if self.scrollback.tail != prev_tail {
                self.scroll_offset = self.scroll_offset.saturating_add(1);
            }
            self.scroll_offset = self.scroll_offset.min(new_sb);
            self.unread_live_lines = self.unread_live_lines.saturating_add(1);
            if self.scroll_offset == 0 {
                self.unread_live_lines = 0;
            }
            self.paint_pinned_status_bar();
        }
        row
    }

    /// Re-clamp `scroll_offset` after external history trimming (`MAILBOX_EVENT_MEM_TRIM`).
    pub fn clamp_scroll_offset(&mut self) {
        let max_off = self.scrollback_len();
        if self.scroll_offset > max_off {
            self.scroll_offset = max_off;
            if self.scroll_offset == 0 {
                self.unread_live_lines = 0;
            }
            self.grid.invalidate_committed_hashes_scroll_region();
            self.grid.mark_all_dirty();
            self.paint_pinned_status_bar();
        }
    }

    /// Scroll history viewport by `delta` lines with explicit tick for transient auto-hide.
    pub fn scroll_by_delta_at(&mut self, delta: i16, now_tick: u64) -> bool {
        let max_off = self.scrollback_len();
        let next = if delta >= 0 {
            self.scroll_offset
                .saturating_add(delta as usize)
                .min(max_off)
        } else {
            self.scroll_offset
                .saturating_sub(delta.unsigned_abs() as usize)
        };
        self.set_scroll_offset_at(next, now_tick)
    }

    /// Scroll history viewport by `delta` lines (`> 0` up into history, `< 0` down toward live).
    pub fn scroll_by_delta(&mut self, delta: i16) -> bool {
        self.scroll_by_delta_at(delta, self.last_tick)
    }

    /// Jump to `offset` lines back in history, updating auto-hide visibility (`PinnedHistory`/`Transient`).
    pub fn set_scroll_offset_at(&mut self, offset: usize, now_tick: u64) -> bool {
        let clamped = offset.min(self.scrollback_len());
        if clamped == self.scroll_offset {
            return false;
        }
        if clamped > 0 && self.drawer_overlay_rows > 0 {
            self.restore_drawer_overlay();
        }
        let prev_offset = self.scroll_offset;
        let was_scrolled = prev_offset > 0;
        self.scroll_offset = clamped;
        if clamped == 0 {
            self.unread_live_lines = 0;
        }
        let sr = self.grid.scroll_rows() as u16;
        let cm = self.grid.cell_metrics();
        self.scroll_canvas.reset_geometry(
            self.theme.pad_y_px,
            sr.saturating_mul(cm.cell_h),
            cm.cell_h,
        );
        let delta_i = (prev_offset as isize)
            .saturating_sub(clamped as isize)
            .clamp(i16::MIN as isize, i16::MAX as isize) as i16;
        let _ = self.scroll_canvas.scroll_by(delta_i, sr);
        self.warm_cold_history_for_viewport();
        self.scrollbar_vis = if clamped > 0 {
            ScrollbarVisibility::PinnedHistory
        } else if was_scrolled {
            ScrollbarVisibility::Transient {
                hide_at_tick: now_tick.saturating_add(self.scrollbar_autohide_ticks),
            }
        } else {
            ScrollbarVisibility::Hidden
        };
        self.grid.cursor_visible = clamped == 0;
        self.grid.invalidate_committed_hashes_scroll_region();
        self.grid.mark_scroll_region_dirty();
        self.paint_pinned_status_bar();
        true
    }

    /// Jump directly to `offset` lines back in history (`0` = live bottom, `usize::MAX` = oldest top).
    pub fn set_scroll_offset(&mut self, offset: usize) -> bool {
        self.set_scroll_offset_at(offset, self.last_tick)
    }

    /// Snap immediately back to live bottom (`scroll_offset = 0`) and hide scrollbar immediately.
    pub fn snap_to_bottom(&mut self) -> bool {
        self.wheel_glide.reset();
        let changed = self.set_scroll_offset_at(0, self.last_tick);
        self.scrollbar_vis = ScrollbarVisibility::Hidden;
        changed
    }

    /// Read cell `(glyph, fg, bg)` from the currently visible viewport (respecting `scroll_offset`).
    #[must_use]
    pub fn cell_at_view(&self, vis_row: usize, col: usize) -> Option<(u16, u8, u8)> {
        if self.scroll_offset == 0 || vis_row >= self.grid.scroll_rows() {
            return self.grid.cell_at(vis_row, col);
        }
        if col >= self.grid.visible_cols() {
            return None;
        }
        let sb_len = self.scrollback_len();
        let logical = sb_len
            .saturating_add(vis_row)
            .saturating_sub(self.scroll_offset);
        if logical < sb_len {
            let mut row_buf = [PackedCell::SPACE_DEFAULT; COLS];
            let ok = self.decode_history_line(logical, &mut row_buf[..self.grid.visible_cols()]);
            ok.then(|| {
                let c = row_buf[col];
                (c.glyph(), c.fg(), c.bg())
            })
        } else {
            self.grid.cell_at(logical - sb_len, col)
        }
    }
}
