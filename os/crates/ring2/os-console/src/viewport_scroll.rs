//! Scrollback navigation, pixel-exact right-margin scrollbar metrics, and band-staged
//! history/live viewport rasterization for [`InteractiveConsole`] (`<= 450` lines, 0 heap).

use os_abi::color_abi::PAL_BG;
use os_abi::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use os_abi::display_abi::{DirtyRectV2, PackedCell, PackedGridBandParams, ScrollbarMetrics};

use crate::interactive_console::InteractiveConsole;
use crate::l0_renderer::{coalesce_dirty_rects, rasterize_l0_packed_band};

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Update active session workspace name displayed in the OCap prompt URI (`kern.ns://s{id}/{ws}`).
    pub fn set_active_workspace(&mut self, name: &str) {
        let trimmed = name.trim();
        let src = if trimmed.is_empty() {
            b"workspace".as_slice()
        } else {
            trimmed.as_bytes()
        };
        let n = os_abi::utf8::floor_char_boundary(src, self.active_workspace.len());
        self.active_workspace.fill(0);
        self.active_workspace[..n].copy_from_slice(&src[..n]);
        self.active_workspace_len = n as u8;
    }

    #[must_use]
    pub fn active_workspace_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(
            &self.active_workspace,
            usize::from(self.active_workspace_len),
        )
    }

    /// Stage clipboard/paste input into `DraftState` safely (multi-line never auto-executes).
    pub fn feed_paste_text(&mut self, text: &str) -> crate::draft_drawer::PasteOutcome {
        let out = self.draft.stage_paste(text);
        self.redraw_active_prompt();
        out
    }

    /// Explicitly select a job owned by the active session for `Ctrl+C` cancellation.
    pub fn select_job_for_cancel(&mut self, job_id: Option<u32>) {
        self.selected_job_id = job_id;
    }

    /// Switch client theme preset live at runtime and mark the whole grid dirty for recolor.
    pub fn set_theme_preset(&mut self, preset: os_abi::color_abi::ConsoleThemePreset) {
        self.theme = os_abi::color_abi::ClientPaletteV2::by_preset(preset);
        self.grid.mark_all_dirty();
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
        ev: os_abi::input_abi::KeyEventV2,
    ) -> Option<crate::headless_session::ConsoleLoopEvent> {
        use crate::headless_session::ConsoleLoopEvent;
        use os_abi::constants::{
            KEY_DOWN, KEY_END, KEY_HOME, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP, KEY_UP,
        };
        let half = (self.grid.scroll_rows() / 2).max(1) as i16;
        let changed = if ev.keycode == KEY_PGUP {
            self.scroll_by_delta(half)
        } else if ev.keycode == KEY_PGDN {
            self.scroll_by_delta(-half)
        } else if (ev.modifiers & KEY_MOD_SHIFT) != 0 && ev.keycode == KEY_UP {
            self.scroll_by_delta(1)
        } else if (ev.modifiers & KEY_MOD_SHIFT) != 0 && ev.keycode == KEY_DOWN {
            self.scroll_by_delta(-1)
        } else if (ev.modifiers & KEY_MOD_CTRL) != 0 && ev.keycode == KEY_HOME {
            self.set_scroll_offset(usize::MAX)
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

    /// Number of compressed lines currently retained in [`ScrollbackRing`].
    #[inline(always)]
    #[must_use]
    pub const fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Advance the live grid by one line, archiving any evicted top row into `self.scrollback`.
    pub(crate) fn newline_scrolled(&mut self) -> usize {
        let Self {
            grid, scrollback, ..
        } = self;
        grid.newline_with(PAL_BG, |evicted| scrollback.push_row(evicted, PAL_BG))
    }

    /// Scroll the live grid up by one row, archiving the evicted top row into `self.scrollback`.
    pub(crate) fn scroll_up_one_scrolled(&mut self) {
        let Self {
            grid, scrollback, ..
        } = self;
        grid.scroll_up_one_with(PAL_BG, |evicted| scrollback.push_row(evicted, PAL_BG));
    }

    /// Scroll history viewport by `delta` lines (`> 0` scrolls up into history, `< 0` down toward live).
    /// Also serves as the hardware-neutral hook for future PS/2 IntelliMouse / virtio-input scroll wheels.
    pub fn scroll_by_delta(&mut self, delta: i16) -> bool {
        let max_off = self.scrollback.len();
        let next = if delta >= 0 {
            self.scroll_offset
                .saturating_add(delta as usize)
                .min(max_off)
        } else {
            self.scroll_offset
                .saturating_sub(delta.unsigned_abs() as usize)
        };
        self.set_scroll_offset(next)
    }

    /// Jump directly to `offset` lines back in history (`0` = live bottom, `usize::MAX` = oldest top).
    pub fn set_scroll_offset(&mut self, offset: usize) -> bool {
        let clamped = offset.min(self.scrollback.len());
        if clamped == self.scroll_offset {
            return false;
        }
        self.scroll_offset = clamped;
        self.grid.cursor_visible = clamped == 0;
        self.grid.mark_scroll_region_dirty();
        self.paint_pinned_status_bar();
        true
    }

    /// Snap immediately back to live bottom (`scroll_offset = 0`) when the operator starts typing.
    pub fn snap_to_bottom(&mut self) -> bool {
        self.set_scroll_offset(0)
    }

    /// Read cell `(glyph, fg, bg)` from the currently visible viewport (respecting `scroll_offset`).
    #[must_use]
    pub fn cell_at_view(&self, vis_row: usize, col: usize) -> Option<(u16, u8, u8)> {
        let sr = self.grid.scroll_rows();
        if self.scroll_offset == 0 || vis_row >= sr {
            return self.grid.cell_at(vis_row, col);
        }
        if col >= self.grid.visible_cols() {
            return None;
        }
        let sb_len = self.scrollback.len();
        let logical = sb_len
            .saturating_add(vis_row)
            .saturating_sub(self.scroll_offset);
        if logical < sb_len {
            let mut row_buf = [PackedCell::SPACE_DEFAULT; COLS];
            if self
                .scrollback
                .decode_line(logical, &mut row_buf[..self.grid.visible_cols()])
            {
                let c = row_buf[col];
                return Some((c.glyph(), c.fg(), c.bg()));
            }
            None
        } else {
            self.grid.cell_at(logical - sb_len, col)
        }
    }

    /// Compute pixel-exact right-margin scrollbar metrics inside the unused right `pad_x` gutter
    /// (zero text columns lost; strictly above the bottom breathing gap & status bar).
    #[must_use]
    pub fn compute_scrollbar_metrics(&self, fb_width: u16, fb_height: u16) -> ScrollbarMetrics {
        let pad_x = usize::from(self.theme.pad_x_px);
        let pad_y = usize::from(self.theme.pad_y_px);
        let text_right = pad_x + self.grid.visible_cols() * usize::from(UI_GLYPH_WIDTH_PX);
        let fb_w = usize::from(fb_width);
        let fb_h = usize::from(fb_height);
        let right_margin = fb_w.saturating_sub(text_right);
        let track_h = (self.grid.scroll_rows() * usize::from(UI_GLYPH_HEIGHT_PX))
            .min(fb_h.saturating_sub(pad_y));
        if right_margin < 8 || track_h < 32 {
            return ScrollbarMetrics::default();
        }
        let track_w = 6usize;
        let track_x = (text_right + (right_margin - track_w) / 2) & !1usize;
        let vis = self.grid.scroll_rows().max(1);
        let sb_len = self.scrollback.len();
        let total = vis.saturating_add(sb_len);
        let thumb_h = ((track_h * vis) / total.max(1)).clamp(24.min(track_h), track_h);
        let top_line = sb_len.saturating_sub(self.scroll_offset);
        let thumb_y = pad_y
            + ((track_h - thumb_h) * top_line)
                .checked_div(sb_len)
                .unwrap_or(0);
        ScrollbarMetrics {
            track_x: track_x as u16,
            track_y: pad_y as u16,
            track_w: track_w as u16,
            track_h: track_h as u16,
            thumb_y: thumb_y as u16,
            thumb_h: thumb_h as u16,
            active_scroll: self.scroll_offset > 0,
            visible: true,
        }
    }

    /// Compute the pixel vertical bounding span `[y0, y1)` of all dirty content (grid + scrollbar).
    /// Returns `None` if nothing changed since the previous committed frame.
    #[must_use]
    pub fn dirty_pixel_bounds(
        &self,
        fb_width: u16,
        fb_height: u16,
        force_scrollbar: bool,
    ) -> Option<(u16, u16, Option<ScrollbarMetrics>)> {
        let sb = self.compute_scrollbar_metrics(fb_width, fb_height);
        let sb_dirty = sb.visible && (force_scrollbar || sb != self.last_scrollbar);
        let sb_opt = sb_dirty.then_some(sb);

        let mut min_y = u16::MAX;
        let mut max_y = 0u16;
        let pad_y = self.theme.pad_y_px;
        let gh = UI_GLYPH_HEIGHT_PX;
        let mut m = self.grid.dirty_rows();
        while m != 0 {
            let r = m.trailing_zeros() as u16;
            m &= m - 1;
            let y0 = pad_y.saturating_add(r.saturating_mul(gh));
            let y1 = y0.saturating_add(gh).min(fb_height);
            if y0 < y1 {
                min_y = min_y.min(y0);
                max_y = max_y.max(y1);
            }
        }
        if let Some(s) = sb_opt {
            min_y = min_y.min(s.track_y);
            max_y = max_y.max(s.track_y.saturating_add(s.track_h).min(fb_height));
        }
        if min_y < max_y {
            Some((min_y, max_y, sb_opt))
        } else {
            None
        }
    }

    /// Latch scrollbar metrics after all bands for the current frame have been committed.
    pub fn mark_scrollbar_committed(&mut self, sb: ScrollbarMetrics) {
        self.last_scrollbar = sb;
    }

    /// Rasterize dirty grid rows (both live `scroll_offset == 0` and compressed history views
    /// `scroll_offset > 0`) plus optional right-margin scrollbar into a Domain E band buffer.
    // ALLOW_REASON: bare-metal band rasterizer forwards scalar framebuffer geometry without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn rasterize_viewport_band(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        band_y_origin: u16,
        band_height_px: u16,
        pixel_format: u16,
        scrollbar: Option<ScrollbarMetrics>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRectV2],
    ) -> (usize, u64) {
        if self.scroll_offset == 0 {
            let params = self.grid.packed_band_params(
                fb_width,
                fb_height,
                fb_stride,
                band_y_origin,
                band_height_px,
                pixel_format,
                self.theme,
            );
            return rasterize_l0_packed_band(&params, scrollbar, pixels, out_rects);
        }
        // History view (`scroll_offset > 0`): stream each dirty row through a 1-row stack buffer
        // (`0` persistent RAM overhead) while hiding the editing cursor.
        let mut raw_rects = [DirtyRectV2::default(); 64];
        let mut raw_n = 0usize;
        let mut total_px = 0u64;
        let vc = self.grid.visible_cols();
        let vr = self.grid.visible_rows();
        let sr = self.grid.scroll_rows();
        let sb_len = self.scrollback.len();
        let mut row_buf = [PackedCell::SPACE_DEFAULT; COLS];
        let mut single_span = [(0u8, 0u8); ROWS];
        let mut m = self.grid.dirty_rows();
        while m != 0 {
            let r = m.trailing_zeros() as usize;
            m &= m - 1;
            if r >= vr {
                continue;
            }
            let Some(span) = self.grid.dirty_span(r) else {
                continue;
            };
            single_span[r] = span;
            let row_slice: &[PackedCell] = if r < sr {
                let logical = sb_len.saturating_add(r).saturating_sub(self.scroll_offset);
                if logical < sb_len {
                    let _ = self.scrollback.decode_line(logical, &mut row_buf[..vc]);
                    &row_buf[..vc]
                } else {
                    self.grid.row_cells(logical - sb_len)
                }
            } else {
                self.grid.status_bar_cells()
            };
            let params = PackedGridBandParams {
                cols: vc,
                visible_cols: vc,
                visible_rows: vr,
                scroll_rows: sr,
                ring_rows: 1,
                ring_top: 0,
                dirty_rows: 1u64 << r,
                dirty_spans: &single_span,
                cells: row_slice,
                status_bar: self.grid.status_bar_cells(),
                cursor_col: 0,
                cursor_row: 0,
                cursor_visible: false,
                divider_above_status: self.grid.reserved_bottom_rows() >= 2,
                fb_width,
                fb_height,
                fb_stride,
                band_y_origin,
                band_height_px,
                pixel_format,
                theme: self.theme,
            };
            let mut tmp = [DirtyRectV2::default(); 2];
            let (rn, px) = rasterize_l0_packed_band(&params, None, pixels, &mut tmp);
            total_px = total_px.saturating_add(px);
            for rect in tmp.iter().take(rn) {
                if raw_n < raw_rects.len() {
                    raw_rects[raw_n] = *rect;
                    raw_n += 1;
                }
            }
        }
        if let Some(sb) = scrollbar
            && let Some(rect) = crate::l0_renderer::rasterize_l0_scrollbar_only(
                sb,
                band_y_origin,
                band_height_px,
                fb_width,
                fb_height,
                fb_stride,
                pixel_format,
                self.theme,
                pixels,
            )
        {
            total_px = total_px.saturating_add(u64::from(rect.width) * u64::from(rect.height));
            if raw_n < raw_rects.len() {
                raw_rects[raw_n] = rect;
                raw_n += 1;
            }
        }
        (
            coalesce_dirty_rects(&raw_rects[..raw_n], out_rects),
            total_px,
        )
    }
}

pub(crate) const fn principal_label(kind: u8) -> &'static str {
    match kind {
        os_abi::constants::SVC_PRINCIPAL_HUMAN_CLI => "human",
        os_abi::constants::SVC_PRINCIPAL_AI_AGENT => "agent",
        os_abi::constants::SVC_PRINCIPAL_DAEMON_USER => "daemon",
        os_abi::constants::SVC_PRINCIPAL_DAEMON_SYS => "sysd",
        os_abi::constants::SVC_PRINCIPAL_KERNEL_SERVICE => "svc",
        os_abi::constants::SVC_PRINCIPAL_USER_APP => "app",
        os_abi::constants::SVC_PRINCIPAL_AUTOMATION => "auto",
        _ => "scope",
    }
}

pub(crate) const fn tier_envelope_label(max_tier: u8) -> (&'static str, u8) {
    match max_tier {
        0 => ("T0-RO", os_abi::color_abi::PAL_PROMPT_OK),
        1 => ("T0..T1", os_abi::color_abi::PAL_TOK_PARAM),
        _ => ("T0..T2", os_abi::color_abi::PAL_TOK_PARAM),
    }
}

pub(crate) fn format_epoch_tag(epoch: u64, buf: &mut [u8; 24]) -> &str {
    buf[..3].copy_from_slice(b"ep:");
    let n = os_abi::ascii_fmt::write_u64_dec_slice(epoch, &mut buf[3..]);
    os_abi::utf8::str_from_fixed(buf, 3 + n)
}
