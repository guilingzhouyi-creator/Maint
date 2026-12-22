//! Pure Ring 2 Layer 0 client cell-grid rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly restricted to [`ClientPaletteV2`] (`0..=20`) resolved through pre-encoded LUTs
//! matching [`ClientColorResolver::resolve_pair`] — NEVER references [`os_abi::TrustedPaletteV2`],
//! Layer 2 approval overlays, or Ring 1 `os-svc-compositor`.

use os_abi::color_abi::ClientPaletteV2;
use os_abi::display_abi::{
    DirtyRectV2, DirtyRowMask128, PackedCell, PackedGridBandParams, ScrollbarDrawOp,
    ScrollbarMetrics, viewport_row_y_bounds,
};
use os_abi::display_geom::{
    coalesce_dirty_rects as abi_coalesce_dirty_rects,
    coalesce_dirty_rects_exact as abi_coalesce_dirty_rects_exact, erase_rect_band,
    rasterize_packed_grid_band, rasterize_scrollbar_band,
};

use crate::terminal_grid::TerminalGridSoA;
use crate::viewport_scroll::{DEFAULT_SCROLLBAR_AUTOHIDE_TICKS, ScrollbarVisibility};

/// Coalesce dirty row rectangles into a bounded set of frame blits (merges adjacent matching spans).
pub fn coalesce_dirty_rects(src: &[DirtyRectV2], out: &mut [DirtyRectV2]) -> usize {
    abi_coalesce_dirty_rects(src, out)
}

/// Lossless exact coalescer for ephemeral band-staged surfaces (0 unrasterized pixel leakage).
pub fn coalesce_dirty_rects_exact(src: &[DirtyRectV2], out: &mut [DirtyRectV2]) -> usize {
    abi_coalesce_dirty_rects_exact(src, out).0
}

/// Dirty-row band clustering jump: find next band `(y0, h)` >= `after_y` covering dirty rows/scrollbar.
// ALLOW_REASON: bare-metal band scheduler forwards scalar viewport bounds without heap structs.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn next_dirty_band_span(
    dirty_rows: DirtyRowMask128,
    visible_rows: usize,
    has_status_bar: bool,
    pad_y: u16,
    after_y: u16,
    band_h: u16,
    fb_height: u16,
    sb_op: ScrollbarDrawOp,
) -> Option<(u16, u16)> {
    if after_y >= fb_height || band_h == 0 {
        return None;
    }
    let mut next_y = u16::MAX;
    let mut m = dirty_rows;
    while let Some(r) = m.pop_next() {
        let (ry0, ry1, _) =
            viewport_row_y_bounds(r, visible_rows, has_status_bar, pad_y, fb_height);
        if ry1 > after_y && ry0 < ry1 {
            next_y = next_y.min(ry0.max(after_y));
        }
    }
    if let Some(sr) = sb_op.rect() {
        let sy1 = sr.y.saturating_add(sr.height).min(fb_height);
        if sy1 > after_y && sr.y < fb_height {
            next_y = next_y.min(sr.y.max(after_y));
        }
    }
    (next_y < fb_height).then(|| (next_y, band_h.min(fb_height - next_y)))
}

/// Band-staged Layer 0 packed-cell grid + optional right-margin scrollbar draw/erase rasterizer.
// ALLOW_REASON: bare-metal band rasterizer forwards scalar framebuffer geometry without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_l0_packed_band(
    params: &PackedGridBandParams<'_>,
    scrollbar_op: ScrollbarDrawOp,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    let mut raw_rects = [DirtyRectV2::default(); 64];
    let (mut raw_count, mut px_count) = if !params.dirty_rows.is_empty() {
        rasterize_packed_grid_band(params, pixels, &mut raw_rects)
    } else {
        (0, 0)
    };
    if let Some(sb_rect) = rasterize_l0_scrollbar_op(
        scrollbar_op,
        params.band_y_origin,
        params.band_height_px,
        params.fb_width,
        params.fb_height,
        params.fb_stride,
        params.pixel_format,
        params.theme,
        pixels,
    ) {
        px_count = px_count.saturating_add(u64::from(sb_rect.width) * u64::from(sb_rect.height));
        if raw_count < raw_rects.len() {
            raw_rects[raw_count] = sb_rect;
            raw_count += 1;
        }
    }
    (
        coalesce_dirty_rects_exact(&raw_rects[..raw_count], out_rects),
        px_count,
    )
}

/// Rasterize or erase the right-margin scrollbar inside `[band_y_origin, band_y_origin + band_h)`.
// ALLOW_REASON: thin wrapper forwarding scalar band arguments without heap allocation.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_l0_scrollbar_op(
    op: ScrollbarDrawOp,
    band_y_origin: u16,
    band_height_px: u16,
    fb_width: u16,
    fb_height: u16,
    fb_stride: usize,
    pixel_format: u16,
    theme: ClientPaletteV2,
    pixels: &mut [u32],
) -> Option<DirtyRectV2> {
    match op {
        ScrollbarDrawOp::None => None,
        ScrollbarDrawOp::Draw(sb) => rasterize_scrollbar_band(
            sb,
            band_y_origin,
            band_height_px,
            fb_width,
            fb_height,
            fb_stride,
            pixel_format,
            theme,
            pixels,
        ),
        ScrollbarDrawOp::Erase(rect) => erase_rect_band(
            rect,
            band_y_origin,
            band_height_px,
            fb_width,
            fb_height,
            fb_stride,
            pixel_format,
            theme,
            pixels,
        ),
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> TerminalGridSoA<COLS, ROWS, CELLS> {
    /// Compute 32-bit FNV-1a row hash including active cursor column so cursor moves never prune.
    #[must_use]
    pub fn compute_row_hash(&self, vis_row: usize) -> u32 {
        if vis_row >= self.visible_rows() {
            return 1;
        }
        let mut h = 0x811C_9DC5u32;
        if self.is_breathing_gap_row(vis_row) {
            h = (h ^ PackedCell::SPACE_DEFAULT.0).wrapping_mul(0x0100_0193);
        } else {
            for &cell in self.row_cells(vis_row) {
                h = (h ^ cell.0).wrapping_mul(0x0100_0193);
            }
            if !self.is_status_bar_row(vis_row)
                && self.cursor_visible
                && vis_row == usize::from(self.cursor_row)
            {
                h = (h ^ (0x8000_0000u32 | u32::from(self.cursor_col))).wrapping_mul(0x0100_0193);
            }
        }
        if h == 0 { 1 } else { h }
    }

    #[inline(always)]
    pub(crate) fn active_cursor_pos(&self) -> Option<(u16, u16)> {
        if self.cursor_visible
            && usize::from(self.cursor_row) < self.scroll_rows()
            && usize::from(self.cursor_col) < self.visible_cols()
        {
            Some((self.cursor_row, self.cursor_col))
        } else {
            None
        }
    }

    /// Frame-level cursor damage closure: auto-marks both previous and new cursor cells dirty.
    pub fn prepare_frame_damage(&mut self) {
        let cur = self.active_cursor_pos();
        if cur != self.last_committed_cursor {
            for pos in [self.last_committed_cursor, cur].into_iter().flatten() {
                let (r, c) = (usize::from(pos.0), usize::from(pos.1));
                if r < self.visible_rows() {
                    self.committed_row_hashes[r] = 0;
                    self.mark_dirty_span(r, c, c);
                }
            }
        }
    }

    /// Prune unchanged dirty rows after running cursor damage closure.
    pub fn prune_unchanged_dirty_rows(&mut self) -> usize {
        self.prepare_frame_damage();
        let mut skipped = 0usize;
        let mut m = self.dirty_rows;
        while let Some(r) = m.pop_next() {
            if r < ROWS {
                let prev = self.committed_row_hashes[r];
                if prev != 0 && self.compute_row_hash(r) == prev {
                    self.dirty_rows.clear(r);
                    self.dirty_spans[r] = (0xFF, 0);
                    self.row_hash_skips = self.row_hash_skips.saturating_add(1);
                    skipped += 1;
                }
            }
        }
        skipped
    }

    // ALLOW_REASON: zero-alloc viewport parameter builder forwards scalar framebuffer geometry.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn packed_band_params(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        band_y_origin: u16,
        band_height_px: u16,
        pixel_format: u16,
        theme: ClientPaletteV2,
    ) -> PackedGridBandParams<'_> {
        PackedGridBandParams {
            cols: COLS,
            visible_cols: self.visible_cols(),
            visible_rows: self.visible_rows(),
            scroll_rows: self.scroll_rows(),
            ring_rows: ROWS,
            ring_top: usize::from(self.ring_top),
            dirty_rows: self.dirty_rows,
            dirty_spans: &self.dirty_spans,
            cells: &self.cells,
            status_bar: &self.status_bar,
            cursor_col: usize::from(self.cursor_col),
            cursor_row: usize::from(self.cursor_row),
            cursor_visible: self.cursor_visible,
            divider_above_status: self.reserved_bottom_rows >= 2,
            fb_width,
            fb_height,
            fb_stride,
            band_y_origin,
            band_height_px,
            pixel_format,
            theme,
        }
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    crate::interactive_console::InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Pure all-zero const initializer for true `.bss` (`SHT_NOBITS`) placement via
    /// `os_user_rt::StaticBssSlot::new` (`0` ELF `.data`/`.rodata` bytes, `0` stack copy).
    pub const ZERO: Self = {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        Self {
            catalog: crate::viewport_scroll::BssSlotOption::none(
                os_abi::catalog_view::CatalogProjectionView::ZERO,
            ),
            user_procmgr: os_user_procmgr::UserProcessManager::ZERO,
            grid: TerminalGridSoA::ZERO,
            scrollback: crate::scrollback::ScrollbackRing::ZERO,
            theme: ClientPaletteV2::ZERO,
            history: crate::console_history::ConsoleHistory::new(),
            stream_consumer: crate::stream_consumer::StreamOutputConsumer::ZERO,
            predict_mode: crate::syntax_predict::PredictionViewMode::Inline,
            draft: crate::draft_drawer::DraftState::new_const(),
            completion_scratch: crate::param_complete::CompletionPlan::empty(),
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: crate::viewport_scroll::BssOption::None,
            active_job_id: None,
            selected_job_id: None,
            active_session_id: 0,
            active_req_seq: 0,
            last_tick: 0,
            principal_kind: 0,
            principal_max_tier: 0,
            held_rights: 0,
            policy_epoch: 0,
            focus_generation: 0,
            last_cmd_ok: false,
            prompt_row: 0,
            listview_drawn_rows: 0,
            active_workspace: [0u8; 24],
            active_workspace_len: 0,
            last_fast_status_seq: 0,
            last_fast_status: os_abi::fast_status::KernelFastStatusSnapshot::ZERO,
            scroll_offset: 0,
            last_scrollbar: ScrollbarMetrics::EMPTY,
            scrollbar_vis: ScrollbarVisibility::Hidden,
            scrollbar_autohide_ticks: 0,
            needs_backdrop_flush: false,
            in_input_batch: false,
            prompt_dirty: false,
        }
    };

    /// Run `f` with an in-place stack-allocated console without ever returning `Self` by value,
    /// eliminating rustc's 2x MIR return-slot stack copy on bounded Ring 2 CPL3 stacks (`0` unsafe).
    #[inline(always)]
    pub fn with_empty<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        let mut this = Self {
            catalog: crate::viewport_scroll::BssSlotOption::none(
                os_abi::catalog_view::CatalogProjectionView::ZERO,
            ),
            user_procmgr: os_user_procmgr::UserProcessManager::new(),
            grid: TerminalGridSoA::ZERO,
            scrollback: crate::scrollback::ScrollbackRing::ZERO,
            theme: ClientPaletteV2::slate_dark(),
            history: crate::console_history::ConsoleHistory::new(),
            stream_consumer: crate::stream_consumer::StreamOutputConsumer::new(
                os_abi::stream_abi::RenderFrameBudget::DEFAULT_INTERACTIVE,
            ),
            predict_mode: crate::syntax_predict::PredictionViewMode::Inline,
            draft: crate::draft_drawer::DraftState::new_const(),
            completion_scratch: crate::param_complete::CompletionPlan::empty(),
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: crate::viewport_scroll::BssOption::None,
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
            last_fast_status: os_abi::fast_status::KernelFastStatusSnapshot::EMPTY,
            scroll_offset: 0,
            last_scrollbar: ScrollbarMetrics::EMPTY,
            scrollbar_vis: ScrollbarVisibility::Hidden,
            scrollbar_autohide_ticks: DEFAULT_SCROLLBAR_AUTOHIDE_TICKS,
            needs_backdrop_flush: false,
            in_input_batch: false,
            prompt_dirty: false,
        };
        this.grid.visible_cols = COLS as u16;
        this.grid.visible_rows = ROWS as u16;
        this.grid.cursor_visible = true;
        this.grid.dirty_spans.fill((0xFF, 0));
        this.grid.status_bar.fill(PackedCell::new(
            0x20,
            os_abi::color_abi::PAL_FG,
            os_abi::color_abi::PAL_LIST_SEL_BG,
            0,
        ));
        this.grid.cells.fill(PackedCell::SPACE_DEFAULT);
        f(&mut this)
    }

    /// Construct an empty const-initialized instance (host tests and `new()`).
    #[must_use]
    pub const fn new_const() -> Self {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        Self {
            catalog: crate::viewport_scroll::BssSlotOption::none(
                os_abi::catalog_view::CatalogProjectionView::ZERO,
            ),
            user_procmgr: os_user_procmgr::UserProcessManager::new(),
            grid: TerminalGridSoA {
                ring_top: 0,
                visible_cols: COLS as u16,
                visible_rows: ROWS as u16,
                reserved_bottom_rows: 0,
                cursor_col: 0,
                cursor_row: 0,
                cursor_visible: true,
                last_committed_cursor: None,
                dirty_rows: DirtyRowMask128::EMPTY,
                dirty_spans: [(0xFF, 0); ROWS],
                row_used_len: [0u8; ROWS],
                committed_row_hashes: [0u32; ROWS],
                row_hash_skips: 0,
                status_bar: [PackedCell::new(
                    0x20,
                    os_abi::color_abi::PAL_FG,
                    os_abi::color_abi::PAL_LIST_SEL_BG,
                    0,
                ); COLS],
                cells: [PackedCell::SPACE_DEFAULT; CELLS],
            },
            scrollback: crate::scrollback::ScrollbackRing {
                descs: [crate::scrollback::ScrollLineDesc {
                    arena_off: 0,
                    byte_len: 0,
                    cell_len: 0,
                    default_bg: os_abi::color_abi::PAL_BG,
                }; crate::scrollback::SCROLLBACK_MAX_LINES],
                arena: [0u8; crate::scrollback::SCROLLBACK_ARENA_BYTES],
                head: 0,
                tail: 0,
                write_pos: 0,
                oldest_byte_pos: 0,
            },
            theme: ClientPaletteV2::slate_dark(),
            history: crate::console_history::ConsoleHistory::new(),
            stream_consumer: crate::stream_consumer::StreamOutputConsumer::new(
                os_abi::stream_abi::RenderFrameBudget::DEFAULT_INTERACTIVE,
            ),
            predict_mode: crate::syntax_predict::PredictionViewMode::Inline,
            draft: crate::draft_drawer::DraftState::new_const(),
            completion_scratch: crate::param_complete::CompletionPlan::empty(),
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: crate::viewport_scroll::BssOption::None,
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
            last_fast_status: os_abi::fast_status::KernelFastStatusSnapshot::EMPTY,
            scroll_offset: 0,
            last_scrollbar: ScrollbarMetrics::EMPTY,
            scrollbar_vis: ScrollbarVisibility::Hidden,
            scrollbar_autohide_ticks: DEFAULT_SCROLLBAR_AUTOHIDE_TICKS,
            needs_backdrop_flush: false,
            in_input_batch: false,
            prompt_dirty: false,
        }
    }
}
