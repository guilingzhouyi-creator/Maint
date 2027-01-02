//! Pure Ring 2 Layer 0 client cell-grid rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//! Strictly restricted to [`ClientPalette`] (`0..=20`); NEVER touches `TrustedPalette` or Layer 2.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ClientPalette, PAL_BG, PAL_FG};
use os_abi::display_abi::{
    DirtyRect, DirtyRowMask128, PackedCell, PackedGridBandParams, ScrollbarDrawOp, ScrollbarMetrics,
};
use os_abi::display_scale::ConsoleCellMetrics;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::stream_abi::RenderFrameBudget;
use os_abi::units::ByteFormatStyle;
use os_gfx_raster::{
    coalesce_dirty_rects as abi_coalesce, coalesce_dirty_rects_exact as abi_coalesce_exact,
    erase_rect_band, rasterize_packed_grid_band, rasterize_scrollbar_band, slate_dark_palette,
    viewport_row_y_bounds,
};
use os_user_procmgr::UserProcessManager;

use crate::completion::draft_drawer::DraftState;
use crate::completion::schema_complete::CompletionPlan;
use crate::completion::syntax_predict::PredictionViewMode;
use crate::render::scrollback::ScrollbackRing;
use crate::render::terminal_grid::TerminalGridSoA;
use crate::render::viewport_scroll::{
    BssOption, BssSlotOption, DEFAULT_SCROLLBAR_AUTOHIDE_TICKS, ScrollbarVisibility,
};
use crate::session::history::ConsoleHistory;
use crate::session::stream_consumer::StreamOutputConsumer;

pub fn coalesce_dirty_rects(src: &[DirtyRect], out: &mut [DirtyRect]) -> usize {
    abi_coalesce(src, out)
}
pub fn coalesce_dirty_rects_exact(src: &[DirtyRect], out: &mut [DirtyRect]) -> usize {
    abi_coalesce_exact(src, out).0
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
    cell_metrics: ConsoleCellMetrics,
) -> Option<(u16, u16)> {
    if after_y >= fb_height || band_h == 0 {
        return None;
    }
    let mut next_y = u16::MAX;
    let mut m = dirty_rows;
    while let Some(r) = m.pop_next() {
        let (ry0, ry1, _) = viewport_row_y_bounds(
            r,
            visible_rows,
            has_status_bar,
            pad_y,
            fb_height,
            cell_metrics,
        );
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
#[cfg_attr(target_os = "none", inline(never))]
pub fn rasterize_l0_packed_band(
    params: &PackedGridBandParams<'_>,
    scrollbar_op: ScrollbarDrawOp,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    let mut raw_rects = [DirtyRect::default(); 64];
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
    y0: u16,
    bh: u16,
    fw: u16,
    fh: u16,
    stride: usize,
    px_fmt: u16,
    theme: ClientPalette,
    pixels: &mut [u32],
) -> Option<DirtyRect> {
    match op {
        ScrollbarDrawOp::None => None,
        ScrollbarDrawOp::Draw(sb) => {
            rasterize_scrollbar_band(sb, y0, bh, fw, fh, stride, px_fmt, theme, pixels)
        }
        ScrollbarDrawOp::Erase(rect) => {
            erase_rect_band(rect, y0, bh, fw, fh, stride, px_fmt, theme, pixels)
        }
    }
}

/// Locate the inclusive dirty column span `(first_col, last_col)` between two `PackedCell` rows
/// using CPL3 AVX2 8-cell comparison (`diff_packed_cells_simd`, zero-XMM scalar fallback on `-sse`).
#[must_use]
pub fn diff_packed_cell_rows_simd(
    prev: &[PackedCell],
    cur: &[PackedCell],
) -> Option<(usize, usize)> {
    let n = prev.len().min(cur.len());
    if n == 0 {
        return None;
    }
    const CHUNK: usize = 64;
    let mut a_buf = [0u32; CHUNK];
    let mut b_buf = [0u32; CHUNK];
    let mut first = usize::MAX;
    let mut last = 0usize;
    let mut base = 0usize;
    while base < n {
        let len = (n - base).min(CHUNK);
        let mut i = 0usize;
        while i < len {
            a_buf[i] = prev[base + i].0;
            b_buf[i] = cur[base + i].0;
            i += 1;
        }
        if let Some((lo, hi)) =
            os_arch_x86_64::simd::diff_packed_cells_simd(&a_buf[..len], &b_buf[..len])
        {
            first = first.min(base + lo);
            last = base + hi;
        }
        base += len;
    }
    (first <= last).then_some((first, last))
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize> TerminalGridSoA<COLS, ROWS, CELLS> {
    /// Compute 32-bit FNV-1a row hash bounded to `row_used_len` + cursor col (2-cell SWAR pairs).
    #[must_use]
    pub fn compute_row_hash(&self, vis_row: usize) -> u32 {
        if vis_row >= self.visible_rows() {
            return 1;
        }
        let mut h = 0x811C_9DC5u32;
        if self.is_breathing_gap_row(vis_row) {
            h = (h ^ PackedCell::SPACE_DEFAULT.0).wrapping_mul(0x0100_0193);
        } else {
            let cells: &[PackedCell] = if self.is_status_bar_row(vis_row) {
                self.status_bar_cells()
            } else {
                let phys = crate::render::terminal_grid::wrap_ring_row::<ROWS>(
                    usize::from(self.ring_top) + vis_row,
                );
                let used = usize::from(self.row_used_len[phys]).min(self.visible_cols());
                h = (h ^ (used as u32)).wrapping_mul(0x0100_0193);
                let base = phys * COLS;
                &self.cells[base..(base + used).min(CELLS)]
            };
            let (pairs, rem) = cells.as_chunks::<2>();
            for p in pairs {
                let folded = p[0].0 ^ p[1].0.rotate_left(13);
                h = (h ^ folded).wrapping_mul(0x0100_0193);
            }
            if let Some(last) = rem.first() {
                h = (h ^ last.0).wrapping_mul(0x0100_0193);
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
                    self.staged_row_hashes[r] = 0;
                    self.mark_dirty_span(r, c, c);
                }
            }
        }
    }

    /// Invalidate cached row hashes for all rows in the scrollable viewport region
    /// (called whenever `scroll_offset` changes so `prune_unchanged_dirty_rows` never wipes history frames).
    pub fn invalidate_committed_hashes_scroll_region(&mut self) {
        let limit = self.scroll_rows().min(ROWS);
        let mut r = 0usize;
        while r < limit {
            self.committed_row_hashes[r] = 0;
            self.staged_row_hashes[r] = 0;
            r += 1;
        }
    }

    /// Prune unchanged dirty rows in a single FNV-1a pass, staging hashes for `clear_dirty`.
    pub fn prune_unchanged_dirty_rows(&mut self) -> usize {
        self.prepare_frame_damage();
        let mut skipped = 0usize;
        let mut m = self.dirty_rows;
        while let Some(r) = m.pop_next() {
            if r < ROWS {
                let h = self.compute_row_hash(r);
                let prev = self.committed_row_hashes[r];
                if prev != 0 && h == prev {
                    self.dirty_rows.clear(r);
                    self.dirty_spans[r] = (0xFF, 0);
                    self.staged_row_hashes[r] = 0;
                    self.row_hash_skips = self.row_hash_skips.saturating_add(1);
                    skipped += 1;
                } else {
                    self.staged_row_hashes[r] = h;
                }
            }
        }
        skipped
    }

    /// Fill `start_col..end_col` with one `PackedCell`, updating dirty span once.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn fill_span(
        &mut self,
        vis_row: usize,
        start_col: usize,
        end_col: usize,
        glyph: u16,
        fg: u8,
        bg: u8,
    ) {
        let Some(row_slice) = self.row_cells_mut(vis_row) else {
            return;
        };
        let lim = end_col.min(row_slice.len());
        if start_col >= lim {
            return;
        }
        let fill = PackedCell::new(glyph, fg, bg, 0);
        let (mut lo, mut hi) = (usize::MAX, 0usize);
        for (i, dst) in row_slice[start_col..lim].iter_mut().enumerate() {
            if *dst != fill {
                *dst = fill;
                lo = lo.min(start_col + i);
                hi = hi.max(start_col + i);
            }
        }
        if lo <= hi {
            self.bump_row_used(vis_row, hi + 1);
            self.mark_dirty_span(vis_row, lo, hi);
        }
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
        theme: ClientPalette,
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
            cell_metrics: self.cell_metrics(),
            theme,
        }
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    crate::session::interactive_console::InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Pure all-zero const initializer for true `.bss` (`SHT_NOBITS`) placement via
    /// `os_user_rt::StaticBssSlot::new` (`0` ELF `.data`/`.rodata` bytes, `0` stack copy).
    pub const ZERO: Self = {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        Self {
            catalog: BssSlotOption::none(CatalogProjectionView::ZERO),
            user_procmgr: UserProcessManager::ZERO,
            grid: TerminalGridSoA::ZERO,
            scrollback: ScrollbackRing::ZERO,
            cold_history: crate::render::history_archive::ColdHistoryArchive::ZERO,
            fold_index: crate::render::history_fold::CommandFoldIndex::ZERO,
            theme: ClientPalette::ZERO,
            appearance: crate::render::appearance_bind::ConsoleAppearanceState::ZERO,
            history: ConsoleHistory::new(),
            stream_consumer: StreamOutputConsumer::ZERO,
            predict_mode: PredictionViewMode::Inline,
            draft: DraftState::new_const(),
            completion_scratch: CompletionPlan::empty(),
            wire_scratch: [0u8; 512],
            history_nav: None,
            active_pipe_stages: BssOption::None,
            active_byte_format: ByteFormatStyle::DualIec,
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
            drawer_upward: false,
            drawer_overlay_start: 0,
            drawer_overlay_rows: 0,
            saved_overlay_rows: [[PackedCell(0); COLS]; 6],
            active_workspace: [0u8; 24],
            active_workspace_len: 0,
            last_fast_status_seq: 0,
            last_fast_status: os_abi::fast_status::KernelFastStatusSnapshot::ZERO,
            scroll_offset: 0,
            last_committed_scroll_offset: 0,
            unread_live_lines: 0,
            wheel_hi_res_rem: 0,
            wheel_glide: os_gfx_raster::WheelGlideQ16::ZERO,
            scroll_canvas: crate::render::viewport_scroll::ScrollCanvasRing::ZERO,
            last_scrollbar: ScrollbarMetrics::EMPTY,
            scrollbar_vis: ScrollbarVisibility::Hidden,
            scrollbar_autohide_ticks: 0,
            needs_backdrop_flush: false,
            in_input_batch: false,
            prompt_dirty: false,
            abs_line_counter: 0,
            is_windowed: false,
            cmd_palette: crate::render::cmd_palette::CommandPaletteState::ZERO,
            proc_sel_guard: crate::render::chart_truth::ProcSelectionGuard::ZERO,
            last_verb: [0u8; 40],
            last_verb_len: 0,
            status_bar_anim: crate::session::status_bar_anim::StatusBarAssemblyAnim::ZERO,
        }
    };

    /// Run `f` with an in-place stack-allocated console without ever returning `Self` by value,
    /// eliminating rustc's 2x MIR return-slot stack copy on bounded Ring 2 CPL3 stacks (`0` unsafe).
    #[inline(always)]
    pub fn with_empty<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        let mut this = Self {
            user_procmgr: UserProcessManager::new(),
            theme: slate_dark_palette(),
            stream_consumer: StreamOutputConsumer::new(RenderFrameBudget::DEFAULT_INTERACTIVE),
            active_session_id: 1,
            policy_epoch: 1,
            focus_generation: 1,
            last_cmd_ok: true,
            prompt_row: 1,
            active_workspace: *b"workspace\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            active_workspace_len: 9,
            last_fast_status: KernelFastStatusSnapshot::EMPTY,
            scrollbar_autohide_ticks: DEFAULT_SCROLLBAR_AUTOHIDE_TICKS,
            ..Self::ZERO
        };
        this.grid.visible_cols = COLS as u16;
        this.grid.visible_rows = ROWS as u16;
        this.grid.cursor_visible = true;
        this.grid.dirty_spans.fill((0xFF, 0));
        this.grid
            .status_bar
            .fill(PackedCell::new(0x20, PAL_FG, PAL_BG, 0));
        this.grid.cells.fill(PackedCell::SPACE_DEFAULT);
        f(&mut this)
    }

    #[must_use]
    pub const fn new_const() -> Self {
        assert!(COLS > 0 && COLS <= 255 && ROWS > 0 && ROWS <= 128 && COLS * ROWS == CELLS);
        Self {
            user_procmgr: UserProcessManager::new(),
            grid: TerminalGridSoA::new(COLS as u16, ROWS as u16),
            scrollback: ScrollbackRing::new(),
            theme: slate_dark_palette(),
            stream_consumer: StreamOutputConsumer::new(RenderFrameBudget::DEFAULT_INTERACTIVE),
            active_session_id: 1,
            policy_epoch: 1,
            focus_generation: 1,
            last_cmd_ok: true,
            prompt_row: 1,
            active_workspace: *b"workspace\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            active_workspace_len: 9,
            last_fast_status: KernelFastStatusSnapshot::EMPTY,
            scrollbar_autohide_ticks: DEFAULT_SCROLLBAR_AUTOHIDE_TICKS,
            ..Self::ZERO
        }
    }
}

// ── Consolidated Submodule: `chart_truth` ─────────────────────────────────────
/// Honest diagnostic chart truth validators & integer bar geometry (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
///
/// Enforces all 4 `RING2_VISUAL_COMPONENTS.md §4` invariants:
/// 1. `mem.stats` pool bar: denominator MUST be `pool_total_bytes` (never `total_managed_bytes`),
///    validating `used + free == total` with `u128` overflow-safe `floor(cum * width / total)`.
/// 2. `proc.list` bars: `committed_bytes()` only on a shared zero baseline (never `vtime_ticks` as
///    CPU%); selection identity tracks `(pid, instance_gen, req_seq)` to drop stale replies.
/// 3. `compositor.stats`: cumulative vs instantaneous split; refuses FPS/hit-rate without a valid
///    same-epoch time window and confirmed `frames_presented > 0`.
/// 4. `OpDagRing (0x1003)` vs `PlanDag` explicit source tagging (handled in `dag_lane.rs`).
pub mod chart_truth {
    #[cfg_attr(target_os = "none", inline(never))]
    const fn scale_u64_bar(val: u64, total: u64, width_px: u16) -> u16 {
        if total == 0 || val == 0 || width_px == 0 {
            return 0;
        }
        if val >= total {
            return width_px;
        }
        let w = width_px as u64;
        if let Some(prod) = val.checked_mul(w) {
            return (prod / total) as u16;
        }
        // Exact 16-step restoring division of `(val * w)` by `total` (zero `__udivti3` libcall).
        // Since `0 < val < total` and `w <= 65535 < 2^16`, `P = val * w < total * 2^16`, so
        // `P >> 16 < total` holds identically and only the low 16 bits of `P` need restoring steps.
        let v_hi = val >> 32;
        let v_lo = val & 0xFFFF_FFFF;
        let p_lo = v_lo * w;
        let p_hi = v_hi * w + (p_lo >> 32);
        let hi = p_hi >> 32;
        let lo = (p_hi << 32) | (p_lo & 0xFFFF_FFFF);
        let mut rem = (hi << 48) | (lo >> 16);
        let mut rem_lo = lo << 48;
        let mut q = 0u16;
        let mut i = 0u8;
        while i < 16 {
            let carry = (rem >> 63) != 0;
            rem = (rem << 1) | (rem_lo >> 63);
            rem_lo <<= 1;
            q = q.wrapping_shl(1);
            if carry || rem >= total {
                rem = rem.wrapping_sub(total);
                q |= 1;
            }
            i += 1;
        }
        q
    }

    /// Typed rejection reason when a pool bar sample violates conservation or bounds.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PoolBarError {
        ZeroTotal = 1,
        ZeroWidth = 2,
        Overflow = 3,
        ConservationMismatch = 4,
    }

    /// Verified `mem.stats` pool bar segment layout over `[0, width_px)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PoolBarLayout {
        pub pool_total_bytes: u64,
        pub used_bytes: u64,
        pub free_bytes: u64,
        pub width_px: u16,
        /// Pixel boundary separating `[0, used_edge_px)` from `[used_edge_px, width_px)`.
        pub used_edge_px: u16,
        /// True iff `used_bytes > 0` yet `floor(used * width / total) == 0` (must render text/callout
        /// instead of inflating a sub-pixel sliver to `1px`).
        pub used_sub_pixel_text_only: bool,
        /// True iff `free_bytes > 0` yet `width - used_edge_px == 0`.
        pub free_sub_pixel_text_only: bool,
    }

    impl PoolBarLayout {
        /// Validate conservation (`used + free == pool_total_bytes`) and compute exact `floor` edge.
        pub const fn compute(
            pool_total_bytes: u64,
            used_bytes: u64,
            free_bytes: u64,
            width_px: u16,
        ) -> Result<Self, PoolBarError> {
            if pool_total_bytes == 0 {
                return Err(PoolBarError::ZeroTotal);
            }
            if width_px == 0 {
                return Err(PoolBarError::ZeroWidth);
            }
            let Some(sum) = used_bytes.checked_add(free_bytes) else {
                return Err(PoolBarError::Overflow);
            };
            if sum != pool_total_bytes {
                return Err(PoolBarError::ConservationMismatch);
            }
            let used_edge_px = scale_u64_bar(used_bytes, pool_total_bytes, width_px);
            let used_sub_px = used_bytes > 0 && used_edge_px == 0;
            let free_sub_px = free_bytes > 0 && used_edge_px == width_px;
            Ok(Self {
                pool_total_bytes,
                used_bytes,
                free_bytes,
                width_px,
                used_edge_px,
                used_sub_pixel_text_only: used_sub_px,
                free_sub_pixel_text_only: free_sub_px,
            })
        }
    }

    /// Allowed `proc.list` bar metric (explicitly forbids deriving fake CPU% from `vtime_ticks`).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProcBarMetric {
        CommittedBytes = 0,
    }

    /// Verified single-process committed-memory bar width over a shared zero baseline.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ProcCommitBar {
        pub metric: ProcBarMetric,
        pub committed_bytes: u64,
        pub max_bytes: u64,
        pub bar_px: u16,
        pub sub_pixel_text_only: bool,
    }

    impl ProcCommitBar {
        #[must_use]
        pub const fn compute(committed_bytes: u64, max_bytes: u64, width_px: u16) -> Self {
            if max_bytes == 0 || width_px == 0 || committed_bytes == 0 {
                return Self {
                    metric: ProcBarMetric::CommittedBytes,
                    committed_bytes,
                    max_bytes,
                    bar_px: 0,
                    sub_pixel_text_only: false,
                };
            }
            let clamped = if committed_bytes > max_bytes {
                max_bytes
            } else {
                committed_bytes
            };
            let px = scale_u64_bar(clamped, max_bytes, width_px);
            Self {
                metric: ProcBarMetric::CommittedBytes,
                committed_bytes,
                max_bytes,
                bar_px: px,
                sub_pixel_text_only: px == 0,
            }
        }
    }

    /// Generation-bound selection key protecting `proc.list` against PID reuse & out-of-order replies.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ProcSelectionGuard {
        pub selected_pid: u16,
        pub selected_gen: u32,
        pub latest_req_seq: u32,
    }

    impl ProcSelectionGuard {
        pub const ZERO: Self = Self {
            selected_pid: 0,
            selected_gen: 0,
            latest_req_seq: 0,
        };

        #[inline]
        pub fn select(&mut self, pid: u16, instance_gen: u32) {
            self.selected_pid = pid;
            self.selected_gen = instance_gen;
        }

        /// True iff selection carries a verified non-zero `(pid, instance_gen)` pair
        /// (blocks view-only `gen == 0` snapshots from being escalated into mutating targets).
        #[inline]
        #[must_use]
        pub const fn actionable(&self) -> bool {
            self.selected_pid != 0 && self.selected_gen != 0
        }

        /// Accept a snapshot batch iff `req_seq >= latest_req_seq`.
        /// Clears selection when the selected `(pid, instance_gen)` is absent or respawned.
        pub fn apply_snapshot(&mut self, req_seq: u32, live_entries: &[(u16, u32)]) -> bool {
            if req_seq < self.latest_req_seq {
                return false;
            }
            self.latest_req_seq = req_seq;
            if self.selected_pid != 0 {
                let still_same = live_entries
                    .iter()
                    .any(|&(p, g)| p == self.selected_pid && g == self.selected_gen);
                if !still_same {
                    self.selected_pid = 0;
                    self.selected_gen = 0;
                }
            }
            true
        }
    }

    /// Separated cumulative vs instantaneous compositor stats (never computes fake FPS/hit-rate).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct CompositorStatsTruth {
        pub epoch: u32,
        pub window_ms: u64,
        // Cumulative monotonic counters
        pub frames_submitted_total: u64,
        pub frames_presented_total: u64,
        pub occluded_pixels_saved_total: u64,
        pub raw_damage_pixels_total: u64,
        // Instantaneous gauges
        pub pending_commits_now: u32,
        pub active_surfaces_now: u16,
    }

    impl CompositorStatsTruth {
        /// Compute confirmed presented FPS (`milli-fps` integer) ONLY when `window_ms > 0` and
        /// `frames_presented_total > 0` belong to a valid non-zero epoch.
        #[must_use]
        pub const fn confirmed_fps_x100(&self, epoch_matches: bool) -> Option<u64> {
            if !epoch_matches
                || self.epoch == 0
                || self.window_ms == 0
                || self.frames_presented_total == 0
            {
                return None;
            }
            let num = (self.frames_presented_total as u128).saturating_mul(100_000);
            Some((num / (self.window_ms as u128)) as u64)
        }

        /// Compute occlusion-cull ratio in permille ONLY when total damage > 0 and same epoch.
        #[must_use]
        pub const fn cull_ratio_permille(&self, epoch_matches: bool) -> Option<u16> {
            if !epoch_matches || self.epoch == 0 || self.raw_damage_pixels_total == 0 {
                return None;
            }
            let saved = if self.occluded_pixels_saved_total > self.raw_damage_pixels_total {
                self.raw_damage_pixels_total
            } else {
                self.occluded_pixels_saved_total
            };
            let pm = ((saved as u128) * 1000) / (self.raw_damage_pixels_total as u128);
            Some(pm as u16)
        }
    }
}
