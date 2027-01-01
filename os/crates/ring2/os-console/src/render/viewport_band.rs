//! Pixel-exact auto-hide scrollbar metrics and band-staged viewport rasterization
//! for [`InteractiveConsole`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::appearance_abi::BackdropMaterial;
use os_abi::color_abi::{PAL_BG, PAL_LIST_SEL_BG};
use os_abi::display_abi::{
    DirtyRect, DirtyRowMask128, PackedCell, PackedGridBandParams, ScrollbarDrawOp, ScrollbarMetrics,
};
use os_gfx_raster::{
    BandPaletteCache, GlyphAtlasRef, PrebakedAsciiA8Atlas, RowSimdOps, blend_argb32_scalar,
    fade_scanline_7stop_swar, rasterize_packed_grid_band_with_atlas_ref_ops, viewport_pad_x,
    viewport_row_y_bounds,
};

const CPL3_SIMD_ROW_OPS: RowSimdOps = RowSimdOps {
    fill_u32: os_arch_x86_64::simd::fill_u32_row_simd,
    blend_argb32: os_arch_x86_64::simd::blend_argb32_row_simd,
    blend_a8_mask: os_arch_x86_64::simd::blend_a8_mask_row_simd,
};

use crate::render::l0_renderer::{
    coalesce_dirty_rects_exact, next_dirty_band_span, rasterize_l0_scrollbar_op,
};
use crate::render::viewport_scroll::ScrollbarVisibility;
use crate::session::interactive_console::InteractiveConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Auto-hide right-margin scrollbar: strictly hidden (`0 px`) unless scrollback is non-empty
    /// AND the user actively scrolled (`PinnedHistory`) or just returned to bottom (`Transient`).
    #[must_use]
    pub fn compute_scrollbar_metrics(&self, fb_width: u16, fb_height: u16) -> ScrollbarMetrics {
        let sb_len = self.scrollback_len();
        if sb_len == 0 || matches!(self.scrollbar_vis, ScrollbarVisibility::Hidden) {
            return ScrollbarMetrics::EMPTY;
        }
        let cm = self.grid.cell_metrics();
        let pad_x = viewport_pad_x(
            fb_width,
            self.grid.visible_cols(),
            cm.cell_w,
            self.theme.pad_x_px,
        );
        let pad_y = usize::from(self.theme.pad_y_px);
        let dock_h = if self.grid.reserved_bottom_rows() >= 1 {
            usize::from(cm.status_bar_h)
        } else {
            0
        };
        let text_right = pad_x + self.grid.visible_cols() * usize::from(cm.cell_w);
        let right_margin = usize::from(fb_width).saturating_sub(text_right);
        let max_track = usize::from(fb_height)
            .saturating_sub(pad_y)
            .saturating_sub(dock_h);
        let track_h = (self.grid.scroll_rows() * usize::from(cm.cell_h)).min(max_track);
        if right_margin < 6 || track_h < 32 {
            return ScrollbarMetrics::EMPTY;
        }
        let track_w = usize::from(cm.scrollbar_w).max(4);
        let inset = usize::from(cm.scrollbar_inset_x).max(track_w + 2);
        let track_x = usize::from(fb_width)
            .saturating_sub(inset)
            .max(text_right.saturating_add(1))
            & !1usize;
        let vis = self.grid.scroll_rows().max(1);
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

    /// Compute scrollbar draw/erase op and current metrics (erases old track when hidden).
    #[must_use]
    pub fn scrollbar_draw_op(
        &self,
        fb_width: u16,
        fb_height: u16,
        force_scrollbar: bool,
    ) -> (ScrollbarMetrics, ScrollbarDrawOp) {
        let sb = self.compute_scrollbar_metrics(fb_width, fb_height);
        let op = if sb.visible {
            if force_scrollbar || sb != self.last_scrollbar {
                ScrollbarDrawOp::Draw(sb)
            } else {
                ScrollbarDrawOp::None
            }
        } else if self.last_scrollbar.visible {
            ScrollbarDrawOp::Erase(self.last_scrollbar.track_rect())
        } else {
            ScrollbarDrawOp::None
        };
        (sb, op)
    }

    /// Dirty-row band clustering jump: yields next `(band_y0, band_h)` at/after `after_y`.
    #[must_use]
    pub fn next_dirty_band(
        &self,
        after_y: u16,
        band_h: u16,
        fb_height: u16,
        sb_op: ScrollbarDrawOp,
    ) -> Option<(u16, u16)> {
        next_dirty_band_span(
            self.grid.dirty_rows(),
            self.grid.visible_rows(),
            self.grid.reserved_bottom_rows() >= 1,
            self.theme.pad_y_px,
            after_y,
            band_h,
            fb_height,
            sb_op,
            self.grid.cell_metrics(),
        )
    }

    /// Compute vertical dirty span `[y0, y1)` + scrollbar metrics/op (`None` if frame clean).
    #[must_use]
    pub fn dirty_pixel_bounds(
        &self,
        fb_width: u16,
        fb_height: u16,
        force_scrollbar: bool,
    ) -> Option<(u16, u16, ScrollbarMetrics, ScrollbarDrawOp)> {
        let (sb, sb_op) = self.scrollbar_draw_op(fb_width, fb_height, force_scrollbar);
        let mut min_y = u16::MAX;
        let mut max_y = 0u16;
        let cm = self.grid.cell_metrics();
        let vr = self.grid.visible_rows();
        let has_bar = self.grid.reserved_bottom_rows() >= 1;
        let pad_y = self.theme.pad_y_px;
        let mut m = self.grid.dirty_rows();
        while let Some(r) = m.pop_next() {
            let (y0, y1, _) = viewport_row_y_bounds(r, vr, has_bar, pad_y, fb_height, cm);
            if y0 < y1 {
                min_y = min_y.min(y0);
                max_y = max_y.max(y1);
            }
        }
        if let Some(sr) = sb_op.rect() {
            min_y = min_y.min(sr.y);
            max_y = max_y.max(sr.y.saturating_add(sr.height).min(fb_height));
        }
        (min_y < max_y).then_some((min_y, max_y, sb, sb_op))
    }

    /// Latch scrollbar metrics after all bands for the current frame have been committed.
    pub fn mark_scrollbar_committed(&mut self, sb: ScrollbarMetrics) {
        self.last_scrollbar = sb;
    }

    /// Return `true` iff every pixel inside `rect` is guaranteed to be overwritten by the current
    /// pending dirty rows (so a superseded single-rect deferred commit can be discarded safely).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn dirty_covers_pixel_rect(&self, rect: DirtyRect, fb_width: u16, fb_height: u16) -> bool {
        if rect.is_empty() || self.scroll_offset > 0 || fb_width == 0 || fb_height == 0 {
            return false;
        }
        let cm = self.grid.cell_metrics();
        let vc = self.grid.visible_cols();
        let vr = self.grid.visible_rows();
        let has_bar = self.grid.reserved_bottom_rows() >= 1;
        let pad_x = viewport_pad_x(fb_width, vc, cm.cell_w, self.theme.pad_x_px);
        let pad_y = self.theme.pad_y_px;
        let gw = usize::from(cm.cell_w);
        let rx0 = usize::from(rect.x);
        let rx1 = rx0 + usize::from(rect.width);
        let ry0 = rect.y;
        let ry1 = rect.y.saturating_add(rect.height);
        let (mut cov_top, mut cov_bot) = (u16::MAX, 0u16);
        let dirty = self.grid.dirty_rows();
        for r in 0..vr {
            let (y0, y1, _) = viewport_row_y_bounds(r, vr, has_bar, pad_y, fb_height, cm);
            if y1 <= ry0 || y0 >= ry1 {
                continue;
            }
            if !dirty.contains(r) {
                return false;
            }
            let ok_x = if self.grid.is_status_bar_row(r) {
                rx1 <= usize::from(fb_width)
            } else if let Some((c0, c1)) = self.grid.dirty_span(r)
                && c0 <= c1
            {
                pad_x + usize::from(c0) * gw <= rx0 && pad_x + (usize::from(c1) + 1) * gw >= rx1
            } else {
                false
            };
            if !ok_x {
                return false;
            }
            cov_top = cov_top.min(y0);
            cov_bot = cov_bot.max(y1);
        }
        cov_top <= ry0 && cov_bot >= ry1
    }

    /// Rasterize dirty grid rows + optional scrollbar draw/erase into a Domain E band buffer.
    // ALLOW_REASON: bare-metal band rasterizer forwards scalar framebuffer geometry without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn rasterize_viewport_band(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        band_y_origin: u16,
        band_height_px: u16,
        pixel_format: u16,
        scrollbar_op: ScrollbarDrawOp,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRect],
    ) -> (usize, u64) {
        self.rasterize_viewport_band_with_atlas(
            fb_width,
            fb_height,
            fb_stride,
            band_y_origin,
            band_height_px,
            pixel_format,
            scrollbar_op,
            None,
            pixels,
            out_rects,
        )
    }

    /// Rasterize dirty grid rows + optional scrollbar using a pre-baked [`PrebakedAsciiA8Atlas`]
    /// (`0` divisions/pixel + 17-entry linear-light ramp on `>= 1.25x` smooth A8 fonts).
    // ALLOW_REASON: bare-metal band rasterizer forwards scalar framebuffer geometry without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn rasterize_viewport_band_with_atlas(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        band_y_origin: u16,
        band_height_px: u16,
        pixel_format: u16,
        scrollbar_op: ScrollbarDrawOp,
        atlas: Option<&PrebakedAsciiA8Atlas>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRect],
    ) -> (usize, u64) {
        self.rasterize_viewport_band_with_atlas_ref(
            fb_width,
            fb_height,
            fb_stride,
            band_y_origin,
            band_height_px,
            pixel_format,
            scrollbar_op,
            atlas.map(GlyphAtlasRef::Local),
            pixels,
            out_rects,
        )
    }

    /// Rasterize dirty grid rows + optional scrollbar using either a local or `FONTD` RO shared
    /// [`GlyphAtlasRef`] plus CPL3 runtime-verified AVX2 [`RowSimdOps`].
    // ALLOW_REASON: bare-metal band rasterizer forwards scalar framebuffer geometry without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn rasterize_viewport_band_with_atlas_ref(
        &self,
        fb_width: u16,
        fb_height: u16,
        fb_stride: usize,
        band_y_origin: u16,
        band_height_px: u16,
        pixel_format: u16,
        scrollbar_op: ScrollbarDrawOp,
        atlas: Option<GlyphAtlasRef<'_>>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRect],
    ) -> (usize, u64) {
        let mut raw_rects = [DirtyRect::default(); 64];
        let pal_cache = BandPaletteCache::build(self.theme, pixel_format);
        let mut base_params = self.grid.packed_band_params(
            fb_width,
            fb_height,
            fb_stride,
            band_y_origin,
            band_height_px,
            pixel_format,
            self.theme,
        );
        let cm = base_params.cell_metrics;
        let vc = base_params.visible_cols;
        let vr = base_params.visible_rows;
        let sr = base_params.scroll_rows;
        let has_bar = self.grid.reserved_bottom_rows() >= 1;
        let pad_y = self.theme.pad_y_px;
        let (mut raw_n, mut total_px) = if self.scroll_offset == 0 {
            if !base_params.dirty_rows.is_empty() {
                rasterize_packed_grid_band_with_atlas_ref_ops(
                    &base_params,
                    &pal_cache,
                    atlas,
                    CPL3_SIMD_ROW_OPS,
                    true,
                    pixels,
                    &mut raw_rects,
                )
            } else {
                (0, 0)
            }
        } else {
            let mut raw_n = 0usize;
            let mut total_px = 0u64;
            let band_y_end = band_y_origin.saturating_add(band_height_px).min(fb_height);
            let sb_len = self.scrollback_len();
            let mut row_buf = [PackedCell::SPACE_DEFAULT; COLS];
            let mut single_span = [(0u8, 0u8); ROWS];
            base_params.cols = vc;
            base_params.ring_rows = 1;
            base_params.ring_top = 0;
            base_params.cursor_col = 0;
            base_params.cursor_row = 0;
            base_params.cursor_visible = false;
            let mut m = self.grid.dirty_rows();
            while let Some(r) = m.pop_next() {
                if r >= vr {
                    continue;
                }
                let (ry0, ry1, _) = viewport_row_y_bounds(r, vr, has_bar, pad_y, fb_height, cm);
                if ry1 <= band_y_origin || ry0 >= band_y_end {
                    continue;
                }
                let Some(span) = self.grid.dirty_span(r) else {
                    continue;
                };
                single_span[r] = span;
                let row_slice: &[PackedCell] = if r < sr {
                    let logical = sb_len.saturating_add(r).saturating_sub(self.scroll_offset);
                    if logical < sb_len {
                        let _ = self.decode_history_line(logical, &mut row_buf[..vc]);
                        &row_buf[..vc]
                    } else {
                        self.grid.row_cells(logical - sb_len)
                    }
                } else {
                    self.grid.status_bar_cells()
                };
                let params = PackedGridBandParams {
                    dirty_rows: DirtyRowMask128::single(r),
                    dirty_spans: &single_span,
                    cells: row_slice,
                    ..base_params
                };
                let mut tmp = [DirtyRect::default(); 2];
                let (rn, px) = rasterize_packed_grid_band_with_atlas_ref_ops(
                    &params,
                    &pal_cache,
                    atlas,
                    CPL3_SIMD_ROW_OPS,
                    true,
                    pixels,
                    &mut tmp,
                );
                total_px = total_px.saturating_add(px);
                for &rect in &tmp[..rn] {
                    if raw_n < raw_rects.len() {
                        raw_rects[raw_n] = rect;
                        raw_n += 1;
                    }
                }
                let fade_top = r == 0 && self.scroll_offset < sb_len;
                let fade_bot = sr > 1 && r + 1 == sr;
                if fade_top || fade_bot {
                    let bg_px = pal_cache.pal_lut[PAL_BG as usize];
                    let y_lo = usize::from(ry0.max(band_y_origin));
                    let y_hi = usize::from(ry1.min(band_y_end));
                    for y in y_lo..y_hi {
                        let d = if fade_top {
                            y - usize::from(ry0)
                        } else {
                            usize::from(ry1).saturating_sub(y + 1)
                        };
                        if d < 7 {
                            let off = (y - usize::from(band_y_origin)).saturating_mul(fb_stride);
                            if let Some(row) = pixels.get_mut(off..off + usize::from(fb_width)) {
                                fade_scanline_7stop_swar(row, bg_px, (6 - d) as u8);
                            }
                        }
                    }
                }
            }
            (raw_n, total_px)
        };
        if self.drawer_overlay_rows > 0
            && self.appearance.effective_material != BackdropMaterial::Solid
        {
            let (dy0, _, _) = viewport_row_y_bounds(
                usize::from(self.drawer_overlay_start),
                vr,
                has_bar,
                pad_y,
                fb_height,
                cm,
            );
            let dy1 = dy0
                .saturating_add(u16::from(self.drawer_overlay_rows).saturating_mul(cm.cell_h))
                .min(fb_height);
            let b0 = usize::from(band_y_origin);
            let y0 = usize::from(dy0).max(b0);
            let y1 = usize::from(dy1).min(b0 + usize::from(band_height_px));
            if y0 < y1 {
                let bg_px = pal_cache.pal_lut[PAL_BG as usize];
                let alpha_q8 = ((u32::from(
                    self.appearance
                        .effective_opacity_permille()
                        .clamp(500, 1000),
                ) * 261)
                    >> 10)
                    .min(255) as u8;
                let blended_bg = blend_argb32_scalar(
                    bg_px,
                    pal_cache.pal_lut[PAL_LIST_SEL_BG as usize],
                    alpha_q8,
                );
                for y in y0..y1 {
                    let off = (y - b0) * fb_stride;
                    if let Some(row) = pixels.get_mut(off..off + usize::from(fb_width)) {
                        for px in row.iter_mut() {
                            if *px == bg_px {
                                *px = blended_bg;
                            }
                        }
                    }
                }
            }
        }
        if let Some(rect) = rasterize_l0_scrollbar_op(
            scrollbar_op,
            band_y_origin,
            band_height_px,
            fb_width,
            fb_height,
            fb_stride,
            pixel_format,
            self.theme,
            pixels,
        ) {
            total_px = total_px.saturating_add(u64::from(rect.width) * u64::from(rect.height));
            if raw_n < raw_rects.len() {
                raw_rects[raw_n] = rect;
                raw_n += 1;
            }
        }
        (
            coalesce_dirty_rects_exact(&raw_rects[..raw_n], out_rects),
            total_px,
        )
    }
}
