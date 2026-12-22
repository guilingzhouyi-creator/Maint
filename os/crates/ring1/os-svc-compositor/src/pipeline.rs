//! Compositor rasterization engine (`CompositorEngine`, `TextSurfaceRasterizer`),
//! Direct-Blit fastpath, Layer 2 T2 Approval overlay rasterizer, and zero-alloc `FocusLeaseTable`.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::color_abi::{ClientPaletteV2, ConsoleThemePreset, TrustedColorSlot, TrustedPaletteV2};
use os_abi::constants::{
    UI_CONSOLE_APPROVAL_HINT, UI_CONSOLE_APPROVAL_TITLE, UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX,
};
use os_abi::display_abi::DirtyRectV2;
pub use os_abi::display_abi::RasterGridParams;
use os_abi::display_geom::{
    draw_ascii_clipped, encode_pixel_v2, rasterize_soa_grid_diff_raw, write_glyph_row_8px,
};
use os_abi::error::KernelErrorCode;

use crate::scene::LayerScene;

/// Canonical Ring 1 text & trusted-approval surface rasterizer facade.
#[derive(Debug, Clone, Copy, Default)]
pub struct TextSurfaceRasterizer;

impl TextSurfaceRasterizer {
    pub fn rasterize_grid_diff(
        params: &RasterGridParams<'_>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRectV2],
    ) -> (usize, u64) {
        rasterize_soa_grid_diff(params, pixels, out_rects)
    }

    pub fn rasterize_approval_card(
        pixels: &mut [u32],
        fb_stride: usize,
        card: DirtyRectV2,
        pixel_format: u16,
        theme: ClientPaletteV2,
        summary_line: &str,
    ) -> u64 {
        let trusted = TrustedPaletteV2::by_preset(
            ConsoleThemePreset::from_u16(theme.preset_id).unwrap_or(ConsoleThemePreset::SlateDark),
        );
        rasterize_approval_card_overlay(
            pixels,
            fb_stride,
            card,
            pixel_format,
            trusted,
            summary_line,
        )
    }
}

/// Live compositor pipeline metrics exported to `compositor.stats` (zero hardcoded numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompositorStatsSnapshot {
    pub frames_committed: u64,
    pub direct_blit_hits: u64,
    pub multi_layer_composites: u64,
    pub dirty_rects_emitted: u64,
    pub pixels_rasterized: u64,
    pub approval_occlusions: u64,
    pub active_layers: u8,
}

/// Incremental SoA rasterizer: touches ONLY `dirty_rows` and `(min_col..=max_col)` spans,
/// writing straight to WB-RAM `pixels` and emitting clipped dirty rectangles into `out_rects`.
pub fn rasterize_soa_grid_diff(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    rasterize_soa_grid_diff_raw(params, pixels, out_rects)
}

/// Draw the horizontal intersection of a Layer 2 Trusted Approval Card with `[band_y_origin, band_y_origin + band_h)`.
/// Enables exact multi-band rendering of the 520x112 card over a `64 px` (`256 KiB`) Domain E staging surface.
// ALLOW_REASON: bare-metal band rasterizer accepts scalar geometry directly without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_approval_card_band(
    pixels: &mut [u32],
    fb_stride: usize,
    card: DirtyRectV2,
    band_y_origin: u16,
    band_height_px: u16,
    pixel_format: u16,
    trusted: TrustedPaletteV2,
    summary_line: &str,
) -> Option<DirtyRectV2> {
    let band_y0 = usize::from(band_y_origin);
    let band_y1 = band_y0.saturating_add(usize::from(band_height_px));
    let card_y0 = usize::from(card.y);
    let card_y1 = card_y0.saturating_add(usize::from(card.height));
    let y0 = card_y0.max(band_y0);
    let y1 = card_y1.min(band_y1);
    if card.is_empty() || y0 >= y1 {
        return None;
    }
    let bg = encode_pixel_v2(trusted.color(TrustedColorSlot::ApprovalBg), pixel_format);
    let border = encode_pixel_v2(
        trusted.color(TrustedColorSlot::ApprovalBorder),
        pixel_format,
    );
    let title_fg = encode_pixel_v2(trusted.color(TrustedColorSlot::ApprovalTitle), pixel_format);
    let body_fg = encode_pixel_v2(
        trusted.color(TrustedColorSlot::WatchdogBannerFg),
        pixel_format,
    );
    let x0 = usize::from(card.x);
    let w = usize::from(card.width);
    let h = usize::from(card.height);
    for abs_y in y0..y1 {
        let rel_card_y = abs_y - card_y0;
        let rel_band_y = abs_y - band_y0;
        let off = rel_band_y * fb_stride + x0;
        if let Some(dst) = pixels.get_mut(off..off + w) {
            if rel_card_y < 2 || rel_card_y + 2 >= h {
                dst.fill(border);
            } else {
                dst.fill(bg);
                if w >= 4 {
                    dst[0] = border;
                    dst[1] = border;
                    dst[w - 2] = border;
                    dst[w - 1] = border;
                }
            }
        }
    }
    let pad_x = usize::from(UI_GLYPH_WIDTH_PX) * 2;
    let pad_y = (usize::from(UI_GLYPH_HEIGHT_PX) * 3) / 4;
    let line_step = usize::from(UI_GLYPH_HEIGHT_PX) + usize::from(UI_GLYPH_HEIGHT_PX) / 2;
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let lines = [
        (card_y0 + pad_y, UI_CONSOLE_APPROVAL_TITLE, title_fg),
        (card_y0 + pad_y + line_step, summary_line, body_fg),
        (
            card_y0 + pad_y + line_step * 2 + gh / 4,
            UI_CONSOLE_APPROVAL_HINT,
            border,
        ),
    ];
    let max_x = x0 + w.saturating_sub(pad_x);
    for (ly, text, fg) in lines {
        let ly_end = ly.saturating_add(gh);
        if ly_end <= y0 || ly >= y1 {
            continue;
        }
        let mut cx = x0 + pad_x;
        for ch in text.chars() {
            if cx + usize::from(UI_GLYPH_WIDTH_PX) > max_x {
                break;
            }
            let cp = u32::from(ch);
            let g = if cp <= u32::from(u16::MAX) {
                cp as u16
            } else {
                0x3F
            };
            let bits = os_abi::glyph_font::glyph_8x16_ref(g);
            for (gr, &row_bits) in bits.iter().enumerate() {
                let py = ly + gr;
                if py < y0 || py >= y1 {
                    continue;
                }
                let off = (py - band_y0) * fb_stride + cx;
                if let Some(dst) = pixels.get_mut(off..off + 8) {
                    write_glyph_row_8px(dst, row_bits, bg, fg);
                }
            }
            cx += usize::from(UI_GLYPH_WIDTH_PX);
        }
    }
    Some(DirtyRectV2 {
        x: card.x,
        y: y0 as u16,
        width: card.width,
        height: (y1 - y0) as u16,
    })
}

/// Draw a Layer 2 Trusted Human Approval Card directly into WB-RAM pixels with crisp border.
pub fn rasterize_approval_card_overlay(
    pixels: &mut [u32],
    fb_stride: usize,
    card: DirtyRectV2,
    pixel_format: u16,
    trusted: TrustedPaletteV2,
    summary_line: &str,
) -> u64 {
    if card.is_empty() {
        return 0;
    }
    let bg = encode_pixel_v2(trusted.color(TrustedColorSlot::ApprovalBg), pixel_format);
    let border = encode_pixel_v2(
        trusted.color(TrustedColorSlot::ApprovalBorder),
        pixel_format,
    );
    let title_fg = encode_pixel_v2(trusted.color(TrustedColorSlot::ApprovalTitle), pixel_format);
    let body_fg = encode_pixel_v2(
        trusted.color(TrustedColorSlot::WatchdogBannerFg),
        pixel_format,
    );
    let x0 = usize::from(card.x);
    let y0 = usize::from(card.y);
    let w = usize::from(card.width);
    let h = usize::from(card.height);
    let mut written = 0u64;

    for row in 0..h {
        let off = (y0 + row) * fb_stride + x0;
        if let Some(dst) = pixels.get_mut(off..off + w) {
            if row < 2 || row + 2 >= h {
                dst.fill(border);
            } else {
                dst.fill(bg);
                if w >= 4 {
                    dst[0] = border;
                    dst[1] = border;
                    dst[w - 2] = border;
                    dst[w - 1] = border;
                }
            }
            written = written.saturating_add(w as u64);
        }
    }
    let pad_x = usize::from(UI_GLYPH_WIDTH_PX) * 2;
    let pad_y = (usize::from(UI_GLYPH_HEIGHT_PX) * 3) / 4;
    let line_step = usize::from(UI_GLYPH_HEIGHT_PX) + usize::from(UI_GLYPH_HEIGHT_PX) / 2;
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y,
        x0 + w.saturating_sub(pad_x),
        UI_CONSOLE_APPROVAL_TITLE,
        title_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y + line_step,
        x0 + w.saturating_sub(pad_x),
        summary_line,
        body_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + pad_x,
        y0 + pad_y + line_step * 2 + usize::from(UI_GLYPH_HEIGHT_PX) / 4,
        x0 + w.saturating_sub(pad_x),
        UI_CONSOLE_APPROVAL_HINT,
        border,
        bg,
    );
    written
}

/// Stateful compositor engine managing direct-blit fastpath and multi-layer clipping.
#[derive(Debug, Clone)]
pub struct CompositorEngine<const LAYERS: usize = 8> {
    scene: LayerScene<LAYERS>,
    stats: CompositorStatsSnapshot,
}

impl<const LAYERS: usize> Default for CompositorEngine<LAYERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LAYERS: usize> CompositorEngine<LAYERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scene: LayerScene::new(),
            stats: CompositorStatsSnapshot {
                frames_committed: 0,
                direct_blit_hits: 0,
                multi_layer_composites: 0,
                dirty_rects_emitted: 0,
                pixels_rasterized: 0,
                approval_occlusions: 0,
                active_layers: 0,
            },
        }
    }

    #[inline]
    #[must_use]
    pub const fn scene(&self) -> &LayerScene<LAYERS> {
        &self.scene
    }

    #[inline]
    pub fn scene_mut(&mut self) -> &mut LayerScene<LAYERS> {
        &mut self.scene
    }

    /// Process a frame's client dirty rects through Direct-Blit fastpath or Layer 2 occlusion clip.
    pub fn plan_frame_blits(
        &mut self,
        fb_w: u16,
        fb_h: u16,
        client_rects: &[DirtyRectV2],
        pixels_touched: u64,
        out_rects: &mut [DirtyRectV2],
    ) -> usize {
        self.stats.frames_committed = self.stats.frames_committed.saturating_add(1);
        self.stats.pixels_rasterized = self.stats.pixels_rasterized.saturating_add(pixels_touched);
        self.stats.active_layers = self.scene.layer_count() as u8;

        let n = if self.scene.is_direct_blit_eligible() {
            self.stats.direct_blit_hits = self.stats.direct_blit_hits.saturating_add(1);
            let mut w = 0usize;
            for &r in client_rects {
                let c = r.clip(fb_w, fb_h);
                if !c.is_empty() && w < out_rects.len() {
                    out_rects[w] = c;
                    w += 1;
                }
            }
            w
        } else {
            self.stats.multi_layer_composites = self.stats.multi_layer_composites.saturating_add(1);
            if self.scene.active_trusted_approval_rect().is_some() {
                self.stats.approval_occlusions = self.stats.approval_occlusions.saturating_add(1);
            }
            self.scene
                .clip_client_damage(fb_w, fb_h, client_rects, out_rects)
        };
        self.stats.dirty_rects_emitted = self.stats.dirty_rects_emitted.saturating_add(n as u64);
        n
    }

    #[must_use]
    pub const fn snapshot_stats(&self) -> CompositorStatsSnapshot {
        self.stats
    }

    /// Export active client surface clipping leases for Ring 0 data-plane enforcement.
    pub fn export_surface_leases(
        &self,
        out: &mut [os_abi::compositor_abi::SurfaceLeaseV2],
    ) -> usize {
        self.scene.export_surface_leases(out)
    }
}

/// Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`, `1 <= N <= 64`).
#[derive(Debug, Clone)]
pub struct FocusLeaseTable<const N: usize = 16> {
    human_focused_window: Option<u32>,
    occupied_mask: u64,
    object_ids: [u64; N],
    agent_ids: [u32; N],
}

impl<const N: usize> Default for FocusLeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FocusLeaseTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            human_focused_window: None,
            occupied_mask: 0,
            object_ids: [0u64; N],
            agent_ids: [0u32; N],
        }
    }

    pub fn set_human_focus(&mut self, window_id: u32) {
        self.human_focused_window = Some(window_id);
    }

    #[must_use]
    pub const fn human_focused_window(&self) -> Option<u32> {
        self.human_focused_window
    }

    pub fn acquire_background_agent_edit(
        &mut self,
        agent_id: u32,
        object_id: u64,
    ) -> Result<(), KernelErrorCode> {
        if agent_id == 0 || object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.object_ids[i] == object_id {
                if self.agent_ids[i] != agent_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                return Ok(());
            }
        }
        let free = (!self.occupied_mask) & valid_mask_u64(N);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let slot = free.trailing_zeros() as usize;
        self.occupied_mask |= 1u64 << slot;
        self.object_ids[slot] = object_id;
        self.agent_ids[slot] = agent_id;
        Ok(())
    }

    pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.object_ids[i] == object_id && self.agent_ids[i] == agent_id {
                self.occupied_mask &= !(1u64 << i);
                self.object_ids[i] = 0;
                self.agent_ids[i] = 0;
                return;
            }
        }
    }
}
