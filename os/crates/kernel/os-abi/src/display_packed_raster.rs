//! Packed-cell band-staged 8x16 rasterizer & pixel-exact right-margin scrollbar renderer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, pre-encoded 21-color LUT, space fast-path).

use crate::color_abi::{
    CLIENT_COLOR_COUNT, ClientPaletteV2, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG,
    PAL_CONTEXT_FG, PAL_CURSOR, PAL_FG, PAL_LIST_SEL_BG, rgb_manhattan_distance,
};
use crate::constants::{
    UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use crate::display_abi::{PackedCell, PackedGridBandParams};
use crate::display_geom::{DirtyRectV2, encode_pixel_v2, viewport_pad_x, viewport_row_y_bounds};
use crate::display_raster::write_glyph_row_8px;
use crate::glyph_font::glyph_8x16_ref;

const PRESET_ORDER: [ConsoleThemePreset; 3] = [
    ConsoleThemePreset::SlateDark,
    ConsoleThemePreset::MidnightBlue,
    ConsoleThemePreset::HighContrast,
];

/// Compile-time pre-encoded native pixel LUTs (`3 presets x 2 formats [BGRX, RGBX] x 21 slots = 504 B`).
pub const ENCODED_CLIENT_PALETTES: [[[u32; CLIENT_COLOR_COUNT]; 2]; 3] = {
    let (mut out, fmts) = (
        [[[0u32; CLIENT_COLOR_COUNT]; 2]; 3],
        [UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888],
    );
    let mut p = 0usize;
    while p < 3 {
        let pal = ClientPaletteV2::by_preset(PRESET_ORDER[p]);
        out[p][0] = encode_palette_lut(pal, fmts[0]);
        out[p][1] = encode_palette_lut(pal, fmts[1]);
        p += 1;
    }
    out
};

/// Compile-time contrast validity bitmask (`3 presets x 21 bg slots = 252 B`): bit `fg` is 1 iff
/// `rgb_manhattan_distance(pal[fg], pal[bg]) >= MIN_FG_BG_CONTRAST` (1-cycle pair check).
pub const CONTRAST_OK_MASK: [[u32; CLIENT_COLOR_COUNT]; 3] = {
    let (mut out, mut p) = ([[0u32; CLIENT_COLOR_COUNT]; 3], 0usize);
    while p < 3 {
        let (pal, mut bg) = (ClientPaletteV2::by_preset(PRESET_ORDER[p]), 0usize);
        while bg < CLIENT_COLOR_COUNT {
            let (mut mask, mut fg) = (0u32, 0usize);
            while fg < CLIENT_COLOR_COUNT {
                if rgb_manhattan_distance(pal.colors[fg], pal.colors[bg]) >= MIN_FG_BG_CONTRAST {
                    mask |= 1u32 << fg;
                }
                fg += 1;
            }
            out[p][bg] = mask;
            bg += 1;
        }
        p += 1;
    }
    out
};

/// Band-level hoisted palette & contrast cache (computed once per band, shared by live & scrolled paths).
#[derive(Debug, Clone, Copy)]
pub struct BandPaletteCache {
    pub theme: ClientPaletteV2,
    pub pal_lut: [u32; CLIENT_COLOR_COUNT],
    pub contrast_mask: Option<[u32; CLIENT_COLOR_COUNT]>,
}

impl BandPaletteCache {
    #[inline]
    #[must_use]
    pub fn build(theme: ClientPaletteV2, pixel_format: u16) -> Self {
        let std_preset = ConsoleThemePreset::from_u16(theme.preset_id)
            .filter(|&p| theme.colors == ClientPaletteV2::by_preset(p).colors);
        if let Some(p) = std_preset {
            let pi = p as usize;
            let pal_lut = if pixel_format == UI_PIXEL_FMT_BGRX8888 {
                ENCODED_CLIENT_PALETTES[pi][0]
            } else if pixel_format == UI_PIXEL_FMT_RGBX8888 {
                ENCODED_CLIENT_PALETTES[pi][1]
            } else {
                encode_palette_lut(theme, pixel_format)
            };
            return Self {
                theme,
                pal_lut,
                contrast_mask: Some(CONTRAST_OK_MASK[pi]),
            };
        }
        Self {
            theme,
            pal_lut: encode_palette_lut(theme, pixel_format),
            contrast_mask: None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn resolve_pair(&self, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
        let f_idx = if (fg_slot as usize) < CLIENT_COLOR_COUNT {
            fg_slot as usize
        } else {
            PAL_FG as usize
        };
        let b_idx = if (bg_slot as usize) < CLIENT_COLOR_COUNT {
            bg_slot as usize
        } else {
            PAL_BG as usize
        };
        let ok = match &self.contrast_mask {
            Some(masks) => (masks[b_idx] & (1u32 << f_idx)) != 0,
            None => {
                rgb_manhattan_distance(self.theme.colors[f_idx], self.theme.colors[b_idx])
                    >= MIN_FG_BG_CONTRAST
            }
        };
        if ok {
            (self.pal_lut[f_idx], self.pal_lut[b_idx])
        } else {
            (self.pal_lut[PAL_FG as usize], self.pal_lut[PAL_BG as usize])
        }
    }
}

/// Pre-encode all 21 [`ClientPaletteV2`] entries into native framebuffer pixels once per frame.
#[inline]
#[must_use]
pub const fn encode_palette_lut(
    theme: ClientPaletteV2,
    pixel_format: u16,
) -> [u32; CLIENT_COLOR_COUNT] {
    let mut lut = [0u32; CLIENT_COLOR_COUNT];
    let mut i = 0usize;
    while i < CLIENT_COLOR_COUNT {
        lut[i] = encode_pixel_v2(theme.colors[i], pixel_format);
        i += 1;
    }
    lut
}

#[inline(always)]
fn fill_blank_cell_clipped(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    bg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for r in y_start..y_end {
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            dst.fill(bg);
            drawn += 8;
        }
    }
    drawn
}

// ALLOW_REASON: bare-metal rasterizer passes scalar slice geometry without heap wrapper structs.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn raster_glyph_clipped_band(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    bits: &[u8; 16],
    bg: u32,
    fg: u32,
) -> u64 {
    let mut drawn = 0u64;
    for (r, &row_mask) in bits.iter().enumerate().take(y_end).skip(y_start) {
        let off = (rel_y + (r - y_start)) * stride + px;
        if let Some(dst) = pixels.get_mut(off..off + 8) {
            write_glyph_row_8px(dst, row_mask, bg, fg);
            drawn += 8;
        }
    }
    drawn
}

/// Band-aware incremental packed-cell grid rasterizer writing strictly to Ring 2's WB-RAM
/// band staging surface (`[band_y_origin, band_y_origin + band_height_px)`).
pub fn rasterize_packed_grid_band(
    params: &PackedGridBandParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    let pal_cache = BandPaletteCache::build(params.theme, params.pixel_format);
    rasterize_packed_grid_band_with_cache(params, &pal_cache, pixels, out_rects)
}

/// Band-aware packed-cell rasterizer reusing a caller-hoisted [`BandPaletteCache`] (eliminates
/// per-row palette encoding & contrast setup on scrolled multi-row bands).
pub fn rasterize_packed_grid_band_with_cache(
    params: &PackedGridBandParams<'_>,
    pal_cache: &BandPaletteCache,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    if params.cols == 0
        || params.visible_cols == 0
        || params.visible_rows == 0
        || params.dirty_rows.is_empty()
        || params.band_height_px == 0
    {
        return (0, 0);
    }
    let pad_x = viewport_pad_x(params.fb_width, params.visible_cols, params.theme.pad_x_px);
    let pad_y = params.theme.pad_y_px;
    let gw = usize::from(UI_GLYPH_WIDTH_PX);
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let fb_w = usize::from(params.fb_width);
    let fb_h = usize::from(params.fb_height);
    let band_y0 = usize::from(params.band_y_origin);
    let band_h = usize::from(params.band_height_px);
    let band_y1 = band_y0.saturating_add(band_h).min(fb_h);
    if band_y0 >= band_y1 {
        return (0, 0);
    }
    let stride = params.fb_stride;
    let bar_w = usize::from(params.theme.cursor_bar_width_px).clamp(1, 3);
    let cur_px = pal_cache.pal_lut[PAL_CURSOR as usize];
    let divider_px = pal_cache.pal_lut[PAL_CONTEXT_FG as usize];
    let status_bg_px = pal_cache.pal_lut[PAL_LIST_SEL_BG as usize];
    let status_vis_row = params.visible_rows.saturating_sub(1);
    let has_status_bar = !params.status_bar.is_empty() && params.scroll_rows < params.visible_rows;

    let mut last_fg_slot = u8::MAX;
    let mut last_bg_slot = u8::MAX;
    let mut fg = 0u32;
    let mut bg = 0u32;

    let mut rects_written = 0usize;
    let mut px_count = 0u64;
    let mut row_bits = params.dirty_rows;
    while let Some(vis_row) = row_bits.pop_next() {
        if vis_row >= params.visible_rows || vis_row >= params.dirty_spans.len() {
            continue;
        }
        let is_status = has_status_bar && vis_row == status_vis_row;
        let (c0_u8, c1_u8) = params.dirty_spans[vis_row];
        let c0 = usize::from(c0_u8).min(params.visible_cols.saturating_sub(1));
        let c1 = usize::from(c1_u8).min(params.visible_cols.saturating_sub(1));
        if !is_status && c0 > c1 {
            continue;
        }
        let (py_u16, py_end_u16, text_y0_u16) = viewport_row_y_bounds(
            vis_row,
            params.visible_rows,
            has_status_bar,
            pad_y,
            params.fb_height,
        );
        let py = usize::from(py_u16);
        let py_end = usize::from(py_end_u16);
        if py >= py_end || py_end <= band_y0 || py >= band_y1 || py_end > fb_h {
            continue;
        }
        let clip_y0 = py.max(band_y0);
        let clip_y1 = py_end.min(band_y1);

        if is_status {
            // Full-bleed edge-to-edge bottom status dock (`x=0..fb_w`, flush to `fb_h`, 0 px seam).
            for y in clip_y0..clip_y1 {
                let row_px = if y == py && params.divider_above_status {
                    divider_px
                } else {
                    status_bg_px
                };
                let off = (y - band_y0) * stride;
                if let Some(dst) = pixels.get_mut(off..off + fb_w) {
                    dst.fill(row_px);
                }
            }
            px_count = px_count.saturating_add(((clip_y1 - clip_y0) * fb_w) as u64);
            let text_y0 = usize::from(text_y0_u16);
            let ty0 = text_y0.max(clip_y0);
            let ty1 = (text_y0 + gh).min(clip_y1);
            if ty0 < ty1 {
                let y_start = ty0 - text_y0;
                let y_end = ty1 - text_y0;
                let rel_y = ty0 - band_y0;
                for col in 0..params.visible_cols {
                    let px = pad_x + col * gw;
                    if px + gw > fb_w {
                        break;
                    }
                    let cell = params
                        .status_bar
                        .get(col)
                        .copied()
                        .unwrap_or(PackedCell::new(0x20, PAL_FG, PAL_LIST_SEL_BG, 0));
                    let cp = cell.glyph();
                    let fg_slot = cell.fg();
                    let bg_slot = cell.bg();
                    if cp == 0x20 && bg_slot == PAL_LIST_SEL_BG {
                        continue;
                    }
                    if fg_slot != last_fg_slot || bg_slot != last_bg_slot {
                        let (r_fg, r_bg) = pal_cache.resolve_pair(fg_slot, bg_slot);
                        fg = r_fg;
                        bg = r_bg;
                        last_fg_slot = fg_slot;
                        last_bg_slot = bg_slot;
                    }
                    if cp == 0x20 {
                        let _ =
                            fill_blank_cell_clipped(pixels, stride, px, rel_y, y_start, y_end, bg);
                    } else {
                        let _ = raster_glyph_clipped_band(
                            pixels,
                            stride,
                            px,
                            rel_y,
                            y_start,
                            y_end,
                            glyph_8x16_ref(cp),
                            bg,
                            fg,
                        );
                    }
                }
            }
            if fb_w > 0 && clip_y1 > clip_y0 && rects_written < out_rects.len() {
                out_rects[rects_written] = DirtyRectV2 {
                    x: 0,
                    y: clip_y0 as u16,
                    width: fb_w as u16,
                    height: (clip_y1 - clip_y0) as u16,
                };
                rects_written += 1;
            }
            continue;
        }

        let y_start = clip_y0 - py;
        let y_end = clip_y1 - py;
        let rel_base = clip_y0 - band_y0;
        let is_breathing_gap =
            has_status_bar && vis_row >= params.scroll_rows && vis_row < status_vis_row;
        let cursor_on_row =
            !is_breathing_gap && params.cursor_visible && vis_row == params.cursor_row;
        let row_base = if is_breathing_gap || params.ring_rows == 0 {
            0
        } else {
            ((params.ring_top + vis_row) % params.ring_rows) * params.cols
        };

        for col in c0..=c1 {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let cell = if is_breathing_gap {
                PackedCell::SPACE_DEFAULT
            } else {
                params
                    .cells
                    .get(row_base + col)
                    .copied()
                    .unwrap_or(PackedCell::SPACE_DEFAULT)
            };
            let cp = cell.glyph();
            let fg_slot = cell.fg();
            let bg_slot = cell.bg();
            if fg_slot != last_fg_slot || bg_slot != last_bg_slot {
                let (r_fg, r_bg) = pal_cache.resolve_pair(fg_slot, bg_slot);
                fg = r_fg;
                bg = r_bg;
                last_fg_slot = fg_slot;
                last_bg_slot = bg_slot;
            }
            if cp == 0x20 {
                if y_start == 0 && y_end == 16 {
                    let fast_end = (rel_base + 15)
                        .checked_mul(stride)
                        .and_then(|o| o.checked_add(px + gw));
                    if fast_end.is_some_and(|e| e <= pixels.len()) {
                        let mut off = rel_base * stride + px;
                        for _ in 0..16 {
                            pixels[off..off + 8].fill(bg);
                            off += stride;
                        }
                        px_count = px_count.saturating_add(128);
                    } else {
                        px_count = px_count.saturating_add(fill_blank_cell_clipped(
                            pixels, stride, px, rel_base, 0, 16, bg,
                        ));
                    }
                } else {
                    px_count = px_count.saturating_add(fill_blank_cell_clipped(
                        pixels, stride, px, rel_base, y_start, y_end, bg,
                    ));
                }
            } else {
                let bits = glyph_8x16_ref(cp);
                if y_start == 0 && y_end == 16 {
                    let fast_end = (rel_base + 15)
                        .checked_mul(stride)
                        .and_then(|o| o.checked_add(px + gw));
                    if fast_end.is_some_and(|e| e <= pixels.len()) {
                        let mut off = rel_base * stride + px;
                        for &row_mask in bits {
                            write_glyph_row_8px(&mut pixels[off..off + 8], row_mask, bg, fg);
                            off += stride;
                        }
                        px_count = px_count.saturating_add(128);
                    } else {
                        px_count = px_count.saturating_add(raster_glyph_clipped_band(
                            pixels, stride, px, rel_base, 0, 16, bits, bg, fg,
                        ));
                    }
                } else {
                    px_count = px_count.saturating_add(raster_glyph_clipped_band(
                        pixels, stride, px, rel_base, y_start, y_end, bits, bg, fg,
                    ));
                }
            }
            if cursor_on_row && col == params.cursor_col {
                let c_lo = y_start.max(1);
                let c_hi = y_end.min(14);
                for r in c_lo..c_hi {
                    let cur_off = (rel_base + (r - y_start)) * stride + px;
                    if let Some(dst) = pixels.get_mut(cur_off..cur_off + bar_w) {
                        dst.fill(cur_px);
                    }
                }
            }
        }

        let rect_x = (pad_x + c0 * gw).min(fb_w) as u16;
        let rect_w = ((c1 - c0 + 1) * gw).min(fb_w.saturating_sub(usize::from(rect_x))) as u16;
        let rect_h = (clip_y1 - clip_y0) as u16;
        if rect_w > 0 && rect_h > 0 && rects_written < out_rects.len() {
            out_rects[rects_written] = DirtyRectV2 {
                x: rect_x,
                y: clip_y0 as u16,
                width: rect_w,
                height: rect_h,
            };
            rects_written += 1;
        }
    }
    (rects_written, px_count)
}
