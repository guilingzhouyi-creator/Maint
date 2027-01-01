//! Packed-cell band-staged 8x16 rasterizer & pixel-exact right-margin scrollbar renderer
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, pre-encoded 21-color LUT, space fast-path).

use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientPalette, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG,
    PAL_CONTEXT_FG, PAL_CURSOR, PAL_FG, PAL_LIST_SEL_BG, rgb_manhattan_distance,
};
use os_abi::constants::{UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888};
use os_abi::display_abi::{PackedCell, PackedGridBandParams};
use os_abi::display_geom::{DirtyRect, encode_pixel};

use crate::aa_font::{LinearAaRamp17, PrebakedAsciiA8Atlas};
use crate::blend_argb32_scalar;
#[cfg(not(target_os = "none"))]
use crate::display_raster::write_glyph_row_8px;
use crate::glyph_font::glyph_8x16_ref;
use crate::palettes::client_palette_by_preset;
use crate::scaled_raster::{BG_TRANSPARENT, fill_blank_cell_scaled, raster_glyph_scaled_band};
use crate::viewport::{viewport_pad_x, viewport_row_y_bounds};

const PRESET_ORDER: [ConsoleThemePreset; 3] = [
    ConsoleThemePreset::SlateDark,
    ConsoleThemePreset::MidnightBlue,
    ConsoleThemePreset::HighContrast,
];

/// Compile-time pre-encoded native pixel LUTs (`3 presets x 2 formats [BGRX, RGBX] x 21 slots = 504 B`).
pub const ENCODED_CLIENT_PALETTES: [[[u32; CLIENT_COLOR_COUNT]; 2]; 3] = {
    let mut out = [[[0u32; CLIENT_COLOR_COUNT]; 2]; 3];
    let mut p = 0usize;
    while p < 3 {
        let pal = client_palette_by_preset(PRESET_ORDER[p]);
        out[p][0] = encode_palette_lut(pal, UI_PIXEL_FMT_BGRX8888);
        out[p][1] = encode_palette_lut(pal, UI_PIXEL_FMT_RGBX8888);
        p += 1;
    }
    out
};

/// Compile-time contrast validity bitmask (`3 presets x 21 bg slots = 252 B`): bit `fg` is 1 iff
/// `rgb_manhattan_distance(pal[fg], pal[bg]) >= MIN_FG_BG_CONTRAST` (1-cycle pair check).
pub const CONTRAST_OK_MASK: [[u32; CLIENT_COLOR_COUNT]; 3] = {
    let (mut out, mut p) = ([[0u32; CLIENT_COLOR_COUNT]; 3], 0usize);
    while p < 3 {
        let (pal, mut bg) = (client_palette_by_preset(PRESET_ORDER[p]), 0usize);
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
    pub theme: ClientPalette,
    pub pal_lut: [u32; CLIENT_COLOR_COUNT],
    pub contrast_mask: Option<[u32; CLIENT_COLOR_COUNT]>,
}

#[inline(always)]
const fn clamp_slot(slot: u8, fallback: u8) -> usize {
    if (slot as usize) < CLIENT_COLOR_COUNT {
        slot as usize
    } else {
        fallback as usize
    }
}

impl BandPaletteCache {
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn build(theme: ClientPalette, pixel_format: u16) -> Self {
        let std_preset = ConsoleThemePreset::from_u16(theme.preset_id).filter(|&p| {
            (p as usize) < PRESET_ORDER.len() && theme.colors == client_palette_by_preset(p).colors
        });
        let (pal_lut, contrast_mask) = match std_preset {
            Some(p) => {
                let pi = p as usize;
                let lut = match pixel_format {
                    UI_PIXEL_FMT_BGRX8888 => ENCODED_CLIENT_PALETTES[pi][0],
                    UI_PIXEL_FMT_RGBX8888 => ENCODED_CLIENT_PALETTES[pi][1],
                    _ => encode_palette_lut(theme, pixel_format),
                };
                (lut, Some(CONTRAST_OK_MASK[pi]))
            }
            None => (encode_palette_lut(theme, pixel_format), None),
        };
        Self {
            theme,
            pal_lut,
            contrast_mask,
        }
    }

    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn resolve_pair(&self, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
        let (f_idx, b_idx) = (clamp_slot(fg_slot, PAL_FG), clamp_slot(bg_slot, PAL_BG));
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

/// Pre-encode all 21 [`ClientPalette`] entries into native framebuffer pixels once per frame.
#[inline]
#[must_use]
pub const fn encode_palette_lut(
    theme: ClientPalette,
    pixel_format: u16,
) -> [u32; CLIENT_COLOR_COUNT] {
    let mut lut = [0u32; CLIENT_COLOR_COUNT];
    let mut i = 0usize;
    while i < CLIENT_COLOR_COUNT {
        lut[i] = encode_pixel(theme.colors[i], pixel_format);
        i += 1;
    }
    lut
}

/// Band-aware incremental packed-cell grid rasterizer writing strictly to Ring 2's WB-RAM
/// band staging surface (`[band_y_origin, band_y_origin + band_height_px)`).
pub fn rasterize_packed_grid_band(
    params: &PackedGridBandParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    let pal_cache = BandPaletteCache::build(params.theme, params.pixel_format);
    rasterize_packed_grid_band_with_cache(params, &pal_cache, pixels, out_rects)
}

#[cfg(not(target_os = "none"))]
// ALLOW_REASON: host-only 1x fast-path cell rasterizer forwards scalar viewport/glyph geometry.
#[allow(clippy::too_many_arguments)]
fn raster_cell_host(
    pixels: &mut [u32],
    stride: usize,
    px: usize,
    rel_y: usize,
    y_start: usize,
    y_end: usize,
    gw: usize,
    gh: usize,
    scale_x2: u8,
    full_1x: bool,
    cp: u16,
    bg: u32,
    fg: u32,
) -> u64 {
    let fits_1x = full_1x
        && (rel_y + 15)
            .checked_mul(stride)
            .and_then(|o| o.checked_add(px + 8))
            .is_some_and(|e| e <= pixels.len());
    if cp == 0x20 {
        if fits_1x {
            let mut off = rel_y * stride + px;
            for _ in 0..16 {
                pixels[off..off + 8].fill(bg);
                off += stride;
            }
            return 128;
        }
        return fill_blank_cell_scaled(pixels, stride, px, rel_y, y_start, y_end, gw, bg);
    }
    let bits = glyph_8x16_ref(cp);
    if fits_1x {
        let mut off = rel_y * stride + px;
        for &row_mask in bits {
            write_glyph_row_8px(&mut pixels[off..off + 8], row_mask, bg, fg);
            off += stride;
        }
        return 128;
    }
    raster_glyph_scaled_band(
        pixels, stride, px, rel_y, y_start, y_end, gw, gh, scale_x2, bits, bg, fg,
    )
}

/// Band-aware packed-cell rasterizer reusing a caller-hoisted [`BandPaletteCache`] (eliminates
/// per-row palette encoding & contrast setup on scrolled multi-row bands; supports 1x/1.5x/2x/3x).
#[inline]
pub fn rasterize_packed_grid_band_with_cache(
    params: &PackedGridBandParams<'_>,
    pal_cache: &BandPaletteCache,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    rasterize_packed_grid_band_with_atlas(params, pal_cache, None, pixels, out_rects)
}

/// Band-aware packed-cell rasterizer with optional pre-baked [`PrebakedAsciiA8Atlas`] (`0` divisions
/// per pixel + hoisted [`LinearAaRamp17`] per color run on `>= 1.25x` smooth A8 fonts).
#[inline]
pub fn rasterize_packed_grid_band_with_atlas(
    params: &PackedGridBandParams<'_>,
    pal_cache: &BandPaletteCache,
    atlas: Option<&PrebakedAsciiA8Atlas>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    rasterize_packed_grid_band_with_atlas_ref_ops(
        params,
        pal_cache,
        atlas.map(crate::aa_font::GlyphAtlasRef::Local),
        crate::swar_pixel::RowSimdOps::SCALAR,
        false,
        pixels,
        out_rects,
    )
}

/// Band-aware packed-cell rasterizer accepting either a local or `FONTD` RO shared [`GlyphAtlasRef`]
/// plus CPL3-dispatched [`RowSimdOps`] (AVX2 scanline fill & transparent A8 mask blending).
#[cfg_attr(target_os = "none", inline(never))]
pub fn rasterize_packed_grid_band_with_atlas_ref_ops(
    params: &PackedGridBandParams<'_>,
    pal_cache: &BandPaletteCache,
    atlas: Option<crate::aa_font::GlyphAtlasRef<'_>>,
    simd_ops: crate::swar_pixel::RowSimdOps,
    use_simd_a8: bool,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRect],
) -> (usize, u64) {
    if params.cols == 0
        || params.visible_cols == 0
        || params.visible_rows == 0
        || params.dirty_rows.is_empty()
        || params.band_height_px == 0
    {
        return (0, 0);
    }
    let cm = params.cell_metrics;
    let is_1x = cm.scale_x2 <= 2;
    let (gw, gh) = if is_1x {
        (8usize, 16usize)
    } else {
        (
            usize::from(cm.cell_w).max(8),
            usize::from(cm.cell_h).max(16),
        )
    };
    let pad_x = viewport_pad_x(
        params.fb_width,
        params.visible_cols,
        gw as u16,
        params.theme.pad_x_px,
    );
    let pad_y = params.theme.pad_y_px;
    let (fb_w, fb_h) = (usize::from(params.fb_width), usize::from(params.fb_height));
    let band_y0 = usize::from(params.band_y_origin);
    let band_y1 = band_y0
        .saturating_add(usize::from(params.band_height_px))
        .min(fb_h);
    if band_y0 >= band_y1 {
        return (0, 0);
    }
    let stride = params.fb_stride;
    let (cur_px, divider_px, status_bg_px, canvas_bg_px) = (
        pal_cache.pal_lut[PAL_CURSOR as usize],
        pal_cache.pal_lut[PAL_CONTEXT_FG as usize],
        pal_cache.pal_lut[PAL_LIST_SEL_BG as usize],
        pal_cache.pal_lut[PAL_BG as usize],
    );
    let status_vis_row = params.visible_rows.saturating_sub(1);
    let has_status_bar = !params.status_bar.is_empty() && params.scroll_rows < params.visible_rows;
    let atlas_ready = atlas.filter(|a| !is_1x && gw > 8 && gh > 16 && a.is_ready_for(gw, gh));
    let (mut last_fg_slot, mut last_bg_slot, mut fg, mut bg) = (u8::MAX, u8::MAX, 0u32, 0u32);
    let mut aa_ramp = LinearAaRamp17::ZERO;
    let (mut rects_written, mut px_count) = (0usize, 0u64);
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
            cm,
        );
        let (py, py_end) = (usize::from(py_u16), usize::from(py_end_u16));
        if py >= py_end || py_end <= band_y0 || py >= band_y1 || py_end > fb_h {
            continue;
        }
        let (clip_y0, clip_y1) = (py.max(band_y0), py_end.min(band_y1));

        let (row_y_start, row_y_end, row_rel_y, col_lo, col_hi, skip_status_bg) = if is_status {
            let denom = py_end.saturating_sub(py).saturating_sub(1).max(1) as u32;
            for y in clip_y0..clip_y1 {
                let step = (y - py) as u32;
                let row_px = if y == py && params.divider_above_status {
                    divider_px
                } else if step >= denom {
                    status_bg_px
                } else {
                    blend_argb32_scalar(
                        canvas_bg_px,
                        status_bg_px,
                        (96 + (159 * step) / denom) as u8,
                    )
                };
                let off = (y - band_y0) * stride;
                if let Some(dst) = pixels.get_mut(off..off + fb_w) {
                    (simd_ops.fill_u32)(dst, row_px);
                }
            }
            px_count = px_count.saturating_add(((clip_y1 - clip_y0) * fb_w) as u64);
            let text_y0 = usize::from(text_y0_u16);
            let (ty0, ty1) = (text_y0.max(clip_y0), (text_y0 + gh).min(clip_y1));
            if ty0 < ty1 && params.visible_cols > 0 {
                (
                    ty0 - text_y0,
                    ty1 - text_y0,
                    ty0 - band_y0,
                    0usize,
                    params.visible_cols - 1,
                    true,
                )
            } else {
                (0, 0, 0, 1, 0, true)
            }
        } else {
            (clip_y0 - py, clip_y1 - py, clip_y0 - band_y0, c0, c1, false)
        };

        let is_breathing_gap = !is_status
            && has_status_bar
            && vis_row >= params.scroll_rows
            && vis_row < status_vis_row;
        let cursor_on_row = !is_status
            && !is_breathing_gap
            && params.cursor_visible
            && vis_row == params.cursor_row;
        let row_base = if is_status || is_breathing_gap || params.ring_rows == 0 {
            0
        } else {
            ((params.ring_top + vis_row) % params.ring_rows) * params.cols
        };
        let full_1x_cell = !is_status && is_1x && row_y_start == 0 && row_y_end == 16;

        for col in col_lo..=col_hi {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let cell = if is_status {
                params
                    .status_bar
                    .get(col)
                    .copied()
                    .unwrap_or(PackedCell::new(0x20, PAL_FG, PAL_LIST_SEL_BG, 0))
            } else if is_breathing_gap {
                PackedCell::SPACE_DEFAULT
            } else {
                params
                    .cells
                    .get(row_base + col)
                    .copied()
                    .unwrap_or(PackedCell::SPACE_DEFAULT)
            };
            let (cp, fg_slot, bg_slot) = (cell.glyph(), cell.fg(), cell.bg());
            let overlay_status_glyph =
                skip_status_bg && (bg_slot == PAL_LIST_SEL_BG || bg_slot == PAL_BG);
            if overlay_status_glyph && cp == 0x20 {
                continue;
            }
            if fg_slot != last_fg_slot || bg_slot != last_bg_slot {
                (fg, bg) = pal_cache.resolve_pair(fg_slot, bg_slot);
                (last_fg_slot, last_bg_slot) = (fg_slot, bg_slot);
                if atlas_ready.is_some() {
                    aa_ramp = LinearAaRamp17::build(bg, fg);
                }
            }
            let eff_bg = if overlay_status_glyph {
                BG_TRANSPARENT
            } else {
                bg
            };
            let (ry, ys, ye, sc) = (row_rel_y, row_y_start, row_y_end, cm.scale_x2);
            let drawn = if cp == 0x20 && !overlay_status_glyph {
                fill_blank_cell_scaled(pixels, stride, px, ry, ys, ye, gw, eff_bg)
            } else if let Some(mask) = atlas_ready.and_then(|a| a.glyph_mask(cp)) {
                crate::aa_font::raster_glyph_a8_slice_band_ops(
                    pixels,
                    stride,
                    px,
                    ry,
                    ys,
                    ye,
                    gw,
                    mask,
                    eff_bg,
                    fg,
                    &aa_ramp,
                    use_simd_a8.then_some(simd_ops),
                )
            } else {
                #[cfg(target_os = "none")]
                {
                    let _ = full_1x_cell;
                    let bits = glyph_8x16_ref(cp);
                    raster_glyph_scaled_band(
                        pixels, stride, px, ry, ys, ye, gw, gh, sc, bits, eff_bg, fg,
                    )
                }
                #[cfg(not(target_os = "none"))]
                if overlay_status_glyph {
                    let bits = glyph_8x16_ref(cp);
                    raster_glyph_scaled_band(
                        pixels, stride, px, ry, ys, ye, gw, gh, sc, bits, eff_bg, fg,
                    )
                } else {
                    raster_cell_host(
                        pixels,
                        stride,
                        px,
                        ry,
                        ys,
                        ye,
                        gw,
                        gh,
                        sc,
                        full_1x_cell,
                        cp,
                        eff_bg,
                        fg,
                    )
                }
            };
            if !is_status {
                px_count = px_count.saturating_add(drawn);
            }
            if cursor_on_row && col == params.cursor_col {
                let raw_cw = params.theme.cursor_bar_width_px;
                let (c_lo, c_hi, cw) = if raw_cw == 1 {
                    let uh = (gh / 8).max(2);
                    (
                        row_y_start.max(gh.saturating_sub(uh)),
                        row_y_end.min(gh),
                        gw,
                    )
                } else {
                    let bar_w = if is_1x {
                        usize::from(raw_cw).clamp(1, 3)
                    } else {
                        ((usize::from(raw_cw) * usize::from(cm.scale_x2)).saturating_add(1) / 2)
                            .clamp(1, 5)
                    };
                    let w = if raw_cw >= 8 { gw } else { bar_w };
                    (
                        row_y_start.max(gh / 16),
                        row_y_end.min(gh.saturating_sub(gh / 8)),
                        w,
                    )
                };
                for r in c_lo..c_hi {
                    let cur_off = (row_rel_y + (r - row_y_start)) * stride + px;
                    if let Some(dst) = pixels.get_mut(cur_off..cur_off + cw) {
                        dst.fill(cur_px);
                    }
                }
            }
        }

        let (rect_x, rect_w) = if is_status {
            (0u16, fb_w as u16)
        } else {
            let rx = (pad_x + c0 * gw).min(fb_w) as u16;
            (
                rx,
                ((c1 - c0 + 1) * gw).min(fb_w.saturating_sub(usize::from(rx))) as u16,
            )
        };
        let rect_h = (clip_y1 - clip_y0) as u16;
        if rect_w > 0 && rect_h > 0 && rects_written < out_rects.len() {
            out_rects[rects_written] = DirtyRect {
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

// ── Consolidated Submodule: `scaled_raster` ─────────────────────────────────────
/// Zero-rodata scaled glyph helpers (`1x` `8x16`, `1.5x` `12x24`, `2.0x` `16x32`, `3.0x` `24x48`)
/// reusing the single 1,520 B 8x16 ROM glyph atlas (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod scaled_raster {
    use crate::display_raster::write_glyph_row_8px;

    /// Sentinel `bg` value instructing [`write_glyph_row_scaled`] to skip background writes so
    /// foreground glyph strokes overlay seamlessly onto an existing gradient scanline.
    pub const BG_TRANSPARENT: u32 = u32::MAX;

    /// Write one glyph scanline expanded horizontally by `scale_x2` (`2`=8px, `3`=12px, `4`=16px, `6`=24px).
    /// Passing `bg == BG_TRANSPARENT` leaves non-glyph pixels untouched (seamless gradient overlay).
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn write_glyph_row_scaled(dst: &mut [u32], mask: u8, scale_x2: u8, bg: u32, fg: u32) {
        let transparent = bg == BG_TRANSPARENT;
        if transparent && mask == 0 {
            return;
        }
        #[cfg(not(target_os = "none"))]
        if scale_x2 <= 2 && !transparent {
            write_glyph_row_8px(dst, mask, bg, fg);
            return;
        }
        #[cfg(target_os = "none")]
        let _ = write_glyph_row_8px;
        // Symmetric 3:2 expansion [1, 2, 1, 2, 2, 1, 2, 1] = 12 px for crisp balanced 1.5x stems.
        const REPS_1X: [u8; 8] = [1, 1, 1, 1, 1, 1, 1, 1];
        const REPS_15X: [u8; 8] = [1, 2, 1, 2, 2, 1, 2, 1];
        const REPS_2X: [u8; 8] = [2, 2, 2, 2, 2, 2, 2, 2];
        const REPS_3X: [u8; 8] = [3, 3, 3, 3, 3, 3, 3, 3];
        let (need, reps) = match scale_x2 {
            3 => (12usize, &REPS_15X),
            4 => (16, &REPS_2X),
            6 => (24, &REPS_3X),
            _ => (8, &REPS_1X),
        };
        if dst.len() < need {
            return;
        }
        let mut x = 0usize;
        let mut i = 0usize;
        while i < 8 {
            let rep = usize::from(reps[i]);
            let on = (mask & (0x80u8 >> i)) != 0;
            if on || !transparent {
                let px = if on { fg } else { bg };
                let mut k = 0usize;
                while k < rep {
                    dst[x + k] = px;
                    k += 1;
                }
            }
            x += rep;
            i += 1;
        }
    }

    /// Fill a clipped or scaled blank cell `[y_start..y_end)` of width `cell_w` pixels.
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    // ALLOW_REASON: bare-metal scaled rasterizer accepts scalar geometry without heap wrapper structs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fill_blank_cell_scaled(
        pixels: &mut [u32],
        stride: usize,
        px: usize,
        rel_y: usize,
        y_start: usize,
        y_end: usize,
        cell_w: usize,
        bg: u32,
    ) -> u64 {
        let mut drawn = 0u64;
        for r in y_start..y_end {
            let off = (rel_y + (r - y_start)) * stride + px;
            if let Some(dst) = pixels.get_mut(off..off + cell_w) {
                dst.fill(bg);
                drawn += cell_w as u64;
            }
        }
        drawn
    }

    /// Rasterize one clipped or scaled glyph `[y_start..y_end)` of size `cell_w x cell_h`.
    /// Uses exact 1:1 bit-accurate monochrome rows at `1x` (`8x16`) and smooth linear-light A8
    /// anti-aliased supersampling at `>= 1.25x` (`10x20`, `12x24`, `16x32`, `24x48`).
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[cfg_attr(target_os = "none", inline(never))]
    // ALLOW_REASON: bare-metal scaled rasterizer accepts scalar geometry without heap wrapper structs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn raster_glyph_scaled_band(
        pixels: &mut [u32],
        stride: usize,
        px: usize,
        rel_y: usize,
        y_start: usize,
        y_end: usize,
        cell_w: usize,
        cell_h: usize,
        scale_x2: u8,
        bits: &[u8; 16],
        bg: u32,
        fg: u32,
    ) -> u64 {
        if scale_x2 >= 3 && cell_w > 8 && cell_h > 16 {
            return crate::aa_font::raster_glyph_aa_band(
                pixels, stride, px, rel_y, y_start, y_end, cell_w, cell_h, bits, bg, fg,
            );
        }
        let mut drawn = 0u64;
        for r in y_start..y_end {
            let src_r = r.min(15);
            let off = (rel_y + (r - y_start)) * stride + px;
            if let Some(dst) = pixels.get_mut(off..off + cell_w) {
                write_glyph_row_scaled(dst, bits[src_r], scale_x2, bg, fg);
                drawn += cell_w as u64;
            }
        }
        drawn
    }
}
