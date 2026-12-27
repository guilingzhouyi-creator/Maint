//! Banded software surface rasterizer split from `os-explorer-bin/src/lib.rs`.

use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::utf8::str_from_fixed;
use os_gfx_raster::{
    blend_or_fill_rect_band, draw_ascii_scaled_band, draw_specular_rim_band,
    draw_window_chrome_band, theme_tokens_by_id,
};
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

use crate::{ExplorerApp, ROW_H_PX};

impl Ring2RenderSurface for ExplorerApp {
    fn backdrop_color_rgb(&self) -> u32 {
        theme_tokens_by_id(self.theme_id).surface0
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_id
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        let v = self.needs_backdrop;
        self.needs_backdrop = false;
        v
    }

    fn has_pending_dirty(&self) -> bool {
        self.dirty
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        self.fb_w = fb_width;
        self.fb_h = fb_height;
        if force_full {
            self.dirty = true;
        }
        self.dirty
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        if !self.dirty || after_y >= fb_height {
            return None;
        }
        let h = band_h.min(fb_height.saturating_sub(after_y));
        if h == 0 { None } else { Some((after_y, h)) }
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        let app = ctx.appearance();
        let tok = theme_tokens_by_id(u16::from(app.theme_preset_id));
        let bg = encode_pixel(tok.surface0, ctx.pixel_format);
        let fg = encode_pixel(tok.fg_primary, ctx.pixel_format);
        let muted = encode_pixel(tok.fg_muted, ctx.pixel_format);
        let bar_px = encode_pixel(tok.surface2, ctx.pixel_format);
        let sel_bg = encode_pixel(tok.surface3, ctx.pixel_format);
        let border_px = encode_pixel(
            if self.focused {
                tok.border_focus
            } else {
                tok.border_blur
            },
            ctx.pixel_format,
        );
        let s = self.ui_scale.clamp(1, 2);
        let stride = ctx.fb_stride;
        let fill_px = stride.saturating_mul(usize::from(ctx.band_height_px));
        if let Some(dst) = ctx.surface.get_mut(..fill_px) {
            dst.fill(bg);
        }

        let title_h = draw_window_chrome_band(
            ctx.surface,
            stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            ctx.fb_width,
            ctx.fb_height,
            "GateOS Storage Explorer",
            s,
            bar_px,
            border_px,
            fg,
        );
        let win_rect = DirtyRect {
            x: 0,
            y: 0,
            width: ctx.fb_width,
            height: ctx.fb_height,
        };
        draw_specular_rim_band(
            ctx.surface,
            stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            win_rect,
            0,
            s,
            border_px,
            self.focused,
        );

        let pad_x = u16::from(app.spec.padding_lr_px.max(12));
        let max_x = ctx.fb_width.saturating_sub(pad_x);
        let hint_y = title_h.saturating_add(8);
        draw_ascii_scaled_band(
            ctx.surface,
            stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            pad_x,
            hint_y,
            max_x,
            "[r:refresh  Up/Dn:select  q:exit]",
            muted,
            bg,
            s,
        );

        let eff_mat = app.effective_material(false, false);
        let row_h = ROW_H_PX.saturating_mul(s);
        let list_y0 = hint_y.saturating_add(20u16.saturating_mul(s));
        for i in 0..usize::from(self.row_count) {
            let y = list_y0.saturating_add((i as u16).saturating_mul(row_h));
            let is_sel = i == usize::from(self.selected);
            if is_sel {
                let r_rect = DirtyRect {
                    x: pad_x.saturating_sub(4),
                    y: y.saturating_sub(2),
                    width: max_x.saturating_sub(pad_x).saturating_add(8),
                    height: row_h,
                };
                blend_or_fill_rect_band(
                    ctx.surface,
                    stride,
                    ctx.band_y_origin,
                    ctx.band_height_px,
                    r_rect,
                    sel_bg,
                    eff_mat,
                    app.spec.opacity_permille,
                    app.spec.blur_radius_step,
                );
            }
            let text = str_from_fixed(&self.rows[i], usize::from(self.row_lens[i]));
            draw_ascii_scaled_band(
                ctx.surface,
                stride,
                ctx.band_y_origin,
                ctx.band_height_px,
                pad_x,
                y,
                max_x,
                text,
                fg,
                if is_sel { sel_bg } else { bg },
                s,
            );
        }

        if !ctx.out_rects.is_empty() {
            ctx.out_rects[0] = DirtyRect {
                x: 0,
                y: ctx.band_y_origin,
                width: ctx.fb_width,
                height: ctx.band_height_px,
            };
            1
        } else {
            0
        }
    }

    fn on_frame_committed(&mut self, _hb: &StreamRenderHeartbeat, _now_tick: u64, _frame_seq: u64) {
        self.dirty = false;
    }
}
