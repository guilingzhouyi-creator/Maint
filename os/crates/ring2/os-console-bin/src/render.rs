//! Zero-unsafe Ring 2 console surface rasterizer implementing [`Ring2RenderSurface`] (`#![no_std]`).

use os_abi::color_abi::PAL_BG;
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_console::PrebakedAsciiA8Atlas;
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};
use os_user_rt::mem::StaticBssSlot;

use crate::ConsoleApp;

/// L1/L2-resident pre-baked smooth A8 ASCII glyph atlas (`0 B` `.data`, `0 B` stack).
static CONSOLE_ASCII_ATLAS: StaticBssSlot<PrebakedAsciiA8Atlas> =
    StaticBssSlot::new(PrebakedAsciiA8Atlas::ZERO);

#[cfg_attr(target_os = "none", inline(never))]
fn enc_px(rgb: u32, pf: u16) -> u32 {
    encode_pixel(rgb, pf)
}

impl Ring2RenderSurface for ConsoleApp {
    fn backdrop_color_rgb(&self) -> u32 {
        self.console.theme.color(PAL_BG)
    }

    fn active_theme_preset(&self) -> u16 {
        self.console.theme_preset_id()
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        let win = core::mem::replace(&mut self.force_window_repaint, false);
        self.console.take_needs_backdrop_flush() || win
    }

    fn has_pending_dirty(&self) -> bool {
        self.console.grid.has_dirty_rows()
    }

    fn prepare_dirty_frame(&mut self, fb_width: u16, fb_height: u16, force_full: bool) -> bool {
        self.last_fb_w = fb_width;
        self.last_fb_h = fb_height;
        let cm = self.console.grid.cell_metrics();
        if cm.scale_x2 >= 3 {
            let (cw, ch) = (usize::from(cm.cell_w), usize::from(cm.cell_h));
            let _ = CONSOLE_ASCII_ATLAS.with_exclusive(|a| a.ensure_baked(cw, ch));
        }
        if force_full {
            self.console.grid.mark_all_dirty();
        } else {
            let _ = self.console.prepare_frame_dirty_rows();
        }
        let (sb, sb_op) = self
            .console
            .scrollbar_draw_op(fb_width, fb_height, force_full);
        self.frame_sb = sb;
        self.frame_sb_op = sb_op;
        force_full || self.console.grid.has_dirty_rows() || sb_op.rect().is_some()
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        self.console
            .next_dirty_band(after_y, band_h, fb_height, self.frame_sb_op)
    }

    fn dirty_covers_rect(&self, rect: DirtyRect) -> bool {
        self.console
            .dirty_covers_pixel_rect(rect, self.last_fb_w, self.last_fb_h)
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        let (n, _) = CONSOLE_ASCII_ATLAS
            .with_exclusive(|atlas| {
                self.console.rasterize_viewport_band_with_atlas(
                    ctx.fb_width,
                    ctx.fb_height,
                    ctx.fb_stride,
                    ctx.band_y_origin,
                    ctx.band_height_px,
                    ctx.pixel_format,
                    self.frame_sb_op,
                    Some(atlas),
                    ctx.surface,
                    ctx.out_rects,
                )
            })
            .unwrap_or_else(|| {
                self.console.rasterize_viewport_band(
                    ctx.fb_width,
                    ctx.fb_height,
                    ctx.fb_stride,
                    ctx.band_y_origin,
                    ctx.band_height_px,
                    ctx.pixel_format,
                    self.frame_sb_op,
                    ctx.surface,
                    ctx.out_rects,
                )
            });
        if self.windowed {
            let app = ctx.appearance();
            let tok = os_console::theme_tokens_by_id(u16::from(app.theme_preset_id));
            let bar_px = enc_px(tok.surface2, ctx.pixel_format);
            let border_px = enc_px(
                if self.focused {
                    tok.border_focus
                } else {
                    tok.border_blur
                },
                ctx.pixel_format,
            );
            let fg_px = enc_px(tok.fg_primary, ctx.pixel_format);
            let _ = os_console::draw_window_chrome_band(
                ctx.surface,
                ctx.fb_stride,
                ctx.band_y_origin,
                ctx.band_height_px,
                ctx.fb_width,
                ctx.fb_height,
                "GateOS Terminal",
                self.ui_scale,
                bar_px,
                border_px,
                fg_px,
            );
            // C0 / GUI_DESIGN_SYSTEM §2: keep outer window rectangular (radius=0) and paint
            // focused/unfocused 1px top specular rim using shared SWAR row blender.
            let bpx = usize::from(self.ui_scale.clamp(1, 2));
            if let Some(ly) = bpx.checked_sub(usize::from(ctx.band_y_origin))
                && ly < usize::from(ctx.band_height_px)
                && bpx < usize::from(ctx.fb_height)
            {
                let x0 = bpx.min(ctx.fb_stride);
                let x1 = usize::from(ctx.fb_width)
                    .saturating_sub(bpx)
                    .min(ctx.fb_stride);
                let off = ly.saturating_mul(ctx.fb_stride);
                if x0 < x1
                    && let Some(row) = ctx.surface.get_mut(off + x0..off + x1)
                {
                    os_console::blend_argb32_row_solid_swar(
                        row,
                        border_px,
                        if self.focused { 72 } else { 26 },
                    );
                }
            }
        }
        n
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.console
            .stream_consumer
            .record_frame_commit(hb, now_tick, frame_seq);
        self.console.grid.clear_dirty();
        self.console
            .scroll_canvas
            .mark_committed(self.console.grid.scroll_rows() as u16);
        self.console.mark_scrollbar_committed(self.frame_sb);
    }
}
