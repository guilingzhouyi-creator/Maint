//! Zero-unsafe Ring 2 console surface rasterizer implementing [`Ring2RenderSurface`] (`#![no_std]`).

use os_abi::color_abi::{PAL_BG, PAL_FG, PAL_LIST_SEL_BG, PAL_OS_BADGE, PAL_TOK_MUTED};
use os_abi::display_abi::{DirtyRect, ScrollbarDrawOp, encode_pixel};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_user_rt::app::{FrameBandContext, Ring2RenderSurface};

use crate::ConsoleApp;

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
        if force_full {
            self.console.grid.mark_all_dirty();
            let sb = self.console.compute_scrollbar_metrics(fb_width, fb_height);
            self.frame_sb = sb;
            self.frame_sb_op = if sb.visible {
                ScrollbarDrawOp::Draw(sb)
            } else {
                ScrollbarDrawOp::None
            };
            return true;
        }
        let _ = self.console.grid.prune_unchanged_dirty_rows();
        if let Some((_, _, sb, sb_op)) = self.console.dirty_pixel_bounds(fb_width, fb_height, false)
        {
            self.frame_sb = sb;
            self.frame_sb_op = sb_op;
            true
        } else {
            self.console.grid.has_dirty_rows()
        }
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
        let (n, _) = self.console.rasterize_viewport_band(
            ctx.fb_width,
            ctx.fb_height,
            ctx.fb_stride,
            ctx.band_y_origin,
            ctx.band_height_px,
            ctx.pixel_format,
            self.frame_sb_op,
            ctx.surface,
            ctx.out_rects,
        );
        if self.windowed {
            let t = &self.console.theme;
            let bar_px = encode_pixel(t.color(PAL_LIST_SEL_BG), ctx.pixel_format);
            let border_px = encode_pixel(
                t.color(if self.focused {
                    PAL_OS_BADGE
                } else {
                    PAL_TOK_MUTED
                }),
                ctx.pixel_format,
            );
            let fg_px = encode_pixel(t.color(PAL_FG), ctx.pixel_format);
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
        }
        n
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.console
            .stream_consumer
            .record_frame_commit(hb, now_tick, frame_seq);
        self.console.grid.clear_dirty();
        self.console.mark_scrollbar_committed(self.frame_sb);
    }
}
