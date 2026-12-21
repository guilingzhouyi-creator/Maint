//! Band-staged Layer 0 framebuffer flushing and fast status bar synchronization for `os-console-bin`.

use os_abi::color_abi::PAL_BG;
use os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP;
use os_abi::display_abi::{DirtyRectV2, ScrollbarDrawOp};
use os_abi::display_geom::encode_pixel_v2;
use os_abi::locale_abi::OverlayLocaleCatalog;
use os_console::InteractiveConsole;
use os_user_rt::{Ring2PortalView, sys_surface_commit_batch, user_monotonic_ticks};

pub(crate) fn sync_fast_status_bar(portal: &mut Ring2PortalView, console: &mut InteractiveConsole) {
    portal.with_regions(|r| {
        let seq = r.fast_status.sequence();
        if let Some(snap) = r.fast_status.read_consistent() {
            let loc = OverlayLocaleCatalog::from_staged_bytes(r.locale_bytes);
            console.update_fast_status_with(seq, snap, &loc);
        }
    });
}

/// Commit any deferred last-band rects BEFORE mutating `r.surface` / `r.dirty_batch` (Bug R2 guard).
#[inline]
pub(crate) fn commit_pending_dirty(pending: &mut u16, frame_seq: u64) {
    if *pending > 0 {
        let n = *pending;
        *pending = 0;
        let _ = sys_surface_commit_batch(n, frame_seq);
    }
}

pub(crate) fn fill_l0_backdrop_and_flush(
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
    pending_dirty: &mut u16,
) {
    commit_pending_dirty(pending_dirty, *frame_seq);
    let hdr = *portal.header();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
        let now_tick = user_monotonic_ticks();
        *frame_seq = frame_seq.saturating_add(1);
        console.grid.clear_dirty();
        portal.with_regions(|r| {
            console
                .stream_consumer
                .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
            r.heartbeat.pulse_loop(now_tick, 0);
        });
        return;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let stride = hdr.fb_stride_pixels as usize;
    let band_h = hdr.surface_band_height_px().max(16).min(fb_h);
    let bg_px = encode_pixel_v2(console.theme.color(PAL_BG), hdr.pixel_format);
    let now_tick = user_monotonic_ticks();
    *frame_seq = frame_seq.saturating_add(1);
    console.grid.mark_all_dirty();
    let sb = console.compute_scrollbar_metrics(fb_w, fb_h);
    let sb_op = if sb.visible {
        ScrollbarDrawOp::Draw(sb)
    } else {
        ScrollbarDrawOp::None
    };
    let mut y = 0u16;
    while y < fb_h {
        let cur_h = band_h.min(fb_h - y);
        let fill_len = usize::from(cur_h).saturating_mul(stride);
        let band_rect = DirtyRectV2 {
            x: 0,
            y,
            width: fb_w,
            height: cur_h,
        };
        let n = portal.with_regions(|r| {
            let lim = fill_len.min(r.surface.len());
            r.surface[..lim].fill(bg_px);
            let _ = console.rasterize_viewport_band(
                fb_w,
                fb_h,
                stride,
                y,
                cur_h,
                hdr.pixel_format,
                sb_op,
                r.surface,
                &mut r.dirty_batch.rects,
            );
            r.dirty_batch.stage_band_rects(&[band_rect], y, *frame_seq)
        });
        if n > 0 {
            let _ = sys_surface_commit_batch(n, *frame_seq);
        }
        y = y.saturating_add(cur_h);
    }
    portal.with_regions(|r| {
        console
            .stream_consumer
            .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
        r.heartbeat.pulse_loop(now_tick, 0);
    });
    console.grid.clear_dirty();
    console.mark_scrollbar_committed(sb);
}

pub(crate) fn flush_l0_dirty_grid(
    portal: &mut Ring2PortalView,
    console: &mut InteractiveConsole,
    frame_seq: &mut u64,
    pending_dirty: &mut u16,
    defer_commit: bool,
) {
    let hdr = *portal.header();
    let now_tick = user_monotonic_ticks();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
        let _ = console.grid.prune_unchanged_dirty_rows();
        if console.grid.dirty_rows() > 0 {
            console.grid.clear_dirty();
            *frame_seq = frame_seq.saturating_add(1);
            portal.with_regions(|r| {
                console
                    .stream_consumer
                    .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
                r.heartbeat.pulse_loop(now_tick, 0);
            });
        } else {
            portal.with_regions(|r| r.heartbeat.pulse_loop(now_tick, 0));
        }
        return;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let stride = hdr.fb_stride_pixels as usize;
    let _ = console.grid.prune_unchanged_dirty_rows();
    let Some((_, _, sb, sb_op)) = console.dirty_pixel_bounds(fb_w, fb_h, false) else {
        portal.with_regions(|r| r.heartbeat.pulse_loop(now_tick, 0));
        return;
    };
    commit_pending_dirty(pending_dirty, *frame_seq);
    let band_h = hdr.surface_band_height_px().max(16).min(fb_h);
    *frame_seq = frame_seq.saturating_add(1);
    let mut cursor_y = 0u16;
    while let Some((y, cur_h)) = console.next_dirty_band(cursor_y, band_h, fb_h, sb_op) {
        let next_after = y.saturating_add(cur_h);
        let is_last = console
            .next_dirty_band(next_after, band_h, fb_h, sb_op)
            .is_none();
        let staged = portal.with_regions(|r| {
            let (n, _px) = console.rasterize_viewport_band(
                fb_w,
                fb_h,
                stride,
                y,
                cur_h,
                hdr.pixel_format,
                sb_op,
                r.surface,
                &mut r.dirty_batch.rects,
            );
            r.dirty_batch.count = n as u16;
            r.dirty_batch.band_y_origin = y;
            r.dirty_batch.frame_seq = *frame_seq as u32;
            n as u16
        });
        if staged > 0 {
            if is_last && defer_commit {
                *pending_dirty = staged;
            } else {
                let _ = sys_surface_commit_batch(staged, *frame_seq);
            }
        }
        cursor_y = next_after;
    }
    portal.with_regions(|r| {
        console
            .stream_consumer
            .record_frame_commit(r.heartbeat, now_tick, *frame_seq);
        r.heartbeat.pulse_loop(now_tick, 0);
    });
    console.grid.clear_dirty();
    console.mark_scrollbar_committed(sb);
}
