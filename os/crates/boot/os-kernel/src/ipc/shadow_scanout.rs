//! Ring 0 WB-RAM `ShadowScanout` offscreen backbuffer & atomic single-pass presentation
//! (`#![cfg(target_os = "none")]`, zero scanlines on both UEFI GOP and VirtIO-GPU).
//!
//! Intermediate bands carrying `SURFACE_COMMIT_FLAG_STAGE_ONLY` blit purely into cacheable
//! WB-RAM `ShadowScanout` and accumulate an exact bounding dirty rectangle. On the final band
//! (`SURFACE_COMMIT_FLAG_ATOMIC_PRESENT`) or single-band commit, Ring 0 presents the union
//! dirty rectangle in ONE contiguous PAT-WC streaming pass (`rep movsd` + single `sfence`)
//! or delegates atomic `TRANSFER_TO_HOST_2D + SET_SCANOUT + RESOURCE_FLUSH` to `GPUDRV.ELF`.

#![cfg(target_os = "none")]

use os_abi::constants::{ABI_PAGE_BYTES, DOMAIN_COMPOSITOR};
use os_abi::cursor_plane::{
    composite_arrow_cursor_row, cursor_arrow_bounds, integrate_pointer_axis_q16, smooth_epp_gain_q8,
};
use os_abi::display_abi::{BootFramebufferDesc, DirtyRect};
use os_abi::display_geom::encode_pixel;
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent};
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

/// Maximum shadow scanout buffer backed in WB-RAM (`32 MiB` = 4K UHD `3840x2160x4`).
const MAX_SHADOW_SCANOUT_BYTES: usize = 32 * 1024 * 1024;
const CURSOR_FLAG_VISIBLE: u8 = 1 << 0;
const CURSOR_FLAG_DRAWN_FB: u8 = 1 << 1;
const CURSOR_FLAG_HW_UPLOADED: u8 = 1 << 2;
const CURSOR_FLAG_HW_HIDDEN: u8 = 1 << 3;
const CURSOR_FLAG_GOP_STALE: u8 = 1 << 4;
const SHADOW_MAX_DIRTY_RECTS: usize = 4;

#[repr(C, align(64))]
pub(crate) struct ShadowScanoutState {
    phys_base: u64,
    hhdm_va: u64,
    len_bytes: usize,
    stride_px: usize,
    width_px: u16,
    height_px: u16,
    pixel_format: u16,
    dirty_count: u8,
    dirty_rects: [DirtyRect; SHADOW_MAX_DIRTY_RECTS],
    cursor_x_q16: i32,
    cursor_y_q16: i32,
    cursor_drawn_x: u16,
    cursor_drawn_y: u16,
    cursor_hw_x: u16,
    cursor_hw_y: u16,
    cursor_scale: u16,
    cursor_flags: u8,
    present_frames: u64,
    atomic_flips: u64,
}

#[inline(always)]
fn rect_area_u64(r: DirtyRect) -> u64 {
    u64::from(r.width) * u64::from(r.height)
}

#[inline(always)]
fn rect_contains(outer: DirtyRect, inner: DirtyRect) -> bool {
    inner.x >= outer.x
        && inner.y >= outer.y
        && inner.right() <= outer.right()
        && inner.bottom() <= outer.bottom()
}

#[inline(always)]
fn rects_mergeable(a: DirtyRect, b: DirtyRect) -> bool {
    let strict_ov = u32::from(a.x) < b.right()
        && u32::from(b.x) < a.right()
        && u32::from(a.y) < b.bottom()
        && u32::from(b.y) < a.bottom();
    let same_x_touch = a.x == b.x
        && a.width == b.width
        && u32::from(a.y) <= b.bottom()
        && u32::from(b.y) <= a.bottom();
    let same_y_touch = a.y == b.y
        && a.height == b.height
        && u32::from(a.x) <= b.right()
        && u32::from(b.x) <= a.right();
    strict_ov || same_x_touch || same_y_touch
}

/// Argus-inspired 4-Rect capped damage push: drops contained rects, merges strict overlaps or
/// zero-waste edge matches (compacting any cascading overlaps), appends up to 4 disjoint rects,
/// and on 5th-rect overflow merges into the slot with minimum added dead-pixel area.
#[inline(never)]
fn push_shadow_dirty_rect(s: &mut ShadowScanoutState, mut rect: DirtyRect) {
    if rect.is_empty() {
        return;
    }
    let mut n = usize::from(s.dirty_count).min(SHADOW_MAX_DIRTY_RECTS);
    let mut i = 0usize;
    while i < n {
        let cur = s.dirty_rects[i];
        if rect_contains(cur, rect) {
            return;
        }
        if rects_mergeable(cur, rect) {
            rect = cur.union(rect);
            n -= 1;
            s.dirty_rects[i] = s.dirty_rects[n];
            s.dirty_count = n as u8;
            i = 0;
            continue;
        }
        i += 1;
    }
    if n < SHADOW_MAX_DIRTY_RECTS {
        s.dirty_rects[n] = rect;
        s.dirty_count = (n + 1) as u8;
        return;
    }
    // 5th disjoint rect: merge into whichever existing slot yields minimum added dead-pixel area.
    let mut best = 0usize;
    let mut best_waste = u64::MAX;
    let mut a = 0usize;
    while a < SHADOW_MAX_DIRTY_RECTS {
        let ra = s.dirty_rects[a];
        let waste =
            rect_area_u64(ra.union(rect)).saturating_sub(rect_area_u64(ra) + rect_area_u64(rect));
        if waste < best_waste {
            best_waste = waste;
            best = a;
        }
        a += 1;
    }
    s.dirty_rects[best] = s.dirty_rects[best].union(rect);
}

/// Allocate the boot-time contiguous WB-RAM `ShadowScanout` once for `fb` (static boot baseline,
/// `0` dynamic Spawn/Reap page delta). Falls back silently if RAM is insufficient.
#[cold]
#[inline(never)]
pub(crate) fn init_shadow_scanout_in(s: &mut ShadowScanoutState, fb: &BootFramebufferDesc) -> bool {
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    if hhdm == 0 || fb.width == 0 || fb.height == 0 || fb.stride_pixels < fb.width {
        return false;
    }
    let Some(bytes) = (fb.stride_pixels as usize)
        .checked_mul(fb.height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return false;
    };
    if bytes == 0 || bytes > MAX_SHADOW_SCANOUT_BYTES {
        return false;
    }
    let pages = bytes.div_ceil(ABI_PAGE_BYTES);
    let phys = crate::mm::mem_domain::alloc_contiguous_zeroed_frames_phys(DOMAIN_COMPOSITOR, pages);
    if phys == 0 {
        return false;
    }
    s.phys_base = phys;
    s.hhdm_va = hhdm.wrapping_add(phys);
    s.len_bytes = pages * ABI_PAGE_BYTES;
    s.stride_px = fb.stride_pixels as usize;
    s.width_px = fb.width as u16;
    s.height_px = fb.height as u16;
    s.pixel_format = fb.pixel_format;
    s.dirty_count = 0;
    s.dirty_rects = [DirtyRect::ZERO; SHADOW_MAX_DIRTY_RECTS];
    s.cursor_x_q16 = i32::from(s.width_px / 2) << 16;
    s.cursor_y_q16 = i32::from(s.height_px / 2) << 16;
    s.cursor_scale = DisplayScaleMetrics::new(s.width_px, s.height_px).pointer_scale_px();
    s.cursor_flags = 0;
    s.present_frames = 0;
    s.atomic_flips = 0;
    true
}

#[inline(always)]
fn fb_full_target(fb: &BootFramebufferDesc) -> WcBlitTarget {
    WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: 0,
        src_origin_x: 0,
        src_origin_y: 0,
    }
}

/// Composite Tier 6 Arrow cursor directly onto GOP LFB using clean WB-RAM `ShadowScanout` pixels
/// (zero VRAM reads, zero `ShadowScanout` mutation, strictly above Tier 5 & below Tier 7).
#[inline(never)]
fn composite_cursor_onto_fb(s: &ShadowScanoutState, fb: &BootFramebufferDesc, cx: u16, cy: u16) {
    let scale = s.cursor_scale.clamp(1, 3);
    let ox = i32::from(cx) - i32::from(scale);
    let oy = i32::from(cy) - i32::from(scale);
    let x0 = ox.max(0) as u16;
    let y0 = oy.max(0) as u16;
    let x1 = (ox + 16 * i32::from(scale)).clamp(0, i32::from(s.width_px)) as u16;
    let y1 = (oy + 20 * i32::from(scale)).clamp(0, i32::from(s.height_px)) as u16;
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let w = usize::from(x1 - x0).min(48);
    let x0_rel = (i32::from(x0) - ox) as u32;
    let outline_px = encode_pixel(0x0005_0810, s.pixel_format);
    let fill_px = encode_pixel(0x00F4_F6FA, s.pixel_format);
    // SAFETY: `s.hhdm_va` is validated contiguous WB-RAM owned by Ring 0 `ShadowScanout`.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    let mut row_buf = [0u32; 48];
    let mut sy = y0;
    while sy < y1 {
        let bg_off = usize::from(sy) * s.stride_px + usize::from(x0);
        if let Some(bg_row) = shadow_slice.get(bg_off..bg_off + w) {
            composite_arrow_cursor_row(
                (i32::from(sy) - oy) as u32,
                x0_rel,
                scale,
                outline_px,
                fill_px,
                bg_row,
                &mut row_buf[..w],
            );
            let row_target = WcBlitTarget {
                dst_fb_va: fb.virt_base,
                dst_len_bytes: fb.size_bytes as usize,
                dst_stride_px: fb.stride_pixels as usize,
                width_px: fb.width as usize,
                height_px: fb.height as usize,
                band_y_origin: usize::from(sy),
                src_origin_x: usize::from(x0),
                src_origin_y: 0,
            };
            // SAFETY: Disjoint stack row -> PAT-WC VRAM row; caller issues trailing `sfence`.
            let _ = unsafe {
                blit_dirty_rect_wc_nofence(
                    &row_target,
                    &row_buf[..w],
                    w,
                    DirtyRect {
                        x: x0,
                        y: sy,
                        width: w as u16,
                        height: 1,
                    },
                )
            };
        }
        sy += 1;
    }
}

#[inline(never)]
fn restore_cursor_rect_from_shadow(
    s: &ShadowScanoutState,
    fb: &BootFramebufferDesc,
    cx: u16,
    cy: u16,
) {
    let rect = cursor_arrow_bounds(cx, cy, s.cursor_scale).intersect(DirtyRect {
        x: 0,
        y: 0,
        width: s.width_px,
        height: s.height_px,
    });
    if rect.is_empty() {
        return;
    }
    let target = fb_full_target(fb);
    // SAFETY: `s.hhdm_va` is validated contiguous WB-RAM; `fb` is validated PAT-WC VRAM.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    // SAFETY: Disjoint WB-RAM -> PAT-WC streaming restore; caller issues trailing `sfence`.
    let _ = unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, rect) };
}

#[inline]
fn cursor_xy(s: &ShadowScanoutState) -> (u16, u16) {
    (
        (s.cursor_x_q16 >> 16).clamp(0, i32::from(s.width_px.saturating_sub(1))) as u16,
        (s.cursor_y_q16 >> 16).clamp(0, i32::from(s.height_px.saturating_sub(1))) as u16,
    )
}

#[inline(never)]
fn sync_hw_cursor(s: &mut ShadowScanoutState, modal_active: bool) {
    if !crate::drivers::vtd_gpu::is_gpudrv_ready() {
        s.cursor_flags &= !(CURSOR_FLAG_HW_UPLOADED | CURSOR_FLAG_HW_HIDDEN);
        return;
    }
    let uploaded = (s.cursor_flags & CURSOR_FLAG_HW_UPLOADED) != 0;
    let hidden = (s.cursor_flags & CURSOR_FLAG_HW_HIDDEN) != 0;
    let visible = (s.cursor_flags & CURSOR_FLAG_VISIBLE) != 0;
    let hot = s.cursor_scale.clamp(1, 3);
    if modal_active {
        if uploaded
            && !hidden
            && crate::drivers::vtd_gpu::submit_gpudrv_cursor(true, true, 0, 0, hot, hot, 0)
        {
            s.cursor_flags |= CURSOR_FLAG_HW_HIDDEN;
        }
    } else if visible {
        let (cx, cy) = cursor_xy(s);
        let need_upload = !uploaded || hidden;
        if (need_upload || cx != s.cursor_hw_x || cy != s.cursor_hw_y)
            && crate::drivers::vtd_gpu::submit_gpudrv_cursor(
                need_upload,
                false,
                cx,
                cy,
                hot,
                hot,
                0,
            )
        {
            s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_HW_UPLOADED) & !CURSOR_FLAG_HW_HIDDEN;
            (s.cursor_hw_x, s.cursor_hw_y) = (cx, cy);
        }
    }
}

/// Update the exclusive Tier 6 `SystemCursorPlane` (`Tier 5 < Cursor < Tier 7`) on pointer input:
/// drives `GPUDRV.ELF` `cursorq #1` on VirtIO-GPU, and composites directly over clean `ShadowScanout`
/// onto GOP LFB on GOP/`bochs-display` fallback (zero Ring 2 redraw, zero ghosting).
#[inline(never)]
pub fn update_tier6_cursor(
    s: &mut ShadowScanoutState,
    fb: &BootFramebufferDesc,
    ev: &PointerEvent,
    modal_active: bool,
) {
    if s.hhdm_va == 0 || s.width_px == 0 || s.height_px == 0 {
        return;
    }
    let rel = (ev.flags & PTR_FLAG_RELATIVE) != 0;
    let gain = if rel {
        smooth_epp_gain_q8(ev.dx, ev.dy)
    } else {
        256
    };
    s.cursor_x_q16 = integrate_pointer_axis_q16(s.cursor_x_q16, ev.dx, s.width_px, gain, rel);
    s.cursor_y_q16 = integrate_pointer_axis_q16(s.cursor_y_q16, ev.dy, s.height_px, gain, rel);
    s.cursor_flags |= CURSOR_FLAG_VISIBLE;
    sync_hw_cursor(s, modal_active);

    if crate::drivers::vtd_gpu::is_primary_vga_ready() {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        return;
    }
    let (cx, cy) = cursor_xy(s);
    let drawn = (s.cursor_flags & CURSOR_FLAG_DRAWN_FB) != 0;
    if modal_active {
        if drawn {
            restore_cursor_rect_from_shadow(s, fb, s.cursor_drawn_x, s.cursor_drawn_y);
            flush_wc_write_buffers();
            s.cursor_flags &= !CURSOR_FLAG_DRAWN_FB;
        }
        return;
    }
    if drawn && s.cursor_drawn_x == cx && s.cursor_drawn_y == cy {
        return;
    }
    if drawn {
        restore_cursor_rect_from_shadow(s, fb, s.cursor_drawn_x, s.cursor_drawn_y);
    }
    composite_cursor_onto_fb(s, fb, cx, cy);
    flush_wc_write_buffers();
    s.cursor_drawn_x = cx;
    s.cursor_drawn_y = cy;
    s.cursor_flags |= CURSOR_FLAG_DRAWN_FB;
}

/// Returns `(phys_base, hhdm_va, len_bytes, stride_px, width_px, height_px, pixel_format)` when active.
#[inline]
pub fn shadow_backing_info() -> Option<(u64, u64, usize, usize, u16, u16, u16)> {
    let s = &crate::ipc::portal_bridge::bridge_mut()?.shadow;
    (s.hhdm_va != 0).then_some((
        s.phys_base,
        s.hhdm_va,
        s.len_bytes,
        s.stride_px,
        s.width_px,
        s.height_px,
        s.pixel_format,
    ))
}

/// Stage a clipped screen-space dirty rectangle into the WB-RAM `ShadowScanout` and union it
/// into the pending presentation bounding box. Returns `Some(copied_px)` when active.
#[inline(never)]
pub fn stage_rect_into_shadow(
    src_pixels: &[u32],
    src_stride_px: usize,
    band_y_origin: usize,
    src_origin_x: usize,
    src_origin_y: usize,
    rect: DirtyRect,
) -> Option<Result<usize, os_abi::error::KernelErrorCode>> {
    let s = &mut crate::ipc::portal_bridge::bridge_mut()?.shadow;
    if s.hhdm_va == 0 {
        return None;
    }
    let clipped = rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: s.width_px,
        height: s.height_px,
    });
    if clipped.is_empty() {
        return Some(Ok(0));
    }
    let target = WcBlitTarget {
        dst_fb_va: s.hhdm_va,
        dst_len_bytes: s.len_bytes,
        dst_stride_px: s.stride_px,
        width_px: usize::from(s.width_px),
        height_px: usize::from(s.height_px),
        band_y_origin,
        src_origin_x,
        src_origin_y,
    };
    // SAFETY: `s.hhdm_va` addresses our validated WB-RAM shadow backbuffer disjoint from `src_pixels`.
    let res = unsafe { blit_dirty_rect_wc_nofence(&target, src_pixels, src_stride_px, clipped) };
    if res.is_ok() {
        push_shadow_dirty_rect(s, clipped);
    }
    Some(res)
}

/// Present up to 4 disjoint WB-RAM `ShadowScanout` dirty rectangles atomically to the active
/// display backend (multi-rect `TRANSFER_TO_HOST_2D` + single `RESOURCE_FLUSH` via `GPUDRV.ELF`
/// on `virtio-vga`, else streaming 64-bit PAT-WC GOP LFB with post-composite Tier 6 cursor).
#[inline(never)]
pub fn present_shadow_dirty_to_fb(
    fb: &BootFramebufferDesc,
    atomic_flip: bool,
    modal_active: bool,
) -> bool {
    let Some(b) = crate::ipc::portal_bridge::bridge_mut() else {
        return false;
    };
    let s = &mut b.shadow;
    let count = usize::from(s.dirty_count).min(SHADOW_MAX_DIRTY_RECTS);
    if s.hhdm_va == 0 || count == 0 {
        return false;
    }
    let rects = s.dirty_rects;
    let mut outer = rects[0];
    let mut idx = 1usize;
    while idx < count {
        outer = outer.union(rects[idx]);
        idx += 1;
    }
    if outer.is_empty() {
        s.dirty_count = 0;
        return false;
    }
    s.present_frames = s.present_frames.wrapping_add(1);
    if atomic_flip {
        s.atomic_flips = s.atomic_flips.wrapping_add(1);
    }
    sync_hw_cursor(s, modal_active);
    let full_flip =
        atomic_flip && count == 1 && outer.height >= s.height_px && outer.width >= s.width_px;
    // Primary `virtio-vga` owned by `GPUDRV.ELF`: skip redundant 8 MiB GOP MMIO copy (1-path present);
    // retain `dirty_count` if ring is transiently full, and resync full GOP once if GPUDRV quiesces!
    if crate::drivers::vtd_gpu::is_primary_vga_ready() {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        if crate::drivers::vtd_gpu::submit_gpudrv_present_batch(
            &rects[..count],
            outer,
            full_flip,
            s.present_frames,
        ) {
            s.dirty_count = 0;
            return true;
        }
        return false;
    }
    s.dirty_count = 0;
    let gop_resync = (s.cursor_flags & CURSOR_FLAG_GOP_STALE) != 0;
    let full_screen = DirtyRect {
        x: 0,
        y: 0,
        width: s.width_px,
        height: s.height_px,
    };
    let target = fb_full_target(fb);
    // SAFETY: `s.hhdm_va` is validated contiguous WB-RAM; `fb` is validated PAT-WC VRAM.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    let mut ok = true;
    let mut cursor_hit = false;
    let visible = (s.cursor_flags & CURSOR_FLAG_VISIBLE) != 0;
    let (cx, cy) = cursor_xy(s);
    let cbounds = cursor_arrow_bounds(cx, cy, s.cursor_scale);
    if gop_resync {
        s.cursor_flags &= !(CURSOR_FLAG_GOP_STALE | CURSOR_FLAG_DRAWN_FB);
        // SAFETY: Disjoint WB-RAM -> PAT-WC full resync pass followed by one `sfence`.
        ok = unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, full_screen) }
            .is_ok();
        cursor_hit = true;
    } else {
        let mut i = 0usize;
        while i < count {
            let r = rects[i];
            if !r.is_empty() {
                if !cbounds.intersect(r).is_empty() {
                    cursor_hit = true;
                }
                // SAFETY: Disjoint WB-RAM -> PAT-WC streaming pass; single trailing `sfence` below.
                if unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, r) }
                    .is_err()
                {
                    ok = false;
                }
            }
            i += 1;
        }
    }
    let drawn = (s.cursor_flags & CURSOR_FLAG_DRAWN_FB) != 0;
    if modal_active {
        if drawn {
            restore_cursor_rect_from_shadow(s, fb, s.cursor_drawn_x, s.cursor_drawn_y);
            s.cursor_flags &= !CURSOR_FLAG_DRAWN_FB;
        }
    } else if visible && (!drawn || cursor_hit) {
        composite_cursor_onto_fb(s, fb, cx, cy);
        s.cursor_drawn_x = cx;
        s.cursor_drawn_y = cy;
        s.cursor_flags |= CURSOR_FLAG_DRAWN_FB;
    }
    flush_wc_write_buffers();
    if crate::drivers::vtd_gpu::is_gpudrv_ready() {
        let _ = crate::drivers::vtd_gpu::submit_gpudrv_present_batch(
            &rects[..count],
            outer,
            full_flip,
            s.present_frames,
        );
    }
    ok
}
