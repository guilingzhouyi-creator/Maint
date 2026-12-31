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

pub(crate) struct ShadowScanoutState {
    phys_base: u64,
    hhdm_va: u64,
    len_bytes: usize,
    stride_px: usize,
    width_px: u16,
    height_px: u16,
    pixel_format: u16,
    dirty_valid: bool,
    dirty_x0: u16,
    dirty_y0: u16,
    dirty_x1: u16,
    dirty_y1: u16,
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
    s.dirty_valid = false;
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

fn sync_hw_cursor_modal(s: &mut ShadowScanoutState, modal_active: bool) {
    if !crate::drivers::vtd_gpu::is_gpudrv_ready() {
        s.cursor_flags &= !(CURSOR_FLAG_HW_UPLOADED | CURSOR_FLAG_HW_HIDDEN);
        return;
    }
    let uploaded = (s.cursor_flags & CURSOR_FLAG_HW_UPLOADED) != 0;
    let hidden = (s.cursor_flags & CURSOR_FLAG_HW_HIDDEN) != 0;
    let visible = (s.cursor_flags & CURSOR_FLAG_VISIBLE) != 0;
    let hot = s.cursor_scale.clamp(1, 3);
    if modal_active {
        if uploaded && !hidden {
            if crate::drivers::vtd_gpu::submit_gpudrv_cursor(true, true, 0, 0, hot, hot, 0) {
                s.cursor_flags |= CURSOR_FLAG_HW_HIDDEN;
            }
        }
    } else if visible && hidden {
        let cx = (s.cursor_x_q16 >> 16).clamp(0, i32::from(s.width_px.saturating_sub(1))) as u16;
        let cy = (s.cursor_y_q16 >> 16).clamp(0, i32::from(s.height_px.saturating_sub(1))) as u16;
        if crate::drivers::vtd_gpu::submit_gpudrv_cursor(true, false, cx, cy, hot, hot, 0) {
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
    let cx = (s.cursor_x_q16 >> 16).clamp(0, i32::from(s.width_px.saturating_sub(1))) as u16;
    let cy = (s.cursor_y_q16 >> 16).clamp(0, i32::from(s.height_px.saturating_sub(1))) as u16;
    let hot = s.cursor_scale.clamp(1, 3);

    if crate::drivers::vtd_gpu::is_gpudrv_ready() {
        let uploaded = (s.cursor_flags & CURSOR_FLAG_HW_UPLOADED) != 0;
        let hidden = (s.cursor_flags & CURSOR_FLAG_HW_HIDDEN) != 0;
        if modal_active {
            if uploaded && !hidden {
                if crate::drivers::vtd_gpu::submit_gpudrv_cursor(true, true, 0, 0, hot, hot, 0) {
                    s.cursor_flags |= CURSOR_FLAG_HW_HIDDEN;
                }
            }
        } else {
            let need_upload = !uploaded || hidden;
            if need_upload || cx != s.cursor_hw_x || cy != s.cursor_hw_y {
                if crate::drivers::vtd_gpu::submit_gpudrv_cursor(
                    need_upload,
                    false,
                    cx,
                    cy,
                    hot,
                    hot,
                    0,
                ) {
                    s.cursor_flags =
                        (s.cursor_flags | CURSOR_FLAG_HW_UPLOADED) & !CURSOR_FLAG_HW_HIDDEN;
                    (s.cursor_hw_x, s.cursor_hw_y) = (cx, cy);
                }
            }
        }
    } else {
        s.cursor_flags &= !(CURSOR_FLAG_HW_UPLOADED | CURSOR_FLAG_HW_HIDDEN);
    }

    if crate::drivers::vtd_gpu::is_primary_vga_ready() {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        return;
    }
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
        let rx0 = clipped.x;
        let ry0 = clipped.y;
        let rx1 = clipped.x.saturating_add(clipped.width);
        let ry1 = clipped.y.saturating_add(clipped.height);
        if !s.dirty_valid {
            s.dirty_valid = true;
            (s.dirty_x0, s.dirty_y0, s.dirty_x1, s.dirty_y1) = (rx0, ry0, rx1, ry1);
        } else {
            s.dirty_x0 = s.dirty_x0.min(rx0);
            s.dirty_y0 = s.dirty_y0.min(ry0);
            s.dirty_x1 = s.dirty_x1.max(rx1);
            s.dirty_y1 = s.dirty_y1.max(ry1);
        }
    }
    Some(res)
}

/// Present the accumulated WB-RAM `ShadowScanout` dirty bounding box atomically to the active
/// display backend (single-path VirtIO-GPU via `GPUDRV.ELF` on `virtio-vga`, else single-pass
/// PAT-WC GOP LFB with post-composite Tier 6 cursor strictly below Tier 7 `TrustedOverlay`).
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
    if s.hhdm_va == 0 || !s.dirty_valid {
        return false;
    }
    let rect = DirtyRect {
        x: s.dirty_x0,
        y: s.dirty_y0,
        width: s.dirty_x1.saturating_sub(s.dirty_x0),
        height: s.dirty_y1.saturating_sub(s.dirty_y0),
    };
    s.dirty_valid = false;
    if rect.is_empty() {
        return false;
    }
    s.present_frames = s.present_frames.wrapping_add(1);
    if atomic_flip {
        s.atomic_flips = s.atomic_flips.wrapping_add(1);
    }
    let full_frame =
        rect.x == 0 && rect.width == s.width_px && s.stride_px == fb.stride_pixels as usize;
    let present_rect = if full_frame {
        DirtyRect {
            x: 0,
            y: rect.y,
            width: s.width_px,
            height: rect.height,
        }
    } else {
        rect
    };
    sync_hw_cursor_modal(s, modal_active);
    let full_flip = atomic_flip && rect.height >= s.height_px;
    // Primary `virtio-vga` owned by `GPUDRV.ELF`: skip redundant 8 MiB GOP MMIO copy (1-path present);
    // retain dirty bounds if the ring is transiently full, and resync full GOP once if GPUDRV quiesces!
    if crate::drivers::vtd_gpu::is_primary_vga_ready() {
        s.cursor_flags = (s.cursor_flags | CURSOR_FLAG_GOP_STALE) & !CURSOR_FLAG_DRAWN_FB;
        if crate::drivers::vtd_gpu::submit_gpudrv_present(present_rect, full_flip, s.present_frames)
        {
            return true;
        }
        s.dirty_valid = true;
        return false;
    }
    let present_rect = if (s.cursor_flags & CURSOR_FLAG_GOP_STALE) != 0 {
        s.cursor_flags &= !(CURSOR_FLAG_GOP_STALE | CURSOR_FLAG_DRAWN_FB);
        DirtyRect {
            x: 0,
            y: 0,
            width: s.width_px,
            height: s.height_px,
        }
    } else {
        present_rect
    };
    let target = fb_full_target(fb);
    // SAFETY: `s.hhdm_va` is validated contiguous WB-RAM; `fb` is validated PAT-WC VRAM.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    // SAFETY: Disjoint WB-RAM -> PAT-WC single streaming pass followed by one `sfence`.
    let ok =
        unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, present_rect) }
            .is_ok();
    let drawn = (s.cursor_flags & CURSOR_FLAG_DRAWN_FB) != 0;
    let visible = (s.cursor_flags & CURSOR_FLAG_VISIBLE) != 0;
    if modal_active {
        if drawn {
            restore_cursor_rect_from_shadow(s, fb, s.cursor_drawn_x, s.cursor_drawn_y);
            s.cursor_flags &= !CURSOR_FLAG_DRAWN_FB;
        }
    } else if visible {
        let cx = (s.cursor_x_q16 >> 16).clamp(0, i32::from(s.width_px.saturating_sub(1))) as u16;
        let cy = (s.cursor_y_q16 >> 16).clamp(0, i32::from(s.height_px.saturating_sub(1))) as u16;
        let cbounds = cursor_arrow_bounds(cx, cy, s.cursor_scale);
        if !drawn || !cbounds.intersect(present_rect).is_empty() {
            composite_cursor_onto_fb(s, fb, cx, cy);
            s.cursor_drawn_x = cx;
            s.cursor_drawn_y = cy;
            s.cursor_flags |= CURSOR_FLAG_DRAWN_FB;
        }
    }
    flush_wc_write_buffers();
    if crate::drivers::vtd_gpu::is_gpudrv_ready() {
        let _ = crate::drivers::vtd_gpu::submit_gpudrv_present(
            present_rect,
            full_flip,
            s.present_frames,
        );
    }
    ok
}
