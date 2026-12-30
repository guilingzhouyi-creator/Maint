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
use os_abi::display_abi::{BootFramebufferDesc, DirtyRect};
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

/// Maximum shadow scanout buffer backed in WB-RAM (`32 MiB` = 4K UHD `3840x2160x4`).
const MAX_SHADOW_SCANOUT_BYTES: usize = 32 * 1024 * 1024;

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
    s.present_frames = 0;
    s.atomic_flips = 0;
    true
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
/// display backend (VirtIO-GPU via `GPUDRV.ELF` if bound, else single-pass PAT-WC GOP LFB).
#[inline(never)]
pub fn present_shadow_dirty_to_fb(fb: &BootFramebufferDesc, atomic_flip: bool) -> bool {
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
    // Always keep GOP linear framebuffer synchronized in ONE single-pass streaming copy (also
    // guarantees zero-downtime fallback & QMP screendump parity when VirtIO-VGA is in GOP/2D).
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
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: 0,
        src_origin_x: 0,
        src_origin_y: 0,
    };
    // SAFETY: `s.hhdm_va` is validated contiguous WB-RAM; `fb` is validated PAT-WC VRAM.
    let shadow_slice =
        unsafe { core::slice::from_raw_parts(s.hhdm_va as *const u32, s.len_bytes / 4) };
    // SAFETY: Disjoint WB-RAM -> PAT-WC single streaming pass followed by one `sfence`.
    let ok =
        unsafe { blit_dirty_rect_wc_nofence(&target, shadow_slice, s.stride_px, present_rect) }
            .is_ok();
    flush_wc_write_buffers();
    let _ = crate::drivers::vtd_gpu::submit_gpudrv_present(
        present_rect,
        atomic_flip && rect.height >= s.height_px,
        s.present_frames,
    );
    ok
}
