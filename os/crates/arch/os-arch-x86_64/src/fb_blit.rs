//! Zero-VRAM-readback 64-bit streaming Write-Combining dirty-rectangle framebuffer blitter.

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;

/// Pure safe slice dirty-rectangle copy with optional band Y origin (0 reads from dst).
// ALLOW_REASON: host-testable band-blit mirror accepts scalar geometry without wrapper structs.
#[allow(clippy::too_many_arguments)]
pub fn blit_dirty_rect_band_slice(
    dst_pixels: &mut [u32],
    dst_stride_px: usize,
    src_pixels: &[u32],
    src_stride_px: usize,
    width_px: usize,
    height_px: usize,
    band_y_origin: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    let clipped = rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: width_px as u16,
        height: height_px as u16,
    });
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    if ry < band_y_origin {
        return Err(KernelErrorCode::Overrun);
    }
    if rx == 0 && rw == dst_stride_px && dst_stride_px == src_stride_px {
        let total = rw.checked_mul(rh).ok_or(KernelErrorCode::InvalidLength)?;
        let src_off = (ry - band_y_origin)
            .checked_mul(src_stride_px)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst_off = ry
            .checked_mul(dst_stride_px)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let src_span = src_pixels
            .get(src_off..src_off + total)
            .ok_or(KernelErrorCode::Overrun)?;
        let dst_span = dst_pixels
            .get_mut(dst_off..dst_off + total)
            .ok_or(KernelErrorCode::Overrun)?;
        dst_span.copy_from_slice(src_span);
        return Ok(total);
    }
    let mut pixels_written = 0usize;
    for row in 0..rh {
        let y = ry + row;
        let src_y = y - band_y_origin;
        let src_off = src_y
            .checked_mul(src_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst_off = y
            .checked_mul(dst_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let src_row = src_pixels
            .get(src_off..src_off + rw)
            .ok_or(KernelErrorCode::Overrun)?;
        let dst_row = dst_pixels
            .get_mut(dst_off..dst_off + rw)
            .ok_or(KernelErrorCode::Overrun)?;
        dst_row.copy_from_slice(src_row);
        pixels_written += rw;
    }
    Ok(pixels_written)
}

/// Pure safe slice dirty-rectangle copy (used by host tests & shadow-to-shadow blits; 0 reads from dst).
pub fn blit_dirty_rect_slice(
    dst_pixels: &mut [u32],
    dst_stride_px: usize,
    src_pixels: &[u32],
    src_stride_px: usize,
    width_px: usize,
    height_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    blit_dirty_rect_band_slice(
        dst_pixels,
        dst_stride_px,
        src_pixels,
        src_stride_px,
        width_px,
        height_px,
        0,
        rect,
    )
}

/// Target linear framebuffer geometry for PAT-WC dirty-rectangle blitting.
#[derive(Debug, Clone, Copy)]
pub struct WcBlitTarget {
    pub dst_fb_va: u64,
    pub dst_len_bytes: usize,
    pub dst_stride_px: usize,
    pub width_px: usize,
    pub height_px: usize,
    pub band_y_origin: usize,
    /// Screen-space `(x, y)` origin of the client's local surface (`(0, 0)` for full-screen).
    pub src_origin_x: usize,
    pub src_origin_y: usize,
}

/// Drain x86_64 Write-Combining store buffers cleanly to VRAM (`sfence`).
/// Call once at the end of a batched [`blit_dirty_rect_wc_nofence`] frame commit.
#[inline]
pub fn flush_wc_write_buffers() {
    #[cfg(target_os = "none")]
    // SAFETY: `sfence` drains x86_64 Write-Combining store buffers with no memory/flag side effects.
    unsafe {
        core::arch::asm!("sfence", options(nomem, nostack, preserves_flags));
    }
}

/// Streaming Write-Combining dirty-rectangle blit into a PAT-WC mapped VRAM linear framebuffer
/// **without** issuing a per-rectangle `sfence`. Callers batching multiple rects MUST call
/// [`flush_wc_write_buffers`] once after the final rectangle.
///
/// # Safety
/// Caller guarantees `[target.dst_fb_va, target.dst_fb_va + target.dst_len_bytes)` is a mapped,
/// 4-byte-aligned writable linear framebuffer belonging exclusively to the display surface.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cfg_attr(target_os = "none", inline(never))]
// SAFETY: Caller guarantees `target` addresses a mapped writable PAT-WC linear framebuffer.
pub unsafe fn blit_dirty_rect_wc_nofence(
    target: &WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    let WcBlitTarget {
        dst_fb_va,
        dst_len_bytes,
        dst_stride_px,
        width_px,
        height_px,
        band_y_origin,
        src_origin_x,
        src_origin_y,
    } = *target;
    if dst_fb_va == 0 || !dst_fb_va.is_multiple_of(4) || dst_len_bytes < 4 {
        return Err(KernelErrorCode::InvalidField);
    }
    let clipped = rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: width_px as u16,
        height: height_px as u16,
    });
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    let src_y_base = src_origin_y.saturating_add(band_y_origin);
    if rx < src_origin_x || ry < src_y_base {
        return Err(KernelErrorCode::Overrun);
    }
    let src_x = rx - src_origin_x;
    let src_y0 = ry - src_y_base;
    let Some(last_dst) = (ry + rh - 1)
        .checked_mul(dst_stride_px)
        .and_then(|v| v.checked_add(rx + rw))
    else {
        return Err(KernelErrorCode::Overrun);
    };
    let Some(last_src) = (src_y0 + rh - 1)
        .checked_mul(src_stride_px)
        .and_then(|v| v.checked_add(src_x + rw))
    else {
        return Err(KernelErrorCode::Overrun);
    };
    if last_dst > (dst_len_bytes >> 2) || last_src > src_pixels.len() {
        return Err(KernelErrorCode::Overrun);
    }
    let (rows, row_px) =
        if rx == 0 && src_x == 0 && rw == dst_stride_px && dst_stride_px == src_stride_px {
            (1usize, rw * rh)
        } else {
            (rh, rw)
        };
    let mut src_off = src_y0 * src_stride_px + src_x;
    let mut dst_off = ry * dst_stride_px + rx;
    for _ in 0..rows {
        // SAFETY: Endpoint bounds for row `rh - 1` were checked above; every row
        // (or single contiguous full-width span) is in-bounds and disjoint WB -> PAT-WC.
        unsafe {
            #[cfg(target_os = "none")]
            {
                let mut sp = src_pixels.as_ptr().add(src_off);
                let mut dp = (dst_fb_va as *mut u32).add(dst_off);
                let qwords = row_px >> 1;
                if qwords != 0 {
                    core::arch::asm!(
                        "rep movsq",
                        inout("rsi") sp,
                        inout("rdi") dp,
                        inout("rcx") qwords => _,
                        options(nostack, preserves_flags)
                    );
                }
                if (row_px & 1) != 0 {
                    core::ptr::write_volatile(dp, *sp);
                }
            }
            #[cfg(not(target_os = "none"))]
            core::ptr::copy_nonoverlapping(
                src_pixels.as_ptr().add(src_off),
                (dst_fb_va as *mut u32).add(dst_off),
                row_px,
            );
        }
        src_off += src_stride_px;
        dst_off += dst_stride_px;
    }
    Ok(rw * rh)
}

/// Streaming Write-Combining dirty-rectangle blit into a PAT-WC mapped VRAM linear framebuffer.
/// Performs **zero VRAM reads** and issues a trailing `sfence` to flush WC fill buffers.
///
/// # Safety
/// Caller guarantees `[target.dst_fb_va, target.dst_fb_va + target.dst_len_bytes)` is a mapped,
/// 4-byte-aligned writable linear framebuffer belonging exclusively to the display surface.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `target` addresses a mapped writable PAT-WC linear framebuffer.
pub unsafe fn blit_dirty_rect_wc(
    target: WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    // SAFETY: Forwarded from caller's identical framebuffer mapping precondition.
    let copied = unsafe { blit_dirty_rect_wc_nofence(&target, src_pixels, src_stride_px, rect)? };
    flush_wc_write_buffers();
    Ok(copied)
}
