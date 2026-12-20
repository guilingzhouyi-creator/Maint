//! Zero-VRAM-readback 64-bit streaming Write-Combining dirty-rectangle framebuffer blitter.

use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;

/// Pure safe slice dirty-rectangle copy (used by host tests & shadow-to-shadow blits; 0 reads from dst).
pub fn blit_dirty_rect_slice(
    dst_pixels: &mut [u32],
    dst_stride_px: usize,
    src_pixels: &[u32],
    src_stride_px: usize,
    width_px: usize,
    height_px: usize,
    rect: DirtyRectV2,
) -> Result<usize, KernelErrorCode> {
    let clipped = rect.clip(width_px as u16, height_px as u16);
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    let mut pixels_written = 0usize;
    for row in 0..rh {
        let y = ry + row;
        let src_off = y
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

/// Target linear framebuffer geometry for PAT-WC dirty-rectangle blitting.
#[derive(Debug, Clone, Copy)]
pub struct WcBlitTarget {
    pub dst_fb_va: u64,
    pub dst_len_bytes: usize,
    pub dst_stride_px: usize,
    pub width_px: usize,
    pub height_px: usize,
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
// SAFETY: Caller guarantees `target` addresses a mapped writable PAT-WC linear framebuffer.
pub unsafe fn blit_dirty_rect_wc_nofence(
    target: WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRectV2,
) -> Result<usize, KernelErrorCode> {
    let WcBlitTarget {
        dst_fb_va,
        dst_len_bytes,
        dst_stride_px,
        width_px,
        height_px,
    } = target;
    if dst_fb_va == 0 || !dst_fb_va.is_multiple_of(4) || dst_len_bytes < 4 {
        return Err(KernelErrorCode::InvalidField);
    }
    let clipped = rect.clip(width_px as u16, height_px as u16);
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    let max_px = dst_len_bytes / 4;
    let mut copied = 0usize;
    for row in 0..rh {
        let y = ry + row;
        let src_off = y
            .checked_mul(src_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst_off = y
            .checked_mul(dst_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if dst_off.saturating_add(rw) > max_px || src_off.saturating_add(rw) > src_pixels.len() {
            return Err(KernelErrorCode::Overrun);
        }
        // SAFETY: Both `src_off..src_off+rw` and `dst_off..dst_off+rw` are bounds-checked;
        // sequential `copy_nonoverlapping` into PAT-WC VRAM performs zero VRAM reads.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src_pixels.as_ptr().add(src_off),
                (dst_fb_va as *mut u32).add(dst_off),
                rw,
            );
        }
        copied += rw;
    }
    Ok(copied)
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
    rect: DirtyRectV2,
) -> Result<usize, KernelErrorCode> {
    // SAFETY: Forwarded from caller's identical framebuffer mapping precondition.
    let copied = unsafe { blit_dirty_rect_wc_nofence(target, src_pixels, src_stride_px, rect)? };
    flush_wc_write_buffers();
    Ok(copied)
}
