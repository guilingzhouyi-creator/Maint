//! Pure safe RAM shadow framebuffer scanout surface (`ShadowFramebuffer`, `0` unsafe, `0` alloc).
//!
//! Strictly scanout-only hardware driver layer (ZERO font/glyph tables or text rasterization —
//! glyph rasterization lives exclusively in `os-gfx-raster`). Writes pixel fills/blits into
//! regular WB system RAM and records coalesced damage for zero-VRAM-read PAT-WC scanout commits.

use os_abi::display_abi::DirtyRect;
use os_abi::display_geom::encode_pixel;
use os_abi::error::KernelErrorCode;

use crate::dirty_rect::DamageCoalescer;

/// Safe hardware-neutral WC scanout commit sink implemented by Ring 0 / CPL3 display harness.
pub trait ScanoutBlitPort {
    fn commit_dirty_rects(
        &mut self,
        shadow_pixels: &[u32],
        stride_px: usize,
        width_px: usize,
        height_px: usize,
        rects: &[DirtyRect],
    ) -> Result<usize, KernelErrorCode>;
}

/// Borrowed WB-RAM shadow framebuffer with automatic damage coalescing.
pub struct ShadowFramebuffer<'a> {
    pixels: &'a mut [u32],
    width: u16,
    height: u16,
    stride: usize,
    pixel_format: u16,
    dirty: DamageCoalescer,
}

impl<'a> ShadowFramebuffer<'a> {
    pub fn new(
        pixels: &'a mut [u32],
        width: u16,
        height: u16,
        stride: usize,
        pixel_format: u16,
    ) -> Result<Self, KernelErrorCode> {
        let min_len = stride
            .checked_mul(usize::from(height))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if width == 0 || height == 0 || stride < usize::from(width) || pixels.len() < min_len {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            pixels,
            width,
            height,
            stride,
            pixel_format,
            dirty: DamageCoalescer::new(width, height),
        })
    }

    #[must_use]
    pub const fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    /// Fill a clipped pixel rectangle in RAM and mark it dirty.
    pub fn fill_rect(&mut self, rect: DirtyRect, rgb: u32) {
        let c = rect.clip(self.width, self.height);
        if c.is_empty() {
            return;
        }
        let px = encode_pixel(rgb, self.pixel_format);
        let x0 = usize::from(c.x);
        let y0 = usize::from(c.y);
        let w = usize::from(c.width);
        let h = usize::from(c.height);
        for row in 0..h {
            let off = (y0 + row) * self.stride + x0;
            if let Some(dst) = self.pixels.get_mut(off..off + w) {
                dst.fill(px);
            }
        }
        self.dirty.push(c);
    }

    /// Blit a caller-supplied ARGB/BGRX pixel rectangle into RAM shadow memory and mark dirty.
    pub fn blit_pixel_rect(&mut self, rect: DirtyRect, src: &[u32], src_stride: usize) {
        let c = rect.clip(self.width, self.height);
        if c.is_empty() || src_stride < usize::from(c.width) {
            return;
        }
        let x0 = usize::from(c.x);
        let y0 = usize::from(c.y);
        let w = usize::from(c.width);
        let h = usize::from(c.height);
        if x0 == 0 && w == self.stride && w == src_stride {
            let total = h.saturating_mul(w);
            let doff = y0.saturating_mul(self.stride);
            if let (Some(sall), Some(dall)) =
                (src.get(..total), self.pixels.get_mut(doff..doff + total))
            {
                dall.copy_from_slice(sall);
                self.dirty.push(c);
                return;
            }
        }
        let src_rows = src.chunks_exact(src_stride).take(h);
        let dst_start = y0.saturating_mul(self.stride);
        if let Some(dst_band) = self.pixels.get_mut(dst_start..) {
            for (srow, drow) in src_rows.zip(dst_band.chunks_exact_mut(self.stride)) {
                if let (Some(s), Some(d)) = (srow.get(..w), drow.get_mut(x0..x0 + w)) {
                    d.copy_from_slice(s);
                }
            }
        }
        self.dirty.push(c);
    }

    /// Flush all coalesced dirty rectangles to the WC scanout sink (zero VRAM reads).
    pub fn flush_dirty<S: ScanoutBlitPort>(
        &mut self,
        sink: &mut S,
    ) -> Result<usize, KernelErrorCode> {
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let mut batch = [DirtyRect::default(); 16];
        let n = self.dirty.drain_into(&mut batch);
        sink.commit_dirty_rects(
            self.pixels,
            self.stride,
            usize::from(self.width),
            usize::from(self.height),
            &batch[..n],
        )
    }
}
