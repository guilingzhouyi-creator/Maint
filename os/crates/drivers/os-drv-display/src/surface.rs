//! Pure safe RAM shadow framebuffer scanout surface (`ShadowFramebuffer`, `0` unsafe, `0` alloc).
//!
//! Strictly scanout-only hardware driver layer (ZERO font/glyph tables — glyph rasterization
//! lives exclusively in Ring 1 `os-svc-compositor::GlyphAtlas8x16`). Writes fills and caller-
//! supplied bitmaps into regular WB system RAM and records coalesced damage for zero-VRAM-read
//! PAT-WC scanout commits.

use os_abi::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use os_abi::display_abi::DirtyRectV2;
use os_abi::display_geom::{encode_pixel_v2, write_glyph_row_8px};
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
        rects: &[DirtyRectV2],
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
    pub fn fill_rect(&mut self, rect: DirtyRectV2, rgb: u32) {
        let c = rect.clip(self.width, self.height);
        if c.is_empty() {
            return;
        }
        let px = encode_pixel_v2(rgb, self.pixel_format);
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

    /// Blit a caller-supplied 8x16 monochrome bitmap (sourced from Ring 1 `GlyphAtlas8x16`)
    /// into WB-RAM shadow scanout memory and record its damage rect.
    pub fn blit_mono_bitmap_8x16(
        &mut self,
        px_x: u16,
        px_y: u16,
        bitmap_rows: &[u8; 16],
        fg_rgb: u32,
        bg_rgb: u32,
    ) {
        if px_x.saturating_add(UI_GLYPH_WIDTH_PX) > self.width
            || px_y.saturating_add(UI_GLYPH_HEIGHT_PX) > self.height
        {
            return;
        }
        let fg = encode_pixel_v2(fg_rgb, self.pixel_format);
        let bg = encode_pixel_v2(bg_rgb, self.pixel_format);
        let base_x = usize::from(px_x);
        let base_y = usize::from(px_y);
        let stride = self.stride;
        let mut off = base_y * stride + base_x;
        let Some(end) = off.checked_add(15 * stride + 8) else {
            return;
        };
        if end > self.pixels.len() {
            return;
        }
        for &bits in bitmap_rows {
            write_glyph_row_8px(&mut self.pixels[off..off + 8], bits, bg, fg);
            off += stride;
        }
        self.dirty.push(DirtyRectV2 {
            x: px_x,
            y: px_y,
            width: UI_GLYPH_WIDTH_PX,
            height: UI_GLYPH_HEIGHT_PX,
        });
    }

    /// Flush all coalesced dirty rectangles to the WC scanout sink (zero VRAM reads).
    pub fn flush_dirty<S: ScanoutBlitPort>(
        &mut self,
        sink: &mut S,
    ) -> Result<usize, KernelErrorCode> {
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let mut batch = [DirtyRectV2::default(); 16];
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
