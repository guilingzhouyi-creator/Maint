//! Strict display framebuffer, dirty-rectangle commit, and surface grant ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, CRC32C-sealed 64 B descriptors).

use crate::codec::{Crc32cHasher, crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_DISPLAY_GRANT_MAGIC, ABI_FB_DESC_MAGIC, ABI_VERSION, KERN_FB_FLAG_ALL, KERN_FB_MAX_BYTES,
    UI_MAX_DIRTY_RECTS, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use crate::error::KernelErrorCode;

/// 64-byte CRC32C-sealed linear framebuffer handoff descriptor produced by boot firmware.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFramebufferDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pixel_format: u16,
    pub flags: u16,
    pub reserved0: u16,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub phys_base: u64,
    pub virt_base: u64,
    pub size_bytes: u64,
    pub reserved1: u64,
    pub reserved2: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BootFramebufferDescV2>() == 64);
    assert!(core::mem::align_of::<BootFramebufferDescV2>() == 8);
    assert!(core::mem::offset_of!(BootFramebufferDescV2, crc32c) == 60);
};

impl BootFramebufferDescV2 {
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w = [
            self.magic,
            (self.abi_version as u32) | ((self.pixel_format as u32) << 16),
            (self.flags as u32) | ((self.reserved0 as u32) << 16),
            self.width,
            self.height,
            self.stride_pixels,
            self.phys_base as u32,
            (self.phys_base >> 32) as u32,
            self.virt_base as u32,
            (self.virt_base >> 32) as u32,
            self.size_bytes as u32,
            (self.size_bytes >> 32) as u32,
            self.reserved1 as u32,
            (self.reserved1 >> 32) as u32,
            self.reserved2,
        ];
        h.write_u32_words(&w);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_FB_DESC_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            pixel_format: read_u16_le(buf, 6),
            flags: read_u16_le(buf, 8),
            reserved0: read_u16_le(buf, 10),
            width: read_u32_le(buf, 12),
            height: read_u32_le(buf, 16),
            stride_pixels: read_u32_le(buf, 20),
            phys_base: read_u64_le(buf, 24),
            virt_base: read_u64_le(buf, 32),
            size_bytes: read_u64_le(buf, 40),
            reserved1: read_u64_le(buf, 48),
            reserved2: read_u32_le(buf, 56),
            crc32c: read_u32_le(buf, 60),
        }
    }

    #[cold]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FB_DESC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !matches!(
            self.pixel_format,
            UI_PIXEL_FMT_BGRX8888 | UI_PIXEL_FMT_RGBX8888
        ) {
            return Err(KernelErrorCode::Unsupported);
        }
        if (self.flags & !KERN_FB_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
            || self.phys_base == 0
            || self.virt_base == 0
            || self.size_bytes == 0
            || self.size_bytes > KERN_FB_MAX_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let min_bytes = u64::from(self.stride_pixels)
            .checked_mul(u64::from(self.height))
            .and_then(|px| px.checked_mul(4))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if self.size_bytes < min_bytes {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

pub use crate::display_geom::{
    DirtyRectV2, DirtyRowMask128, encode_pixel_v2, viewport_pad_x, viewport_row_y_bounds,
};

/// Batched dirty-rect surface commit request for `ClosedSyscallOp::SurfaceCommitOp` (21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceCommitReqV2 {
    pub surface_cap_slot: u32,
    pub surface_cap_gen: u32,
    pub frame_seq: u64,
    pub rect_count: u8,
    pub rects: [DirtyRectV2; UI_MAX_DIRTY_RECTS],
}

/// 64-byte exclusive display surface grant issued by Ring 0 to `os-drv-display`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplaySurfaceGrantV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pixel_format: u16,
    pub owner_domain_id: u32,
    pub surface_cap_slot: u32,
    pub surface_cap_gen: u32,
    pub revocation_epoch: u32,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub flags: u16,
    pub reserved0: u16,
    pub fb_virt_base: u64,
    pub fb_size_bytes: u64,
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DisplaySurfaceGrantV2>() == 64);
    assert!(core::mem::align_of::<DisplaySurfaceGrantV2>() == 64);
    assert!(core::mem::offset_of!(DisplaySurfaceGrantV2, crc32c) == 60);
};

impl DisplaySurfaceGrantV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pixel_format.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.surface_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.surface_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.width.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.height.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.stride_pixels.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 38, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.fb_virt_base.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.fb_size_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_DISPLAY_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DISPLAY_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !KERN_FB_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.owner_domain_id == 0
            || self.surface_cap_slot == 0
            || self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
            || self.fb_virt_base == 0
            || self.fb_size_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Compact 4-byte packed terminal cell (`glyph: u16 | fg: u5 | bg: u5 | attr: u6`, 0 alloc).
///
/// Enables single-instruction cell equality diffing and zero-bit-pack row hashing while
/// preserving full 16-bit Unicode BMP support for pluggable `LOCALE.PACK` / `FONT.PACK`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackedCell(pub u32);

impl PackedCell {
    pub const SPACE_DEFAULT: Self =
        Self::new(0x20, crate::color_abi::PAL_FG, crate::color_abi::PAL_BG, 0);

    #[inline(always)]
    #[must_use]
    pub const fn new(glyph: u16, fg: u8, bg: u8, attr: u8) -> Self {
        let f = if (fg as usize) < crate::color_abi::CLIENT_COLOR_COUNT {
            fg
        } else {
            crate::color_abi::PAL_FG
        };
        let b = if (bg as usize) < crate::color_abi::CLIENT_COLOR_COUNT {
            bg
        } else {
            crate::color_abi::PAL_BG
        };
        Self(
            (glyph as u32)
                | ((f as u32 & 0x1F) << 16)
                | ((b as u32 & 0x1F) << 21)
                | ((attr as u32 & 0x3F) << 26),
        )
    }

    #[inline(always)]
    #[must_use]
    pub const fn glyph(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    #[inline(always)]
    #[must_use]
    pub const fn fg(self) -> u8 {
        ((self.0 >> 16) & 0x1F) as u8
    }

    #[inline(always)]
    #[must_use]
    pub const fn bg(self) -> u8 {
        ((self.0 >> 21) & 0x1F) as u8
    }

    #[inline(always)]
    #[must_use]
    pub const fn attr(self) -> u8 {
        ((self.0 >> 26) & 0x3F) as u8
    }
}

/// Pixel-exact geometry & state for the right-margin console scrollbar gutter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrollbarMetrics {
    pub track_x: u16,
    pub track_y: u16,
    pub track_w: u16,
    pub track_h: u16,
    pub thumb_y: u16,
    pub thumb_h: u16,
    pub active_scroll: bool,
    pub visible: bool,
}

impl ScrollbarMetrics {
    pub const EMPTY: Self = Self {
        track_x: 0,
        track_y: 0,
        track_w: 0,
        track_h: 0,
        thumb_y: 0,
        thumb_h: 0,
        active_scroll: false,
        visible: false,
    };

    #[inline]
    #[must_use]
    pub const fn track_rect(self) -> DirtyRectV2 {
        DirtyRectV2 {
            x: self.track_x,
            y: self.track_y,
            width: self.track_w,
            height: self.track_h,
        }
    }
}

/// Incremental right-margin scrollbar render operation (`#[repr(u8)]` so `None = 0` stays `.bss`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollbarDrawOp {
    #[default]
    None = 0,
    Draw(ScrollbarMetrics) = 1,
    Erase(DirtyRectV2) = 2,
}

impl ScrollbarDrawOp {
    #[inline]
    #[must_use]
    pub const fn rect(self) -> Option<DirtyRectV2> {
        match self {
            Self::None => None,
            Self::Draw(s) => Some(s.track_rect()),
            Self::Erase(r) => Some(r),
        }
    }
}

/// Borrowed descriptor of a packed `PackedCell` grid for band-staged L0 rasterization.
#[derive(Debug, Clone, Copy)]
pub struct PackedGridBandParams<'a> {
    pub cols: usize,
    pub visible_cols: usize,
    pub visible_rows: usize,
    pub scroll_rows: usize,
    pub ring_rows: usize,
    pub ring_top: usize,
    pub dirty_rows: DirtyRowMask128,
    pub dirty_spans: &'a [(u8, u8)],
    pub cells: &'a [PackedCell],
    pub status_bar: &'a [PackedCell],
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub divider_above_status: bool,
    pub fb_width: u16,
    pub fb_height: u16,
    pub fb_stride: usize,
    pub band_y_origin: u16,
    pub band_height_px: u16,
    pub pixel_format: u16,
    pub theme: crate::color_abi::ClientPaletteV2,
}

/// Borrowed descriptor of an incremental SoA terminal grid for L0/Ring 1 rasterization.
#[derive(Debug, Clone, Copy)]
pub struct RasterGridParams<'a> {
    pub cols: usize,
    pub rows: usize,
    pub ring_top: usize,
    pub dirty_rows: u64,
    pub dirty_spans: &'a [(u8, u8)],
    pub cells_glyph: &'a [u16],
    pub cells_fg: &'a [u8],
    pub cells_bg: &'a [u8],
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub fb_width: u16,
    pub fb_height: u16,
    pub fb_stride: usize,
    pub pixel_format: u16,
    pub theme: crate::color_abi::ClientPaletteV2,
}
