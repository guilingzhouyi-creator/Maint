//! Dynamic adaptive double-buffer `ShadowScanout` memory allocation policy and unified
//! 96 KiB read-only shared A8 glyph page ABI (`os-abi`, `#![no_std]`, `#![forbid(unsafe_code)]`,
//! `0` heap, `0 B` `.data`).

use crate::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u32_le, write_bytes};
use crate::constants::{ABI_PAGE_BYTES, KERN_ASSET_FONT_RO_PAGES};

/// Unified 96 KiB (24 × 4 KiB pages) read-only shared A8 glyph atlas page budget (`FONTD` -> clients).
pub const FONT_SHARED_ATLAS_BYTES: usize = 96 * 1024;
const _: () = assert!(KERN_ASSET_FONT_RO_PAGES * ABI_PAGE_BYTES == FONT_SHARED_ATLAS_BYTES);
/// Wire magic for [`SharedGlyphAtlasHeader`] (`"GFA1"`).
pub const FONT_SHARED_ATLAS_MAGIC: u32 = u32::from_le_bytes(*b"GFA1");
/// Printable ASCII range `0x20..=0x7E` (95 glyphs) packed inside the 96 KiB RO shared page.
pub const FONT_SHARED_GLYPH_COUNT: usize = 95;
/// Header byte size (`64 B` cache-line aligned).
pub const FONT_SHARED_HEADER_BYTES: usize = 64;
/// Per-glyph descriptor size (`8 B` × 95 = `760 B`, followed by packed A8 masks).
pub const FONT_SHARED_DESC_BYTES: usize = 8;
/// Start offset of A8 mask payload inside the 96 KiB page (`64 + 95*8 = 824`, 8-byte aligned).
pub const FONT_SHARED_MASKS_OFF: usize =
    FONT_SHARED_HEADER_BYTES + FONT_SHARED_GLYPH_COUNT * FONT_SHARED_DESC_BYTES;
/// Maximum packed A8 mask bytes available inside the 96 KiB RO shared page (`97,480 B`).
pub const FONT_SHARED_MAX_MASK_BYTES: usize = FONT_SHARED_ATLAS_BYTES - FONT_SHARED_MASKS_OFF;

/// Minimum physical page headroom reserved for kernel & Ring 1/2 processes (`16 MiB` = `4,096` pages).
pub const SWAPCHAIN_MIN_RESERVE_PAGES: u32 = 4096;
/// Maximum single swapchain buffer byte ceiling (`32 MiB` = 4K UHD `3840x2160x4`).
pub const SWAPCHAIN_MAX_SINGLE_BUF_BYTES: usize = 32 * 1024 * 1024;

/// Dynamic adaptive allocation decision for `ShadowScanout` backing buffers.
///
/// Explicitly avoids resolution-based auto-downgrade cliffs (e.g. `> 1080p`): every resolution
/// dynamically requests true 2-buffer ping-pong whenever physical RAM (directly or after zero-page
/// compaction) accommodates `2 * buf_pages + reserve`, falling back to 1 buffer ONLY on genuine
/// physical RAM exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowAllocDecision {
    /// Physical RAM fits true dual-buffer ping-pong immediately (`2 * buf_pages`).
    DoubleBufferDirect { buf_pages: u32, total_pages: u32 },
    /// Reclaiming `compact_target_pages` zero/reclaimable pages unlocks true dual-buffer ping-pong.
    DoubleBufferAfterCompact {
        buf_pages: u32,
        total_pages: u32,
        compact_target_pages: u32,
    },
    /// Physical RAM fits 1 buffer safely; secondary buffer deferred until memory frees up.
    SingleBufferMemoryBound { buf_pages: u32 },
    /// Geometry invalid or even 1 buffer exceeds available physical RAM.
    DirectGopFallback,
}

/// Runtime memory-pressure rebalance recommendation for an active `ShadowScanout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowRebalanceAction {
    /// Keep current buffer count unchanged.
    Hold,
    /// Dynamically promote from 1 buffer to true 2-buffer ping-pong now that RAM headroom exists.
    ExpandToDouble { extra_pages: u32 },
    /// Compact reclaimable demand pages to preserve true 2-buffer ping-pong under elevated pressure.
    CompactToPreserveDouble { target_pages: u32 },
    /// Critical/OOM pressure (`pressure_level >= 3`) with free pages below emergency reserve:
    /// release the secondary shadow buffer so core workloads survive without OOM.
    ReleaseSecondaryUnderCritical { freed_pages: u32 },
}

/// Pure deterministic dynamic adaptive memory budget planner for `ShadowScanout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowSwapchainPolicy {
    pub reserve_pages: u32,
}

impl Default for ShadowSwapchainPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl ShadowSwapchainPolicy {
    pub const DEFAULT: Self = Self {
        reserve_pages: SWAPCHAIN_MIN_RESERVE_PAGES,
    };

    /// Compute exact 4 KiB page count for one RGBA/BGRX scanout buffer, or `None` if invalid.
    #[inline]
    #[must_use]
    pub const fn single_buffer_pages(stride_px: u32, height_px: u32) -> Option<u32> {
        if stride_px == 0 || height_px == 0 || stride_px > 8192 || height_px > 4320 {
            return None;
        }
        let bytes = (stride_px as usize) * (height_px as usize) * 4;
        if bytes == 0 || bytes > SWAPCHAIN_MAX_SINGLE_BUF_BYTES {
            return None;
        }
        Some(((bytes + (ABI_PAGE_BYTES - 1)) >> 12) as u32)
    }

    /// Compact boot-time helper returning `(pages_per_buf, allocate_double)` using the exact
    /// [`Self::decide_allocation`] RAM-budget policy (`0` pages = `DirectGopFallback`).
    #[inline]
    #[must_use]
    pub const fn decide_boot_pages(
        &self,
        stride_px: u32,
        height_px: u32,
        free_pages: u32,
    ) -> (usize, bool) {
        if stride_px == 0 || height_px == 0 || stride_px > 8192 || height_px > 4320 {
            return (0, false);
        }
        let bytes = (stride_px as usize) * (height_px as usize) * 4;
        if bytes > SWAPCHAIN_MAX_SINGLE_BUF_BYTES {
            return (0, false);
        }
        let bp = ((bytes + (ABI_PAGE_BYTES - 1)) >> 12) as u32;
        if free_pages >= bp.saturating_mul(2).saturating_add(self.reserve_pages) {
            (bp as usize, true)
        } else if free_pages >= bp.saturating_add(self.reserve_pages >> 1) {
            (bp as usize, false)
        } else {
            (0, false)
        }
    }

    /// Decide adaptive buffer allocation (`DoubleBufferDirect` -> `DoubleBufferAfterCompact` ->
    /// `SingleBufferMemoryBound` -> `DirectGopFallback`) based strictly on live physical RAM budget,
    /// NEVER on hardcoded resolution thresholds.
    #[inline]
    #[must_use]
    pub const fn decide_allocation(
        &self,
        stride_px: u32,
        height_px: u32,
        free_pages: u32,
        reclaimable_pages: u32,
    ) -> ShadowAllocDecision {
        let Some(buf_pages) = Self::single_buffer_pages(stride_px, height_px) else {
            return ShadowAllocDecision::DirectGopFallback;
        };
        let two_buf = buf_pages.saturating_mul(2);
        let need_double = two_buf.saturating_add(self.reserve_pages);
        if free_pages >= need_double {
            return ShadowAllocDecision::DoubleBufferDirect {
                buf_pages,
                total_pages: two_buf,
            };
        }
        let combined = free_pages.saturating_add(reclaimable_pages);
        if combined >= need_double {
            let deficit = need_double - free_pages;
            return ShadowAllocDecision::DoubleBufferAfterCompact {
                buf_pages,
                total_pages: two_buf,
                compact_target_pages: deficit,
            };
        }
        let need_single = buf_pages.saturating_add(self.reserve_pages / 2);
        if free_pages >= need_single {
            ShadowAllocDecision::SingleBufferMemoryBound { buf_pages }
        } else {
            ShadowAllocDecision::DirectGopFallback
        }
    }

    /// Evaluate runtime dynamic rebalance as memory pressure or free RAM changes.
    #[inline]
    #[must_use]
    pub const fn evaluate_rebalance(
        &self,
        current_buffers: u8,
        pressure_level: u8,
        free_pages: u32,
        reclaimable_pages: u32,
        buf_pages: u32,
    ) -> ShadowRebalanceAction {
        if buf_pages == 0 {
            return ShadowRebalanceAction::Hold;
        }
        if current_buffers == 1 {
            // Promote dynamically to true double buffering once headroom exceeds buf_pages + 1.5x reserve.
            let promote_need =
                buf_pages.saturating_add(self.reserve_pages.saturating_add(self.reserve_pages / 2));
            if pressure_level == 0 && free_pages >= promote_need {
                return ShadowRebalanceAction::ExpandToDouble {
                    extra_pages: buf_pages,
                };
            }
            return ShadowRebalanceAction::Hold;
        }
        if current_buffers >= 2 {
            if pressure_level >= 3 && free_pages < self.reserve_pages / 2 {
                return ShadowRebalanceAction::ReleaseSecondaryUnderCritical {
                    freed_pages: buf_pages,
                };
            }
            if pressure_level >= 2 && free_pages < self.reserve_pages && reclaimable_pages > 0 {
                let deficit = self.reserve_pages.saturating_sub(free_pages);
                let target = if deficit < reclaimable_pages {
                    deficit
                } else {
                    reclaimable_pages
                };
                return ShadowRebalanceAction::CompactToPreserveDouble {
                    target_pages: target,
                };
            }
        }
        ShadowRebalanceAction::Hold
    }
}

/// 64-byte cache-line-aligned header at offset `0` of the unified 96 KiB RO shared A8 glyph page.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedGlyphAtlasHeader {
    pub magic: u32,
    pub version: u16,
    pub cell_w: u8,
    pub cell_h: u8,
    pub glyph_count: u16,
    pub flags: u16,
    pub epoch: u32,
    pub masks_offset: u32,
    pub masks_bytes: u32,
    pub masks_crc32c: u32,
    pub header_crc32c: u32,
    pub reserved: [u32; 8],
}
const _: () = assert!(core::mem::size_of::<SharedGlyphAtlasHeader>() == FONT_SHARED_HEADER_BYTES);

/// 8-byte per-glyph offset/metrics descriptor at `[64..824)` inside the 96 KiB RO shared page.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedGlyphSlotDesc {
    pub mask_off: u32,
    pub mask_len: u16,
    pub aa_edge_px: u8,
    pub solid_px: u8,
}
const _: () = assert!(core::mem::size_of::<SharedGlyphSlotDesc>() == FONT_SHARED_DESC_BYTES);

impl SharedGlyphAtlasHeader {
    pub const ZERO: Self = Self {
        magic: 0,
        version: 0,
        cell_w: 0,
        cell_h: 0,
        glyph_count: 0,
        flags: 0,
        epoch: 0,
        masks_offset: 0,
        masks_bytes: 0,
        masks_crc32c: 0,
        header_crc32c: 0,
        reserved: [0; 8],
    };

    /// Build a sealed header for a 95-glyph ASCII A8 atlas packed in `[FONT_SHARED_MASKS_OFF..]`.
    #[must_use]
    pub fn seal_for(
        cell_w: u8,
        cell_h: u8,
        epoch: u32,
        masks_bytes: u32,
        masks_crc32c: u32,
    ) -> Self {
        let mut h = Self {
            magic: FONT_SHARED_ATLAS_MAGIC,
            version: 1,
            cell_w,
            cell_h,
            glyph_count: FONT_SHARED_GLYPH_COUNT as u16,
            flags: 1, // RO shared page verified
            epoch,
            masks_offset: FONT_SHARED_MASKS_OFF as u32,
            masks_bytes,
            masks_crc32c,
            header_crc32c: 0,
            reserved: [0; 8],
        };
        let raw = h.to_le_bytes();
        h.header_crc32c = crc32c_abi(&raw[..28]);
        h
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; FONT_SHARED_HEADER_BYTES] {
        let mut out = [0u8; FONT_SHARED_HEADER_BYTES];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.version.to_le_bytes());
        out[6] = self.cell_w;
        out[7] = self.cell_h;
        let _ = write_bytes(&mut out, 8, &self.glyph_count.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.masks_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.masks_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.masks_crc32c.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.header_crc32c.to_le_bytes());
        out
    }

    /// Fail-closed decode & integrity verification of a 64-byte header prefix.
    #[must_use]
    pub fn decode_and_verify(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < FONT_SHARED_HEADER_BYTES {
            return None;
        }
        let magic = read_u32_le(bytes, 0);
        let version = read_u16_le(bytes, 4);
        let cell_w = bytes[6];
        let cell_h = bytes[7];
        let glyph_count = read_u16_le(bytes, 8);
        let flags = read_u16_le(bytes, 10);
        let epoch = read_u32_le(bytes, 12);
        let masks_offset = read_u32_le(bytes, 16);
        let masks_bytes = read_u32_le(bytes, 20);
        let masks_crc32c = read_u32_le(bytes, 24);
        let header_crc32c = read_u32_le(bytes, 28);
        if magic != FONT_SHARED_ATLAS_MAGIC
            || version != 1
            || cell_w == 0
            || cell_h == 0
            || usize::from(glyph_count) != FONT_SHARED_GLYPH_COUNT
            || masks_offset as usize != FONT_SHARED_MASKS_OFF
            || masks_bytes as usize > FONT_SHARED_MAX_MASK_BYTES
            || crc32c_abi(&bytes[..28]) != header_crc32c
        {
            return None;
        }
        let expected_stride = usize::from(cell_w)
            .checked_mul(usize::from(cell_h))?
            .checked_mul(FONT_SHARED_GLYPH_COUNT)?;
        if (masks_bytes as usize) < expected_stride {
            return None;
        }
        Some(Self {
            magic,
            version,
            cell_w,
            cell_h,
            glyph_count,
            flags,
            epoch,
            masks_offset,
            masks_bytes,
            masks_crc32c,
            header_crc32c,
            reserved: [0; 8],
        })
    }
}

/// Verified zero-copy read-only view over the 96 KiB `GFA1` shared A8 glyph atlas (`RO+NX`).
#[derive(Clone, Copy)]
pub struct SharedGlyphAtlasRef<'a> {
    bytes: &'a [u8],
    header: SharedGlyphAtlasHeader,
    glyph_stride: usize,
}

impl<'a> SharedGlyphAtlasRef<'a> {
    /// Validate header magic, CRC32C, and bounds fail-closed before exposing zero-copy glyph masks.
    #[must_use]
    pub fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < FONT_SHARED_ATLAS_BYTES {
            return None;
        }
        let header = SharedGlyphAtlasHeader::decode_and_verify(bytes)?;
        let stride = usize::from(header.cell_w).checked_mul(usize::from(header.cell_h))?;
        let end = (header.masks_offset as usize).checked_add(header.masks_bytes as usize)?;
        if stride == 0 || end > bytes.len() {
            return None;
        }
        Some(Self {
            bytes,
            header,
            glyph_stride: stride,
        })
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> SharedGlyphAtlasHeader {
        self.header
    }

    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.header.epoch
    }

    #[inline]
    #[must_use]
    pub const fn is_ready_for(&self, cell_w: usize, cell_h: usize) -> bool {
        self.header.cell_w as usize == cell_w && self.header.cell_h as usize == cell_h
    }

    /// O(1) zero-copy lookup of a pre-baked `cell_w x cell_h` A8 glyph mask for printable ASCII `cp`.
    #[inline]
    #[must_use]
    pub fn glyph_mask(&self, cp: u16) -> Option<&'a [u8]> {
        if !(0x20..=0x7E).contains(&cp) {
            return None;
        }
        let idx = usize::from(cp - 0x20);
        let start = (self.header.masks_offset as usize).checked_add(idx * self.glyph_stride)?;
        let end = start.checked_add(self.glyph_stride)?;
        self.bytes.get(start..end)
    }

    /// Full payload CRC32C verification against `header.masks_crc32c`.
    #[must_use]
    pub fn verify_masks_crc32c(&self) -> bool {
        let start = self.header.masks_offset as usize;
        let end = start.saturating_add(self.header.masks_bytes as usize);
        self.bytes
            .get(start..end)
            .is_some_and(|s| crc32c_abi(s) == self.header.masks_crc32c)
    }
}

/// Publish all 95 printable ASCII (`0x20..=0x7E`) A8 glyph masks into a 96 KiB shared atlas window.
///
/// Clears magic `[0..4]` before writing payload, populates `[64..824)` descriptors and packed masks,
/// writes sealed header bytes `[4..64]`, and stamps magic `"GFA1"` last for atomic publication.
pub fn write_shared_glyph_atlas<'b>(
    dst: &mut [u8],
    cell_w: u8,
    cell_h: u8,
    epoch: u32,
    mut get_mask: impl FnMut(u16) -> Option<&'b [u8]>,
) -> Option<SharedGlyphAtlasHeader> {
    let stride = usize::from(cell_w).checked_mul(usize::from(cell_h))?;
    let masks_bytes = stride.checked_mul(FONT_SHARED_GLYPH_COUNT)?;
    if cell_w == 0
        || cell_h == 0
        || stride == 0
        || masks_bytes > FONT_SHARED_MAX_MASK_BYTES
        || dst.len() < FONT_SHARED_ATLAS_BYTES
    {
        return None;
    }
    // Invalidate header magic before mutating payload so concurrent readers fail closed cleanly.
    let _ = write_bytes(dst, 0, &[0u8; 4]);
    let mut crc = 0u32;
    let mut idx = 0usize;
    while idx < FONT_SHARED_GLYPH_COUNT {
        let cp = 0x20u16 + (idx as u16);
        let mask = get_mask(cp)?;
        if mask.len() < stride {
            return None;
        }
        let m = &mask[..stride];
        let mask_off = FONT_SHARED_MASKS_OFF + idx * stride;
        let _ = write_bytes(dst, mask_off, m);
        crc = crc32c_update(crc, m);
        let mut aa_px = 0u8;
        let mut solid_px = 0u8;
        for &a in m {
            if a == 255 {
                solid_px = solid_px.saturating_add(1);
            } else if a != 0 {
                aa_px = aa_px.saturating_add(1);
            }
        }
        let desc_off = FONT_SHARED_HEADER_BYTES + idx * FONT_SHARED_DESC_BYTES;
        let _ = write_bytes(dst, desc_off, &(mask_off as u32).to_le_bytes());
        let _ = write_bytes(dst, desc_off + 4, &(stride as u16).to_le_bytes());
        dst[desc_off + 6] = aa_px;
        dst[desc_off + 7] = solid_px;
        idx += 1;
    }
    let hdr = SharedGlyphAtlasHeader::seal_for(cell_w, cell_h, epoch, masks_bytes as u32, crc);
    let raw = hdr.to_le_bytes();
    let _ = write_bytes(dst, 4, &raw[4..FONT_SHARED_HEADER_BYTES]);
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    let _ = write_bytes(dst, 0, &raw[0..4]);
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    Some(hdr)
}

// ── Consolidated Submodule: `display_abi` ─────────────────────────────────────
/// Strict display framebuffer, dirty-rectangle commit, and surface grant ABI (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, CRC32C-sealed 64 B descriptors).
pub mod display_abi {
    use crate::codec::{
        Crc32cHasher, crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{
        ABI_DISPLAY_GRANT_MAGIC, ABI_FB_DESC_MAGIC, ABI_VERSION, KERN_FB_FLAG_ALL,
        KERN_FB_MAX_BYTES, UI_MAX_DIRTY_RECTS, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
    };
    use crate::error::KernelErrorCode;

    /// 64-byte CRC32C-sealed linear framebuffer handoff descriptor produced by boot firmware.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootFramebufferDesc {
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
        assert!(core::mem::size_of::<BootFramebufferDesc>() == 64);
        assert!(core::mem::align_of::<BootFramebufferDesc>() == 8);
        assert!(core::mem::offset_of!(BootFramebufferDesc, crc32c) == 60);
    };

    impl BootFramebufferDesc {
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

    pub use crate::display_geom::{DirtyRect, DirtyRowMask128, encode_pixel};

    /// Batched dirty-rect surface commit request for `ClosedSyscallOp::SurfaceCommitOp` (21).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SurfaceCommitReq {
        pub surface_cap_slot: u32,
        pub surface_cap_gen: u32,
        pub frame_seq: u64,
        pub rect_count: u8,
        pub rects: [DirtyRect; UI_MAX_DIRTY_RECTS],
    }

    /// 64-byte exclusive display surface grant issued by Ring 0 to `os-drv-display`.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DisplaySurfaceGrant {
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
        assert!(core::mem::size_of::<DisplaySurfaceGrant>() == 64);
        assert!(core::mem::align_of::<DisplaySurfaceGrant>() == 64);
        assert!(core::mem::offset_of!(DisplaySurfaceGrant, crc32c) == 60);
    };

    impl DisplaySurfaceGrant {
        #[inline]
        const fn encode_body(&self) -> [u8; 60] {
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
        pub const fn seal(mut self) -> Self {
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
        pub const fn track_rect(self) -> DirtyRect {
            DirtyRect {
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
        Erase(DirtyRect) = 2,
    }

    impl ScrollbarDrawOp {
        #[inline]
        #[must_use]
        pub const fn rect(self) -> Option<DirtyRect> {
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
        pub cell_metrics: crate::display_scale::ConsoleCellMetrics,
        pub theme: crate::color_abi::ClientPalette,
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
        pub theme: crate::color_abi::ClientPalette,
    }
}
