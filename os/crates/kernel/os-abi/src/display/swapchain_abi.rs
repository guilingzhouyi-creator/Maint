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
