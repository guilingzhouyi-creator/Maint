//! Zero-unsafe `DmaRegionPort` adapter backed by `os_arch_x86_64::CheckedMmioWindow`.
//!
//! Enables `#![forbid(unsafe_code)]` CPL3 drivers (`BLKDRV.ELF`) to drive
//! `os_drv_block::VirtioBlkModernTransport` directly over Ring 0-mapped DMA pages.

use core::sync::atomic::{Ordering, fence};

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::CheckedMmioWindow;

/// Bounded zero-unsafe DMA region over a Ring 0-mapped user VA aperture (`dma_user_va`, `dma_iova`).
pub struct WindowDmaRegion {
    iova_base: u64,
    win: CheckedMmioWindow,
}

impl WindowDmaRegion {
    pub const fn new(iova_base: u64, win: CheckedMmioWindow) -> Result<Self, KernelErrorCode> {
        if iova_base == 0 || !os_abi::constants::is_page_aligned(iova_base) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self { iova_base, win })
    }
}

impl DmaRegionPort for WindowDmaRegion {
    #[inline]
    fn iova_base(&self) -> u64 {
        self.iova_base
    }

    #[inline]
    fn len(&self) -> usize {
        self.win.len()
    }

    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let end = offset
            .checked_add(dst.len())
            .ok_or(KernelErrorCode::InvalidField)?;
        if end > self.win.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut i = 0usize;
        while i < dst.len() {
            let off = offset + i;
            if (off & 7) == 0 && (dst.len() - i) >= 8 {
                let w = self.win.read(off, MmioWidth::U64)?;
                dst[i..i + 8].copy_from_slice(&w.to_le_bytes());
                i += 8;
            } else if (off & 3) == 0 && (dst.len() - i) >= 4 {
                let w = self.win.read(off, MmioWidth::U32)? as u32;
                dst[i..i + 4].copy_from_slice(&w.to_le_bytes());
                i += 4;
            } else {
                dst[i] = self.win.read(off, MmioWidth::U8)? as u8;
                i += 1;
            }
        }
        Ok(())
    }

    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        let end = offset
            .checked_add(src.len())
            .ok_or(KernelErrorCode::InvalidField)?;
        if end > self.win.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut i = 0usize;
        while i < src.len() {
            let off = offset + i;
            if (off & 7) == 0 && (src.len() - i) >= 8 {
                let w = u64::from_le_bytes([
                    src[i],
                    src[i + 1],
                    src[i + 2],
                    src[i + 3],
                    src[i + 4],
                    src[i + 5],
                    src[i + 6],
                    src[i + 7],
                ]);
                self.win.write(off, MmioWidth::U64, w)?;
                i += 8;
            } else if (off & 3) == 0 && (src.len() - i) >= 4 {
                let w = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
                self.win.write(off, MmioWidth::U32, u64::from(w))?;
                i += 4;
            } else {
                self.win.write(off, MmioWidth::U8, u64::from(src[i]))?;
                i += 1;
            }
        }
        Ok(())
    }

    #[inline]
    fn fence_release(&self) {
        fence(Ordering::Release);
    }

    #[inline]
    fn fence_acquire(&self) {
        fence(Ordering::Acquire);
    }
}
