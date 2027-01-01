//! Bounds-checked, naturally aligned MMIO register window (`crypto_serial_core` bucket: 2 unsafe).
//!
//! Works identically over Ring 0 higher-half UC mappings and CPL3 user-mapped device BAR pages
//! because it uses strictly volatile memory loads/stores with zero privileged instructions.

use core::sync::atomic::{Ordering, fence};

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::error::KernelErrorCode;

/// Validated MMIO register aperture (`[base_va, base_va + len)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedMmioWindow {
    base_va: u64,
    len: usize,
}

impl CheckedMmioWindow {
    /// Construct a validated MMIO window covering `[base_va, base_va + len)`.
    ///
    /// # Safety
    /// Caller guarantees `[base_va, base_va + len)` is mapped readable/writable as uncached
    /// device MMIO (`PTE_PCD | PTE_PWT`, `PTE_NX`) for the lifetime of this window.
    pub const fn new_checked(base_va: u64, len: usize) -> Result<Self, KernelErrorCode> {
        if base_va == 0 || len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if base_va.checked_add(len as u64).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self { base_va, len })
    }

    #[inline]
    pub const fn base_va(&self) -> u64 {
        self.base_va
    }

    /// Derive a strict sub-window `[sub_offset, sub_offset + sub_len)` within this BAR aperture.
    pub const fn subwindow(
        &self,
        sub_offset: usize,
        sub_len: usize,
    ) -> Result<Self, KernelErrorCode> {
        if sub_len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(end) = sub_offset.checked_add(sub_len) else {
            return Err(KernelErrorCode::InvalidField);
        };
        if end > self.len {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(base_va) = self.base_va.checked_add(sub_offset as u64) else {
            return Err(KernelErrorCode::InvalidField);
        };
        Ok(Self {
            base_va,
            len: sub_len,
        })
    }

    #[inline]
    const fn checked_reg_addr(
        &self,
        offset: usize,
        width: MmioWidth,
    ) -> Result<u64, KernelErrorCode> {
        let bytes = width.bytes();
        if (offset & (bytes - 1)) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(end) = offset.checked_add(bytes) else {
            return Err(KernelErrorCode::InvalidField);
        };
        if end > self.len {
            return Err(KernelErrorCode::InvalidField);
        }
        match self.base_va.checked_add(offset as u64) {
            Some(addr) => Ok(addr),
            None => Err(KernelErrorCode::InvalidField),
        }
    }
}

impl MmioWindowPort for CheckedMmioWindow {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn read(&self, offset: usize, width: MmioWidth) -> Result<u64, KernelErrorCode> {
        let addr = self.checked_reg_addr(offset, width)?;
        // SAFETY: `checked_reg_addr` verified natural alignment and `[offset, offset + width) <= len`
        // inside a caller-validated UC device MMIO mapping; volatile load never escapes pointers.
        let val = unsafe {
            match width {
                MmioWidth::U8 => u64::from(core::ptr::read_volatile(addr as *const u8)),
                MmioWidth::U16 => u64::from(core::ptr::read_volatile(addr as *const u16)),
                MmioWidth::U32 => u64::from(core::ptr::read_volatile(addr as *const u32)),
                MmioWidth::U64 => core::ptr::read_volatile(addr as *const u64),
            }
        };
        Ok(val)
    }

    #[inline]
    fn write(&self, offset: usize, width: MmioWidth, value: u64) -> Result<(), KernelErrorCode> {
        let addr = self.checked_reg_addr(offset, width)?;
        // SAFETY: `checked_reg_addr` verified natural alignment and `[offset, offset + width) <= len`
        // inside a caller-validated UC device MMIO mapping; volatile store preserves register order.
        unsafe {
            match width {
                MmioWidth::U8 => core::ptr::write_volatile(addr as *mut u8, value as u8),
                MmioWidth::U16 => core::ptr::write_volatile(addr as *mut u16, value as u16),
                MmioWidth::U32 => core::ptr::write_volatile(addr as *mut u32, value as u32),
                MmioWidth::U64 => core::ptr::write_volatile(addr as *mut u64, value),
            }
        }
        Ok(())
    }
}

/// Bounded zero-unsafe `DmaRegionPort` adapter backed by [`CheckedMmioWindow`].
///
/// Enables `#![forbid(unsafe_code)]` isolated CPL3 drivers (`BLKDRV`/`GPUDRV`/`INPUTDRV`)
/// to operate over Ring 0-mapped VT-d DMA pages with zero duplicated adapter modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowDmaRegion {
    iova_base: u64,
    win: CheckedMmioWindow,
}

impl WindowDmaRegion {
    /// Construct a page-aligned DMA region over a validated user-mapped window.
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
