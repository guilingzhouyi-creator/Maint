//! Bounds-checked, naturally aligned MMIO register window (`crypto_serial_core` bucket: 2 unsafe).
//!
//! Works identically over Ring 0 higher-half UC mappings and CPL3 user-mapped device BAR pages
//! because it uses strictly volatile memory loads/stores with zero privileged instructions.

use os_abi::block_abi::{MmioWidth, MmioWindowPort};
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
