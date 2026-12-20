//! 96-byte CRC32C-sealed CPL3 driver hardware grant bundle (`DriverGrantBundleV2`).
//!
//! Supports both PCIe/DMA devices and non-PCIe / zero-DMA / poll-only platform or virtual devices
//! via explicit `bus_kind: u16` and `grant_flags: u8` (`DRIVER_GRANT_FLAG_*`) reclaimed in-place
//! from the former 3-byte padding gap (exact 96 B / 8 B alignment).

use crate::codec::{crc32c_abi, crc32c_const, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_DRIVER_GRANT_MAGIC, ABI_VERSION, BUS_KIND_PCIE_ECAM, KERN_MAX_DMA_XFER_BYTES,
};
use crate::device_abi::BusKind;
use crate::error::KernelErrorCode;

const PAGE_BYTES: u64 = 4096;

/// `DriverGrantBundleV2::grant_flags` bitmask declaring granted hardware resources.
pub const DRIVER_GRANT_FLAG_HAS_MMIO: u8 = 1 << 0;
pub const DRIVER_GRANT_FLAG_HAS_IRQ: u8 = 1 << 1;
pub const DRIVER_GRANT_FLAG_HAS_DMA: u8 = 1 << 2;
pub const DRIVER_GRANT_FLAG_ALL: u8 =
    DRIVER_GRANT_FLAG_HAS_MMIO | DRIVER_GRANT_FLAG_HAS_IRQ | DRIVER_GRANT_FLAG_HAS_DMA;

/// 96 B CRC32C-sealed hardware grant bundle for registering a CPL3 Ring 1 driver domain.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverGrantBundleV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pcie_bdf: u16,
    pub driver_domain_id: u32,
    pub driver_generation: u32,
    pub acs_group_id: u16,
    pub irq_line: u16,
    pub bus_kind: u16,
    pub irq_signal_bit: u8,
    pub grant_flags: u8,
    pub mmio_bar_phys: u64,
    pub mmio_bar_len: u64,
    pub iommu_domain_id: u64,
    pub dma_budget_bytes: u64,
    pub bar_cap_slot: u32,
    pub bar_cap_gen: u32,
    pub irq_cap_slot: u32,
    pub irq_cap_gen: u32,
    pub iommu_cap_slot: u32,
    pub iommu_cap_gen: u32,
    pub shm_cap_slot: u32,
    pub notif_cap_slot: u32,
    pub reserved1: u32,
    pub bundle_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DriverGrantBundleV2>() == 96);
    assert!(core::mem::align_of::<DriverGrantBundleV2>() == 8);
    assert!(core::mem::offset_of!(DriverGrantBundleV2, bundle_crc32c) == 92);
};

impl DriverGrantBundleV2 {
    #[must_use]
    pub const fn to_le_bytes_unsealed(&self) -> [u8; 92] {
        let mut out = [0u8; 92];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pcie_bdf.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.driver_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.driver_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.acs_group_id.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &self.irq_line.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.bus_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &[self.irq_signal_bit, self.grant_flags]);
        let _ = write_bytes(&mut out, 24, &self.mmio_bar_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.mmio_bar_len.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.iommu_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.dma_budget_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.bar_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.bar_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.irq_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.irq_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.iommu_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 76, &self.iommu_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.shm_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 84, &self.notif_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.reserved1.to_le_bytes());
        out
    }

    /// Seal `bundle_crc32c` at compile time for static `.rodata` hardware grant tables.
    #[must_use]
    pub const fn new_sealed(mut self) -> Self {
        self.magic = ABI_DRIVER_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.reserved1 = 0;
        let body = self.to_le_bytes_unsealed();
        self.bundle_crc32c = crc32c_const(&body);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 96] {
        let body = self.to_le_bytes_unsealed();
        let mut out = [0u8; 96];
        let _ = write_bytes(&mut out, 0, &body);
        let crc = crc32c_abi(&body);
        let _ = write_bytes(&mut out, 92, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 96]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            pcie_bdf: read_u16_le(buf, 6),
            driver_domain_id: read_u32_le(buf, 8),
            driver_generation: read_u32_le(buf, 12),
            acs_group_id: read_u16_le(buf, 16),
            irq_line: read_u16_le(buf, 18),
            bus_kind: read_u16_le(buf, 20),
            irq_signal_bit: buf[22],
            grant_flags: buf[23],
            mmio_bar_phys: read_u64_le(buf, 24),
            mmio_bar_len: read_u64_le(buf, 32),
            iommu_domain_id: read_u64_le(buf, 40),
            dma_budget_bytes: read_u64_le(buf, 48),
            bar_cap_slot: read_u32_le(buf, 56),
            bar_cap_gen: read_u32_le(buf, 60),
            irq_cap_slot: read_u32_le(buf, 64),
            irq_cap_gen: read_u32_le(buf, 68),
            iommu_cap_slot: read_u32_le(buf, 72),
            iommu_cap_gen: read_u32_le(buf, 76),
            shm_cap_slot: read_u32_le(buf, 80),
            notif_cap_slot: read_u32_le(buf, 84),
            reserved1: read_u32_le(buf, 88),
            bundle_crc32c: read_u32_le(buf, 92),
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_mmio(&self) -> bool {
        (self.grant_flags & DRIVER_GRANT_FLAG_HAS_MMIO) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_irq(&self) -> bool {
        (self.grant_flags & DRIVER_GRANT_FLAG_HAS_IRQ) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_dma(&self) -> bool {
        (self.grant_flags & DRIVER_GRANT_FLAG_HAS_DMA) != 0
    }

    /// Strict fail-closed validation of bus kind, granted hardware boundaries, capability slots, and CRC32C.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DRIVER_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if (self.grant_flags & !DRIVER_GRANT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.driver_domain_id == 0
            || self.driver_generation == 0
            || !BusKind(self.bus_kind).is_valid()
            || self.shm_cap_slot == 0
            || self.notif_cap_slot == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.bus_kind == BUS_KIND_PCIE_ECAM
            && (self.pcie_bdf == 0 || self.pcie_bdf == u16::MAX || self.acs_group_id == 0)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.has_irq() {
            if self.irq_line == 0
                || self.irq_line > 1023
                || self.irq_signal_bit >= 64
                || self.irq_cap_slot == 0
                || self.irq_cap_gen == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
        } else if self.irq_line != 0 || self.irq_cap_slot != 0 || self.irq_cap_gen != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.has_mmio() {
            if self.mmio_bar_phys < PAGE_BYTES
                || !self.mmio_bar_phys.is_multiple_of(PAGE_BYTES)
                || self.mmio_bar_len == 0
                || !self.mmio_bar_len.is_multiple_of(PAGE_BYTES)
                || self.mmio_bar_phys.checked_add(self.mmio_bar_len).is_none()
                || self.bar_cap_slot == 0
                || self.bar_cap_gen == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
        } else if self.mmio_bar_phys != 0
            || self.mmio_bar_len != 0
            || self.bar_cap_slot != 0
            || self.bar_cap_gen != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.has_dma() {
            if self.iommu_domain_id == 0
                || self.dma_budget_bytes == 0
                || self.dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
                || self.iommu_cap_slot == 0
                || self.iommu_cap_gen == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
        } else if self.iommu_domain_id != 0
            || self.dma_budget_bytes != 0
            || self.iommu_cap_slot != 0
            || self.iommu_cap_gen != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let body = self.to_le_bytes_unsealed();
        if crc32c_abi(&body) != self.bundle_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
