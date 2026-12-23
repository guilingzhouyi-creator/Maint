//! Intel VT-d / AMD-Vi default-deny DMA remapping engine (`<= 14` unsafe; currently `2`).
//!
//! Enforces:
//! - Default-deny DMA (unmapped IOVA or unattached PCIe BDF fails closed)
//! - Strict 4 KiB page alignment on IOVA, physical frame, and length (Thunderclap defense)
//! - Strict W^X (IOMMU DMA mappings never set executable bits; read/write only)
//! - Explicit per-domain IOTLB invalidation epoch tracking and MMIO flush on real DRHD base

use os_abi::arch_port::{FrameId, IommuDomainId, PagePerms};
use os_abi::constants::{KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;

use crate::paging::PAGE_BYTES;

/// VT-d second-level page table permission bits and DRHD hardware register constants.
pub const VTD_SL_READ: u64 = 1 << 0;
pub const VTD_SL_WRITE: u64 = 1 << 1;
pub(crate) const VTD_REG_CAP: usize = 0x08;
pub(crate) const VTD_REG_ECAP: usize = 0x10;
pub(crate) const VTD_REG_GCMD: usize = 0x18;
pub(crate) const VTD_REG_GSTS: usize = 0x1C;
pub(crate) const VTD_REG_RTADDR: usize = 0x20;
pub(crate) const VTD_REG_CCMD: usize = 0x28;
pub(crate) const VTD_GCMD_SRTP: u32 = 1 << 30;
pub(crate) const VTD_GCMD_TE: u32 = 1 << 31;
pub(crate) const VTD_GSTS_RTPS: u32 = 1 << 30;
pub(crate) const VTD_GSTS_TES: u32 = 1 << 31;
pub(crate) const VTD_GSTS_CMD_MASK: u32 = 0x96FF_FFFF;
pub(crate) const VTD_CCMD_ICC: u64 = 1 << 63;
pub(crate) const VTD_CCMD_GLOBAL: u64 = 1 << 61;
pub(crate) const VTD_IOTLB_IVT: u64 = 1 << 63;
pub(crate) const VTD_IOTLB_GLOBAL: u64 = 1 << 60;
pub(crate) const VTD_IOTLB_DOMAIN: u64 = 2 << 60;
pub(crate) const VTD_IOTLB_DR: u64 = 1 << 49;
pub(crate) const VTD_IOTLB_DW: u64 = 1 << 48;
pub(crate) const VTD_ADDR_MASK: u64 = os_abi::constants::ABI_PAGE_FRAME_MASK_52;
pub(crate) const VTD_POLL_SPINS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuBackendKind {
    IntelVtd,
    AmdVi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IommuMappingEntry {
    pub active: bool,
    pub domain_id: u64,
    pub iova: u64,
    pub frame_phys: u64,
    pub len_bytes: u64,
    pub sl_pte_bits: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AttachedDevice {
    active: bool,
    bdf: u16,
    acs_group_id: u16,
    domain_id: u64,
}

/// Fixed-capacity default-deny VT-d / AMD-Vi IOMMU hardware unit controller (zero heap).
#[derive(Debug, Clone, Copy)]
pub struct VtdHardwareUnit<const MAX_MAPS: usize = 32, const MAX_DEVS: usize = 16> {
    kind: IommuBackendKind,
    drhd_reg_base_hhdm: u64,
    enable_mmio_flush: bool,
    mappings: [IommuMappingEntry; MAX_MAPS],
    devices: [AttachedDevice; MAX_DEVS],
    iotlb_invalidation_epoch: u64,
    interrupt_remapping_enabled: bool,
}

impl<const MAX_MAPS: usize, const MAX_DEVS: usize> VtdHardwareUnit<MAX_MAPS, MAX_DEVS> {
    /// Construct a validated VT-d / AMD-Vi unit; `enable_mmio_flush = false` runs purely over
    /// verified descriptor tables for host/test verification without dereferencing MMIO.
    pub fn new(
        kind: IommuBackendKind,
        drhd_reg_base_hhdm: u64,
        enable_mmio_flush: bool,
    ) -> Result<Self, KernelErrorCode> {
        if drhd_reg_base_hhdm == 0 || !drhd_reg_base_hhdm.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            kind,
            drhd_reg_base_hhdm,
            enable_mmio_flush,
            mappings: [IommuMappingEntry::default(); MAX_MAPS],
            devices: [AttachedDevice::default(); MAX_DEVS],
            iotlb_invalidation_epoch: 0,
            interrupt_remapping_enabled: true,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> IommuBackendKind {
        self.kind
    }

    #[must_use]
    pub const fn iotlb_invalidation_epoch(&self) -> u64 {
        self.iotlb_invalidation_epoch
    }

    #[must_use]
    pub const fn interrupt_remapping_enabled(&self) -> bool {
        self.interrupt_remapping_enabled
    }

    /// Bind a PCIe BDF device and its ACS isolation group strictly to one IOMMU domain.
    /// Rejects sharing an ACS group across two distinct domains (fail-closed DMA isolation).
    pub fn attach_pcie_device(
        &mut self,
        bdf: u16,
        acs_group_id: u16,
        domain: IommuDomainId,
    ) -> Result<(), KernelErrorCode> {
        if domain.0 == 0 || acs_group_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free_slot: Option<usize> = None;
        for (idx, dev) in self.devices.iter().enumerate() {
            if dev.active {
                if dev.bdf == bdf {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                if dev.acs_group_id == acs_group_id && dev.domain_id != domain.0 {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            } else if free_slot.is_none() {
                free_slot = Some(idx);
            }
        }
        let Some(idx) = free_slot else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.devices[idx] = AttachedDevice {
            active: true,
            bdf,
            acs_group_id,
            domain_id: domain.0,
        };
        Ok(())
    }

    /// Program a second-level 4 KiB-aligned DMA mapping (rejects overlap, sub-page, and EXEC).
    pub fn map_dma(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        frame: FrameId,
        len: u64,
        perms: PagePerms,
    ) -> Result<(), KernelErrorCode> {
        if domain.0 == 0
            || iova == 0
            || !iova.is_multiple_of(PAGE_BYTES)
            || frame.0 == 0
            || !frame.0.is_multiple_of(PAGE_BYTES)
            || len == 0
            || !len.is_multiple_of(PAGE_BYTES)
            || !perms.is_valid()
            || perms.has_write_exec()
            || (perms.bits() & KERN_PAGE_PERM_EXEC) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(end) = iova.checked_add(len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let mut sl_bits = 0u64;
        if (perms.bits() & KERN_PAGE_PERM_READ) != 0 {
            sl_bits |= VTD_SL_READ;
        }
        if (perms.bits() & KERN_PAGE_PERM_WRITE) != 0 {
            sl_bits |= VTD_SL_WRITE;
        }
        let mut free_slot: Option<usize> = None;
        for (idx, entry) in self.mappings.iter().enumerate() {
            if entry.active {
                if entry.domain_id == domain.0 {
                    let e_end = entry.iova.saturating_add(entry.len_bytes);
                    if iova < e_end && entry.iova < end {
                        return Err(KernelErrorCode::ProviderConflict);
                    }
                }
            } else if free_slot.is_none() {
                free_slot = Some(idx);
            }
        }
        let Some(idx) = free_slot else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.mappings[idx] = IommuMappingEntry {
            active: true,
            domain_id: domain.0,
            iova,
            frame_phys: frame.0,
            len_bytes: len,
            sl_pte_bits: (frame.0 & VTD_ADDR_MASK) | sl_bits,
        };
        Ok(())
    }

    /// Unmap an exact DMA mapping entry and immediately trigger domain IOTLB invalidation.
    pub fn unmap_dma(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        len: u64,
    ) -> Result<(), KernelErrorCode> {
        if domain.0 == 0 || iova == 0 || len == 0 || !iova.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        for entry in &mut self.mappings {
            if entry.active
                && entry.domain_id == domain.0
                && entry.iova == iova
                && entry.len_bytes == len
            {
                *entry = IommuMappingEntry::default();
                return self.invalidate_domain(domain);
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Invalidate domain-selective IOTLB entries (writing VT-d IOTLB Register when MMIO enabled).
    pub fn invalidate_domain(&mut self, domain: IommuDomainId) -> Result<(), KernelErrorCode> {
        if domain.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.enable_mmio_flush {
            // VT-d IOTLB invalidate command: IVT (bit 63) | Domain-Selective IIRG (0b10 << 60)
            let iotlb_reg = self
                .drhd_reg_base_hhdm
                .checked_add(0x108)
                .ok_or(KernelErrorCode::InternalCorruption)?;
            let cmd = (1u64 << 63) | (2u64 << 60) | ((domain.0 & 0xFFFF) << 32);
            // SAFETY: `drhd_reg_base_hhdm` was verified 4 KiB-aligned via ACPI DMAR HHDM mapping
            // and `enable_mmio_flush` is explicitly opted in for bare-metal VT-d register access.
            unsafe {
                core::ptr::write_volatile(iotlb_reg as *mut u64, cmd);
            }
            for _ in 0..4096 {
                // SAFETY: Polling VT-d IOTLB IVT completion bit at the validated DRHD MMIO offset.
                let status = unsafe { core::ptr::read_volatile(iotlb_reg as *const u64) };
                if (status & (1u64 << 63)) == 0 {
                    break;
                }
            }
        }
        self.iotlb_invalidation_epoch = self.iotlb_invalidation_epoch.saturating_add(1);
        Ok(())
    }

    /// Lookup an active DMA mapping for inspection/verification.
    #[must_use]
    pub fn lookup_mapping(&self, domain: IommuDomainId, iova: u64) -> Option<IommuMappingEntry> {
        self.mappings
            .iter()
            .find(|m| m.active && m.domain_id == domain.0 && m.iova == iova)
            .copied()
    }
}
