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

// ── Consolidated Submodule: `multi_drhd` ─────────────────────────────────────
/// Multi-DRHD Intel VT-d topology router and Queued Invalidation (QI) Device-TLB / ATS
/// invalidation descriptor encoders (`#![no_std]`, 0 unsafe, 0 heap).
///
/// Covers Intel VT-d Architecture Spec §6.5.2.4 (128-bit Device-TLB Invalidation Descriptor,
/// Type `0x03`: `S` bit at `hi` bit 0, `hi[11:1]` MBZ, global full-64-bit address encoding
/// `0x7FFF_FFFF_FFFF_F000 | 1`) and §6.5.2.8 (Invalidation Wait Descriptor, Type `0x05`)
/// across up to `BOOT_ACPI_MAX_DRHD` ACPI DMAR DRHD hardware remapping units.
pub mod multi_drhd {
    use os_abi::error::KernelErrorCode;

    use crate::acpi::{BOOT_ACPI_MAX_DRHD, BootAcpiSummary, BootDmarUnit};
    use crate::paging::PAGE_BYTES;

    const _: () = assert!(BOOT_ACPI_MAX_DRHD <= 8);

    /// VT-d Queued Invalidation descriptor type: Device-TLB (ATS/ATC) Invalidation (`§6.5.2.4`).
    pub const VTD_QI_TYPE_DEV_TLB_INV: u64 = 0x03;
    /// VT-d Queued Invalidation descriptor type: Invalidation Wait (`§6.5.2.8`).
    pub const VTD_QI_TYPE_INV_WAIT: u64 = 0x05;
    /// Intel VT-d §6.5.2.4 `S` (Size) flag at `hi` bit 0 (descriptor bit 64); `hi[11:1]` are MBZ.
    pub const VTD_DEV_TLB_SIZE_BIT: u64 = 1 << 0;
    /// Full 64-bit address range mask for `S = 1` global ATC invalidation (`bit 63 = 0`, `[62:12] = 1`).
    pub const VTD_DEV_TLB_GLOBAL_ADDR_MASK: u64 = 0x7FFF_FFFF_FFFF_F000;
    const PHYS_52_LIMIT: u64 = 1u64 << 52;

    /// Intel VT-d §6.5.2.4 128-bit Device-TLB (ATS/ATC) Invalidation Descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct VtdDevTlbInvDesc {
        pub lo: u64,
        pub hi: u64,
    }

    impl VtdDevTlbInvDesc {
        /// Encode a global Device-TLB (ATC) invalidation covering the full 64-bit address space of
        /// PCIe endpoint `source_id` (`(bus << 8) | (dev << 3) | func`); rejects `max_invs_pend > 31`.
        pub const fn global_for_device(
            source_id: u16,
            max_invs_pend: u8,
        ) -> Result<Self, KernelErrorCode> {
            if max_invs_pend > 31 {
                return Err(KernelErrorCode::InvalidField);
            }
            let lo = VTD_QI_TYPE_DEV_TLB_INV
                | ((max_invs_pend as u64) << 16)
                | ((source_id as u64) << 32);
            // §6.5.2.4: S = hi[0] = 1, hi[11:1] = 0 (MBZ), hi[63:12] = 0x7FFF_FFFF_FFFF_F000 (2^64).
            let hi = VTD_DEV_TLB_GLOBAL_ADDR_MASK | VTD_DEV_TLB_SIZE_BIT;
            Ok(Self { lo, hi })
        }

        /// Encode a 4 KiB page-selective Device-TLB (ATC) invalidation for `source_id` at `iova`.
        pub const fn page_4k(
            source_id: u16,
            iova: u64,
            max_invs_pend: u8,
        ) -> Result<Self, KernelErrorCode> {
            if max_invs_pend > 31 || iova == 0 || (iova & (PAGE_BYTES - 1)) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let lo = VTD_QI_TYPE_DEV_TLB_INV
                | ((max_invs_pend as u64) << 16)
                | ((source_id as u64) << 32);
            // S = 0 (4 KiB single-page invalidation), hi[11:0] = 0.
            let hi = iova & !0xFFFu64;
            Ok(Self { lo, hi })
        }

        #[must_use]
        pub const fn raw_words(self) -> [u64; 2] {
            [self.lo, self.hi]
        }
    }

    /// Intel VT-d §6.5.2.8 128-bit Invalidation Wait Descriptor (status-write fence).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct VtdQiWaitDesc {
        pub lo: u64,
        pub hi: u64,
    }

    impl VtdQiWaitDesc {
        /// Encode a fenced Invalidation Wait writing `status_data` to 4B-aligned 52-bit `status_phys`.
        pub const fn status_write_fence(
            status_phys: u64,
            status_data: u32,
        ) -> Result<Self, KernelErrorCode> {
            if status_phys == 0 || (status_phys & 3) != 0 || status_phys >= PHYS_52_LIMIT {
                return Err(KernelErrorCode::InvalidField);
            }
            // SW=1 (bit 5), FN=1 (bit 6), Status Data in bits [63:32].
            let lo =
                VTD_QI_TYPE_INV_WAIT | (1u64 << 5) | (1u64 << 6) | ((status_data as u64) << 32);
            let hi = status_phys & !3u64;
            Ok(Self { lo, hi })
        }
    }

    /// Device-TLB invalidation descriptor paired with the owning DRHD unit index (`0..MAX_DRHD`)
    /// so callers enqueue each segment-local `SID` descriptor on the exact DRHD Invalidation Queue.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RoutedDevTlbInv {
        pub drhd_unit_idx: u8,
        pub desc: VtdDevTlbInvDesc,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct RoutedPcieDevice {
        active: bool,
        segment: u16,
        bdf: u16,
        domain_id: u16,
        drhd_unit_idx: u8,
        ats_enabled: bool,
    }

    /// Planned invalidation work across all DRHD units and ATS devices owning a VT-d domain.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DomainInvalidationPlan {
        /// Bitmask of DRHD unit indices (`0..BOOT_ACPI_MAX_DRHD`) requiring an IOTLB domain flush.
        pub drhd_unit_mask: u8,
        /// Number of [`RoutedDevTlbInv`] descriptors emitted for ATS-enabled endpoints.
        pub dev_tlb_desc_count: usize,
    }

    /// Zero-heap, zero-unsafe multi-DRHD topology router partitioning PCIe devices across up to
    /// `BOOT_ACPI_MAX_DRHD` ACPI DMAR hardware units and generating targeted IOTLB + ATS flushes.
    #[derive(Debug, Clone, Copy)]
    pub struct VtdMultiDrhdRouter<const MAX_DEVS: usize = 16> {
        units: [BootDmarUnit; BOOT_ACPI_MAX_DRHD],
        unit_count: usize,
        devices: [RoutedPcieDevice; MAX_DEVS],
    }

    impl<const MAX_DEVS: usize> VtdMultiDrhdRouter<MAX_DEVS> {
        /// Build a multi-DRHD router directly from a verified [`BootAcpiSummary`].
        pub fn from_acpi_summary(acpi: &BootAcpiSummary) -> Result<Self, KernelErrorCode> {
            let count = usize::from(acpi.dmar_unit_count);
            if count > BOOT_ACPI_MAX_DRHD {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let mut units = [BootDmarUnit::default(); BOOT_ACPI_MAX_DRHD];
            let mut valid = 0usize;
            for &u in acpi.dmar_units.iter().take(count) {
                if u.register_base_phys == 0 || !u.register_base_phys.is_multiple_of(PAGE_BYTES) {
                    return Err(KernelErrorCode::InvalidField);
                }
                units[valid] = u;
                valid += 1;
            }
            if valid == 0 {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            Ok(Self {
                units,
                unit_count: valid,
                devices: [RoutedPcieDevice::default(); MAX_DEVS],
            })
        }

        #[must_use]
        pub const fn unit_count(&self) -> usize {
            self.unit_count
        }

        #[must_use]
        pub fn unit(&self, idx: usize) -> Option<BootDmarUnit> {
            (idx < self.unit_count).then(|| self.units[idx])
        }

        /// Resolve the owning DRHD unit index for PCI `segment`: prefers segment-matching
        /// `INCLUDE_PCI_ALL` (`flags & 1 != 0`), then segment-matching unit, else fails closed.
        pub fn resolve_unit_index_for_segment(&self, segment: u16) -> Option<usize> {
            let mut fallback: Option<usize> = None;
            for (i, &u) in self.units.iter().enumerate().take(self.unit_count) {
                if u.segment == segment {
                    if (u.flags & 1) != 0 {
                        return Some(i);
                    }
                    if fallback.is_none() {
                        fallback = Some(i);
                    }
                }
            }
            fallback
        }

        /// Attach a PCIe `(segment, bdf)` endpoint to `domain_id` on its owning DRHD unit.
        pub fn attach_device(
            &mut self,
            segment: u16,
            bdf: u16,
            domain_id: u16,
            ats_enabled: bool,
        ) -> Result<usize, KernelErrorCode> {
            if domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let unit_idx = self
                .resolve_unit_index_for_segment(segment)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let mut free_slot = None;
            for (i, d) in self.devices.iter().enumerate() {
                if d.active {
                    if d.segment == segment && d.bdf == bdf {
                        return Err(KernelErrorCode::ProviderConflict);
                    }
                } else if free_slot.is_none() {
                    free_slot = Some(i);
                }
            }
            let Some(slot) = free_slot else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.devices[slot] = RoutedPcieDevice {
                active: true,
                segment,
                bdf,
                domain_id,
                drhd_unit_idx: unit_idx as u8,
                ats_enabled,
            };
            Ok(unit_idx)
        }

        /// Compute the minimal set of DRHD units needing IOTLB invalidation and emit DRHD-tagged ATS
        /// Device-TLB invalidation descriptors for every ATS-enabled endpoint attached to `domain_id`.
        pub fn plan_domain_invalidation(
            &self,
            domain_id: u16,
            iova: Option<u64>,
            out_dev_tlb: &mut [RoutedDevTlbInv],
        ) -> Result<DomainInvalidationPlan, KernelErrorCode> {
            if domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if let Some(addr) = iova
                && (addr == 0 || !addr.is_multiple_of(PAGE_BYTES))
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut mask = 0u8;
            let mut emitted = 0usize;
            for d in &self.devices {
                if !d.active || d.domain_id != domain_id {
                    continue;
                }
                mask |= 1u8 << d.drhd_unit_idx;
                if d.ats_enabled {
                    let desc = match iova {
                        Some(addr) => VtdDevTlbInvDesc::page_4k(d.bdf, addr, 0)?,
                        None => VtdDevTlbInvDesc::global_for_device(d.bdf, 0)?,
                    };
                    let Some(slot) = out_dev_tlb.get_mut(emitted) else {
                        return Err(KernelErrorCode::BufferTooSmall);
                    };
                    *slot = RoutedDevTlbInv {
                        drhd_unit_idx: d.drhd_unit_idx,
                        desc,
                    };
                    emitted += 1;
                }
            }
            Ok(DomainInvalidationPlan {
                drhd_unit_mask: mask,
                dev_tlb_desc_count: emitted,
            })
        }
    }
}

// ── Consolidated Submodule: `pasid` ─────────────────────────────────────
/// Intel VT-d 4.0 Scalable-Mode 20-bit PASID Table & PASID-Selective IOTLB Invalidation
/// (`iommu` bucket: **0** `unsafe` blocks, pure `#![no_std]`, zero heap).
///
/// Binds each GPU/NPU hardware queue's 20-bit PASID (`1..=0xF_FFFF`) strictly to a dedicated
/// second-stage-only (`PGTT = 0b010`) IOMMU page table root with Supervisor Request Enable
/// (`SRE`) forced to `0` (default-deny DMA isolation per accelerator tenant).
pub mod pasid {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::constants::ABI_MAX_PASID;
    use os_abi::error::KernelErrorCode;

    use crate::paging::PAGE_BYTES;

    /// VT-d Scalable-Mode PASID entry Present bit (QWORD0 bit 0).
    pub const PASID_ENTRY_PRESENT: u64 = 1 << 0;
    /// VT-d 48-bit 4-level second-stage address width (`AW = 0b010` at QWORD0 bits `4:2`).
    pub const PASID_ENTRY_AW_48BIT: u64 = 0b010 << 2;
    /// VT-d Scalable-Mode `PGTT = 0b010` (Second-Stage Translation Only, QWORD0 bits `8:6`).
    pub const PASID_ENTRY_PGTT_SL_ONLY: u64 = 0b010 << 6;
    /// VT-d Scalable-Mode second-stage execute disabled and `SRE = 0` (user DMA only).
    const PASID_SLPTPTR_MASK: u64 = os_abi::constants::ABI_PAGE_FRAME_MASK_52;

    /// 64-byte hardware-layout Intel VT-d Scalable-Mode PASID Table Entry.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ScalablePasidEntry {
        pub qwords: [u64; 8],
    }

    const _: () = {
        assert!(core::mem::size_of::<ScalablePasidEntry>() == 64);
        assert!(core::mem::align_of::<ScalablePasidEntry>() == 64);
    };

    impl ScalablePasidEntry {
        /// Synthesize a present, 48-bit, Second-Stage-Only PASID entry (default-deny, `SRE = 0`).
        pub const fn new_second_stage(
            domain_id: u16,
            slptptr_phys: u64,
        ) -> Result<Self, KernelErrorCode> {
            if domain_id == 0
                || slptptr_phys == 0
                || (slptptr_phys & (PAGE_BYTES - 1)) != 0
                || (slptptr_phys & !PASID_SLPTPTR_MASK) != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let qw0 = (slptptr_phys & PASID_SLPTPTR_MASK)
                | PASID_ENTRY_PGTT_SL_ONLY
                | PASID_ENTRY_AW_48BIT
                | PASID_ENTRY_PRESENT;
            let qw1 = domain_id as u64;
            Ok(Self {
                qwords: [qw0, qw1, 0, 0, 0, 0, 0, 0],
            })
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_present(&self) -> bool {
            (self.qwords[0] & PASID_ENTRY_PRESENT) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn domain_id(&self) -> u16 {
            (self.qwords[1] & 0xFFFF) as u16
        }

        #[inline(always)]
        #[must_use]
        pub const fn slptptr_phys(&self) -> u64 {
            self.qwords[0] & PASID_SLPTPTR_MASK
        }
    }

    /// Encode a 128-bit Intel VT-d 4.0 PASID-based-IOTLB Invalidation Descriptor (`Type = 0x16`,
    /// `G = 0b00` PASID-selective within `domain_id`).
    pub const fn encode_pasid_iotlb_inv_desc(
        domain_id: u16,
        pasid: u32,
    ) -> Result<[u64; 2], KernelErrorCode> {
        if domain_id == 0 || pasid == 0 || pasid > ABI_MAX_PASID {
            return Err(KernelErrorCode::InvalidField);
        }
        // VT-d 4.0 Sec 6.5.2.4: Type[3:0]=0b0110, Type[11:9]=0b010 (0x16), G[5:4]=0b00 (PASID-selective),
        // DID[31:16]=domain_id, PASID[51:32]=20-bit pasid.
        let lo = 0b0110u64 | (0b010u64 << 9) | ((domain_id as u64) << 16) | ((pasid as u64) << 32);
        Ok([lo, 0])
    }

    /// Flat SoA VT-d Scalable-Mode PASID table (`1 <= MAX_PASIDS <= 64`, zero heap, 0 `unsafe`).
    #[derive(Debug, Clone)]
    pub struct PasidTable<const MAX_PASIDS: usize = 64> {
        live_mask: u64,
        pasids: [u32; MAX_PASIDS],
        entries: [ScalablePasidEntry; MAX_PASIDS],
        invalidation_epoch: u64,
    }

    impl<const MAX_PASIDS: usize> Default for PasidTable<MAX_PASIDS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_PASIDS: usize> PasidTable<MAX_PASIDS> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(MAX_PASIDS > 0 && MAX_PASIDS <= 64);
            Self {
                live_mask: 0,
                pasids: [0u32; MAX_PASIDS],
                entries: [ScalablePasidEntry { qwords: [0; 8] }; MAX_PASIDS],
                invalidation_epoch: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.live_mask.count_ones() as usize
        }

        #[inline(always)]
        #[must_use]
        pub const fn invalidation_epoch(&self) -> u64 {
            self.invalidation_epoch
        }

        fn find_slot(&self, pasid: u32) -> Option<usize> {
            let mut mask = self.live_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.pasids[idx] == pasid {
                    return Some(idx);
                }
            }
            None
        }

        /// Bind a unique 20-bit PASID to a validated second-stage page table root and IOMMU domain.
        pub fn bind_pasid(
            &mut self,
            pasid: u32,
            domain_id: u16,
            slptptr_phys: u64,
        ) -> Result<usize, KernelErrorCode> {
            if pasid == 0 || pasid > ABI_MAX_PASID {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.find_slot(pasid).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let entry = ScalablePasidEntry::new_second_stage(domain_id, slptptr_phys)?;
            let full = valid_mask_u64(MAX_PASIDS);
            let free = (!self.live_mask) & full;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = free.trailing_zeros() as usize;
            self.live_mask |= 1u64 << slot;
            self.pasids[slot] = pasid;
            self.entries[slot] = entry;
            Ok(slot)
        }

        /// Unbind `pasid`, zero its hardware entry, advance `invalidation_epoch`, and synthesize
        /// the exact 128-bit VT-d PASID-based IOTLB invalidation descriptor to queue into QI.
        pub fn unbind_pasid(&mut self, pasid: u32) -> Result<[u64; 2], KernelErrorCode> {
            let Some(slot) = self.find_slot(pasid) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let domain_id = self.entries[slot].domain_id();
            let desc = encode_pasid_iotlb_inv_desc(domain_id, pasid)?;
            self.live_mask &= !(1u64 << slot);
            self.pasids[slot] = 0;
            self.entries[slot] = ScalablePasidEntry::default();
            self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
            Ok(desc)
        }

        #[must_use]
        pub fn lookup_pasid(&self, pasid: u32) -> Option<&ScalablePasidEntry> {
            let slot = self.find_slot(pasid)?;
            Some(&self.entries[slot])
        }
    }
}
