//! Multi-DRHD Intel VT-d topology router and Queued Invalidation (QI) Device-TLB / ATS
//! invalidation descriptor encoders (`#![no_std]`, 0 unsafe, 0 heap).
//!
//! Covers Intel VT-d Architecture Spec §6.5.2.4 (128-bit Device-TLB Invalidation Descriptor,
//! Type `0x03`: `S` bit at `hi` bit 0, `hi[11:1]` MBZ, global full-64-bit address encoding
//! `0x7FFF_FFFF_FFFF_F000 | 1`) and §6.5.2.8 (Invalidation Wait Descriptor, Type `0x05`)
//! across up to `BOOT_ACPI_MAX_DRHD` ACPI DMAR DRHD hardware remapping units.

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
        let lo =
            VTD_QI_TYPE_DEV_TLB_INV | ((max_invs_pend as u64) << 16) | ((source_id as u64) << 32);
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
        let lo =
            VTD_QI_TYPE_DEV_TLB_INV | ((max_invs_pend as u64) << 16) | ((source_id as u64) << 32);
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
        let lo = VTD_QI_TYPE_INV_WAIT | (1u64 << 5) | (1u64 << 6) | ((status_data as u64) << 32);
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
