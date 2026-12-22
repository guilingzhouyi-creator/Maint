//! IOMMU domain isolation: overlap-free DMA mappings bound to validated ABI descriptors
//! with explicit `Empty -> Mapped -> UnmappedPendingFlush -> Empty` IOTLB release state.

use os_abi::arch_port::{ArchPort, FrameId, IommuDomainId, PagePerms};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::dma_nvme::IommuMapDescV2;
use os_abi::error::KernelErrorCode;

use super::vspace::{BatchUnmapReport, MapState};

/// Minimum IOMMU DMA page granularity (4 KiB, Thunderclap sub-page DMA defense).
const IOMMU_PAGE_BYTES: u64 = ABI_PAGE_BYTES as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuEntry {
    pub iova: u64,
    pub frame: FrameId,
    pub len: u64,
    pub perms: PagePerms,
    pub device_id: u16,
    pub generation: u32,
    pub state: MapState,
}

impl Default for IommuEntry {
    fn default() -> Self {
        Self::empty()
    }
}

impl IommuEntry {
    const fn empty() -> Self {
        Self {
            iova: 0,
            frame: FrameId(0),
            len: 0,
            perms: PagePerms::NONE,
            device_id: 0,
            generation: 0,
            state: MapState::Empty,
        }
    }

    #[must_use]
    pub const fn is_occupied(&self) -> bool {
        !matches!(self.state, MapState::Empty)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IommuMeta {
    frame: FrameId,
    perms: PagePerms,
    device_id: u16,
    generation: u32,
}

impl IommuMeta {
    const EMPTY: Self = Self {
        frame: FrameId(0),
        perms: PagePerms::NONE,
        device_id: 0,
        generation: 0,
    };
}

/// DOD SoA IOMMU domain (`1 <= MAX_MAPS <= 64`): hot `u64` bitmasks + contiguous `iovas`/`lens`.
#[derive(Debug, Clone)]
pub struct IommuDomain<P: ArchPort, const MAX_MAPS: usize> {
    pub domain_id: IommuDomainId,
    pub owner_domain_id: u32,
    acs_group_id: u16,
    occupied_mask: u64,
    pending_flush_mask: u64,
    iovas: [u64; MAX_MAPS],
    lens: [u64; MAX_MAPS],
    meta: [IommuMeta; MAX_MAPS],
    arch: P,
}

impl<P: ArchPort, const MAX_MAPS: usize> IommuDomain<P, MAX_MAPS> {
    #[must_use]
    pub const fn new(domain_id: IommuDomainId, owner_domain_id: u32, arch: P) -> Self {
        assert!(MAX_MAPS > 0 && MAX_MAPS <= 64);
        Self {
            domain_id,
            owner_domain_id,
            acs_group_id: 0,
            occupied_mask: 0,
            pending_flush_mask: 0,
            iovas: [0u64; MAX_MAPS],
            lens: [0u64; MAX_MAPS],
            meta: [IommuMeta::EMPTY; MAX_MAPS],
            arch,
        }
    }

    #[must_use]
    pub const fn acs_group_id(&self) -> u16 {
        self.acs_group_id
    }

    /// Permanently bind this IOMMU domain to a single PCIe ACS isolation group (0 rejected).
    pub fn bind_acs_group(&mut self, acs_group_id: u16) -> Result<(), KernelErrorCode> {
        if acs_group_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.acs_group_id != 0 && self.acs_group_id != acs_group_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.acs_group_id = acs_group_id;
        Ok(())
    }

    #[must_use]
    pub const fn arch(&self) -> &P {
        &self.arch
    }

    pub fn arch_mut(&mut self) -> &mut P {
        &mut self.arch
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_mappings(&self) -> usize {
        (self.occupied_mask & !self.pending_flush_mask).count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_flush_mappings(&self) -> usize {
        self.pending_flush_mask.count_ones() as usize
    }

    fn overlaps(&self, iova: u64, len: u64) -> bool {
        let Some(end) = iova.checked_add(len) else {
            return true;
        };
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let e_iova = self.iovas[idx];
            let Some(e_end) = e_iova.checked_add(self.lens[idx]) else {
                return true;
            };
            if iova < e_end && e_iova < end {
                return true;
            }
        }
        false
    }

    fn map_inner(&mut self, desc: &IommuMapDescV2) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        // Thunderclap (NDSS '19): strictly enforce 4 KiB IOVA and length page granularity.
        if desc.iova == 0
            || !desc.iova.is_multiple_of(IOMMU_PAGE_BYTES)
            || desc.len == 0
            || !desc.len.is_multiple_of(IOMMU_PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let perms = PagePerms(desc.perms);
        if !perms.is_valid() || perms.has_write_exec() || self.overlaps(desc.iova, desc.len) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let free = (!self.occupied_mask) & valid_mask_u64(MAX_MAPS);
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        let frame = FrameId(u64::from(desc.frame_cap_id));
        if self
            .arch
            .iommu_map(self.domain_id, desc.iova, frame, desc.len, perms)
            .is_err()
        {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.occupied_mask |= 1u64 << idx;
        self.pending_flush_mask &= !(1u64 << idx);
        self.iovas[idx] = desc.iova;
        self.lens[idx] = desc.len;
        self.meta[idx] = IommuMeta {
            frame,
            perms,
            device_id: desc.pcie_bdf,
            generation: desc.frame_cap_generation,
        };
        Ok(())
    }

    /// Map a DMA window after validating the ABI descriptor, 4 KiB page alignment, and W^X /
    /// overlap checks. Fails closed if the domain is already locked to an ACS isolation group.
    pub fn map(&mut self, desc: &IommuMapDescV2) -> Result<(), KernelErrorCode> {
        if self.acs_group_id != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.map_inner(desc)
    }

    /// Map a DMA window verifying the device belongs to this domain's PCIe ACS isolation group.
    pub fn map_with_acs_group(
        &mut self,
        desc: &IommuMapDescV2,
        device_acs_group_id: u16,
    ) -> Result<(), KernelErrorCode> {
        self.bind_acs_group(device_acs_group_id)?;
        self.map_inner(desc)
    }

    #[inline(always)]
    fn clear_slot(&mut self, idx: usize) {
        let inv = !(1u64 << idx);
        self.occupied_mask &= inv;
        self.pending_flush_mask &= inv;
        self.iovas[idx] = 0;
        self.lens[idx] = 0;
        self.meta[idx] = IommuMeta::EMPTY;
    }

    /// Unmap a DMA window and flush IOTLB; retries flush only if already `UnmappedPendingFlush`.
    pub fn unmap(&mut self, iova: u64, len: u64) -> Result<(), KernelErrorCode> {
        let mut found = None;
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.iovas[idx] == iova && self.lens[idx] == len {
                found = Some(idx);
                break;
            }
        }
        let Some(idx) = found else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let bit = 1u64 << idx;
        if (self.pending_flush_mask & bit) == 0 {
            if self.arch.iommu_unmap(self.domain_id, iova, len).is_err() {
                return Err(KernelErrorCode::InternalCorruption);
            }
            self.pending_flush_mask |= bit;
            self.meta[idx].perms = PagePerms::NONE;
        }
        if self.arch.iommu_invalidate(self.domain_id).is_err() {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.clear_slot(idx);
        Ok(())
    }

    /// Revoke every mapping in this domain with fail-closed IOTLB flush accounting.
    /// Entries remain `UnmappedPendingFlush` (blocking DMA IOVA reuse) if `iommu_invalidate` fails.
    pub fn quarantine_report(&mut self) -> BatchUnmapReport {
        let mut report = BatchUnmapReport::default();
        let mut live = self.occupied_mask & !self.pending_flush_mask;
        while live != 0 {
            let idx = live.trailing_zeros() as usize;
            live &= live - 1;
            if self
                .arch
                .iommu_unmap(self.domain_id, self.iovas[idx], self.lens[idx])
                .is_err()
            {
                report.failed_unmap += 1;
                continue;
            }
            self.pending_flush_mask |= 1u64 << idx;
            self.meta[idx].perms = PagePerms::NONE;
        }
        if self.pending_flush_mask != 0 {
            if self.arch.iommu_invalidate(self.domain_id).is_ok() {
                let mut pend = self.pending_flush_mask;
                while pend != 0 {
                    let idx = pend.trailing_zeros() as usize;
                    pend &= pend - 1;
                    self.clear_slot(idx);
                    report.completed += 1;
                }
            } else {
                report.pending_flush = self.pending_flush_mappings();
            }
        }
        report
    }

    /// Revoke every mapping in this domain (returns count fully unmapped AND IOTLB-flushed).
    pub fn quarantine(&mut self) -> usize {
        self.quarantine_report().completed
    }
}
