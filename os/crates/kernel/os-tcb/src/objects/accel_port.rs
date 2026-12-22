//! Kernel GPU/Accelerator PASID & Single-Page Doorbell Authority Table (`AccelAuthorityTable`).
//!
//! Ring 0 keeps exclusive physical authority over 20-bit PCIe PASID allocation, single-page
//! (4 KiB) doorbell BAR isolation, non-overlapping shared fence pages, VRAM DMA budgets, and
//! single-call atomic quarantine (TimelineFence poison + CSpace revocation + generation bump).
//! Once authorized, Ring 1/2 compute domains submit batches directly to their doorbell with
//! zero Ring 0 syscalls on the hot data path.

use os_abi::accel_grant::{AccelQueueGrant, TimelineFence};
use os_abi::codec::ranges_overlap_u64;
use os_abi::constants::{
    KERN_OBJ_DEVICE, KERN_OBJ_FRAME, KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_SHM_RING,
};
use os_abi::error::KernelErrorCode;

use crate::cspace::CapSpace;

const PAGE_BYTES: u64 = os_abi::constants::ABI_PAGE_BYTES as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccelQueueRecord {
    owner_domain_id: u32,
    queue_generation: u32,
    pcie_bdf: u16,
    pasid: u32,
    accel_domain_id: u32,
    doorbell_bar_phys: u64,
    fence_page_phys: u64,
    cmd_ring_iova: u64,
    cmd_ring_len: u64,
    vram_dma_budget_bytes: u64,
    vram_dma_allocated_bytes: u64,
    doorbell_cap_slot: u32,
    doorbell_cap_gen: u32,
    iommu_cap_slot: u32,
    iommu_cap_gen: u32,
    fence_cap_slot: u32,
    fence_cap_gen: u32,
}

impl AccelQueueRecord {
    const fn empty() -> Self {
        Self {
            owner_domain_id: 0,
            queue_generation: 0,
            pcie_bdf: 0,
            pasid: 0,
            accel_domain_id: 0,
            doorbell_bar_phys: 0,
            fence_page_phys: 0,
            cmd_ring_iova: 0,
            cmd_ring_len: 0,
            vram_dma_budget_bytes: 0,
            vram_dma_allocated_bytes: 0,
            doorbell_cap_slot: 0,
            doorbell_cap_gen: 0,
            iommu_cap_slot: 0,
            iommu_cap_gen: 0,
            fence_cap_slot: 0,
            fence_cap_gen: 0,
        }
    }
}

/// Outcome of a single-call atomic GPU/accelerator queue quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelQuarantineReport {
    pub pasid: u32,
    pub owner_domain_id: u32,
    pub new_generation: u32,
    pub fence_poisoned: bool,
    pub caps_revoked: usize,
}

/// Flat SoA kernel registry enforcing 20-bit PASID uniqueness and 4 KiB doorbell BAR isolation.
#[derive(Debug)]
pub struct AccelAuthorityTable<const MAX_QUEUES: usize = 16> {
    live_mask: u32,
    pasids: [u32; MAX_QUEUES],
    doorbell_pages: [u64; MAX_QUEUES],
    fence_pages: [u64; MAX_QUEUES],
    generations: [u32; MAX_QUEUES],
    records: [AccelQueueRecord; MAX_QUEUES],
}

impl<const MAX_QUEUES: usize> Default for AccelAuthorityTable<MAX_QUEUES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_QUEUES: usize> AccelAuthorityTable<MAX_QUEUES> {
    const VALID_MASK: u32 = {
        assert!(MAX_QUEUES > 0 && MAX_QUEUES <= 32);
        os_abi::bitset_pool::valid_mask_u64(MAX_QUEUES) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            pasids: [0u32; MAX_QUEUES],
            doorbell_pages: [0u64; MAX_QUEUES],
            fence_pages: [0u64; MAX_QUEUES],
            generations: [0u32; MAX_QUEUES],
            records: [const { AccelQueueRecord::empty() }; MAX_QUEUES],
        }
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline]
    fn slot_for_pasid(&self, pasid: u32) -> Option<usize> {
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

    /// Authorize and bind an isolated GPU/accelerator PASID queue after checking CSpace caps,
    /// 20-bit PASID uniqueness, and single-page doorbell/fence non-overlap against all peers
    /// and kernel reserved physical ranges.
    pub fn register_accel_queue<const N: usize, const E: usize>(
        &mut self,
        grant: &AccelQueueGrant,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<u8, KernelErrorCode> {
        grant.validate()?;
        let Some(db_cap) = cspace.lookup_hot(grant.doorbell_cap_slot, grant.doorbell_cap_gen)
        else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        let Some(iommu_cap) = cspace.lookup_hot(grant.iommu_cap_slot, grant.iommu_cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        let Some(fence_cap) = cspace.lookup_hot(grant.fence_cap_slot, grant.fence_cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if db_cap.kind != KERN_OBJ_DEVICE
            || iommu_cap.kind != KERN_OBJ_IOMMU_DOMAIN
            || !matches!(fence_cap.kind, KERN_OBJ_FRAME | KERN_OBJ_SHM_RING)
        {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if db_cap.owner_domain_id != grant.owner_domain_id
            || iommu_cap.owner_domain_id != grant.owner_domain_id
            || fence_cap.owner_domain_id != grant.owner_domain_id
        {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        for &(r_base, r_len) in kernel_reserved_ranges {
            if ranges_overlap_u64(grant.doorbell_bar_phys, PAGE_BYTES, r_base, r_len)
                || ranges_overlap_u64(grant.fence_page_phys, PAGE_BYTES, r_base, r_len)
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.pasids[idx] == grant.pasid {
                return Err(KernelErrorCode::ProviderConflict);
            }
            if ranges_overlap_u64(
                grant.doorbell_bar_phys,
                PAGE_BYTES,
                self.doorbell_pages[idx],
                PAGE_BYTES,
            ) || ranges_overlap_u64(
                grant.fence_page_phys,
                PAGE_BYTES,
                self.fence_pages[idx],
                PAGE_BYTES,
            ) {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        if grant.queue_generation <= self.generations[slot] {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask |= 1u32 << slot;
        self.pasids[slot] = grant.pasid;
        self.doorbell_pages[slot] = grant.doorbell_bar_phys;
        self.fence_pages[slot] = grant.fence_page_phys;
        self.generations[slot] = grant.queue_generation;
        self.records[slot] = AccelQueueRecord {
            owner_domain_id: grant.owner_domain_id,
            queue_generation: grant.queue_generation,
            pcie_bdf: grant.pcie_bdf,
            pasid: grant.pasid,
            accel_domain_id: grant.accel_domain_id,
            doorbell_bar_phys: grant.doorbell_bar_phys,
            fence_page_phys: grant.fence_page_phys,
            cmd_ring_iova: grant.cmd_ring_iova,
            cmd_ring_len: grant.cmd_ring_len,
            vram_dma_budget_bytes: grant.vram_dma_budget_bytes,
            vram_dma_allocated_bytes: 0,
            doorbell_cap_slot: grant.doorbell_cap_slot,
            doorbell_cap_gen: grant.doorbell_cap_gen,
            iommu_cap_slot: grant.iommu_cap_slot,
            iommu_cap_gen: grant.iommu_cap_gen,
            fence_cap_slot: grant.fence_cap_slot,
            fence_cap_gen: grant.fence_cap_gen,
        };
        Ok(slot as u8)
    }

    /// Charge a 4 KiB-aligned VRAM/IOMMU DMA allocation against a PASID queue's strict budget.
    pub fn authorize_vram_dma(
        &mut self,
        pasid: u32,
        owner_domain_id: u32,
        len_bytes: u64,
    ) -> Result<u64, KernelErrorCode> {
        if len_bytes == 0 || !len_bytes.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(slot) = self.slot_for_pasid(pasid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.records[slot].owner_domain_id != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let next = self.records[slot]
            .vram_dma_allocated_bytes
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next > self.records[slot].vram_dma_budget_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.records[slot].vram_dma_allocated_bytes = next;
        Ok(self.records[slot].vram_dma_budget_bytes - next)
    }

    /// Single-call atomic quarantine: poisons the userspace `TimelineFence`, revokes doorbell,
    /// IOMMU, and fence capabilities in `cspace`, clears PASID/BAR registration, and bumps gen.
    pub fn quarantine_accel_queue<const N: usize, const E: usize>(
        &mut self,
        pasid: u32,
        fence: &TimelineFence,
        cspace: &mut CapSpace<N, E>,
    ) -> Result<AccelQuarantineReport, KernelErrorCode> {
        let Some(slot) = self.slot_for_pasid(pasid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let rec = self.records[slot];
        fence.poison();
        let epoch = cspace.revocation_epoch();
        let mut caps_revoked = 0usize;
        for (c_slot, c_gen) in [
            (rec.doorbell_cap_slot, rec.doorbell_cap_gen),
            (rec.iommu_cap_slot, rec.iommu_cap_gen),
            (rec.fence_cap_slot, rec.fence_cap_gen),
        ] {
            if let Ok(n) = cspace.revoke(c_slot, c_gen, epoch) {
                caps_revoked = caps_revoked.saturating_add(n);
            }
        }
        self.live_mask &= !(1u32 << slot);
        self.pasids[slot] = 0;
        self.doorbell_pages[slot] = 0;
        self.fence_pages[slot] = 0;
        let new_generation = self.generations[slot].saturating_add(1);
        self.generations[slot] = new_generation;
        self.records[slot] = AccelQueueRecord::empty();
        Ok(AccelQuarantineReport {
            pasid,
            owner_domain_id: rec.owner_domain_id,
            new_generation,
            fence_poisoned: fence.is_poisoned(),
            caps_revoked,
        })
    }

    /// Atomic owner-wide teardown used by `teardown_domain_cascade`: revokes all doorbell, IOMMU,
    /// and fence capabilities and clears PASID registrations owned by `owner_domain_id`.
    pub fn quarantine_by_owner<const N: usize, const E: usize>(
        &mut self,
        owner_domain_id: u32,
        cspace: &mut CapSpace<N, E>,
    ) -> usize {
        let mut mask = self.live_mask & Self::VALID_MASK;
        let mut count = 0usize;
        let mut steps = 0usize;
        let epoch = cspace.revocation_epoch();
        while mask != 0 && steps < MAX_QUEUES {
            steps += 1;
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let rec = self.records[slot];
            if rec.owner_domain_id != owner_domain_id {
                continue;
            }
            for (c_slot, c_gen) in [
                (rec.doorbell_cap_slot, rec.doorbell_cap_gen),
                (rec.iommu_cap_slot, rec.iommu_cap_gen),
                (rec.fence_cap_slot, rec.fence_cap_gen),
            ] {
                let _ = cspace.revoke(c_slot, c_gen, epoch);
            }
            self.live_mask &= !(1u32 << slot);
            self.pasids[slot] = 0;
            self.doorbell_pages[slot] = 0;
            self.fence_pages[slot] = 0;
            self.generations[slot] = self.generations[slot].saturating_add(1);
            self.records[slot] = AccelQueueRecord::empty();
            count += 1;
        }
        count
    }
}
