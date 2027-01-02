//! Ring 0 authoritative 3-tier driver passthrough grant table (`DriverPassthroughTable<MAX_GRANTS>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Converts a validated governance admission verdict (`DeviceAdmissionVerdict`) plus CSpace &
//! hardware authority checks into a sealed 64 B `DriverPassthroughGrant`, and revokes all
//! owner grants atomically on `teardown_domain_cascade` or policy/fault revocation.

use os_abi::accel_grant::AccelQueueGrant;
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{
    KERN_MAX_DMA_XFER_BYTES, SVC_PASSTHROUGH_FLAG_FENCE_ENABLED, SVC_PASSTHROUGH_FLAG_PASID_BOUND,
    SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA,
};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_grant::DriverGrantBundle;
use os_abi::driver_ports::DeviceAdmissionVerdict;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::{DriverPassthroughGrant, PassthroughMode};

use crate::cspace::CapSpace;
use crate::objects::accel_port::AccelAuthorityTable;
use crate::objects::driver_port::DriverAuthorityTable;

const PAGE_BYTES: u64 = os_abi::constants::ABI_PAGE_BYTES as u64;
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Flat SoA Ring 0 driver passthrough grant authority (`1 <= MAX_GRANTS <= 32`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverPassthroughTable<const MAX_GRANTS: usize = 16> {
    live_mask: u32,
    revocation_epoch: u32,
    device_uids: [u32; MAX_GRANTS],
    owner_domains: [u32; MAX_GRANTS],
    generations: [u32; MAX_GRANTS],
    grants: [DriverPassthroughGrant; MAX_GRANTS],
}

impl<const MAX_GRANTS: usize> Default for DriverPassthroughTable<MAX_GRANTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_GRANTS: usize> DriverPassthroughTable<MAX_GRANTS> {
    const VALID_MASK: u32 = {
        assert!(MAX_GRANTS > 0 && MAX_GRANTS <= 32);
        valid_mask_u64(MAX_GRANTS) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            revocation_epoch: 1,
            device_uids: [0u32; MAX_GRANTS],
            owner_domains: [0u32; MAX_GRANTS],
            generations: [0u32; MAX_GRANTS],
            grants: [DriverPassthroughGrant::empty(); MAX_GRANTS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u32 {
        self.revocation_epoch
    }

    #[inline]
    fn find_slot_by_device(&self, device_uid: u32) -> Option<usize> {
        let mut mask = self.live_mask & Self::VALID_MASK;
        let mut steps = 0usize;
        while mask != 0 && steps < MAX_GRANTS {
            steps += 1;
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.device_uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    fn check_verdict_and_alloc_slot(
        &self,
        device_uid: u32,
        class_id: DriverClassId,
        verdict: &DeviceAdmissionVerdict,
        active_policy_epoch: u64,
        requested_dma_bytes: u64,
    ) -> Result<usize, KernelErrorCode> {
        if device_uid == 0 || !class_id.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        verdict.validate()?;
        if !verdict.is_admitted() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if verdict.device_uid != device_uid {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if verdict.policy_epoch < active_policy_epoch {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let max_dma = u64::from(verdict.approved_dma_mb).saturating_mul(BYTES_PER_MIB);
        if requested_dma_bytes > max_dma || requested_dma_bytes > KERN_MAX_DMA_XFER_BYTES {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if self.find_slot_by_device(device_uid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        Ok(free.trailing_zeros() as usize)
    }

    fn store_grant(
        &mut self,
        slot: usize,
        mut grant: DriverPassthroughGrant,
    ) -> Result<DriverPassthroughGrant, KernelErrorCode> {
        let next_gen = self.generations[slot].saturating_add(1).max(1);
        grant.grant_gen = next_gen;
        grant.revocation_epoch = self.revocation_epoch;
        let sealed = grant.seal();
        sealed.validate()?;
        self.live_mask |= 1u32 << slot;
        self.device_uids[slot] = sealed.device_uid;
        self.owner_domains[slot] = sealed.domain_id;
        self.generations[slot] = next_gen;
        self.grants[slot] = sealed;
        Ok(sealed)
    }

    /// Atomically verify governance verdict + register PCIe/DMA driver authority + mint passthrough grant.
    // ALLOW_REASON: binds verdict, hardware bundle, authority table, and CSpace without heap wrapper.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_driver_passthrough<const N: usize, const E: usize, const D: usize>(
        &mut self,
        device_uid: u32,
        class_id: DriverClassId,
        verdict: &DeviceAdmissionVerdict,
        active_policy_epoch: u64,
        bundle: &DriverGrantBundle,
        notif_index: u8,
        requested_mode: PassthroughMode,
        drivers: &mut DriverAuthorityTable<D>,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<DriverPassthroughGrant, KernelErrorCode> {
        let slot = self.check_verdict_and_alloc_slot(
            device_uid,
            class_id,
            verdict,
            active_policy_epoch,
            bundle.dma_budget_bytes,
        )?;
        let _ = drivers.register_driver(bundle, notif_index, cspace, kernel_reserved_ranges)?;
        let (mode, doorbell_page_phys, flags) = match requested_mode {
            PassthroughMode::ZeroSyscallDoorbell
                if bundle.mmio_bar_phys >= PAGE_BYTES
                    && bundle.mmio_bar_phys.is_multiple_of(PAGE_BYTES) =>
            {
                (
                    PassthroughMode::ZeroSyscallDoorbell,
                    bundle.mmio_bar_phys,
                    SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA,
                )
            }
            PassthroughMode::PreAuthBatch => (
                PassthroughMode::PreAuthBatch,
                0,
                SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA,
            ),
            _ => (
                PassthroughMode::KernelMediated,
                0,
                SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA,
            ),
        };
        let grant = DriverPassthroughGrant {
            flags,
            device_uid,
            domain_id: bundle.driver_domain_id,
            class_id: class_id.0,
            mode: mode as u8,
            pasid: 0,
            doorbell_page_phys,
            fence_page_phys: 0,
            dma_budget_bytes: bundle.dma_budget_bytes,
            irq_notif_slot: u16::from(notif_index),
            ..DriverPassthroughGrant::empty()
        };
        self.store_grant(slot, grant)
    }

    /// Atomically verify governance verdict + register PASID accelerator queue + mint P0 doorbell grant.
    // ALLOW_REASON: binds verdict, PASID queue grant, authority table, and CSpace without heap wrapper.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_accel_passthrough<const N: usize, const E: usize, const A: usize>(
        &mut self,
        device_uid: u32,
        class_id: DriverClassId,
        verdict: &DeviceAdmissionVerdict,
        active_policy_epoch: u64,
        queue_grant: &AccelQueueGrant,
        accel: &mut AccelAuthorityTable<A>,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<DriverPassthroughGrant, KernelErrorCode> {
        if verdict.approved_pasid_flag == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let slot = self.check_verdict_and_alloc_slot(
            device_uid,
            class_id,
            verdict,
            active_policy_epoch,
            queue_grant.vram_dma_budget_bytes,
        )?;
        let _ = accel.register_accel_queue(queue_grant, cspace, kernel_reserved_ranges)?;
        let grant = DriverPassthroughGrant {
            flags: SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA
                | SVC_PASSTHROUGH_FLAG_FENCE_ENABLED
                | SVC_PASSTHROUGH_FLAG_PASID_BOUND,
            device_uid,
            domain_id: queue_grant.owner_domain_id,
            class_id: class_id.0,
            mode: PassthroughMode::ZeroSyscallDoorbell as u8,
            pasid: queue_grant.pasid,
            doorbell_page_phys: queue_grant.doorbell_bar_phys,
            fence_page_phys: queue_grant.fence_page_phys,
            dma_budget_bytes: queue_grant.vram_dma_budget_bytes,
            irq_notif_slot: 0,
            ..DriverPassthroughGrant::empty()
        };
        self.store_grant(slot, grant)
    }

    /// Mint a P1 (`PreAuthBatch`) or P2 (`KernelMediated`) grant for non-BAR/firmware-platform drivers.
    // ALLOW_REASON: passes scalar binding attributes without heap wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_mediated_passthrough(
        &mut self,
        device_uid: u32,
        domain_id: u32,
        class_id: DriverClassId,
        verdict: &DeviceAdmissionVerdict,
        active_policy_epoch: u64,
        mode: PassthroughMode,
        irq_notif_slot: u16,
    ) -> Result<DriverPassthroughGrant, KernelErrorCode> {
        if domain_id == 0 || mode == PassthroughMode::ZeroSyscallDoorbell {
            return Err(KernelErrorCode::InvalidField);
        }
        let slot = self.check_verdict_and_alloc_slot(
            device_uid,
            class_id,
            verdict,
            active_policy_epoch,
            0,
        )?;
        let grant = DriverPassthroughGrant {
            flags: 0,
            device_uid,
            domain_id,
            class_id: class_id.0,
            mode: mode as u8,
            pasid: 0,
            doorbell_page_phys: 0,
            fence_page_phys: 0,
            dma_budget_bytes: 0,
            irq_notif_slot,
            ..DriverPassthroughGrant::empty()
        };
        self.store_grant(slot, grant)
    }

    /// Lookup a live passthrough grant by `device_uid`.
    #[inline]
    #[must_use]
    pub fn lookup_live(&self, device_uid: u32) -> Option<&DriverPassthroughGrant> {
        let slot = self.find_slot_by_device(device_uid)?;
        Some(&self.grants[slot])
    }

    /// Revoke one device's passthrough grant and bump `revocation_epoch`.
    pub fn revoke_device(&mut self, device_uid: u32) -> Result<u32, KernelErrorCode> {
        let Some(slot) = self.find_slot_by_device(device_uid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.live_mask &= !(1u32 << slot);
        self.device_uids[slot] = 0;
        self.owner_domains[slot] = 0;
        self.grants[slot] = DriverPassthroughGrant::empty();
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        Ok(self.revocation_epoch)
    }

    /// Atomic owner-wide revocation called by `teardown_domain_cascade` (zero leaks, O(live)).
    pub fn revoke_by_owner(&mut self, owner_domain_id: u32) -> usize {
        let mut mask = self.live_mask & Self::VALID_MASK;
        let mut count = 0usize;
        let mut steps = 0usize;
        while mask != 0 && steps < MAX_GRANTS {
            steps += 1;
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.owner_domains[slot] == owner_domain_id {
                self.live_mask &= !(1u32 << slot);
                self.device_uids[slot] = 0;
                self.owner_domains[slot] = 0;
                self.grants[slot] = DriverPassthroughGrant::empty();
                count += 1;
            }
        }
        if count > 0 {
            self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        }
        count
    }
}

// ── Consolidated Submodule: `accel_port` ─────────────────────────────────────
/// Kernel GPU/Accelerator PASID & Single-Page Doorbell Authority Table (`AccelAuthorityTable`).
///
/// Ring 0 keeps exclusive physical authority over 20-bit PCIe PASID allocation, single-page
/// (4 KiB) doorbell BAR isolation, non-overlapping shared fence pages, VRAM DMA budgets, and
/// single-call atomic quarantine (TimelineFence poison + CSpace revocation + generation bump).
/// Once authorized, Ring 1/2 compute domains submit batches directly to their doorbell with
/// zero Ring 0 syscalls on the hot data path.
pub mod accel_port {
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
            let Some(iommu_cap) = cspace.lookup_hot(grant.iommu_cap_slot, grant.iommu_cap_gen)
            else {
                return Err(KernelErrorCode::InvalidGeneration);
            };
            let Some(fence_cap) = cspace.lookup_hot(grant.fence_cap_slot, grant.fence_cap_gen)
            else {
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
}

// ── Consolidated Submodule: `driver_quarantine` ─────────────────────────────────────
/// Atomic CPL3 driver quarantine and owner-wide hardware teardown for [`DriverAuthorityTable`].
pub(super) mod driver_quarantine {
    use os_abi::arch_port::ArchPort;
    use os_abi::error::KernelErrorCode;

    use crate::cspace::CapSpace;
    use crate::objects::driver_port::{
        DriverAuthorityTable, DriverQuarantineReport, NO_DRIVER_SLOT,
    };
    use crate::objects::iommu::IommuDomain;

    impl<const MAX_DRIVERS: usize> DriverAuthorityTable<MAX_DRIVERS> {
        pub(crate) fn clear_slot_atomic<P: ArchPort, const N: usize, const E: usize>(
            &mut self,
            slot: usize,
            cspace: &mut CapSpace<N, E>,
            arch: &mut P,
        ) -> (bool, usize, u32) {
            let Some(rec) = self.records[slot].take() else {
                return (true, 0, self.driver_generations[slot]);
            };
            let b = rec.bundle;
            let irq_masked = if b.irq_line != 0 {
                arch.irq_mask(b.irq_line).is_ok()
            } else {
                true
            };
            if let Some(tok) = self.in_flight_irq[slot].take() {
                let _ = tok.ack();
            }
            let epoch = cspace.revocation_epoch();
            let mut caps_revoked = 0usize;
            for (c_slot, c_gen) in [
                (b.bar_cap_slot, b.bar_cap_gen),
                (b.irq_cap_slot, b.irq_cap_gen),
                (b.iommu_cap_slot, b.iommu_cap_gen),
            ] {
                if c_slot != 0
                    && c_gen != 0
                    && let Ok(n) = cspace.revoke(c_slot, c_gen, epoch)
                {
                    caps_revoked = caps_revoked.saturating_add(n);
                }
            }
            if b.irq_line != 0 && b.irq_line < 256 {
                self.irq_to_slot[usize::from(b.irq_line)] = NO_DRIVER_SLOT;
            }
            self.live_mask &= !(1u32 << slot);
            self.device_uids[slot] = 0;
            self.image_hashes[slot] = 0;
            self.bdf_table[slot] = 0;
            self.acs_groups[slot] = 0;
            self.bar_ranges[slot] = (0, 0);
            let new_generation = self.driver_generations[slot].saturating_add(1);
            self.driver_generations[slot] = new_generation;
            (irq_masked, caps_revoked, new_generation)
        }

        /// Single-call atomic driver quarantine: masks IRQ, consumes in-flight token, flushes IOMMU
        /// IOTLB, revokes BAR/IRQ/IOMMU capabilities in `cspace`, clears routing, and bumps generation.
        pub fn quarantine_driver<P: ArchPort, const N: usize, const E: usize, const M: usize>(
            &mut self,
            driver_domain_id: u32,
            cspace: &mut CapSpace<N, E>,
            iommu: &mut IommuDomain<P, M>,
            arch: &mut P,
        ) -> Result<DriverQuarantineReport, KernelErrorCode> {
            let Some(slot) = self.slot_for_domain(driver_domain_id) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let iommu_report = iommu.quarantine_report();
            let (irq_masked, caps_revoked, new_generation) =
                self.clear_slot_atomic(slot, cspace, arch);
            Ok(DriverQuarantineReport {
                driver_domain_id,
                new_generation,
                irq_masked,
                caps_revoked,
                iommu_report,
            })
        }

        /// Atomic owner-wide teardown used by `teardown_domain_cascade`: masks IRQs, consumes tokens,
        /// revokes BAR/IRQ/IOMMU capabilities, clears IRQ routing, and bumps generations for `owner_domain_id`.
        pub fn quarantine_by_owner<P: ArchPort, const N: usize, const E: usize>(
            &mut self,
            owner_domain_id: u32,
            cspace: &mut CapSpace<N, E>,
            arch: &mut P,
        ) -> usize {
            let mut mask = self.live_mask & Self::VALID_MASK;
            let mut count = 0usize;
            let mut steps = 0usize;
            while mask != 0 && steps < MAX_DRIVERS {
                steps += 1;
                let slot = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.records[slot].is_some_and(|r| r.bundle.driver_domain_id == owner_domain_id)
                {
                    let _ = self.clear_slot_atomic(slot, cspace, arch);
                    count += 1;
                }
            }
            count
        }
    }
}

// ── Consolidated Submodule: `irq` ─────────────────────────────────────
/// IRQ capability object with mask/ack state transitions through `ArchPort`.
pub mod irq {
    use os_abi::arch_port::ArchPort;
    use os_abi::error::KernelErrorCode;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IrqCapability<P> {
        pub irq: u16,
        pub handler_badge: u64,
        pub owner_domain_id: u32,
        pub masked: bool,
        pub active: bool,
        arch: P,
    }

    impl<P: ArchPort> IrqCapability<P> {
        /// Create an IRQ handler capability; IRQ 0 and out-of-range lines are rejected.
        pub fn new(
            irq: u16,
            handler_badge: u64,
            owner_domain_id: u32,
            arch: P,
        ) -> Result<Self, KernelErrorCode> {
            if irq == 0 || irq > 1023 || handler_badge == 0 || owner_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                irq,
                handler_badge,
                owner_domain_id,
                masked: true,
                active: true,
                arch,
            })
        }

        pub fn unmask(&mut self) -> Result<(), KernelErrorCode> {
            if !self.active {
                return Err(KernelErrorCode::Suspended);
            }
            // ArchPort only exposes irq_mask; mask(false) is represented by ack+release sequence.
            self.arch
                .irq_ack(self.irq)
                .map_err(|_| KernelErrorCode::InternalCorruption)?;
            self.masked = false;
            Ok(())
        }

        pub fn mask(&mut self) -> Result<(), KernelErrorCode> {
            if !self.active {
                return Err(KernelErrorCode::Suspended);
            }
            self.arch
                .irq_mask(self.irq)
                .map_err(|_| KernelErrorCode::InternalCorruption)?;
            self.masked = true;
            Ok(())
        }

        pub fn acknowledge(&mut self) -> Result<(), KernelErrorCode> {
            if !self.active {
                return Err(KernelErrorCode::Suspended);
            }
            self.arch
                .irq_ack(self.irq)
                .map_err(|_| KernelErrorCode::InternalCorruption)
        }

        pub fn revoke(&mut self) {
            self.active = false;
            self.masked = true;
        }

        #[must_use]
        pub const fn arch(&self) -> &P {
            &self.arch
        }
    }
}
