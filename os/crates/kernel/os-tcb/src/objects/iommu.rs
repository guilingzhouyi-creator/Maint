//! IOMMU domain isolation: overlap-free DMA mappings bound to validated ABI descriptors
//! with explicit `Empty -> Mapped -> UnmappedPendingFlush -> Empty` IOTLB release state.

use os_abi::arch_port::{ArchPort, FrameId, IommuDomainId, PagePerms};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::dma_nvme::IommuMapDesc;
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

    fn map_inner(&mut self, desc: &IommuMapDesc) -> Result<(), KernelErrorCode> {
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
    pub fn map(&mut self, desc: &IommuMapDesc) -> Result<(), KernelErrorCode> {
        if self.acs_group_id != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.map_inner(desc)
    }

    /// Map a DMA window verifying the device belongs to this domain's PCIe ACS isolation group.
    pub fn map_with_acs_group(
        &mut self,
        desc: &IommuMapDesc,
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

// ── M23-B: Hardware-Strict 5-Step VT-d Atomic DMA Revocation FSM ─────────────
//
// Enforces the exact 5-step fail-closed IOMMU teardown sequence before ANY DMA-mapped
// physical frame may be zero-scrubbed or returned to the buddy/zone frame pool:
//   1. `FreezeIngress`      — clear PCIe Bus Master Enable (BME) & block new SQ submissions;
//   2. `DrainQueuesMaskIrq` — drain active HW queues & mask MSI-X/INTx line (timeout => quarantine);
//   3. `UnmapIommu`         — clear all IOMMU leaf PTEs & record `unmapped_count`;
//   4. `ConfirmIotlb`       — wait for queued IOTLB + ATS Device-TLB fence completion;
//   5. `VerifyRevokedCount` — verify `unmapped_count == expected_mapped_count` (shortfall => quarantine).
//
// Invariant: `can_release_frames()` is `true` IFF `step == DmaRevokeStep::Revoked`.
// Any timeout, hardware error, step-skip, or count mismatch transitions irreversibly into
// `DmaRevokeStep::QuarantinedPermanent`, permanently leaking the compromised frames rather
// than ever exposing them to DMA use-after-free.

/// Ordered phase of the 5-step VT-d DMA revocation protocol.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DmaRevokeStep {
    #[default]
    Idle = 0,
    FreezeIngressDone = 1,
    DrainAndMaskDone = 2,
    IommuUnmapped = 3,
    IotlbConfirmed = 4,
    Revoked = 5,
    QuarantinedPermanent = 6,
}

/// Fail-closed reason explaining why a DMA domain entered [`DmaRevokeStep::QuarantinedPermanent`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DmaQuarantineReason {
    #[default]
    None = 0,
    IngressFreezeFailed = 1,
    QueueDrainOrIrqMaskTimeout = 2,
    IommuUnmapError = 3,
    IotlbInvalidationTimeout = 4,
    RevokedCountShortfall = 5,
    OutOfOrderStep = 6,
}

/// Zero-heap, `#![forbid(unsafe_code)]` 5-step VT-d DMA revocation state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaRevoke5StepFsm {
    pub domain_id: IommuDomainId,
    pub step: DmaRevokeStep,
    pub quarantine_reason: DmaQuarantineReason,
    pub expected_mapped: u32,
    pub unmapped_count: u32,
    pub drhd_mask_acked: u8,
    pub drhd_mask_required: u8,
}

impl DmaRevoke5StepFsm {
    /// Construct an idle 5-step revocation controller for `domain_id`.
    #[must_use]
    pub const fn new(
        domain_id: IommuDomainId,
        expected_mapped: u32,
        drhd_mask_required: u8,
    ) -> Self {
        Self {
            domain_id,
            step: DmaRevokeStep::Idle,
            quarantine_reason: DmaQuarantineReason::None,
            expected_mapped,
            unmapped_count: 0,
            drhd_mask_acked: 0,
            drhd_mask_required,
        }
    }

    #[inline]
    fn fail_quarantine(&mut self, reason: DmaQuarantineReason) -> Result<(), KernelErrorCode> {
        self.step = DmaRevokeStep::QuarantinedPermanent;
        if self.quarantine_reason == DmaQuarantineReason::None {
            self.quarantine_reason = reason;
        }
        Err(KernelErrorCode::PermissionDenied)
    }

    /// Step 1: Freeze DMA ingress (clear PCIe BME & lock submit queue).
    pub fn step1_freeze_ingress(&mut self, bme_cleared: bool) -> Result<(), KernelErrorCode> {
        if self.step != DmaRevokeStep::Idle {
            return self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep);
        }
        if !bme_cleared {
            return self.fail_quarantine(DmaQuarantineReason::IngressFreezeFailed);
        }
        self.step = DmaRevokeStep::FreezeIngressDone;
        Ok(())
    }

    /// Step 2: Drain hardware queues and mask MSI-X/INTx interrupts within bounded deadline.
    pub fn step2_drain_and_mask_irq(
        &mut self,
        queues_drained: bool,
        irq_masked: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.step != DmaRevokeStep::FreezeIngressDone {
            return self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep);
        }
        if !queues_drained || !irq_masked {
            return self.fail_quarantine(DmaQuarantineReason::QueueDrainOrIrqMaskTimeout);
        }
        self.step = DmaRevokeStep::DrainAndMaskDone;
        Ok(())
    }

    /// Step 3: Unmap IOMMU second-level tables and record unmapped entry count.
    pub fn step3_unmap_iommu(
        &mut self,
        unmap_ok: bool,
        unmapped_count: u32,
    ) -> Result<(), KernelErrorCode> {
        if self.step != DmaRevokeStep::DrainAndMaskDone {
            return self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep);
        }
        if !unmap_ok {
            return self.fail_quarantine(DmaQuarantineReason::IommuUnmapError);
        }
        self.unmapped_count = unmapped_count;
        self.step = DmaRevokeStep::IommuUnmapped;
        Ok(())
    }

    /// Step 4: Confirm IOTLB + ATS Device-TLB invalidation completion across all required DRHDs.
    pub fn step4_confirm_iotlb(
        &mut self,
        drhd_mask_acked: u8,
        ats_dev_tlb_acked: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.step != DmaRevokeStep::IommuUnmapped {
            return self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep);
        }
        let all_drhd = (drhd_mask_acked & self.drhd_mask_required) == self.drhd_mask_required;
        if !all_drhd || !ats_dev_tlb_acked {
            return self.fail_quarantine(DmaQuarantineReason::IotlbInvalidationTimeout);
        }
        self.drhd_mask_acked = drhd_mask_acked;
        self.step = DmaRevokeStep::IotlbConfirmed;
        Ok(())
    }

    /// Step 5: Verify `unmapped_count == expected_mapped` before unlocking frame release.
    pub fn step5_verify_revoked_count(&mut self) -> Result<u32, KernelErrorCode> {
        if self.step != DmaRevokeStep::IotlbConfirmed {
            let _ = self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep);
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.unmapped_count != self.expected_mapped {
            let _ = self.fail_quarantine(DmaQuarantineReason::RevokedCountShortfall);
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.step = DmaRevokeStep::Revoked;
        Ok(self.unmapped_count)
    }

    /// Execute steps 3..=5 directly against a live [`IommuDomain`] after steps 1..=2 succeeded.
    pub fn execute_domain_unmap_and_verify<P: ArchPort, const M: usize>(
        &mut self,
        iommu: &mut IommuDomain<P, M>,
        drhd_mask_acked: u8,
        ats_dev_tlb_acked: bool,
    ) -> Result<u32, KernelErrorCode> {
        if self.step != DmaRevokeStep::DrainAndMaskDone {
            self.fail_quarantine(DmaQuarantineReason::OutOfOrderStep)?;
        }
        let rep = iommu.quarantine_report();
        let unmap_ok = rep.failed_unmap == 0 && rep.pending_flush == 0;
        self.step3_unmap_iommu(unmap_ok, rep.completed as u32)?;
        self.step4_confirm_iotlb(drhd_mask_acked, ats_dev_tlb_acked)?;
        self.step5_verify_revoked_count()
    }

    /// Authoritative frame-release gate: `true` ONLY when all 5 steps succeeded with exact count.
    #[inline]
    #[must_use]
    pub const fn can_release_frames(&self) -> bool {
        matches!(self.step, DmaRevokeStep::Revoked)
    }

    /// True iff any step failed/timed out and the domain's DMA frames are permanently quarantined.
    #[inline]
    #[must_use]
    pub const fn is_permanently_quarantined(&self) -> bool {
        matches!(self.step, DmaRevokeStep::QuarantinedPermanent)
    }
}

// ── Consolidated Submodule: `fixed_buf` ─────────────────────────────────────
/// Capability-bound registered zero-copy buffer table (`FixedBufTable`, `io_uring` style).
///
/// Binds pre-validated pinned memory windows strictly to `(owner_domain_id, cap_slot, cap_gen)`
/// so Ring 0/1 batch data planes resolve `(slot, offset, len)` in `O(1)` (~1.5 ns) without
/// per-request VSpace scans or page pinning.
pub mod fixed_buf {
    use os_abi::batch_ipc::{FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE, FixedBufDesc};
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::error::KernelErrorCode;

    use crate::cspace::CapSpace;

    /// DOD SoA fixed-capacity registered zero-copy buffer table (`1 <= SLOTS <= 64`, 0 heap).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct FixedBufTable<const SLOTS: usize = 64> {
        live_mask: u64,
        owner_domains: [u32; SLOTS],
        flags: [u16; SLOTS],
        vaddrs: [u64; SLOTS],
        lens: [u64; SLOTS],
        // Cold capability provenance for revocation linkage.
        cap_slots: [u32; SLOTS],
        cap_gens: [u32; SLOTS],
    }

    impl<const SLOTS: usize> Default for FixedBufTable<SLOTS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const SLOTS: usize> FixedBufTable<SLOTS> {
        const VALID_MASK: u64 = {
            assert!(SLOTS > 0);
            valid_mask_u64(SLOTS)
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                live_mask: 0,
                owner_domains: [0u32; SLOTS],
                flags: [0u16; SLOTS],
                vaddrs: [0u64; SLOTS],
                lens: [0u64; SLOTS],
                cap_slots: [0u32; SLOTS],
                cap_gens: [0u32; SLOTS],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.live_mask.count_ones() as usize
        }

        /// Register a pre-validated capability-bound buffer into the first free slot (`O(1)`).
        /// Enforces `desc.flags` (read/write) against live CNode capability rights (no privilege escalation).
        pub fn register<const N: usize, const E: usize>(
            &mut self,
            desc: &FixedBufDesc,
            cspace: &CapSpace<N, E>,
        ) -> Result<u16, KernelErrorCode> {
            desc.validate()?;
            let Some(cap) = cspace.lookup_hot(desc.cap_slot, desc.cap_gen) else {
                return Err(KernelErrorCode::InvalidGeneration);
            };
            if cap.owner_domain_id != desc.owner_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let mut req_cap_rights = 0u32;
            if (desc.flags & FIXED_BUF_FLAG_READ) != 0 {
                req_cap_rights |= os_abi::constants::KERN_CAP_RIGHT_READ;
            }
            if (desc.flags & FIXED_BUF_FLAG_WRITE) != 0 {
                req_cap_rights |= os_abi::constants::KERN_CAP_RIGHT_WRITE;
            }
            if (cap.rights & req_cap_rights) != req_cap_rights {
                return Err(KernelErrorCode::InvalidRights);
            }
            let free = (!self.live_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = free.trailing_zeros() as usize;
            self.live_mask |= 1u64 << slot;
            self.owner_domains[slot] = desc.owner_domain_id;
            self.flags[slot] = desc.flags;
            self.vaddrs[slot] = desc.base_vaddr;
            self.lens[slot] = desc.len_bytes;
            self.cap_slots[slot] = desc.cap_slot;
            self.cap_gens[slot] = desc.cap_gen;
            Ok(slot as u16)
        }

        /// Hot-path O(1) slice resolution: verifies live bit, owner match, read/write rights,
        /// and bounds without touching cold capability provenance or VSpace arrays.
        #[inline(always)]
        pub fn resolve_slice_fast(
            &self,
            slot: u16,
            owner_domain_id: u32,
            offset: u32,
            len: u32,
            write: bool,
        ) -> Result<u64, KernelErrorCode> {
            let idx = usize::from(slot);
            if idx >= SLOTS || (self.live_mask & (1u64 << idx)) == 0 {
                return Err(KernelErrorCode::SlotNotFound);
            }
            if self.owner_domains[idx] != owner_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let req_flag = if write {
                FIXED_BUF_FLAG_WRITE
            } else {
                FIXED_BUF_FLAG_READ
            };
            if (self.flags[idx] & req_flag) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let off64 = u64::from(offset);
            let len64 = u64::from(len);
            let Some(end) = off64.checked_add(len64) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if end > self.lens[idx] {
                return Err(KernelErrorCode::InvalidLength);
            }
            self.vaddrs[idx]
                .checked_add(off64)
                .ok_or(KernelErrorCode::InvalidLength)
        }

        /// Unregister a single slot cleanly (`O(1)`).
        pub fn unregister_slot(
            &mut self,
            slot: u16,
            owner_domain_id: u32,
        ) -> Result<(), KernelErrorCode> {
            let idx = usize::from(slot);
            if idx >= SLOTS || (self.live_mask & (1u64 << idx)) == 0 {
                return Err(KernelErrorCode::SlotNotFound);
            }
            if self.owner_domains[idx] != owner_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            self.clear_slot(idx);
            Ok(())
        }

        /// Revoke every registered buffer belonging to `owner_domain_id` (zero-leak teardown).
        pub fn revoke_domain(&mut self, owner_domain_id: u32) -> usize {
            let mut mask = self.live_mask;
            let mut removed = 0usize;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.owner_domains[idx] == owner_domain_id {
                    self.clear_slot(idx);
                    removed += 1;
                }
            }
            removed
        }

        /// Revoke every registered buffer backed by capability `(cap_slot, cap_gen)`.
        pub fn revoke_by_cap(&mut self, cap_slot: u32, cap_gen: u32) -> usize {
            let mut mask = self.live_mask;
            let mut removed = 0usize;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.cap_slots[idx] == cap_slot && self.cap_gens[idx] == cap_gen {
                    self.clear_slot(idx);
                    removed += 1;
                }
            }
            removed
        }

        #[inline(always)]
        fn clear_slot(&mut self, idx: usize) {
            self.live_mask &= !(1u64 << idx);
            self.owner_domains[idx] = 0;
            self.flags[idx] = 0;
            self.vaddrs[idx] = 0;
            self.lens[idx] = 0;
            self.cap_slots[idx] = 0;
            self.cap_gens[idx] = 0;
        }
    }
}

// ── Consolidated Submodule: `firmware_inventory` ─────────────────────────────────────
/// Ring 0 read-only bounded firmware topology inventory (`FirmwareInventoryTable<MAX_NODES>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
///
/// Populated exclusively during Ring 0 boot ACPI/SMBIOS/UEFI parsing and sealed immutable before
/// Ring 1 starts (`seal_boot_firmware`). Exposed read-only via `ClosedSyscallOp::FirmwareQuery`.
pub mod firmware_inventory {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::error::KernelErrorCode;
    use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind, FirmwareTablePort};

    /// Fixed-capacity Ring 0 read-only firmware node inventory (`1 <= MAX_NODES <= 32`, 0 heap).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct FirmwareInventoryTable<const MAX_NODES: usize = 16> {
        live_mask: u32,
        kind_masks: [u32; 8],
        uids: [u32; MAX_NODES],
        entries: [FirmwareNodeDesc; MAX_NODES],
        boot_sealed: bool,
        firmware_epoch: u64,
    }

    impl<const MAX_NODES: usize> Default for FirmwareInventoryTable<MAX_NODES> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_NODES: usize> FirmwareInventoryTable<MAX_NODES> {
        const VALID_MASK: u32 = {
            assert!(MAX_NODES > 0 && MAX_NODES <= 32);
            valid_mask_u64(MAX_NODES) as u32
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                live_mask: 0,
                kind_masks: [0u32; 8],
                uids: [0u32; MAX_NODES],
                entries: [FirmwareNodeDesc::empty(); MAX_NODES],
                boot_sealed: false,
                firmware_epoch: 1,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.live_mask.count_ones() as usize
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_boot_sealed(&self) -> bool {
            self.boot_sealed
        }

        #[inline(always)]
        #[must_use]
        pub const fn firmware_epoch(&self) -> u64 {
            self.firmware_epoch
        }

        /// Seal firmware topology permanently read-only after boot discovery completes.
        pub fn seal_boot_firmware(&mut self) {
            self.boot_sealed = true;
        }

        #[inline]
        fn find_slot_by_uid(&self, node_uid: u32) -> Option<usize> {
            let mut mask = self.live_mask & Self::VALID_MASK;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.uids[idx] == node_uid {
                    return Some(idx);
                }
            }
            None
        }

        /// Register one validated `FirmwareNodeDesc` during boot discovery (rejects sealed writes).
        #[cold]
        pub fn register_boot_node(
            &mut self,
            desc: FirmwareNodeDesc,
        ) -> Result<u8, KernelErrorCode> {
            if self.boot_sealed {
                return Err(KernelErrorCode::PermissionDenied);
            }
            desc.validate()?;
            if self.find_slot_by_uid(desc.node_uid).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let free = (!self.live_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = free.trailing_zeros() as usize;
            let bit = 1u32 << idx;
            self.live_mask |= bit;
            self.kind_masks[usize::from(desc.node_kind & 7)] |= bit;
            self.uids[idx] = desc.node_uid;
            self.entries[idx] = desc;
            self.firmware_epoch = self.firmware_epoch.saturating_add(1);
            Ok(idx as u8)
        }

        #[inline]
        #[must_use]
        pub fn get_by_uid(&self, node_uid: u32) -> Option<&FirmwareNodeDesc> {
            let idx = self.find_slot_by_uid(node_uid)?;
            Some(&self.entries[idx])
        }

        /// Copy read-only firmware node descriptors (optionally filtered by `kind_filter`) into `out`.
        pub fn snapshot(
            &self,
            kind_filter: Option<FirmwareNodeKind>,
            out: &mut [FirmwareNodeDesc],
        ) -> usize {
            let mut written = 0usize;
            let mut mask = match kind_filter {
                Some(k) => self.live_mask & self.kind_masks[usize::from(k.0 & 7)],
                None => self.live_mask,
            } & Self::VALID_MASK;
            while mask != 0 && written < out.len() {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let entry = self.entries[idx];
                if kind_filter.is_none_or(|k| entry.node_kind == k.0) {
                    out[written] = entry;
                    written += 1;
                }
            }
            written
        }
    }

    impl<const MAX_NODES: usize> FirmwareTablePort for FirmwareInventoryTable<MAX_NODES> {
        fn firmware_epoch(&self) -> u64 {
            self.firmware_epoch
        }

        fn snapshot_firmware_nodes(
            &self,
            kind_filter: Option<FirmwareNodeKind>,
            out: &mut [FirmwareNodeDesc],
        ) -> Result<usize, KernelErrorCode> {
            Ok(self.snapshot(kind_filter, out))
        }
    }
}
