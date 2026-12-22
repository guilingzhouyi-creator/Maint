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
