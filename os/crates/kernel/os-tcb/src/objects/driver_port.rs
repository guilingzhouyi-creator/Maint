//! Kernel Hardware Authority Table (`DriverAuthorityTable`) & unified CPL3 driver access points.
//!
//! Ring 0 keeps exclusive physical authority over PCIe BDF ownership, ACS isolation group
//! exclusivity, non-overlapping MMIO BAR ranges, O(1) IRQ line dispatch (`irq_to_slot[256]`),
//! and single-call atomic driver quarantine (Mask IRQ + IOMMU IOTLB flush + CNode revocation).

use os_abi::arch_port::ArchPort;
use os_abi::codec::ranges_overlap_u64;
use os_abi::constants::{
    KERN_OBJ_DEVICE, KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER, KERN_OBJ_NOTIFICATION,
    KERN_OBJ_SHM_RING,
};
use os_abi::driver_grant::DriverGrantBundle;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;

use crate::cspace::CapSpace;
use crate::ipc::Notification;
use crate::objects::affine_tokens::IrqToken;
use crate::objects::vspace::BatchUnmapReport;

pub(crate) const NO_DRIVER_SLOT: u8 = u8::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DriverRecord {
    pub(crate) bundle: DriverGrantBundle,
    pub(crate) notif_index: u8,
    pub(crate) dma_allocated_bytes: u64,
}

/// Outcome of an O(1) Ring 0 hardware IRQ capture and Notification wakeup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqForwardOutcome {
    pub driver_slot: u8,
    pub driver_domain_id: u32,
    pub irq_line: u16,
    pub pending_signals: u64,
}

/// Outcome of a single-call atomic CPL3 driver quarantine & hardware disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverQuarantineReport {
    pub driver_domain_id: u32,
    pub new_generation: u32,
    pub irq_masked: bool,
    pub caps_revoked: usize,
    pub iommu_report: BatchUnmapReport,
}

/// Kernel-authoritative CPL3 driver registry with O(1) `irq_to_slot[256]` interrupt routing.
#[derive(Debug)]
pub struct DriverAuthorityTable<const MAX_DRIVERS: usize = 16> {
    pub(crate) irq_to_slot: [u8; 256],
    pub(crate) live_mask: u32,
    min_policy_epoch: u64,
    pub(crate) device_uids: [u32; MAX_DRIVERS],
    pub(crate) image_hashes: [u64; MAX_DRIVERS],
    pub(crate) bdf_table: [u16; MAX_DRIVERS],
    pub(crate) acs_groups: [u16; MAX_DRIVERS],
    pub(crate) bar_ranges: [(u64, u64); MAX_DRIVERS],
    pub(crate) driver_generations: [u32; MAX_DRIVERS],
    pub(crate) in_flight_irq: [Option<IrqToken>; MAX_DRIVERS],
    pub(crate) records: [Option<DriverRecord>; MAX_DRIVERS],
}

impl<const MAX_DRIVERS: usize> Default for DriverAuthorityTable<MAX_DRIVERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DRIVERS: usize> DriverAuthorityTable<MAX_DRIVERS> {
    pub(crate) const VALID_MASK: u32 = {
        assert!(MAX_DRIVERS <= 32);
        os_abi::bitset_pool::valid_mask_u64(MAX_DRIVERS) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            irq_to_slot: [NO_DRIVER_SLOT; 256],
            live_mask: 0,
            min_policy_epoch: 1,
            device_uids: [0u32; MAX_DRIVERS],
            image_hashes: [0u64; MAX_DRIVERS],
            bdf_table: [0u16; MAX_DRIVERS],
            acs_groups: [0u16; MAX_DRIVERS],
            bar_ranges: [(0u64, 0u64); MAX_DRIVERS],
            driver_generations: [0u32; MAX_DRIVERS],
            in_flight_irq: [const { None }; MAX_DRIVERS],
            records: [const { None }; MAX_DRIVERS],
        }
    }

    /// Monotonically advance minimum admitted governance policy epoch (fail-closed anti-downgrade).
    pub fn set_min_policy_epoch(&mut self, epoch: u64) -> Result<(), KernelErrorCode> {
        if epoch < self.min_policy_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        self.min_policy_epoch = epoch;
        Ok(())
    }

    #[must_use]
    pub fn owner_for_device(&self, device_uid: u32) -> Option<u32> {
        if device_uid == 0 {
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.device_uids[idx] == device_uid {
                return self.records[idx].map(|r| r.bundle.driver_domain_id);
            }
        }
        None
    }

    /// Anti-bypass Ring 0 hardware registration: enforces broker realm (`KernelCore|GovernanceControl`),
    /// non-zero `device_uid` exclusivity across ALL buses (including non-PCIe `pcie_bdf == 0`),
    /// non-zero measured `driver_image_hash_prefix`, and monotonic `policy_epoch`.
    // ALLOW_REASON: bare-metal Ring 0 admission gate takes scalar credentials without heap structs.
    #[allow(clippy::too_many_arguments)]
    pub fn register_driver_admitted<const N: usize, const E: usize>(
        &mut self,
        caller_realm: ProcessRealm,
        device_uid: u32,
        driver_image_hash_prefix: u64,
        policy_epoch: u64,
        bundle: &DriverGrantBundle,
        notif_index: u8,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<u8, KernelErrorCode> {
        if !matches!(
            caller_realm,
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if device_uid == 0 || driver_image_hash_prefix == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if policy_epoch < self.min_policy_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        if self.owner_for_device(device_uid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let slot = self.register_driver(bundle, notif_index, cspace, kernel_reserved_ranges)?;
        self.device_uids[usize::from(slot)] = device_uid;
        self.image_hashes[usize::from(slot)] = driver_image_hash_prefix;
        Ok(slot)
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline]
    fn slot_for_irq(&self, irq_line: u16) -> Option<usize> {
        if irq_line < 256 {
            let s = self.irq_to_slot[usize::from(irq_line)];
            if s != NO_DRIVER_SLOT && usize::from(s) < MAX_DRIVERS {
                return Some(usize::from(s));
            }
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.records[idx].is_some_and(|r| r.bundle.irq_line == irq_line) {
                return Some(idx);
            }
        }
        None
    }

    pub(crate) fn slot_for_domain(&self, driver_domain_id: u32) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.records[idx].is_some_and(|r| r.bundle.driver_domain_id == driver_domain_id) {
                return Some(idx);
            }
        }
        None
    }

    /// Register a CPL3 driver domain after verifying bus-scoped BDF/ACS uniqueness, optional
    /// non-overlapping MMIO BAR, optional IRQ/DMA caps, and mandatory SHM/Notification CNode caps.
    pub fn register_driver<const N: usize, const E: usize>(
        &mut self,
        bundle: &DriverGrantBundle,
        notif_index: u8,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<u8, KernelErrorCode> {
        bundle.validate()?;
        let dom = bundle.driver_domain_id;
        if bundle.has_mmio() {
            cspace.verify_owned_cap(
                bundle.bar_cap_slot,
                bundle.bar_cap_gen,
                KERN_OBJ_DEVICE,
                dom,
            )?;
            for &(r_base, r_len) in kernel_reserved_ranges {
                if ranges_overlap_u64(bundle.mmio_bar_phys, bundle.mmio_bar_len, r_base, r_len) {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
        }
        if bundle.has_irq() {
            cspace.verify_owned_cap(
                bundle.irq_cap_slot,
                bundle.irq_cap_gen,
                KERN_OBJ_IRQ_HANDLER,
                dom,
            )?;
            if self.slot_for_irq(bundle.irq_line).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        if bundle.has_dma() {
            cspace.verify_owned_cap(
                bundle.iommu_cap_slot,
                bundle.iommu_cap_gen,
                KERN_OBJ_IOMMU_DOMAIN,
                dom,
            )?;
        }
        if !cspace.has_live_owned_slot(
            bundle.shm_cap_slot,
            bundle.driver_domain_id,
            KERN_OBJ_SHM_RING,
        ) || !cspace.has_live_owned_slot(
            bundle.notif_cap_slot,
            bundle.driver_domain_id,
            KERN_OBJ_NOTIFICATION,
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if bundle.pcie_bdf != 0 && self.bdf_table[idx] == bundle.pcie_bdf {
                return Err(KernelErrorCode::ProviderConflict);
            }
            if bundle.acs_group_id != 0
                && self.acs_groups[idx] == bundle.acs_group_id
                && self.records[idx]
                    .is_some_and(|r| r.bundle.driver_domain_id != bundle.driver_domain_id)
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let (b_phys, b_len) = self.bar_ranges[idx];
            if bundle.has_mmio()
                && b_len != 0
                && ranges_overlap_u64(bundle.mmio_bar_phys, bundle.mmio_bar_len, b_phys, b_len)
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.records[idx]
                .is_some_and(|r| r.bundle.driver_domain_id == bundle.driver_domain_id)
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        if bundle.driver_generation <= self.driver_generations[slot] {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask |= 1u32 << slot;
        self.bdf_table[slot] = bundle.pcie_bdf;
        self.acs_groups[slot] = bundle.acs_group_id;
        self.bar_ranges[slot] = (bundle.mmio_bar_phys, bundle.mmio_bar_len);
        self.driver_generations[slot] = bundle.driver_generation;
        if bundle.has_irq() && bundle.irq_line < 256 {
            self.irq_to_slot[usize::from(bundle.irq_line)] = slot as u8;
        }
        self.records[slot] = Some(DriverRecord {
            bundle: *bundle,
            notif_index,
            dma_allocated_bytes: 0,
        });
        Ok(slot as u8)
    }

    /// O(1) Ring 0 hardware IRQ capture: masks IRQ line, issues linear `IrqToken`, and signals
    /// the owning CPL3 driver's `Notification` bitmap (0 loops, target <= 30 ns).
    #[inline]
    pub fn on_hardware_irq<P: ArchPort>(
        &mut self,
        irq_line: u16,
        arch: &mut P,
        notifications: &mut [Notification],
    ) -> Result<IrqForwardOutcome, KernelErrorCode> {
        let Some(slot) = self.slot_for_irq(irq_line) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.in_flight_irq[slot].is_some() {
            return Err(KernelErrorCode::Overrun);
        }
        let Some(rec) = self.records[slot] else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let Some(notif) = notifications.get_mut(usize::from(rec.notif_index)) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        arch.irq_mask(irq_line)
            .map_err(|_| KernelErrorCode::InternalCorruption)?;
        let token = IrqToken::issue(irq_line, rec.bundle.driver_domain_id)?;
        let pending_signals = notif.signal(1u64 << rec.bundle.irq_signal_bit)?;
        self.in_flight_irq[slot] = Some(token);
        Ok(IrqForwardOutcome {
            driver_slot: slot as u8,
            driver_domain_id: rec.bundle.driver_domain_id,
            irq_line,
            pending_signals,
        })
    }

    /// Driver-side IRQ acknowledgment: verifies domain ownership and in-flight linear `IrqToken`,
    /// consumes token, and issues hardware `arch.irq_ack(irq_line)`.
    pub fn ack_driver_irq<P: ArchPort>(
        &mut self,
        driver_domain_id: u32,
        irq_line: u16,
        arch: &mut P,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self.slot_for_irq(irq_line) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !self.records[slot].is_some_and(|r| r.bundle.driver_domain_id == driver_domain_id) {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let Some(token) = self.in_flight_irq[slot].take() else {
            return Err(KernelErrorCode::InvalidRequest);
        };
        let ack_res = arch
            .irq_ack(irq_line)
            .map_err(|_| KernelErrorCode::InternalCorruption);
        if ack_res.is_err() {
            self.in_flight_irq[slot] = Some(token);
            return ack_res;
        }
        let _ = token.ack();
        Ok(())
    }

    /// Validate and account a bounded CPL3 driver DMA window request against its `dma_budget_bytes`.
    pub fn authorize_dma_allocation(
        &mut self,
        driver_domain_id: u32,
        len_bytes: u64,
    ) -> Result<u64, KernelErrorCode> {
        if len_bytes == 0 || !os_abi::constants::is_page_aligned(len_bytes) {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(slot) = self.slot_for_domain(driver_domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let Some(rec) = self.records[slot].as_mut() else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let next = rec
            .dma_allocated_bytes
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next > rec.bundle.dma_budget_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        rec.dma_allocated_bytes = next;
        Ok(rec.bundle.iommu_domain_id)
    }
}

// ── Consolidated Submodule: `affine_tokens` ─────────────────────────────────────
/// Theseus-inspired affine/linear hardware tokens (`IrqToken`, `DmaGrantToken`, `ReplyToken`).
///
/// Non-`Copy`, non-`Clone`, `#[must_use]` handles whose `Drop` implementation tracks leaks via
/// lock-free atomic counters (zero panic in `#![no_std]` Ring 0).
pub mod affine_tokens {
    use core::sync::atomic::{AtomicU64, Ordering};

    use os_abi::error::KernelErrorCode;

    static UNACKED_IRQ_DROPS: AtomicU64 = AtomicU64::new(0);
    static UNRELEASED_DMA_DROPS: AtomicU64 = AtomicU64::new(0);
    static UNCONSUMED_REPLY_DROPS: AtomicU64 = AtomicU64::new(0);
    static UNRELEASED_DOORBELL_DROPS: AtomicU64 = AtomicU64::new(0);
    static UNRELEASED_SURFACE_LEASE_DROPS: AtomicU64 = AtomicU64::new(0);

    #[must_use]
    pub fn unacked_irq_drops() -> u64 {
        UNACKED_IRQ_DROPS.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn unreleased_dma_drops() -> u64 {
        UNRELEASED_DMA_DROPS.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn unconsumed_reply_drops() -> u64 {
        UNCONSUMED_REPLY_DROPS.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn unreleased_doorbell_drops() -> u64 {
        UNRELEASED_DOORBELL_DROPS.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn unreleased_surface_lease_drops() -> u64 {
        UNRELEASED_SURFACE_LEASE_DROPS.load(Ordering::Relaxed)
    }

    /// Linear handle representing a delivered hardware IRQ that MUST be explicitly acknowledged.
    #[derive(Debug)]
    #[must_use = "IrqToken must be consumed via ack() so the IRQ line is not left masked/leaked"]
    pub struct IrqToken {
        irq: u16,
        owner_domain_id: u32,
        consumed: bool,
    }

    impl IrqToken {
        pub fn issue(irq: u16, owner_domain_id: u32) -> Result<Self, KernelErrorCode> {
            if irq == 0 || owner_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                irq,
                owner_domain_id,
                consumed: false,
            })
        }

        #[must_use]
        pub const fn irq(&self) -> u16 {
            self.irq
        }

        #[must_use]
        pub const fn owner_domain_id(&self) -> u32 {
            self.owner_domain_id
        }

        /// Consume this token after acknowledging hardware EOI.
        pub fn ack(mut self) -> u16 {
            self.consumed = true;
            self.irq
        }
    }

    impl Drop for IrqToken {
        fn drop(&mut self) {
            if !self.consumed {
                UNACKED_IRQ_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Linear handle representing an active IOMMU DMA mapping that MUST be unmapped and invalidated.
    #[derive(Debug)]
    #[must_use = "DmaGrantToken must be consumed via release_unmap() before dropping"]
    pub struct DmaGrantToken {
        iommu_domain_id: u64,
        iova: u64,
        len_bytes: u64,
        consumed: bool,
    }

    impl DmaGrantToken {
        pub fn issue(
            iommu_domain_id: u64,
            iova: u64,
            len_bytes: u64,
        ) -> Result<Self, KernelErrorCode> {
            if iommu_domain_id == 0
                || iova == 0
                || len_bytes == 0
                || !os_abi::constants::is_page_aligned(len_bytes)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                iommu_domain_id,
                iova,
                len_bytes,
                consumed: false,
            })
        }

        #[must_use]
        pub const fn iommu_domain_id(&self) -> u64 {
            self.iommu_domain_id
        }

        #[must_use]
        pub const fn iova(&self) -> u64 {
            self.iova
        }

        #[must_use]
        pub const fn len_bytes(&self) -> u64 {
            self.len_bytes
        }

        /// Consume this token after unmapping and invalidating the IOTLB.
        pub fn release_unmap(mut self) -> (u64, u64, u64) {
            self.consumed = true;
            (self.iommu_domain_id, self.iova, self.len_bytes)
        }
    }

    impl Drop for DmaGrantToken {
        fn drop(&mut self) {
            if !self.consumed {
                UNRELEASED_DMA_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// One-shot linear reply handle bound to a blocked synchronous IPC caller.
    #[derive(Debug)]
    #[must_use = "ReplyToken must be consumed via send_reply()"]
    pub struct ReplyToken {
        reply_slot: u32,
        generation: u32,
        consumed: bool,
    }

    impl ReplyToken {
        pub fn issue(reply_slot: u32, generation: u32) -> Result<Self, KernelErrorCode> {
            if reply_slot == 0 || generation == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                reply_slot,
                generation,
                consumed: false,
            })
        }

        /// Consume this one-shot reply capability to unblock the waiting caller.
        pub fn send_reply(mut self) -> (u32, u32) {
            self.consumed = true;
            (self.reply_slot, self.generation)
        }
    }

    impl Drop for ReplyToken {
        fn drop(&mut self) {
            if !self.consumed {
                UNCONSUMED_REPLY_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Linear handle representing a mapped passthrough MMIO doorbell / PASID submission aperture
    /// that MUST be quiesced and revoked before dropping.
    #[derive(Debug)]
    #[must_use = "PassthroughDoorbellToken must be consumed via quiesce_and_release()"]
    pub struct PassthroughDoorbellToken {
        device_bdf: u16,
        pasid: u32,
        doorbell_va: u64,
        consumed: bool,
    }

    impl PassthroughDoorbellToken {
        pub fn issue(
            device_bdf: u16,
            pasid: u32,
            doorbell_va: u64,
        ) -> Result<Self, KernelErrorCode> {
            if pasid == 0 || doorbell_va == 0 || !os_abi::constants::is_page_aligned(doorbell_va) {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                device_bdf,
                pasid,
                doorbell_va,
                consumed: false,
            })
        }

        #[must_use]
        pub const fn device_bdf(&self) -> u16 {
            self.device_bdf
        }

        #[must_use]
        pub const fn pasid(&self) -> u32 {
            self.pasid
        }

        #[must_use]
        pub const fn doorbell_va(&self) -> u64 {
            self.doorbell_va
        }

        /// Consume this token after quiescing hardware submissions and revoking the doorbell mapping.
        pub fn quiesce_and_release(mut self) -> (u16, u32, u64) {
            self.consumed = true;
            (self.device_bdf, self.pasid, self.doorbell_va)
        }
    }

    impl Drop for PassthroughDoorbellToken {
        fn drop(&mut self) {
            if !self.consumed {
                UNRELEASED_DOORBELL_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Linear handle representing a compositor display surface grant lease that MUST be explicitly
    /// revoked and reclaimed before the owning Ring 2 session exits.
    #[derive(Debug)]
    #[must_use = "SurfaceLeaseToken must be consumed via revoke_and_reclaim()"]
    pub struct SurfaceLeaseToken {
        surface_id: u32,
        owner_domain_id: u32,
        generation: u32,
        consumed: bool,
    }

    impl SurfaceLeaseToken {
        pub fn issue(
            surface_id: u32,
            owner_domain_id: u32,
            generation: u32,
        ) -> Result<Self, KernelErrorCode> {
            if surface_id == 0 || owner_domain_id == 0 || generation == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                surface_id,
                owner_domain_id,
                generation,
                consumed: false,
            })
        }

        #[must_use]
        pub const fn surface_id(&self) -> u32 {
            self.surface_id
        }

        #[must_use]
        pub const fn owner_domain_id(&self) -> u32 {
            self.owner_domain_id
        }

        #[must_use]
        pub const fn generation(&self) -> u32 {
            self.generation
        }

        /// Consume this token after unmapping the surface and incrementing its generation epoch.
        pub fn revoke_and_reclaim(mut self) -> (u32, u32, u32) {
            self.consumed = true;
            (self.surface_id, self.owner_domain_id, self.generation)
        }
    }

    impl Drop for SurfaceLeaseToken {
        fn drop(&mut self) {
            if !self.consumed {
                UNRELEASED_SURFACE_LEASE_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

// ── Consolidated Submodule: `atomic_guard` ─────────────────────────────────────
/// Asterinas-inspired atomic-context soundness guard (`AtomicContextGuard`) and
/// Theseus-inspired affine TLB shootdown lease (`TlbShootdownLease`).
///
/// Zero heap, `#![no_std]`, `#![forbid(unsafe_code)]`. Prevents sleeping/blocking calls
/// while holding Ring 0 spinlocks or IRQ-disabled guards, and prevents physical frames
/// from being zeroed/reallocated before all remote CPUs ACK their TLB shootdown IPI.
pub mod atomic_guard {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use os_abi::error::KernelErrorCode;

    static ATOMIC_DEPTH: AtomicU32 = AtomicU32::new(0);
    static ATOMIC_BLOCK_VIOLATIONS: AtomicU64 = AtomicU64::new(0);
    static UNACKED_TLB_LEASE_DROPS: AtomicU64 = AtomicU64::new(0);
    static QUARANTINED_TLB_LEASES: AtomicU64 = AtomicU64::new(0);

    /// Current nesting depth of active [`AtomicContextGuard`] scopes (`0` = preemptible/may block).
    #[inline]
    #[must_use]
    pub fn atomic_context_depth() -> u32 {
        ATOMIC_DEPTH.load(Ordering::Acquire)
    }

    /// Returns `true` while any [`AtomicContextGuard`] is live on the current execution context.
    #[inline]
    #[must_use]
    pub fn is_in_atomic_context() -> bool {
        atomic_context_depth() > 0
    }

    /// Total recorded attempts to invoke a blocking operation inside an atomic context.
    #[inline]
    #[must_use]
    pub fn atomic_block_violations() -> u64 {
        ATOMIC_BLOCK_VIOLATIONS.load(Ordering::Relaxed)
    }

    /// Gate checked by any potentially blocking kernel primitive (e.g. waitset park, endpoint wait).
    /// Returns `Err(KernelErrorCode::Busy)` and increments telemetry if called in atomic mode.
    #[inline]
    pub fn assert_may_block() -> Result<(), KernelErrorCode> {
        if is_in_atomic_context() {
            ATOMIC_BLOCK_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
            return Err(KernelErrorCode::Busy);
        }
        Ok(())
    }

    /// RAII non-`Copy`, non-`Clone` guard proving the caller is in an atomic (spinlock / IRQ-off) section.
    #[derive(Debug)]
    #[must_use = "AtomicContextGuard must remain bound for the entire atomic critical section"]
    pub struct AtomicContextGuard {
        _private: (),
    }

    impl AtomicContextGuard {
        /// Enter an atomic section (increments nesting depth with `AcqRel`).
        #[inline]
        pub fn enter() -> Self {
            ATOMIC_DEPTH.fetch_add(1, Ordering::AcqRel);
            Self { _private: () }
        }
    }

    impl Drop for AtomicContextGuard {
        #[inline]
        fn drop(&mut self) {
            let mut cur = ATOMIC_DEPTH.load(Ordering::Acquire);
            while cur > 0 {
                match ATOMIC_DEPTH.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(next) => cur = next,
                }
            }
        }
    }

    /// Total dropped [`TlbShootdownLease`] tokens that were neither ACK-released nor quarantined.
    #[inline]
    #[must_use]
    pub fn unacked_tlb_lease_drops() -> u64 {
        UNACKED_TLB_LEASE_DROPS.load(Ordering::Relaxed)
    }

    /// Total [`TlbShootdownLease`] frames explicitly quarantined after remote-CPU shootdown timeout.
    #[inline]
    #[must_use]
    pub fn quarantined_tlb_leases() -> u64 {
        QUARANTINED_TLB_LEASES.load(Ordering::Relaxed)
    }

    /// Affine linear token proving a physical frame cannot be zeroed or returned to the free pool
    /// until every remote CPU in `pending_cpu_mask` has acknowledged its TLB shootdown IPI.
    #[derive(Debug)]
    #[must_use = "TlbShootdownLease must be consumed via release_after_ack() or quarantine_on_timeout()"]
    pub struct TlbShootdownLease {
        frame_phys: u64,
        pending_cpu_mask: u64,
        consumed: bool,
    }

    impl TlbShootdownLease {
        /// Issue a shootdown lease for a 4 KiB-aligned unmapped frame with `remote_cpu_mask`.
        pub fn issue(frame_phys: u64, remote_cpu_mask: u64) -> Result<Self, KernelErrorCode> {
            if frame_phys == 0 || !os_abi::constants::is_page_aligned(frame_phys) {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                frame_phys,
                pending_cpu_mask: remote_cpu_mask,
                consumed: false,
            })
        }

        #[inline]
        #[must_use]
        pub const fn frame_phys(&self) -> u64 {
            self.frame_phys
        }

        #[inline]
        #[must_use]
        pub const fn pending_cpu_mask(&self) -> u64 {
            self.pending_cpu_mask
        }

        /// Record a verified remote CPU TLB shootdown ACK bit.
        #[inline]
        pub fn ack_remote_cpu(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
            if cpu_id >= 64 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.pending_cpu_mask &= !(1u64 << cpu_id);
            Ok(())
        }

        /// Consume the lease to authorize frame scrubbing and pool return ONLY when `pending_cpu_mask == 0`.
        /// On failure (`pending_cpu_mask != 0`), returns `Err((self, Busy))` so the caller MUST
        /// continue waiting or explicitly call [`Self::quarantine_on_timeout`].
        pub fn release_after_ack(mut self) -> Result<u64, (Self, KernelErrorCode)> {
            if self.pending_cpu_mask != 0 {
                return Err((self, KernelErrorCode::Busy));
            }
            self.consumed = true;
            Ok(self.frame_phys)
        }

        /// Explicitly quarantine the physical frame when one or more remote CPUs fail to ACK within budget.
        pub fn quarantine_on_timeout(mut self) -> (u64, u64) {
            self.consumed = true;
            QUARANTINED_TLB_LEASES.fetch_add(1, Ordering::Relaxed);
            (self.frame_phys, self.pending_cpu_mask)
        }
    }

    impl Drop for TlbShootdownLease {
        fn drop(&mut self) {
            if !self.consumed {
                UNACKED_TLB_LEASE_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
