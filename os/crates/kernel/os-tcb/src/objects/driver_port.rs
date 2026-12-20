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
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::error::KernelErrorCode;

use crate::cspace::CapSpace;
use crate::ipc::Notification;
use crate::objects::affine_tokens::IrqToken;
use crate::objects::iommu::IommuDomain;
use crate::objects::vspace::BatchUnmapReport;

const NO_DRIVER_SLOT: u8 = u8::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DriverRecord {
    bundle: DriverGrantBundleV2,
    notif_index: u8,
    dma_allocated_bytes: u64,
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
    irq_to_slot: [u8; 256],
    live_mask: u32,
    bdf_table: [u16; MAX_DRIVERS],
    acs_groups: [u16; MAX_DRIVERS],
    bar_ranges: [(u64, u64); MAX_DRIVERS],
    driver_generations: [u32; MAX_DRIVERS],
    in_flight_irq: [Option<IrqToken>; MAX_DRIVERS],
    records: [Option<DriverRecord>; MAX_DRIVERS],
}

impl<const MAX_DRIVERS: usize> Default for DriverAuthorityTable<MAX_DRIVERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DRIVERS: usize> DriverAuthorityTable<MAX_DRIVERS> {
    const VALID_MASK: u32 = {
        assert!(MAX_DRIVERS <= 32);
        os_abi::bitset_pool::valid_mask_u64(MAX_DRIVERS) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            irq_to_slot: [NO_DRIVER_SLOT; 256],
            live_mask: 0,
            bdf_table: [0u16; MAX_DRIVERS],
            acs_groups: [0u16; MAX_DRIVERS],
            bar_ranges: [(0u64, 0u64); MAX_DRIVERS],
            driver_generations: [0u32; MAX_DRIVERS],
            in_flight_irq: [const { None }; MAX_DRIVERS],
            records: [const { None }; MAX_DRIVERS],
        }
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

    fn slot_for_domain(&self, driver_domain_id: u32) -> Option<usize> {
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
        bundle: &DriverGrantBundleV2,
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
        if len_bytes == 0 || !len_bytes.is_multiple_of(4096) {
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

    fn clear_slot_atomic<P: ArchPort, const N: usize, const E: usize>(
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
        let (irq_masked, caps_revoked, new_generation) = self.clear_slot_atomic(slot, cspace, arch);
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
            if self.records[slot].is_some_and(|r| r.bundle.driver_domain_id == owner_domain_id) {
                let _ = self.clear_slot_atomic(slot, cspace, arch);
                count += 1;
            }
        }
        count
    }
}
