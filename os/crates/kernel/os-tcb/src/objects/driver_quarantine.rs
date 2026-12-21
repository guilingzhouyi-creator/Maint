//! Atomic CPL3 driver quarantine and owner-wide hardware teardown for [`DriverAuthorityTable`].

use os_abi::arch_port::ArchPort;
use os_abi::error::KernelErrorCode;

use crate::cspace::CapSpace;
use crate::objects::driver_port::{DriverAuthorityTable, DriverQuarantineReport, NO_DRIVER_SLOT};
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
