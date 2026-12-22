//! Open Accelerator/GPU PASID Class Manager (`AccelClassManager`, `DriverClassId::ACCEL`)
//! backed by `os_abi::BoundDeviceTable` and PCI-SIG declarative rules.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    ABI_MAX_PASID, BUS_KIND_PCIE_ECAM, DOMAIN_ACCEL, DRV_CLASS_ACCEL, PCI_SPEC_CLASS_DISPLAY,
    PCI_SPEC_CLASS_PROCESSING_ACCEL, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_REQUIRE_ACS,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Standard declarative match rules for PCI-SIG Processing Accelerator & Display classes.
#[must_use]
pub const fn default_accel_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 2001,
            class_id: DRV_CLASS_ACCEL,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 512,
            service_id_hint: 800,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 2002,
            class_id: DRV_CLASS_ACCEL,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 512,
            service_id_hint: 801,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #2: Accelerator/GPU PASID (`DriverClassId::ACCEL`).
#[derive(Debug, Clone)]
pub struct AccelClassManager<const MAX_DEVS: usize = 8> {
    id_alloc: DriverIdAllocator,
    next_pasid: u32,
    pending_pasids: [(u32, u32); MAX_DEVS],
    bound: BoundDeviceTable<u32, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for AccelClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> AccelClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_id_allocator(DriverIdAllocator::new(
            2001,
            (DOMAIN_ACCEL as u32) * 100,
            800,
        ))
    }

    #[must_use]
    pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
        Self {
            id_alloc,
            next_pasid: 1,
            pending_pasids: [(0, 0); MAX_DEVS],
            bound: BoundDeviceTable::new(0),
        }
    }

    fn pasid_in_use(&self, pasid: u32) -> bool {
        if self.bound.contains_meta(pasid) {
            return true;
        }
        self.pending_pasids
            .iter()
            .any(|&(uid, p)| uid != 0 && p == pasid)
    }

    fn alloc_fresh_pasid(&mut self) -> Result<u32, KernelErrorCode> {
        let max_probes = (MAX_DEVS * 2 + 2).min(ABI_MAX_PASID as usize);
        let mut probes = 0usize;
        while probes < max_probes {
            let cand = if self.next_pasid == 0 || self.next_pasid > ABI_MAX_PASID {
                1
            } else {
                self.next_pasid
            };
            self.next_pasid = if cand >= ABI_MAX_PASID { 1 } else { cand + 1 };
            if !self.pasid_in_use(cand) {
                return Ok(cand);
            }
            probes += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    fn reserve_pasid(&mut self, device_uid: u32) -> Result<u32, KernelErrorCode> {
        if let Some((pasid, _, _)) = self.bound.get(device_uid) {
            return Ok(pasid);
        }
        if let Some(&(_, pasid)) = self
            .pending_pasids
            .iter()
            .find(|&&(uid, _)| uid == device_uid)
        {
            return Ok(pasid);
        }
        let pasid = self.alloc_fresh_pasid()?;
        let Some(slot) = self.pending_pasids.iter_mut().find(|(uid, _)| *uid == 0) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        *slot = (device_uid, pasid);
        Ok(pasid)
    }

    fn take_pending_pasid(&mut self, device_uid: u32) -> Option<u32> {
        for slot in &mut self.pending_pasids {
            if slot.0 == device_uid {
                let p = slot.1;
                *slot = (0, 0);
                return Some(p);
            }
        }
        None
    }

    #[inline(always)]
    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.bound.bound_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.bound.fault_events()
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(u32, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

const ACCEL_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
    class_id: DriverClassId::ACCEL,
    placement: TaskPlacementClass::ThroughputCompute,
    min_dma_mb: 16,
    min_bar0_len: 4096,
    forbid_dma: false,
    require_pasid: true,
};

impl<const MAX_DEVS: usize> DriverClassManagerPort for AccelClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn display_name(&self) -> &'static str {
        "ACCEL"
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        let pasid = self.reserve_pasid(dev.device_uid)?;
        self.id_alloc
            .build_standard_bind_plan(&ACCEL_BIND_PROFILE, dev, rule, pasid)
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        let pasid = match self.take_pending_pasid(device_uid) {
            Some(p) => p,
            None => self.alloc_fresh_pasid()?,
        };
        let _ = self.bound.bind(device_uid, proc_handle, channel, pasid)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        let _ = self.take_pending_pasid(device_uid);
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
