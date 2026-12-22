//! Open Block Storage Driver Class Manager (`BlockClassManager`, `DriverClassId::BLOCK`)
//! backed by `os_abi::BoundDeviceTable` and declarative PCI-SIG / VirtIO match rules.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, BUS_KIND_VIRTIO_MMIO, DOMAIN_STORAGE, DRV_CLASS_BLOCK,
    PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_PROGIF_NVME, PCI_SPEC_SUBCLASS_NVME,
    SVC_COMPAT_VIRTIO_BLK, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_COMPAT_HASH, SVC_MATCH_PROGIF,
    SVC_MATCH_REQUIRE_ACS, SVC_MATCH_SUBCLASS,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules registered by `BlockClassManager` into `os-svc-devmgr::DriverMatchTable`.
#[must_use]
pub const fn default_block_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 1001,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS
                | SVC_MATCH_CLASS
                | SVC_MATCH_SUBCLASS
                | SVC_MATCH_PROGIF
                | SVC_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: PCI_SPEC_SUBCLASS_NVME,
            prog_if: PCI_SPEC_PROGIF_NVME,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 64,
            service_id_hint: 500,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 1002,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_VIRTIO_MMIO,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_COMPAT_HASH,
            compat_hash: SVC_COMPAT_VIRTIO_BLK,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 32,
            service_id_hint: 501,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #1: Block Storage (`DriverClassId::BLOCK`).
#[derive(Debug, Clone)]
pub struct BlockClassManager<const MAX_DEVS: usize = 8> {
    id_alloc: DriverIdAllocator,
    bound: BoundDeviceTable<(), MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for BlockClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> BlockClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_id_allocator(DriverIdAllocator::new(
            1001,
            (DOMAIN_STORAGE as u32) * 100,
            500,
        ))
    }

    #[must_use]
    pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
        Self {
            id_alloc,
            bound: BoundDeviceTable::new(()),
        }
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
    pub fn channel_for(&self, device_uid: u32) -> Option<(GenHandle, ServiceChannelDescV2)> {
        let (_, handle, ch) = self.bound.get(device_uid)?;
        Some((handle, ch))
    }
}

const BLOCK_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
    class_id: DriverClassId::BLOCK,
    placement: TaskPlacementClass::RtLatencyPinned,
    min_dma_mb: 4,
    min_bar0_len: 4096,
    forbid_dma: false,
    require_pasid: false,
};

impl<const MAX_DEVS: usize> DriverClassManagerPort for BlockClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::BLOCK
    }

    fn display_name(&self) -> &'static str {
        "BLOCK"
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        self.id_alloc
            .build_standard_bind_plan(&BLOCK_BIND_PROFILE, dev, rule, 0)
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        let _ = self.bound.bind(device_uid, proc_handle, channel, ())?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
