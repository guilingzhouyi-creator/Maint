//! Open Display Driver Class Manager (`DisplayClassManager`, `DriverClassId::DISPLAY`).

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_FIRMWARE_TABLE, BUS_KIND_PCIE_ECAM, DOMAIN_DISPLAY, DRV_CLASS_DISPLAY,
    PCI_SPEC_CLASS_DISPLAY, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE, SVC_MATCH_VENDOR,
    VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules for UEFI GOP linear framebuffers and PCIe VirtIO-GPU devices.
#[must_use]
pub const fn default_display_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 4001,
            class_id: DRV_CLASS_DISPLAY,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
            vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
            device_id: VIRTIO_SPEC_DEV_GPU,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 32,
            service_id_hint: 1100,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 4002,
            class_id: DRV_CLASS_DISPLAY,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 32,
            service_id_hint: 1101,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #4: Display & Compositor Scanout (`DISPLAY`).
#[derive(Debug, Clone)]
pub struct DisplayClassManager<const MAX_DEVS: usize = 4> {
    id_alloc: DriverIdAllocator,
    bound: BoundDeviceTable<u16, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for DisplayClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> DisplayClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_id_allocator(DriverIdAllocator::new(
            4001,
            (DOMAIN_DISPLAY as u32) * 100,
            1100,
        ))
    }

    #[must_use]
    pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
        Self {
            id_alloc,
            bound: BoundDeviceTable::new(0),
        }
    }

    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.bound.bound_count()
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(u16, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

const DISPLAY_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
    class_id: DriverClassId::DISPLAY,
    placement: TaskPlacementClass::InteractiveForeground,
    min_dma_mb: 0,
    min_bar0_len: 0,
    forbid_dma: false,
    require_pasid: false,
};

impl<const MAX_DEVS: usize> DriverClassManagerPort for DisplayClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::DISPLAY
    }

    fn display_name(&self) -> &'static str {
        "DISPLAY"
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        self.id_alloc
            .build_standard_bind_plan(&DISPLAY_BIND_PROFILE, dev, rule, 0)
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        let _ = self.bound.bind(device_uid, proc_handle, channel, 1)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
