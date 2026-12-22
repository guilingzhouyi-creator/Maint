//! Open Input Driver Class Manager (`InputClassManager`, `DriverClassId::INPUT`).

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, BUS_KIND_USB_XHCI_HID, DOMAIN_INPUT,
    DRV_CLASS_INPUT, PCI_SPEC_CLASS_INPUT, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE,
    SVC_MATCH_SUBCLASS, SVC_MATCH_VENDOR, VIRTIO_SPEC_DEV_INPUT, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules for PCIe `virtio-input` and ACPI PS/2 i8042 keyboards.
#[must_use]
pub const fn default_input_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 5001,
            class_id: DRV_CLASS_INPUT,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
            vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
            device_id: VIRTIO_SPEC_DEV_INPUT,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 1,
            service_id_hint: 1200,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 5002,
            class_id: DRV_CLASS_INPUT,
            bus_kind: BUS_KIND_ACPI_PLATFORM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
            class_code: PCI_SPEC_CLASS_INPUT,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 0,
            service_id_hint: 1201,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Declarative multi-input match rules supporting PCIe VirtIO-Input, ACPI PS/2 keyboard,
/// ACPI PS/2 IntelliMouse (subclass `0x02`), and USB-xHCI-HID dual/multi-mouse devices (`0` hardcoding).
#[must_use]
pub const fn default_multi_input_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 4] {
    let base = default_input_match_rules(image_hash_prefix);
    [
        base[0],
        base[1],
        DriverMatchRuleV2 {
            rule_id: 5003,
            class_id: DRV_CLASS_INPUT,
            bus_kind: BUS_KIND_ACPI_PLATFORM,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS,
            class_code: PCI_SPEC_CLASS_INPUT,
            subclass: 0x02,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 0,
            service_id_hint: 1202,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 5004,
            class_id: DRV_CLASS_INPUT,
            bus_kind: BUS_KIND_USB_XHCI_HID,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
            class_code: 0x03,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 130,
            max_dma_budget_mb: 1,
            service_id_hint: 1203,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #5: Input, Keyboard & Dual-Mouse (`INPUT`, default cap `8`).
#[derive(Debug, Clone)]
pub struct InputClassManager<const MAX_DEVS: usize = 8> {
    id_alloc: DriverIdAllocator,
    bound: BoundDeviceTable<u16, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for InputClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> InputClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_id_allocator(DriverIdAllocator::new(
            5001,
            (DOMAIN_INPUT as u32) * 100,
            1200,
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

const INPUT_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
    class_id: DriverClassId::INPUT,
    placement: TaskPlacementClass::InteractiveForeground,
    min_dma_mb: 0,
    min_bar0_len: 0,
    forbid_dma: false,
    require_pasid: false,
};

impl<const MAX_DEVS: usize> DriverClassManagerPort for InputClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::INPUT
    }

    fn display_name(&self) -> &'static str {
        "INPUT"
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        self.id_alloc
            .build_standard_bind_plan(&INPUT_BIND_PROFILE, dev, rule, 0)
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
