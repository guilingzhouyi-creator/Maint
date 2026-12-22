//! Open Non-TCB Firmware/Platform Driver Class Manager (`PlatformClassManager`,
//! `DriverClassId::FIRMWARE_PLATFORM`) backed by `os_abi::BoundDeviceTable`.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_FIRMWARE_TABLE, DOMAIN_FIRMWARE, DRV_CLASS_FIRMWARE_PLATFORM, SVC_COMPAT_ACPI_THERMAL,
    SVC_COMPAT_TPM2_TIS, SVC_MATCH_BUS, SVC_MATCH_COMPAT_HASH,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules for non-TCB firmware nodes projected onto `BusKind::FIRMWARE_TABLE`.
#[must_use]
pub const fn default_fw_platform_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 3] {
    [
        DriverMatchRuleV2 {
            rule_id: 3001,
            class_id: DRV_CLASS_FIRMWARE_PLATFORM,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_COMPAT_HASH,
            compat_hash: SVC_COMPAT_TPM2_TIS,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 0,
            service_id_hint: 1000,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 3002,
            class_id: DRV_CLASS_FIRMWARE_PLATFORM,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_COMPAT_HASH,
            compat_hash: SVC_COMPAT_ACPI_THERMAL,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 0,
            service_id_hint: 1001,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 3003,
            class_id: DRV_CLASS_FIRMWARE_PLATFORM,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            match_mask: SVC_MATCH_BUS,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 60,
            max_dma_budget_mb: 0,
            service_id_hint: 1002,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #3: Non-TCB Firmware & Platform (`FIRMWARE_PLATFORM`).
#[derive(Debug, Clone)]
pub struct PlatformClassManager<const MAX_DEVS: usize = 8> {
    id_alloc: DriverIdAllocator,
    bound: BoundDeviceTable<u16, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for PlatformClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> PlatformClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_id_allocator(DriverIdAllocator::new(
            3001,
            (DOMAIN_FIRMWARE as u32) * 100,
            1000,
        ))
    }

    #[must_use]
    pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
        Self {
            id_alloc,
            bound: BoundDeviceTable::new(0),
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
    pub fn channel_for(&self, device_uid: u32) -> Option<(u16, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

const PLATFORM_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
    class_id: DriverClassId::FIRMWARE_PLATFORM,
    placement: TaskPlacementClass::BackgroundMaintenance,
    min_dma_mb: 0,
    min_bar0_len: 0,
    forbid_dma: true,
    require_pasid: false,
};

impl<const MAX_DEVS: usize> DriverClassManagerPort for PlatformClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::FIRMWARE_PLATFORM
    }

    fn display_name(&self) -> &'static str {
        "FW-PLAT"
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        // Least privilege: firmware/platform drivers run on E-cores with ZERO DMA & ZERO PASID.
        self.id_alloc
            .build_standard_bind_plan(&PLATFORM_BIND_PROFILE, dev, rule, 0)
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        let kind_hint = (device_uid & 0xFFFF) as u16;
        let _ = self
            .bound
            .bind(device_uid, proc_handle, channel, kind_hint)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
