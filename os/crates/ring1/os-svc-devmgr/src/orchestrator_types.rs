//! Types, power-state enum, telemetry summary, and open [`ClassManagerRegistry`] for
//! Ring 1 `os-svc-devmgr` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::bitset_pool::{GenHandle, valid_mask_u64};
use os_abi::device_abi::{
    DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2, DriverClassId, DriverMatchRuleV2,
};
use os_abi::error::KernelErrorCode;

/// Device power state tracked in hot SoA arrays by `DriverOrchestrator`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevicePowerState {
    #[default]
    D0Active = 0,
    D3Suspended = 3,
}

/// Stateful record tracking one discovered hardware device across `DEVICE_FSM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSlotRecord {
    pub occupied: bool,
    pub parent_uid: u32,
    pub device: DeviceDescV2,
    pub state: DeviceLifecycleState,
    pub power_state: DevicePowerState,
    pub matched_rule: Option<DriverMatchRuleV2>,
    pub bind_plan: Option<DriverBindPlanV2>,
    pub proc_handle: Option<GenHandle>,
    pub policy_epoch: u64,
    pub fault_count: u16,
    pub last_deny_or_fault: u16,
    pub bind_generation: u32,
}

impl DeviceSlotRecord {
    pub(crate) const fn empty() -> Self {
        Self {
            occupied: false,
            parent_uid: 0,
            device: DeviceDescV2::empty(),
            state: DeviceLifecycleState::Discovered,
            power_state: DevicePowerState::D0Active,
            matched_rule: None,
            bind_plan: None,
            proc_handle: None,
            policy_epoch: 0,
            fault_count: 0,
            last_deny_or_fault: 0,
            bind_generation: 0,
        }
    }
}

/// Live Ring 1 device-manager summary counters (O(1) POPCNT from SoA bitmasks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevMgrStats {
    pub total_discovered: usize,
    pub online: usize,
    pub quarantined: usize,
    pub suspended: usize,
}

/// Metadata entry for one dynamically registered open `DriverClassId` manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClassManagerMeta {
    pub class_id: DriverClassId,
    pub owner_domain_id: u32,
    pub service_id: u32,
    pub flags: u32,
    pub bound_devices: u16,
}

/// Zero-heap dynamic registry of open `DriverClassId` managers (`1 <= MAX <= 64`).
/// Enables external driver classes (`>= DRV_CLASS_EXT_BASE`) to register & detach
/// cleanly without hardcoding device enums into `os-svc-devmgr`.
#[derive(Debug, Clone)]
pub struct ClassManagerRegistry<const MAX: usize = 16> {
    occupied_mask: u64,
    class_ids: [u16; MAX],
    entries: [ClassManagerMeta; MAX],
    epoch: u64,
}

impl<const MAX: usize> Default for ClassManagerRegistry<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> ClassManagerRegistry<MAX> {
    const VALID_MASK: u64 = {
        assert!(MAX > 0 && MAX <= 64);
        valid_mask_u64(MAX)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            occupied_mask: 0,
            class_ids: [0u16; MAX],
            entries: [ClassManagerMeta {
                class_id: DriverClassId(0),
                owner_domain_id: 0,
                service_id: 0,
                flags: 0,
                bound_devices: 0,
            }; MAX],
            epoch: 1,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.occupied_mask == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn register(&mut self, meta: ClassManagerMeta) -> Result<usize, KernelErrorCode> {
        if !meta.class_id.is_valid() || meta.owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_slot(meta.class_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.occupied_mask |= 1u64 << slot;
        self.class_ids[slot] = meta.class_id.0;
        self.entries[slot] = meta;
        self.epoch = self.epoch.saturating_add(1);
        Ok(slot)
    }

    pub fn unregister(&mut self, class_id: DriverClassId) -> Result<(), KernelErrorCode> {
        let slot = self
            .find_slot(class_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        self.occupied_mask &= !(1u64 << slot);
        self.class_ids[slot] = 0;
        self.epoch = self.epoch.saturating_add(1);
        Ok(())
    }

    #[inline]
    #[must_use]
    pub fn find_slot(&self, class_id: DriverClassId) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.class_ids[idx] == class_id.0 {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn get(&self, class_id: DriverClassId) -> Option<&ClassManagerMeta> {
        let slot = self.find_slot(class_id)?;
        Some(&self.entries[slot])
    }
}

pub use os_abi::driver_ports::DriverIdAllocator;

/// Out-of-process Ring 1 IPC transport backing [`IpcClassManagerProxy`].
pub trait ClassManagerIpcTransport {
    fn rpc_build_bind_plan(
        &mut self,
        endpoint_slot: u32,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode>;

    fn rpc_on_bound(
        &mut self,
        endpoint_slot: u32,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: os_abi::service_channel::ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode>;

    fn rpc_on_fault_or_unplug(
        &mut self,
        endpoint_slot: u32,
        device_uid: u32,
        reason: u16,
    ) -> Result<(), KernelErrorCode>;
}

/// Cross-process [`os_abi::device_abi::DriverClassManagerPort`] adapter allowing external CPL3
/// driver class managers (`>= DRV_CLASS_EXT_BASE`) to plug into `DriverOrchestrator` over IPC.
pub struct IpcClassManagerProxy<'a, T: ClassManagerIpcTransport> {
    class_id: DriverClassId,
    label: &'static str,
    endpoint_slot: u32,
    transport: &'a mut T,
}

impl<'a, T: ClassManagerIpcTransport> IpcClassManagerProxy<'a, T> {
    pub fn new(
        class_id: DriverClassId,
        label: &'static str,
        endpoint_slot: u32,
        transport: &'a mut T,
    ) -> Self {
        Self {
            class_id,
            label,
            endpoint_slot,
            transport,
        }
    }
}

impl<T: ClassManagerIpcTransport> os_abi::device_abi::DriverClassManagerPort
    for IpcClassManagerProxy<'_, T>
{
    fn class_id(&self) -> DriverClassId {
        self.class_id
    }

    fn display_name(&self) -> &'static str {
        self.label
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        self.transport
            .rpc_build_bind_plan(self.endpoint_slot, dev, rule)
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: os_abi::service_channel::ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        self.transport
            .rpc_on_bound(self.endpoint_slot, device_uid, proc_handle, channel)
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, reason: u16) -> Result<(), KernelErrorCode> {
        self.transport
            .rpc_on_fault_or_unplug(self.endpoint_slot, device_uid, reason)
    }
}
