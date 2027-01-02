//! 4-Domain Closed-Loop Device Orchestrator (`DriverOrchestrator<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly driven by `os_abi::DEVICE_FSM`).
//!
//! Connects: Read-only Bus Discovery -> Declarative `DriverMatchTable` -> Governance `DeviceAdmissionPort`
//! -> Open `DriverClassManagerPort` plugin -> `ProcControlPort` process spawn + channel bind ->
//! Fault/Unplug Quarantine & `HalfOpen` Rebind.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_SERVICE_CHANNEL_MAGIC, ABI_VERSION, KERN_DEFAULT_DRIVER_AFFINITY,
    KERN_DEFAULT_DRIVER_FIXED_BUFS, KERN_DEFAULT_DRIVER_PRIO, KERN_DRIVER_PT_BASE_PHYS,
    SVC_UNIT_KIND_DRIVER,
};
use os_abi::device_abi::{
    DeviceAdmissionPort, DeviceDesc, DeviceLifecycleState, DriverClassId, DriverClassManagerPort,
};
use os_abi::driver_ports::DriverIdAllocator;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{DeviceAdmissionReq, ProcControlPort, ProcSpawnRequest};
use os_abi::service_channel::{SERVICE_CHAN_FLAG_ISOLATED_DMA, ServiceChannelDesc, ServiceState};
use os_abi::state_machine::DEVICE_FSM;

use crate::matcher::DriverMatchTable;
use crate::orchestrator_lifecycle::{UID_LUT_EMPTY, find_class_mgr};
pub use crate::orchestrator_types::{
    ClassManagerMeta, ClassManagerRegistry, DevMgrStats, DevicePowerState, DeviceSlotRecord,
};

/// Fixed-capacity hot/cold SoA `DEVICE_FSM` driver lifecycle orchestrator (`1 <= N <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverOrchestrator<const N: usize = 32> {
    pub(crate) occupied_mask: u64,
    pub(crate) online_mask: u64,
    pub(crate) faulted_mask: u64,
    pub(crate) suspended_mask: u64,
    pub(crate) pending_bind_mask: u64,
    pub(crate) topology_epoch: u64,
    pub(crate) uid_lut: [u8; 64],
    pub(crate) uids: [u32; N],
    pub(crate) parent_uids: [u32; N],
    pub(crate) class_ids: [u16; N],
    pub(crate) states: [DeviceLifecycleState; N],
    pub(crate) power_states: [DevicePowerState; N],
    pub(crate) slots: [DeviceSlotRecord; N],
    policy_epoch: u64,
    id_alloc: DriverIdAllocator,
}

impl<const N: usize> Default for DriverOrchestrator<N> {
    fn default() -> Self {
        Self::new(1)
    }
}

impl<const N: usize> DriverOrchestrator<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new(policy_epoch: u64) -> Self {
        let _ = Self::VALID_MASK;
        Self {
            occupied_mask: 0,
            online_mask: 0,
            faulted_mask: 0,
            suspended_mask: 0,
            pending_bind_mask: 0,
            topology_epoch: 1,
            uid_lut: [UID_LUT_EMPTY; 64],
            uids: [0u32; N],
            parent_uids: [0u32; N],
            class_ids: [0u16; N],
            states: [DeviceLifecycleState::Discovered; N],
            power_states: [DevicePowerState::D0Active; N],
            slots: [const { DeviceSlotRecord::empty() }; N],
            policy_epoch: if policy_epoch == 0 { 1 } else { policy_epoch },
            id_alloc: DriverIdAllocator::new(10_000, 1_000, 2_000),
        }
    }

    #[inline(always)]
    pub fn id_alloc_mut(&mut self) -> &mut DriverIdAllocator {
        &mut self.id_alloc
    }

    #[inline(always)]
    #[must_use]
    pub const fn occupied_mask(&self) -> u64 {
        self.occupied_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn online_mask(&self) -> u64 {
        self.online_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn faulted_mask(&self) -> u64 {
        self.faulted_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn suspended_mask(&self) -> u64 {
        self.suspended_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_bind_mask(&self) -> u64 {
        self.pending_bind_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn topology_epoch(&self) -> u64 {
        self.topology_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn stats(&self) -> DevMgrStats {
        DevMgrStats {
            total_discovered: self.occupied_mask.count_ones() as usize,
            online: self.online_mask.count_ones() as usize,
            quarantined: self.faulted_mask.count_ones() as usize,
            suspended: self.suspended_mask.count_ones() as usize,
        }
    }

    pub fn set_policy_epoch(&mut self, epoch: u64) -> Result<(), KernelErrorCode> {
        if epoch < self.policy_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        self.policy_epoch = epoch;
        Ok(())
    }

    pub(crate) fn transition_slot(
        &mut self,
        slot: usize,
        next: DeviceLifecycleState,
    ) -> Result<(), KernelErrorCode> {
        let _ = DEVICE_FSM.transition(self.states[slot] as u8, next as u8)?;
        self.states[slot] = next;
        self.slots[slot].state = next;
        let bit = 1u64 << slot;
        if next == DeviceLifecycleState::Online {
            self.online_mask |= bit;
        } else {
            self.online_mask &= !bit;
            self.suspended_mask &= !bit;
            self.power_states[slot] = DevicePowerState::D0Active;
        }
        if next == DeviceLifecycleState::Quarantined {
            self.faulted_mask |= bit;
        } else {
            self.faulted_mask &= !bit;
        }
        if matches!(
            next,
            DeviceLifecycleState::Discovered
                | DeviceLifecycleState::Matched
                | DeviceLifecycleState::Admitted
        ) {
            self.pending_bind_mask |= bit;
        } else {
            self.pending_bind_mask &= !bit;
        }
        self.topology_epoch = self.topology_epoch.saturating_add(1);
        Ok(())
    }

    /// Register a newly probed hardware device in `Discovered` state (validates CRC32C and honors
    /// `desc.parent_uid` for automatic parent-child cascade hot-unplug).
    pub fn on_discovered(&mut self, desc: DeviceDesc) -> Result<usize, KernelErrorCode> {
        self.on_discovered_with_parent(desc, desc.parent_uid)
    }

    /// Register a newly probed hardware device attached under `parent_uid` (`0` = root bus).
    pub fn on_discovered_with_parent(
        &mut self,
        desc: DeviceDesc,
        parent_uid: u32,
    ) -> Result<usize, KernelErrorCode> {
        desc.validate()?;
        self.on_discovered_verified_with_parent(desc, parent_uid)
    }

    /// Single-pass CRC handoff used internally by `DevMgrLoop` after `DeviceProber` validated `desc`.
    pub(crate) fn on_discovered_verified(
        &mut self,
        desc: DeviceDesc,
    ) -> Result<usize, KernelErrorCode> {
        self.on_discovered_verified_with_parent(desc, desc.parent_uid)
    }

    fn on_discovered_verified_with_parent(
        &mut self,
        desc: DeviceDesc,
        parent_uid: u32,
    ) -> Result<usize, KernelErrorCode> {
        if let Some(existing) = self.find_slot(desc.device_uid) {
            self.slots[existing].device = desc;
            return Ok(existing);
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let bit = 1u64 << slot;
        self.occupied_mask |= bit;
        self.online_mask &= !bit;
        self.faulted_mask &= !bit;
        self.suspended_mask &= !bit;
        self.pending_bind_mask |= bit;
        self.topology_epoch = self.topology_epoch.saturating_add(1);
        self.uids[slot] = desc.device_uid;
        self.insert_uid_lut(desc.device_uid, slot);
        self.parent_uids[slot] = parent_uid;
        self.class_ids[slot] = 0;
        self.states[slot] = DeviceLifecycleState::Discovered;
        self.power_states[slot] = DevicePowerState::D0Active;
        self.slots[slot] = DeviceSlotRecord {
            device: desc,
            state: DeviceLifecycleState::Discovered,
            matched_rule: None,
            bind_plan: None,
            proc_handle: None,
            policy_epoch: self.policy_epoch,
            fault_count: 0,
            last_deny_or_fault: 0,
            bind_generation: 0,
        };
        Ok(slot)
    }

    /// Advance one slot through `Discovered -> Matched -> Admitted -> Binding -> Online` using
    /// declarative rules, governance admission, an open `DriverClassManagerPort`, and `ProcControlPort`.
    pub fn drive_slot_toward_online<
        const RULES: usize,
        A: DeviceAdmissionPort,
        C: ProcControlPort,
    >(
        &mut self,
        slot: usize,
        rules: &DriverMatchTable<RULES>,
        gov: &mut A,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        if slot >= N || ((self.occupied_mask >> slot) & 1) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }

        // Step 1: Discovered -> Matched via SoA declarative rule engine (zero hardcoding).
        if self.slots[slot].state == DeviceLifecycleState::Discovered {
            let dev = self.slots[slot].device;
            let Some(matched) = rules.match_device(&dev) else {
                return Ok(DeviceLifecycleState::Discovered);
            };
            self.slots[slot].matched_rule = Some(matched.rule);
            self.class_ids[slot] = matched.rule.class_id;
            self.transition_slot(slot, DeviceLifecycleState::Matched)?;
        }

        // Step 2: Matched -> Admitted (or Quarantined if governance denies policy/ACS/DMA/PASID).
        if self.slots[slot].state == DeviceLifecycleState::Matched {
            let dev = self.slots[slot].device;
            let rule = self.slots[slot]
                .matched_rule
                .ok_or(KernelErrorCode::InternalCorruption)?;
            let Some(mgr_idx) = find_class_mgr(class_managers, DriverClassId(rule.class_id)) else {
                return Ok(DeviceLifecycleState::Matched);
            };
            let plan = class_managers[mgr_idx].build_bind_plan(&dev, &rule)?;
            plan.validate()?;
            let req = DeviceAdmissionReq {
                device_uid: dev.device_uid,
                rule_id: rule.rule_id,
                bus_kind: dev.bus_kind,
                class_id: rule.class_id,
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
                driver_image_hash_prefix: rule.driver_image_hash_prefix,
                requested_dma_bytes: plan.requested_dma_bytes,
                acs_group_id: dev.acs_group_id,
                requested_pasid: if plan.requested_pasid_flag != 0 {
                    plan.requested_pasid
                } else {
                    0
                },
                dev_flags: dev.flags,
                policy_epoch: self.policy_epoch,
                ..DeviceAdmissionReq::empty()
            }
            .seal();
            let verdict = gov.evaluate_device_admission(&req)?;
            verdict.validate()?;
            if !verdict.is_admitted() {
                self.slots[slot].last_deny_or_fault = u16::from(verdict.deny_reason);
                self.transition_slot(slot, DeviceLifecycleState::Quarantined)?;
                return Ok(DeviceLifecycleState::Quarantined);
            }
            self.slots[slot].bind_plan = Some(plan);
            self.slots[slot].policy_epoch = verdict.policy_epoch;
            self.transition_slot(slot, DeviceLifecycleState::Admitted)?;
        }

        // Step 3: Admitted -> Binding -> Online via ProcControlPort + DriverClassManagerPort::on_bound.
        if self.slots[slot].state == DeviceLifecycleState::Admitted {
            let dev = self.slots[slot].device;
            let plan = self.slots[slot]
                .bind_plan
                .ok_or(KernelErrorCode::InternalCorruption)?;
            let Some(mgr_idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id)) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            self.transition_slot(slot, DeviceLifecycleState::Binding)?;
            let next_gen = self.slots[slot].bind_generation.saturating_add(1);
            let slot_id = (slot as u32).saturating_add(1);
            let has_dma = plan.requested_dma_bytes > 0;
            let spawn_req = ProcSpawnRequest {
                unit_kind: SVC_UNIT_KIND_DRIVER,
                unit_id: dev.device_uid,
                domain_id: plan.domain_id,
                service_id: plan.service_id,
                cspace_root_cap: slot_id,
                vspace_id: u64::from(plan.domain_id),
                page_table_root_phys: KERN_DRIVER_PT_BASE_PHYS
                    + u64::from(slot_id) * (ABI_PAGE_BYTES as u64),
                affinity_mask: KERN_DEFAULT_DRIVER_AFFINITY,
                asid: (plan.domain_id as u16).max(1),
                home_cpu: 0,
                prio: KERN_DEFAULT_DRIVER_PRIO,
                placement_class: plan.placement_class,
                policy_epoch: self.slots[slot].policy_epoch as u32,
                ..ProcSpawnRequest::empty()
            }
            .seal();
            let proc_handle = match proc_ctrl.spawn_process(&spawn_req) {
                Ok(h) => h,
                Err(err) => {
                    self.slots[slot].last_deny_or_fault = err.as_u16();
                    let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                    return Ok(DeviceLifecycleState::Quarantined);
                }
            };
            let channel = ServiceChannelDesc {
                magic: ABI_SERVICE_CHANNEL_MAGIC,
                abi_version: ABI_VERSION,
                flags: if has_dma {
                    SERVICE_CHAN_FLAG_ISOLATED_DMA
                } else {
                    0
                },
                service_id: plan.service_id,
                domain_id: plan.domain_id,
                generation: next_gen,
                endpoint_gen: 1,
                preauth_lane_gen: 1,
                sq_shm_region_id: dev.device_uid,
                cq_shm_region_id: dev.device_uid,
                endpoint_slot: slot_id as u16,
                preauth_lane_id: slot_id as u16,
                fixed_buf_base_slot: if has_dma {
                    (slot as u16).saturating_mul(KERN_DEFAULT_DRIVER_FIXED_BUFS)
                } else {
                    0
                },
                fixed_buf_count: if has_dma {
                    KERN_DEFAULT_DRIVER_FIXED_BUFS
                } else {
                    0
                },
                placement_class: plan.placement_class,
                state: ServiceState::Running as u8,
                ..ServiceChannelDesc::empty()
            }
            .seal();
            if let Err(err) = proc_ctrl.bind_channel(proc_handle, &channel) {
                let _ = proc_ctrl.teardown_cascade(proc_handle, -i32::from(err.as_u16()));
                self.slots[slot].last_deny_or_fault = err.as_u16();
                let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                return Ok(DeviceLifecycleState::Quarantined);
            }
            if let Err(err) = class_managers[mgr_idx].on_bound(dev.device_uid, proc_handle, channel)
            {
                let _ = proc_ctrl.teardown_cascade(proc_handle, -i32::from(err.as_u16()));
                self.slots[slot].last_deny_or_fault = err.as_u16();
                let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                return Ok(DeviceLifecycleState::Quarantined);
            }
            self.slots[slot].proc_handle = Some(proc_handle);
            self.slots[slot].bind_generation = next_gen;
        }

        Ok(self.slots[slot].state)
    }
}

// ── Consolidated Submodule: `orchestrator_types` ─────────────────────────────────────
/// Types, power-state enum, telemetry summary, and open [`ClassManagerRegistry`] for
/// Ring 1 `os-svc-devmgr` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod orchestrator_types {
    use os_abi::bitset_pool::{GenHandle, valid_mask_u64};
    use os_abi::device_abi::{
        DeviceDesc, DeviceLifecycleState, DriverBindPlan, DriverClassId, DriverMatchRule,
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

    /// Stateful cold record tracking one discovered hardware device across `DEVICE_FSM`
    /// (hot occupancy/parent/power-state live solely in `DriverOrchestrator` SoA arrays/bitmasks).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DeviceSlotRecord {
        pub device: DeviceDesc,
        pub state: DeviceLifecycleState,
        pub matched_rule: Option<DriverMatchRule>,
        pub bind_plan: Option<DriverBindPlan>,
        pub proc_handle: Option<GenHandle>,
        pub policy_epoch: u64,
        pub fault_count: u16,
        pub last_deny_or_fault: u16,
        pub bind_generation: u32,
    }

    impl DeviceSlotRecord {
        pub(crate) const fn empty() -> Self {
            Self {
                device: DeviceDesc::empty(),
                state: DeviceLifecycleState::Discovered,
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
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
        ) -> Result<DriverBindPlan, KernelErrorCode>;

        fn rpc_on_bound(
            &mut self,
            endpoint_slot: u32,
            device_uid: u32,
            proc_handle: GenHandle,
            channel: os_abi::service_channel::ServiceChannelDesc,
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
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
        ) -> Result<DriverBindPlan, KernelErrorCode> {
            self.transport
                .rpc_build_bind_plan(self.endpoint_slot, dev, rule)
        }

        fn on_bound(
            &mut self,
            device_uid: u32,
            proc_handle: GenHandle,
            channel: os_abi::service_channel::ServiceChannelDesc,
        ) -> Result<(), KernelErrorCode> {
            self.transport
                .rpc_on_bound(self.endpoint_slot, device_uid, proc_handle, channel)
        }

        fn on_fault_or_unplug(
            &mut self,
            device_uid: u32,
            reason: u16,
        ) -> Result<(), KernelErrorCode> {
            self.transport
                .rpc_on_fault_or_unplug(self.endpoint_slot, device_uid, reason)
        }
    }
}
