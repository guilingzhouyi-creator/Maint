//! Fault isolation, rebind, power-state (`D0Active`/`D3Suspended`), and parent-child cascade
//! hot-unplug lifecycle methods for [`DriverOrchestrator`].

use os_abi::device_abi::{DeviceLifecycleState, DriverClassId, DriverClassManagerPort};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::ProcControlPort;

use crate::orchestrator::DriverOrchestrator;
use crate::orchestrator_types::{DevicePowerState, DeviceSlotRecord};

pub(crate) const UID_LUT_EMPTY: u8 = u8::MAX;

#[inline(always)]
pub(crate) const fn uid_hash64(uid: u32) -> usize {
    ((uid.wrapping_mul(0x9E37_79B1)) >> 26) as usize & 63
}

#[inline]
pub(crate) fn find_class_mgr(
    class_managers: &[&mut dyn DriverClassManagerPort],
    class_id: DriverClassId,
) -> Option<usize> {
    let mut i = 0usize;
    while i < class_managers.len() {
        if class_managers[i].class_id() == class_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

impl<const N: usize> DriverOrchestrator<N> {
    #[inline]
    #[must_use]
    pub fn find_slot(&self, device_uid: u32) -> Option<usize> {
        if device_uid == 0 || self.occupied_mask == 0 {
            return None;
        }
        let start = uid_hash64(device_uid);
        for step in 0..64usize {
            let s = self.uid_lut[(start + step) & 63];
            if s == UID_LUT_EMPTY {
                return None;
            }
            let idx = usize::from(s);
            if idx < N && ((self.occupied_mask >> idx) & 1) != 0 && self.uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn record(&self, device_uid: u32) -> Option<&DeviceSlotRecord> {
        let idx = self.find_slot(device_uid)?;
        Some(&self.slots[idx])
    }

    #[must_use]
    pub fn record_by_slot(&self, slot: usize) -> Option<&DeviceSlotRecord> {
        if slot < N && self.slots[slot].occupied {
            Some(&self.slots[slot])
        } else {
            None
        }
    }

    #[must_use]
    pub fn power_state(&self, device_uid: u32) -> Option<DevicePowerState> {
        let idx = self.find_slot(device_uid)?;
        Some(self.power_states[idx])
    }

    #[inline]
    pub(crate) fn insert_uid_lut(&mut self, uid: u32, slot: usize) {
        let start = uid_hash64(uid);
        for step in 0..64usize {
            let b = (start + step) & 63;
            if self.uid_lut[b] == UID_LUT_EMPTY {
                self.uid_lut[b] = slot as u8;
                return;
            }
        }
    }

    pub(crate) fn rebuild_uid_lut(&mut self) {
        self.uid_lut.fill(UID_LUT_EMPTY);
        let mut m = self.occupied_mask;
        while m != 0 {
            let slot = m.trailing_zeros() as usize;
            m &= m - 1;
            self.insert_uid_lut(self.uids[slot], slot);
        }
    }

    /// Confirm a `Binding` driver host has booted and emitted its first healthy `HeartbeatFrameV2`,
    /// promoting `Binding -> Online` (fail-closed if domain does not match the bound plan).
    pub fn on_driver_heartbeat(
        &mut self,
        hb: &os_abi::procmgr_abi::HeartbeatFrameV2,
    ) -> Result<usize, KernelErrorCode> {
        hb.validate()?;
        let mut mask = self.occupied_mask;
        let mut promoted = 0usize;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(plan) = self.slots[slot].bind_plan
                && plan.domain_id == hb.domain_id
                && hb.error_streak == 0
                && self.states[slot] == DeviceLifecycleState::Binding
            {
                self.transition_slot(slot, DeviceLifecycleState::Online)?;
                promoted += 1;
            }
        }
        Ok(promoted)
    }
    /// Fault isolation path: tear down driver process via `ProcControlPort`, notify class manager,
    /// and transition `Online|Degraded -> Quarantined`.
    pub fn on_driver_fault<C: ProcControlPort>(
        &mut self,
        device_uid: u32,
        fault_code: u16,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if let Some(ph) = self.slots[slot].proc_handle.take() {
            let _ = proc_ctrl.teardown_cascade(ph, -i32::from(fault_code));
        }
        if let Some(plan) = self.slots[slot].bind_plan
            && let Some(idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id))
        {
            let _ = class_managers[idx].on_fault_or_unplug(device_uid, fault_code);
        }
        self.slots[slot].fault_count = self.slots[slot].fault_count.saturating_add(1);
        self.slots[slot].last_deny_or_fault = fault_code;
        if self.slots[slot].state != DeviceLifecycleState::Quarantined {
            self.transition_slot(slot, DeviceLifecycleState::Quarantined)?;
        }
        Ok(DeviceLifecycleState::Quarantined)
    }

    /// Re-arm a quarantined device for re-admission and rebind (`Quarantined -> Matched`).
    pub fn request_rebind(
        &mut self,
        device_uid: u32,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.slots[slot].matched_rule.is_none() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.transition_slot(slot, DeviceLifecycleState::Matched)?;
        Ok(DeviceLifecycleState::Matched)
    }

    /// Transition an online device into low-power `D3Suspended` state.
    pub fn suspend_device(&mut self, device_uid: u32) -> Result<DevicePowerState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.states[slot] != DeviceLifecycleState::Online {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.power_states[slot] = DevicePowerState::D3Suspended;
        self.slots[slot].power_state = DevicePowerState::D3Suspended;
        self.suspended_mask |= 1u64 << slot;
        Ok(DevicePowerState::D3Suspended)
    }

    /// Wake a suspended device back to `D0Active`.
    pub fn resume_device(&mut self, device_uid: u32) -> Result<DevicePowerState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.states[slot] != DeviceLifecycleState::Online {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.power_states[slot] = DevicePowerState::D0Active;
        self.slots[slot].power_state = DevicePowerState::D0Active;
        self.suspended_mask &= !(1u64 << slot);
        Ok(DevicePowerState::D0Active)
    }

    /// Permanent hot-unplug removal (`* -> Detached`) with parent-child cascade teardown.
    pub fn on_hot_unplug<C: ProcControlPort>(
        &mut self,
        device_uid: u32,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<(), KernelErrorCode> {
        let _ = self.on_hot_unplug_cascade(device_uid, class_managers, proc_ctrl)?;
        Ok(())
    }

    /// Bounded zero-recursion parent-child cascade hot-unplug returning total detached devices.
    pub fn on_hot_unplug_cascade<C: ProcControlPort>(
        &mut self,
        root_uid: u32,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<usize, KernelErrorCode> {
        if self.find_slot(root_uid).is_none() {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let mut order = [0u32; N];
        let mut head = 0usize;
        let mut tail = 0usize;
        order[tail] = root_uid;
        tail += 1;
        while head < tail {
            let parent = order[head];
            head += 1;
            let mut scan = self.occupied_mask;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if self.parent_uids[idx] == parent && self.uids[idx] != parent && tail < N {
                    let child = self.uids[idx];
                    if !order[..tail].contains(&child) {
                        order[tail] = child;
                        tail += 1;
                    }
                }
            }
        }
        let mut detached = 0usize;
        while tail > 0 {
            tail -= 1;
            if let Some(slot) = self.find_slot(order[tail]) {
                self.detach_single_slot(slot, class_managers, proc_ctrl);
                detached += 1;
            }
        }
        Ok(detached)
    }

    fn detach_single_slot<C: ProcControlPort>(
        &mut self,
        slot: usize,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) {
        let uid = self.uids[slot];
        if let Some(ph) = self.slots[slot].proc_handle.take() {
            let _ = proc_ctrl.teardown_cascade(ph, 0);
        }
        if let Some(plan) = self.slots[slot].bind_plan
            && let Some(idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id))
        {
            let _ = class_managers[idx]
                .on_fault_or_unplug(uid, KernelErrorCode::ResourceNotFound.as_u16());
        }
        let _ = self.transition_slot(slot, DeviceLifecycleState::Detached);
        let bit = 1u64 << slot;
        self.occupied_mask &= !bit;
        self.online_mask &= !bit;
        self.faulted_mask &= !bit;
        self.suspended_mask &= !bit;
        self.pending_bind_mask &= !bit;
        self.uids[slot] = 0;
        self.parent_uids[slot] = 0;
        self.class_ids[slot] = 0;
        self.slots[slot].occupied = false;
        self.rebuild_uid_lut();
        self.topology_epoch = self.topology_epoch.saturating_add(1);
    }
}
