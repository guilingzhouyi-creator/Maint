//! Generalized isolated CPL3 `DriverHost` grant binding, stepping, revocation, and fault
//! containment backed by `os_tcb::driver_slots::DriverSlotRegistry<4>`
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::blkdrv_shm::{
    DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE,
    DRV_GRANT_CMD_STEP, MAX_DRIVER_RESTARTS,
};
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::cpu::PerCpuArea;
use os_arch_x86_64::trap::TrapFrame;
use os_tcb::driver_slots::{DriverSlotKind, DriverSlotRegistry, DriverSlotState};

use crate::drivers::vtd_blk;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, Cpl3SlotState, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_INPUTDRV, WAKE_KEEP_RAX,
};

static mut DRIVER_REG: DriverSlotRegistry<4> = DriverSlotRegistry::new();

/// Initialize the generalized `DriverSlotRegistry<4>` from installed `DriverHost` CPL3 slots.
#[cold]
pub fn register_boot_drivers(st: &Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    let ptr = &raw mut DRIVER_REG;
    // SAFETY: Single-BSP Ring 0 boot initialization prior to entering CPL3.
    let reg = unsafe { &mut *ptr };
    reg.clear_all();
    for slot_idx in 0..MAX_CPL3_SLOTS {
        let s = st.slots[slot_idx];
        if s.pml4_phys == 0 || s.realm != ProcessRealm::DriverHost as u8 {
            continue;
        }
        let (kind, requires_iommu) = match slot_idx {
            SLOT_BLKDRV => (DriverSlotKind::Block, true),
            SLOT_INPUTDRV => (DriverSlotKind::Input, false),
            _ => (DriverSlotKind::Network, true),
        };
        let _ = reg.register_driver(
            slot_idx as u8,
            kind,
            s.domain_id.max(1),
            requires_iommu,
            MAX_DRIVER_RESTARTS as u8,
        );
    }
}

/// Revoke all active hardware grants during orderly Ring 0 teardown.
#[cold]
pub fn revoke_all_drivers() {
    vtd_blk::quiesce_and_revoke_driver_grant();
    let ptr = &raw mut DRIVER_REG;
    // SAFETY: Single-BSP Ring 0 teardown after CPL3 exit.
    unsafe { (*ptr).clear_all() };
}

#[cold]
#[inline(never)]
pub fn crash_driver_slot(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    fault_vector: u32,
) {
    let ptr = &raw mut DRIVER_REG;
    // SAFETY: Single-BSP Ring 0 fault handler (`IF=0`).
    let reg = unsafe { &mut *ptr };
    if let Some(desc) = reg.lookup(slot)
        && desc.kind == DriverSlotKind::Block
    {
        vtd_blk::quiesce_and_revoke_driver_grant();
    }
    let next_cpl3_state = match reg.record_fault(slot, fault_vector) {
        Ok(DriverSlotState::Quarantined) => Cpl3SlotState::Quarantined,
        _ => Cpl3SlotState::Crashed,
    };
    st.reset_slot_frame(slot, next_cpl3_state);
}

#[cold]
#[inline(never)]
pub fn handle_driver_grant_bind(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &mut TrapFrame,
    percpu: &mut PerCpuArea,
) {
    let slot_idx = frame.rdi as usize;
    let cmd = frame.rsi;
    frame.rax = u64::MAX;
    let Some(slot) = st.slots.get(slot_idx) else {
        return;
    };
    if slot.realm != ProcessRealm::DriverHost as u8 {
        return;
    }
    let ptr = &raw mut DRIVER_REG;
    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
    let reg = unsafe { &mut *ptr };
    let Some(desc) = reg.lookup(slot_idx).copied() else {
        return;
    };
    let is_blk = desc.kind == DriverSlotKind::Block;
    let pml4 = slot.pml4_phys;
    let state = slot.state;
    match cmd {
        DRV_GRANT_CMD_QUERY => {
            let hw_ok = !is_blk || vtd_blk::is_blkdrv_available();
            frame.rax = u64::from(pml4 != 0 && hw_ok && desc.state != DriverSlotState::Quarantined);
        }
        DRV_GRANT_CMD_BIND if pml4 != 0 => {
            if reg.bind_slot(slot_idx).is_err() {
                st.slots[slot_idx].state = Cpl3SlotState::Quarantined;
                return;
            }
            let hw_res = if is_blk {
                vtd_blk::bind_driver_grant()
            } else {
                Ok(reg.lookup(slot_idx).map_or(1, |d| d.grant_epoch))
            };
            match hw_res {
                Ok(epoch) => {
                    st.reset_slot_frame(slot_idx, Cpl3SlotState::Runnable);
                    frame.rax = u64::from(epoch);
                }
                Err(_) => {
                    let _ = reg.record_fault(slot_idx, 0);
                    st.slots[slot_idx].state = Cpl3SlotState::Quarantined;
                }
            }
        }
        DRV_GRANT_CMD_STEP if state == Cpl3SlotState::Runnable => {
            frame.rax = 0;
            st.switch_to_slot(frame, slot_idx, WAKE_KEEP_RAX, percpu);
        }
        DRV_GRANT_CMD_REVOKE => {
            if is_blk {
                vtd_blk::quiesce_and_revoke_driver_grant();
            }
            let _ = reg.revoke_slot(slot_idx);
            st.reset_slot_frame(slot_idx, Cpl3SlotState::Empty);
            frame.rax = 0;
        }
        DRV_GRANT_CMD_LOG_MARKER if is_blk => {
            frame.rax = vtd_blk::log_blkdrv_marker(frame.rdx);
        }
        _ => {}
    }
}
