//! Isolated CPL3 `DriverHost` grant binding, stepping, revocation, and fault containment
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::blkdrv_shm::{
    DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE,
    DRV_GRANT_CMD_STEP,
};
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::cpu::PerCpuArea;
use os_arch_x86_64::trap::TrapFrame;

use crate::drivers::vtd_blk;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, Cpl3SlotState, MAX_CPL3_SLOTS, SLOT_BLKDRV, WAKE_KEEP_RAX,
};

#[cold]
#[inline(never)]
pub fn crash_driver_slot(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>, slot: usize) {
    if slot == SLOT_BLKDRV {
        vtd_blk::quiesce_and_revoke_driver_grant();
    }
    st.reset_slot_frame(slot, Cpl3SlotState::Crashed);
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
    let is_blk = slot_idx == SLOT_BLKDRV;
    let pml4 = slot.pml4_phys;
    let state = slot.state;
    match cmd {
        DRV_GRANT_CMD_QUERY => {
            frame.rax = u64::from(pml4 != 0 && (!is_blk || vtd_blk::is_blkdrv_available()));
        }
        DRV_GRANT_CMD_BIND if pml4 != 0 => {
            let bind_res = if is_blk {
                vtd_blk::bind_driver_grant()
            } else {
                Ok(1)
            };
            match bind_res {
                Ok(epoch) => {
                    st.reset_slot_frame(slot_idx, Cpl3SlotState::Runnable);
                    frame.rax = u64::from(epoch);
                }
                Err(_) => st.slots[slot_idx].state = Cpl3SlotState::Quarantined,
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
            st.reset_slot_frame(slot_idx, Cpl3SlotState::Empty);
            frame.rax = 0;
        }
        DRV_GRANT_CMD_LOG_MARKER if is_blk => {
            frame.rax = vtd_blk::log_blkdrv_marker(frame.rdx);
        }
        _ => {}
    }
}
