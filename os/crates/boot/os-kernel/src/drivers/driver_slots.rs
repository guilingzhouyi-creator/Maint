//! Isolated CPL3 `DriverHost` (`BLKDRV.ELF`) grant binding, physical ownership transfer,
//! stepping, revocation, and fault containment (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE,
    DRV_GRANT_CMD_STEP, DRV_GRANT_CMD_TRANSFER_OWNER,
};
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK,
    KERN_TAG_SYSD_DRIVER_RESTART_OK,
};
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::cpu::PerCpuArea;
use os_arch_x86_64::trap::TrapFrame;
use os_tcb::sched::ProcessSlotState;

use crate::drivers::{vtd_blk, vtd_gpu};
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
    WAKE_KEEP_RAX,
};

/// Record boot-installed isolated `BLKDRV.ELF` driver slot registration.
#[cold]
pub fn register_boot_drivers(table: &Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    let s = table.hot[SLOT_BLKDRV];
    vtd_blk::set_blkdrv_registered(
        s.root_table_phys != 0 && s.realm == ProcessRealm::DriverHost as u8,
    );
}

/// Revoke all active hardware grants during orderly Ring 0 teardown.
#[cold]
pub fn revoke_all_drivers() {
    vtd_blk::quiesce_driver_grant(false, false);
    vtd_blk::quiesce_driver_grant(true, false);
    vtd_gpu::quiesce_gpudrv_grant(false);
    vtd_blk::set_blkdrv_registered(false);
}

#[cold]
#[inline(never)]
pub fn crash_driver_slot(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    _fault_vector: u32,
) {
    let next_cpl3_state = if slot == SLOT_BLKDRV {
        let owner = vtd_blk::blk_owner_slot();
        if owner != SLOT_SYSD && owner < MAX_CPL3_SLOTS {
            st.saved_frames[owner].rax = u64::MAX;
        }
        if vtd_blk::record_blkdrv_fault() {
            ProcessSlotState::Quarantined
        } else {
            ProcessSlotState::Crashed
        }
    } else {
        if slot == SLOT_INPUTDRV {
            vtd_blk::quiesce_driver_grant(true, true);
        } else if slot == SLOT_GPUDRV {
            vtd_gpu::quiesce_gpudrv_grant(true);
        }
        ProcessSlotState::Quarantined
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
    if slot_idx != SLOT_BLKDRV && slot_idx != SLOT_INPUTDRV && slot_idx != SLOT_GPUDRV {
        return;
    }
    let slot = st.hot[slot_idx & (MAX_CPL3_SLOTS - 1)];
    if slot.root_table_phys == 0 || slot.realm != ProcessRealm::DriverHost as u8 {
        return;
    }
    let is_gov = percpu.active_realm == ProcessRealm::GovernanceControl as u8;
    let is_aux_drv = slot_idx == SLOT_INPUTDRV || slot_idx == SLOT_GPUDRV;
    if is_aux_drv && (!is_gov || cmd != DRV_GRANT_CMD_STEP) {
        return;
    }
    let caller_slot = st.active_slot;
    let caller_gen = if caller_slot == SLOT_SYSD {
        0
    } else {
        st.exit_latch.slot_generation(caller_slot)
    };
    let owned = is_aux_drv || vtd_blk::is_blk_owner(caller_slot, caller_gen);
    if !owned && cmd != DRV_GRANT_CMD_QUERY && cmd != DRV_GRANT_CMD_TRANSFER_OWNER {
        crate::ipc::portal_bridge::record_security_violation(
            percpu.active_domain_id,
            percpu.active_pid,
            os_abi::syscall_abi::KERN_SYS_DRIVER_GRANT_BIND as u32,
        );
        return;
    }
    match cmd {
        DRV_GRANT_CMD_QUERY => {
            frame.rax = u64::from(owned && vtd_blk::is_blkdrv_available());
        }
        DRV_GRANT_CMD_BIND => {
            let epoch = vtd_blk::bind_driver_grant();
            if epoch != 0 {
                st.reset_slot_frame(SLOT_BLKDRV, ProcessSlotState::Runnable);
                frame.rax = u64::from(epoch);
            } else {
                let _ = vtd_blk::record_blkdrv_fault();
                st.hot[SLOT_BLKDRV].state = ProcessSlotState::Quarantined;
            }
        }
        DRV_GRANT_CMD_STEP if slot.state == ProcessSlotState::Runnable => {
            if slot_idx == SLOT_GPUDRV {
                st.gpu_return_slot = caller_slot;
                st.gpu_return_rax = 0;
            }
            frame.rax = 0;
            st.switch_to_slot(frame, slot_idx, WAKE_KEEP_RAX, percpu);
        }
        DRV_GRANT_CMD_REVOKE | DRV_GRANT_CMD_TRANSFER_OWNER => {
            if cmd == DRV_GRANT_CMD_TRANSFER_OWNER {
                let target_slot = (frame.rdx & 0xFFFF) as usize;
                let target_gen = (frame.rdx >> 16) as u32;
                let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
                let t_masked = target_slot & (MAX_CPL3_SLOTS - 1);
                if !is_gov
                    || !st.is_system_daemon_slot(target_slot)
                    || st.hot[t_masked].domain_id != u32::from(DOMAIN_STORAGE)
                    || st.hot[t_masked].state != ProcessSlotState::Runnable
                    || st.exit_latch.slot_generation(target_slot) != target_gen
                    || !vtd_blk::transfer_blk_owner(
                        sysd_pml4,
                        target_slot,
                        target_gen,
                        st.hot[t_masked].root_table_phys,
                    )
                {
                    return;
                }
                st.flush_slot_mask |= (1u64 << (SLOT_SYSD as u32)) | (1u64 << (target_slot as u32));
                crate::proc::proc_lifecycle::flush_sysd_tlb_now(sysd_pml4, st.pcid_enabled);
            } else {
                vtd_blk::quiesce_driver_grant(false, false);
            }
            st.reset_slot_frame(SLOT_BLKDRV, ProcessSlotState::Empty);
            frame.rax = 0;
        }
        DRV_GRANT_CMD_LOG_MARKER => {
            let tag = match frame.rdx {
                BLKDRV_MARKER_PERSIST_WRITE => Some(KERN_TAG_BLK_PERSIST_WRITE_OK),
                BLKDRV_MARKER_PERSIST_RECOVER => Some(KERN_TAG_BLK_PERSIST_RECOVER_OK),
                BLKDRV_MARKER_DRIVER_RESTART => Some(KERN_TAG_SYSD_DRIVER_RESTART_OK),
                _ => None,
            };
            if let Some(t) = tag {
                crate::boot::arch_bringup::log_com1(t);
                frame.rax = 0;
            }
        }
        _ => {}
    }
}
