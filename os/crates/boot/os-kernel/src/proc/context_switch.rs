//! Multi-CPL3 hardware CR3/ASID context switcher, Ring 0 syscall realm enforcement,
//! `DriverGrantBind` orchestration, and isolated Ring 2 / `DriverHost` fault containment
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::blkdrv_shm::{
    DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE,
    DRV_GRANT_CMD_STEP,
};
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::{
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY,
    SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED,
    SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    KERN_TAG_KERNEL_DRIVER_FAULT_CONTAINED, KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED,
    KERN_TAG_KERNEL_RING2_FAULT_RECOVERED, KERN_TAG_KERNEL_TIMER_PREEMPT_OK,
    KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK, KERN_TAG_SYSD_HALT_AUTHORIZED,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::syscall_abi::ClosedSyscallOp;
use os_arch_x86_64::cpu::{CpuFeatures, PerCpuArea, write_cr3_with_pcid};
use os_arch_x86_64::trap::{TrapFrame, halt_until_irq, signal_cpl3_selftest_complete};
use os_tcb::ipc::SyscallRealmPolicy;

use crate::boot::arch_bringup::{self, log_com1};
use crate::drivers::vtd_blk;
use crate::ipc::portal_bridge as console_bridge;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, Cpl3SlotState, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_CONSOLE, SLOT_SYSD,
    WAKE_KEEP_RAX, stamp_percpu_slot,
};

static mut PROC_TABLE: Cpl3ProcessTable<MAX_CPL3_SLOTS> = Cpl3ProcessTable::new_empty();

/// Configure N-slot CPL3 process table (`SYSD.ELF`, `CONSOLE.ELF`, optional `BLKDRV.ELF`).
///
/// # Safety
/// Must be called once on single-BSP boot before switching CR3 to `sysd_desc.pml4_phys`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Caller invokes once on single-BSP boot with validated disjoint Ring 1/2/Driver PML4 roots.
pub unsafe fn prepare_dual_cpl3(
    kernel_pml4_phys: u64,
    sysd_desc: &InitUserProcessDesc,
    console_desc: &InitUserProcessDesc,
    blkdrv_desc: Option<&InitUserProcessDesc>,
    feats: CpuFeatures,
    percpu: &mut PerCpuArea,
) -> bool {
    if sysd_desc.page_table_root_phys == 0
        || console_desc.page_table_root_phys == 0
        || sysd_desc.page_table_root_phys == console_desc.page_table_root_phys
    {
        return false;
    }
    let ptr = &raw mut PROC_TABLE;
    // SAFETY: Single-BSP initialization prior to entering CPL3 (`PROC_TABLE` starts zeroed in `.bss`).
    unsafe {
        let st = &mut *ptr;
        st.active = true;
        st.pcid_enabled = feats.has_pcid();
        st.invpcid_enabled = feats.has_invpcid();
        st.flush_slot_mask = 0b111;
        st.active_slot = SLOT_SYSD;
        st.focused_user_slot = SLOT_CONSOLE;
        st.last_user_slot = SLOT_CONSOLE;
        st.kernel_pml4_phys = kernel_pml4_phys;
        st.install_slot(
            SLOT_SYSD,
            sysd_desc,
            1,
            ProcessRealm::GovernanceControl,
            Cpl3SlotState::Runnable,
        );
        st.install_slot(
            SLOT_CONSOLE,
            console_desc,
            2,
            ProcessRealm::UserSession,
            Cpl3SlotState::Runnable,
        );
        if let Some(bd) = blkdrv_desc
            && bd.page_table_root_phys != 0
            && bd.page_table_root_phys != sysd_desc.page_table_root_phys
            && bd.page_table_root_phys != console_desc.page_table_root_phys
        {
            st.install_slot(
                SLOT_BLKDRV,
                bd,
                3,
                ProcessRealm::DriverHost,
                Cpl3SlotState::Empty,
            );
        }
        stamp_percpu_slot(percpu, &st.slots[SLOT_SYSD]);
    }
    true
}

/// Tear down CPL3 process table after returning cleanly to Ring 0 `_start`.
#[cold]
pub fn finish_dual_cpl3(percpu: &mut PerCpuArea) {
    vtd_blk::quiesce_and_revoke_driver_grant();
    let ptr = &raw mut PROC_TABLE;
    // SAFETY: Single-BSP teardown after CPL3 exit.
    let k_pml4 = unsafe {
        let st = &mut *ptr;
        st.active = false;
        st.kernel_pml4_phys
    };
    if k_pml4 != 0 {
        // SAFETY: Restoring validated kernel higher-half PML4 at CPL0.
        unsafe {
            write_cr3_with_pcid(k_pml4, 0, false);
        }
        percpu.active_pml4_phys = k_pml4;
        percpu.active_asid = 0;
        percpu.active_pid = 0;
        percpu.active_realm = ProcessRealm::KernelCore as u8;
    }
}

fn maybe_log_watchdog_rerender(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    if !st.logged_watchdog_ok && console_bridge::is_watchdog_rerender_acked() {
        st.logged_watchdog_ok = true;
        log_com1(KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK);
    }
}

#[cold]
#[inline(never)]
fn exit_to_kernel_start(k_pml4: u64, code: u64) {
    // SAFETY: Restoring validated kernel higher-half PML4 at CPL0 and returning cleanly to `_start`.
    unsafe {
        write_cr3_with_pcid(k_pml4, 0, false);
        signal_cpl3_selftest_complete(code);
    }
}

#[cold]
#[inline(never)]
fn reject_escalation(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &mut TrapFrame,
    caller_domain: u32,
    caller_pid: u16,
    op_code: u32,
) {
    console_bridge::record_security_violation(caller_domain, caller_pid, op_code);
    if !st.logged_escalation_blocked {
        st.logged_escalation_blocked = true;
        log_com1(KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED);
    }
    frame.rax = u64::MAX;
}

#[cold]
#[inline(never)]
fn crash_driver_slot(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>, slot: usize) {
    if slot == SLOT_BLKDRV {
        vtd_blk::quiesce_and_revoke_driver_grant();
    }
    st.reset_slot_frame(slot, Cpl3SlotState::Crashed);
}

#[cold]
#[inline(never)]
fn handle_driver_grant_bind(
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
                Err(_) => {
                    if let Some(s) = st.slots.get_mut(slot_idx) {
                        s.state = Cpl3SlotState::Quarantined;
                    }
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
            st.reset_slot_frame(slot_idx, Cpl3SlotState::Empty);
            frame.rax = 0;
        }
        DRV_GRANT_CMD_LOG_MARKER if is_blk => {
            frame.rax = vtd_blk::log_blkdrv_marker(frame.rdx);
        }
        _ => {}
    }
}

#[inline(never)]
fn coalesce_idle_input_wait() -> u64 {
    let mut pushed = console_bridge::pump_input_events();
    if pushed == 0 && arch_bringup::is_timer_armed() {
        arch_bringup::set_timer_idle_backoff(true);
        let mut spins = 0u8;
        while pushed == 0 && spins < 16 {
            if console_bridge::has_pending_ring1_upcalls() {
                break;
            }
            // SAFETY: CPL0 syscall handler has `IF=0`, IDT loaded, and LAPIC timer armed.
            unsafe { halt_until_irq() };
            pushed = console_bridge::pump_input_events();
            spins += 1;
        }
        arch_bringup::set_timer_idle_backoff(false);
    }
    pushed
}

/// Handle a CPL3 syscall under hardware-isolated Multi-CPL3 (`SYSD` / `CONSOLE` / `BLKDRV`).
pub fn handle_dual_syscall(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    let ptr = &raw mut PROC_TABLE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *ptr };
    if !st.active {
        return false;
    }
    let op = frame.rax;
    let caller_realm =
        ProcessRealm::from_u8(percpu.active_realm).unwrap_or(ProcessRealm::UserSession);
    let caller_pid = percpu.active_pid;
    let caller_domain = percpu.active_domain_id;

    if op == KERN_USER_EXIT_SYSCALL_OP {
        if frame.rdi == KERN_USER_EXIT_POWER_HALT {
            if SyscallRealmPolicy::authorize_power_halt(caller_realm).is_err() {
                reject_escalation(st, frame, caller_domain, caller_pid, op as u32);
                return true;
            }
            log_com1(KERN_TAG_SYSD_HALT_AUTHORIZED);
            exit_to_kernel_start(st.kernel_pml4_phys, KERN_USER_EXIT_POWER_HALT);
            return true;
        }
        let active = st.active_slot;
        if st.is_user_session_slot(active) {
            maybe_log_watchdog_rerender(st);
            let _ = console_bridge::teardown_ring2_terminal(caller_pid);
            st.slots[active].state = Cpl3SlotState::Empty;
            st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_RING2_EXITED, percpu);
            return true;
        }
        if st.is_driver_slot(active) {
            crash_driver_slot(st, active);
            st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_DRIVER_FAULT, percpu);
            return true;
        }
        exit_to_kernel_start(st.kernel_pml4_phys, frame.rdi);
        return true;
    }

    let Some(cop) = ClosedSyscallOp::from_u64(op) else {
        frame.rax = u64::MAX;
        return true;
    };
    let is_focus_switch = matches!(cop, ClosedSyscallOp::InputQueueOp);
    if SyscallRealmPolicy::authorize_syscall(caller_realm, cop, None, is_focus_switch).is_err() {
        reject_escalation(st, frame, caller_domain, caller_pid, op as u32);
        return true;
    }

    match cop {
        ClosedSyscallOp::ClockRead => {
            // SAFETY: `RDTSC` is architecturally available on x86_64 with no memory side effects.
            frame.rax = unsafe { core::arch::x86_64::_rdtsc() }.max(1);
        }
        ClosedSyscallOp::PreAuthBatchSubmit => {
            frame.rax = console_bridge::handle_preauth_batch_submit(
                caller_realm,
                frame.rdi as u32,
                frame.rsi as u32,
                frame.rdx as u32,
            );
        }
        ClosedSyscallOp::SurfaceCommitOp => {
            frame.rax = console_bridge::handle_surface_commit(caller_pid, frame.rdi);
        }
        ClosedSyscallOp::InputQueueOp => {
            if frame.rsi != 0 {
                let _ = st.set_focused_user_slot(frame.rsi as usize);
            }
            frame.rax = console_bridge::handle_input_focus_bump(frame.rdi);
        }
        ClosedSyscallOp::DriverGrantBind => {
            handle_driver_grant_bind(st, frame, percpu);
        }
        ClosedSyscallOp::ServiceBindChannel => {
            frame.rax = console_bridge::handle_service_bind_channel(
                caller_realm,
                frame.rdi as u16,
                frame.rsi as u32,
                frame.rdx as u32,
                frame.r10 as u8,
            );
        }
        ClosedSyscallOp::IdlChannelCall => {
            let active = st.active_slot;
            if st.is_user_session_slot(active) {
                st.last_user_slot = active;
                let rc = console_bridge::prepare_idl_handoff(
                    frame.rdi as u16,
                    frame.rsi as u32,
                    frame.r10 as u32,
                    caller_pid,
                    caller_realm,
                );
                frame.rax = rc;
                if rc == 0 {
                    st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_IDL_REQUEST, percpu);
                }
            } else {
                frame.rax = 0;
            }
        }
        ClosedSyscallOp::UserWaitNotify => match st.active_slot {
            SLOT_SYSD => {
                if frame.rdi == 0 {
                    frame.rax = coalesce_idle_input_wait();
                } else {
                    let target = st.resolve_resume_user_slot(frame.rdi as usize);
                    st.switch_to_slot(frame, target, WAKE_KEEP_RAX, percpu);
                }
            }
            s if st.is_driver_slot(s) => {
                frame.rax = 0;
                st.switch_to_slot(frame, SLOT_SYSD, 0, percpu);
            }
            active => {
                if (frame.rdi & KERN_WAIT_FLAG_COMMIT_DIRTY) != 0 {
                    let _ = console_bridge::handle_surface_commit(caller_pid, u64::MAX);
                }
                maybe_log_watchdog_rerender(st);
                let pushed = coalesce_idle_input_wait();
                st.slots[active].slice_ticks = 0;
                st.ring2_wait_polls = st.ring2_wait_polls.wrapping_add(1);
                if console_bridge::has_pending_ring1_upcalls()
                    || console_bridge::is_trusted_modal_active()
                    || (pushed == 0 && (st.ring2_wait_polls & 0x0F) == 0)
                {
                    frame.rax = 0;
                    st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_WATCHDOG_TICK, percpu);
                } else {
                    frame.rax = pushed;
                }
            }
        },
        _ => frame.rax = u64::MAX,
    }
    true
}

/// Preempt Ring 2 `CONSOLE.ELF` on hardware LAPIC Vector `0x20` IRQ when its time slice expires.
pub fn on_hardware_timer_irq(frame: &mut TrapFrame, percpu: &mut PerCpuArea) {
    let ptr = &raw mut PROC_TABLE;
    // SAFETY: Single-core BSP interrupt handler (`IF=0` via IDT interrupt gate).
    let st = unsafe { &mut *ptr };
    if !st.active {
        return;
    }
    let _ = console_bridge::pump_input_events();
    let active = st.active_slot;
    if st.is_user_session_slot(active) && st.slots[active].sched_class != 0 {
        st.slots[active].vtime_ticks = st.slots[active].vtime_ticks.saturating_add(1);
        st.slots[active].slice_ticks = st.slots[active].slice_ticks.saturating_add(1);
        let q = u32::from(st.slots[active].quantum_ticks.max(1));
        if st.slots[active].slice_ticks >= q {
            if !st.logged_timer_preempt_ok {
                st.logged_timer_preempt_ok = true;
                log_com1(KERN_TAG_KERNEL_TIMER_PREEMPT_OK);
            }
            st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_WATCHDOG_TICK, percpu);
        }
    }
}

/// Contain CPL3 faults from isolated Ring 2 (`CONSOLE.ELF`) or `DriverHost` (`BLKDRV.ELF`)
/// without halting the kernel; enforces §8.2 PCI Bus Master + VT-d IOTLB revocation for drivers.
#[cold]
#[inline(never)]
pub fn contain_cpl3_fault(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    let ptr = &raw mut PROC_TABLE;
    // SAFETY: Single-core BSP exception handler.
    let st = unsafe { &mut *ptr };
    if !st.active || !frame.from_user_mode() {
        return false;
    }
    let active = st.active_slot;
    let wake = if st.is_driver_slot(active) && percpu.active_realm == ProcessRealm::DriverHost as u8
    {
        crash_driver_slot(st, active);
        console_bridge::record_driver_fault(
            percpu.active_domain_id,
            percpu.active_pid,
            frame.vector as u32,
        );
        log_com1(KERN_TAG_KERNEL_DRIVER_FAULT_CONTAINED);
        SYSD_WAKE_DRIVER_FAULT
    } else if st.is_user_session_slot(active)
        && percpu.active_realm == ProcessRealm::UserSession as u8
    {
        log_com1(KERN_TAG_KERNEL_RING2_FAULT_RECOVERED);
        let _ = console_bridge::teardown_ring2_terminal(percpu.active_pid);
        st.reset_slot_frame(active, Cpl3SlotState::Runnable);
        SYSD_WAKE_RING2_FAULTED
    } else {
        return false;
    };

    st.activate_slot(frame, SLOT_SYSD, wake, percpu);
    true
}
