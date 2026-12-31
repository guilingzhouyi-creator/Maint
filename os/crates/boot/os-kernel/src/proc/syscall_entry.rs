//! Ring 0 CPL3 syscall authorization, realm enforcement, and waitset dispatch (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::async_abi::{WaitInterestMask, WaitWakeReason};
use os_abi::console_shm::{
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY,
    SYSD_WAKE_DAEMON_FAULT, SYSD_WAKE_DAEMON_REPLY, SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST,
    SYSD_WAKE_RING2_EXITED, SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK, KERN_TAG_SYSD_HALT_AUTHORIZED};
use os_abi::operation_abi::ProcessRealm;
use os_abi::syscall_abi::{ClosedSyscallOp, PROC_LIFECYCLE_SUBOP_STEP_DAEMON};
use os_arch_x86_64::cpu::PerCpuArea;
use os_arch_x86_64::trap::TrapFrame;
use os_tcb::ipc::SyscallRealmPolicy;
use os_tcb::sched::ProcessSlotState;

use crate::boot::arch_bringup::log_com1;
use crate::drivers::driver_slots::{crash_driver_slot, handle_driver_grant_bind};
use crate::ipc::portal_bridge as console_bridge;
use crate::proc::context_switch::proc_table_ptr;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
    WAKE_KEEP_RAX, exit_to_kernel_start, reject_escalation,
};
use crate::proc::waitset::{self, IDLE_WATCHDOG_DEADLINE_TICKS};

#[inline(always)]
fn is_slot_runnable(st: &Cpl3ProcessTable<MAX_CPL3_SLOTS>, slot: usize) -> bool {
    slot < MAX_CPL3_SLOTS && st.hot[slot & (MAX_CPL3_SLOTS - 1)].state == ProcessSlotState::Runnable
}

#[cold]
fn maybe_log_watchdog_rerender(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    if !st.logged_watchdog_ok && console_bridge::is_watchdog_rerender_acked() {
        st.logged_watchdog_ok = true;
        log_com1(KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK);
    }
}

#[cold]
#[inline(never)]
fn handle_exit_syscall(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &mut TrapFrame,
    percpu: &mut PerCpuArea,
    caller_realm: ProcessRealm,
) {
    let caller_pid = percpu.active_pid;
    let caller_domain = percpu.active_domain_id;
    if frame.rdi == KERN_USER_EXIT_POWER_HALT {
        if SyscallRealmPolicy::authorize_power_halt(caller_realm).is_err() {
            reject_escalation(st, frame, percpu);
            return;
        }
        log_com1(KERN_TAG_SYSD_HALT_AUTHORIZED);
        exit_to_kernel_start(st.kernel_pml4_phys, KERN_USER_EXIT_POWER_HALT);
        return;
    }

    let active = st.active_slot;
    let is_usr = caller_realm.is_ring2_user();
    let is_daemon = caller_realm == ProcessRealm::SystemDaemon;
    if is_usr || is_daemon {
        let tick = st.timer_irq_count;
        let _ =
            st.latch_slot_exit_flag(active, caller_pid, caller_domain, 0, frame.rdi as i32, tick);
        console_bridge::push_domain_upcall(
            if is_usr {
                os_abi::upcall_abi::KernelUpcallKind::ProcExited
            } else {
                os_abi::upcall_abi::KernelUpcallKind::DomainFault
            },
            caller_domain,
            caller_pid,
            frame.rdi as u32,
        );
        let wake = if is_usr {
            maybe_log_watchdog_rerender(st);
            crate::proc::cpl3_table::release_user_slot_ephemeral(st, active, caller_pid);
            SYSD_WAKE_RING2_EXITED
        } else {
            crate::drivers::vtd_blk::revoke_blk_owner_slot(
                active,
                st.hot[active & (MAX_CPL3_SLOTS - 1)].root_table_phys,
            );
            SYSD_WAKE_DAEMON_FAULT
        };
        st.hot[active & (MAX_CPL3_SLOTS - 1)].state = ProcessSlotState::Empty;
        st.activate_slot(frame, SLOT_SYSD, wake, percpu);
    } else if caller_realm == ProcessRealm::DriverHost {
        crash_driver_slot(st, active, 0);
        waitset::clear_slot(active);
        st.activate_slot(frame, SLOT_SYSD, SYSD_WAKE_DRIVER_FAULT, percpu);
    } else if active == SLOT_SYSD && caller_realm == ProcessRealm::GovernanceControl {
        exit_to_kernel_start(st.kernel_pml4_phys, frame.rdi);
    } else {
        reject_escalation(st, frame, percpu);
    }
}

#[inline(never)]
fn pick_post_wait(
    st: &Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    fallback: usize,
    force_sysd: bool,
) -> (usize, u64) {
    let tgt = if force_sysd || console_bridge::has_pending_ring1_work(true) {
        SLOT_SYSD
    } else if console_bridge::has_desktop_pointer_pending()
        && let Some(dslot) = st.resolve_desktop_slot()
    {
        dslot
    } else if fallback != 0 && st.is_workload_runnable(fallback) {
        fallback
    } else {
        SLOT_SYSD
    };
    let wake = if tgt == SLOT_SYSD {
        SYSD_WAKE_WATCHDOG_TICK
    } else {
        WAKE_KEEP_RAX
    };
    (tgt, wake)
}

#[inline(never)]
fn wait_and_account(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    interest: WaitInterestMask,
) -> (u64, u8) {
    let (pushed, outcome, hlt_ticks) = waitset::wait_until_event_or_deadline(
        slot,
        st.focused_user_slot,
        interest,
        IDLE_WATCHDOG_DEADLINE_TICKS,
    );
    if hlt_ticks > 0 {
        let prev = st.timer_irq_count;
        st.timer_irq_count = prev.wrapping_add(hlt_ticks);
        st.idle_hlt_cycles = st.idle_hlt_cycles.wrapping_add(1);
        if slot != SLOT_SYSD && (prev >> 4) != (st.timer_irq_count >> 4) {
            console_bridge::record_mem_event(os_abi::mem_monitor::KernelMemEventKind::Periodic);
        }
    }
    let inp_on = crate::drivers::vtd_blk::is_inputdrv_bound();
    let irq_woke = outcome.reason == WaitWakeReason::DriverIrq;
    let action = if inp_on
        && (slot != SLOT_SYSD || pushed == 0)
        && st.hot[SLOT_INPUTDRV].state == ProcessSlotState::Runnable
        && (irq_woke || st.input_poll_tick != st.timer_irq_count)
    {
        st.input_poll_tick = st.timer_irq_count;
        st.input_return_slot = slot;
        1u8
    } else if outcome.reason == WaitWakeReason::UpcallReady
        || (pushed == 0 && outcome.reason == WaitWakeReason::TimerExpired && !inp_on)
    {
        2u8
    } else {
        0u8
    };
    (pushed, action)
}

/// Handle a CPL3 syscall under hardware-isolated Multi-CPL3 (`SYSD` / `CONSOLE` / `BLKDRV`).
pub fn handle_multi_cpl3_syscall(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    // SAFETY: Single-core BSP syscall handler (`IF=0`).
    let st = unsafe { &mut *proc_table_ptr() };
    if !st.active {
        return false;
    }
    let op = frame.rax;
    // 1. Validate caller realm fail-closed before inspecting any syscall opcode.
    let caller_pid = percpu.active_pid;
    let caller_domain = percpu.active_domain_id;
    let Some(caller_realm) = os_tcb::sched::validate_cpl3_caller_realm(percpu.active_realm) else {
        reject_escalation(st, frame, percpu);
        return true;
    };

    // 2. Process exit / power-halt syscall path (power halt strictly requires GovernanceControl).
    if op == KERN_USER_EXIT_SYSCALL_OP {
        handle_exit_syscall(st, frame, percpu, caller_realm);
        return true;
    }

    // 3. Closed syscall opcode decoding & realm/domain least-privilege authorization.
    let Some(cop) = ClosedSyscallOp::from_u64(op) else {
        frame.rax = u64::MAX;
        return true;
    };

    let is_focus_switch = matches!(cop, ClosedSyscallOp::InputQueueOp);
    if SyscallRealmPolicy::authorize_syscall(caller_realm, cop, None, is_focus_switch).is_err()
        || SyscallRealmPolicy::authorize_daemon_domain_op(caller_realm, caller_domain, cop).is_err()
    {
        reject_escalation(st, frame, percpu);
        return true;
    }

    // 4. Execute authorized Ring 0 syscall and compute optional cooperative CR3 switch target.
    let caller_gen = st.exit_latch.slot_generation(st.active_slot);
    let mut next_switch: Option<(usize, u64)> = None;
    match cop {
        ClosedSyscallOp::ClockRead => return false,

        ClosedSyscallOp::PreAuthBatchSubmit => {
            frame.rax = console_bridge::handle_preauth_batch_submit(
                caller_realm,
                frame.rdi as u32,
                frame.rsi as u32,
                frame.rdx as u32,
            );
        }

        ClosedSyscallOp::SurfaceCommitOp => {
            frame.rax = console_bridge::handle_surface_commit(
                caller_pid,
                caller_gen,
                caller_realm,
                frame.rdi,
            );
        }

        ClosedSyscallOp::InputQueueOp => {
            if frame.rsi == u64::MAX {
                let _ = st.cycle_window_focus_slot();
            } else if frame.rsi != 0 {
                let _ = st.set_window_focus_slot(frame.rsi as usize);
            }
            frame.rax = console_bridge::handle_input_focus_bump(frame.rdi);
        }

        ClosedSyscallOp::DriverGrantBind => handle_driver_grant_bind(st, frame, percpu),

        ClosedSyscallOp::ProcLifecycleOp => {
            if frame.rdi == PROC_LIFECYCLE_SUBOP_STEP_DAEMON {
                let target_slot = (frame.rsi & 0xFFFF) as usize;
                let expected_gen = (frame.rsi >> 16) as u32;
                if st.is_system_daemon_slot(target_slot)
                    && is_slot_runnable(st, target_slot)
                    && st.exit_latch.slot_generation(target_slot) == expected_gen
                {
                    frame.rax = 0;
                    next_switch = Some((target_slot, WAKE_KEEP_RAX));
                } else {
                    frame.rax = u64::MAX;
                }
            } else {
                frame.rax = crate::proc::proc_lifecycle::handle_proc_lifecycle_op(st, frame);
            }
        }

        ClosedSyscallOp::ServiceBindChannel => {
            frame.rax = console_bridge::handle_service_bind_channel(
                caller_realm,
                frame.rdi as u16,
                frame.rsi as u32,
                frame.rdx as u32,
                frame.r10 as u16,
            );
        }

        ClosedSyscallOp::IdlChannelCall => {
            let active = st.active_slot;
            if caller_realm.is_ring2_user() {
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
                    let _ = waitset::signal_slot(SLOT_SYSD, WaitInterestMask::IPC);
                    next_switch = Some((SLOT_SYSD, SYSD_WAKE_IDL_REQUEST));
                }
            } else {
                frame.rax = u64::MAX;
            }
        }

        // 5. Cooperative wait/yield dispatch across SYSD, isolated daemons/drivers, and Ring 2.
        ClosedSyscallOp::UserWaitNotify => match st.active_slot {
            SLOT_SYSD => {
                let pending = core::mem::take(&mut st.last_user_slot);
                if frame.rdi != 0 {
                    let wake_for_exit =
                        st.exit_latch.pending_mask != 0 && st.exit_reconcile_spins < 4;
                    st.exit_reconcile_spins = if wake_for_exit {
                        st.exit_reconcile_spins.wrapping_add(1)
                    } else {
                        0
                    };
                    if wake_for_exit || console_bridge::has_pending_ring1_work(false) {
                        frame.rax = if wake_for_exit {
                            SYSD_WAKE_RING2_EXITED
                        } else {
                            SYSD_WAKE_WATCHDOG_TICK
                        };
                        return true;
                    }
                    let target = if console_bridge::has_desktop_pointer_pending() {
                        st.resolve_desktop_slot()
                    } else {
                        None
                    }
                    .or_else(|| st.resolve_resume_user_slot(pending));
                    if let Some(target) = target {
                        waitset::clear_slot(target);
                        st.voluntary_yields = st.voluntary_yields.wrapping_add(1);
                        next_switch = Some((target, WAKE_KEEP_RAX));
                    }
                }
                if next_switch.is_none() {
                    const SYSD_WAIT: WaitInterestMask = WaitInterestMask::INPUT
                        .union(WaitInterestMask::IPC)
                        .union(WaitInterestMask::UPCALL)
                        .union(WaitInterestMask::TIMER);
                    let (pushed, act) = wait_and_account(st, SLOT_SYSD, SYSD_WAIT);
                    frame.rax = if frame.rdi == 0 { pushed } else { 0 };
                    if act == 1 {
                        next_switch = Some((SLOT_INPUTDRV, WAKE_KEEP_RAX));
                    }
                }
            }
            _ if matches!(
                caller_realm,
                ProcessRealm::DriverHost | ProcessRealm::SystemDaemon
            ) =>
            {
                let is_drv = caller_realm == ProcessRealm::DriverHost;
                frame.rax = 0;
                st.voluntary_yields = st.voluntary_yields.wrapping_add(1);
                let (mut target, mut wake) =
                    (SLOT_SYSD, if is_drv { 0 } else { SYSD_WAKE_DAEMON_REPLY });
                if st.active_slot == SLOT_INPUTDRV {
                    let inp_pushed = console_bridge::pump_input_events();
                    let ret = core::mem::take(&mut st.input_return_slot);
                    if ret == SLOT_SYSD {
                        wake = inp_pushed;
                    } else {
                        let wd_due = st.timer_irq_count.wrapping_sub(st.last_sysd_watchdog_tick)
                            >= IDLE_WATCHDOG_DEADLINE_TICKS;
                        (target, wake) = pick_post_wait(st, ret, wd_due);
                    }
                } else if st.active_slot == SLOT_GPUDRV {
                    let ret = core::mem::take(&mut st.gpu_return_slot);
                    let ret_rax = core::mem::take(&mut st.gpu_return_rax);
                    if is_slot_runnable(st, ret) {
                        target = ret;
                        wake = ret_rax;
                    } else {
                        target = SLOT_SYSD;
                        wake = 0;
                    }
                } else if is_drv {
                    if st.active_slot == SLOT_BLKDRV {
                        let owner = crate::drivers::vtd_blk::blk_owner_slot();
                        if is_slot_runnable(st, owner) {
                            target = owner;
                        }
                    }
                    let _ = waitset::signal_slot(target, WaitInterestMask::DRIVER_IRQ);
                }
                next_switch = Some((target, wake));
            }
            active => {
                let mut flush_gpu_only = false;
                if (frame.rdi & KERN_WAIT_FLAG_COMMIT_DIRTY) != 0 {
                    let _ = console_bridge::handle_surface_commit(
                        caller_pid,
                        caller_gen,
                        caller_realm,
                        os_abi::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS as u64,
                    );
                    if crate::drivers::vtd_gpu::has_pending_gpu_work()
                        && is_slot_runnable(st, SLOT_GPUDRV)
                    {
                        frame.rax = 0;
                        flush_gpu_only = true;
                    }
                }
                if !flush_gpu_only {
                    maybe_log_watchdog_rerender(st);
                    st.hot[active & (MAX_CPL3_SLOTS - 1)].slice_ticks = 0;
                    if active != st.focused_user_slot
                        && st.is_workload_runnable(st.focused_user_slot)
                    {
                        console_bridge::set_desktop_pointer_pending(false);
                        frame.rax = 0;
                        next_switch = Some((st.focused_user_slot, WAKE_KEEP_RAX));
                    } else {
                        const USER_WAIT: WaitInterestMask = WaitInterestMask::INPUT
                            .union(WaitInterestMask::UPCALL)
                            .union(WaitInterestMask::STORAGE_WATCH)
                            .union(WaitInterestMask::TIMER);
                        let (pushed, act) = wait_and_account(st, active, USER_WAIT);
                        frame.rax = pushed;
                        if act == 1 {
                            next_switch = Some((SLOT_INPUTDRV, WAKE_KEEP_RAX));
                        } else {
                            let (tgt, wake) = pick_post_wait(st, active, act == 2);
                            if tgt == SLOT_SYSD {
                                frame.rax = 0;
                            }
                            if tgt != active {
                                next_switch = Some((tgt, wake));
                            }
                        }
                    }
                }
            }
        },
        _ => frame.rax = u64::MAX,
    }
    if st.active_slot != SLOT_GPUDRV
        && crate::drivers::vtd_gpu::take_pending_gpu_work()
        && is_slot_runnable(st, SLOT_GPUDRV)
    {
        let (ret_slot, ret_rax) = next_switch.unwrap_or((st.active_slot, frame.rax));
        st.gpu_return_slot = ret_slot;
        st.gpu_return_rax = ret_rax;
        next_switch = Some((SLOT_GPUDRV, WAKE_KEEP_RAX));
    }
    if let Some((target, wake)) = next_switch {
        if target == SLOT_SYSD && wake == SYSD_WAKE_WATCHDOG_TICK {
            st.last_sysd_watchdog_tick = st.timer_irq_count;
        }
        st.switch_to_slot(frame, target, wake, percpu);
    }
    true
}
