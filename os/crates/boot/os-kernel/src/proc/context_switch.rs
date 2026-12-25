//! Multi-CPL3 hardware CR3/ASID context switcher, Ring 0 syscall realm enforcement,
//! `DriverGrantBind` orchestration, and isolated Ring 2 / `DriverHost` fault containment
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::async_abi::{WaitInterestMask, WaitWakeReason};
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::{
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY,
    SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    KERN_TAG_KERNEL_TIMER_PREEMPT_OK, KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK,
    KERN_TAG_SYSD_HALT_AUTHORIZED,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::syscall_abi::ClosedSyscallOp;
use os_arch_x86_64::cpu::{CpuFeatures, PerCpuArea, write_cr3_with_pcid};
use os_arch_x86_64::trap::TrapFrame;
use os_tcb::ipc::SyscallRealmPolicy;
use os_tcb::sched::ProcessSlotState;

use crate::boot::arch_bringup::log_com1;
use crate::drivers::driver_slots::{
    crash_driver_slot, handle_driver_grant_bind, register_boot_drivers, revoke_all_drivers,
};
use crate::ipc::portal_bridge as console_bridge;
use crate::mm::demand_paging;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_CONSOLE, SLOT_SYSD, WAKE_KEEP_RAX,
    contain_cpl3_fault_inner, exit_to_kernel_start, reject_escalation, stamp_percpu_slot,
};
use crate::proc::waitset::{self, IDLE_WATCHDOG_DEADLINE_TICKS};

struct ProcTableBundle {
    table: Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    lifecycle: core::mem::MaybeUninit<crate::proc::proc_lifecycle::ProcLifecycleState>,
}

static mut PROC_TABLE: ProcTableBundle = ProcTableBundle {
    table: Cpl3ProcessTable::new_empty(),
    lifecycle: core::mem::MaybeUninit::zeroed(),
};

#[inline]
pub(crate) fn proc_lifecycle_mut() -> &'static mut crate::proc::proc_lifecycle::ProcLifecycleState {
    // SAFETY: Single-BSP Ring 0 boot/syscall context has exclusive mutable access; `.bss` zeroed.
    unsafe { &mut *core::ptr::addr_of_mut!((*(&raw mut PROC_TABLE)).lifecycle).cast() }
}

/// Configure N-slot CPL3 process table (`SYSD.ELF`, `CONSOLE.ELF`, optional `BLKDRV.ELF`).
///
/// # Safety
/// Must be called once on single-BSP boot before switching CR3 to `sysd_desc.pml4_phys`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Caller invokes once on single-BSP boot with validated disjoint Ring 1/2/Driver PML4 roots.
pub unsafe fn prepare_multi_cpl3(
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
    // SAFETY: Single-BSP initialization prior to entering CPL3 (`PROC_TABLE` starts zeroed in `.bss`).
    unsafe {
        let st = &mut (*(&raw mut PROC_TABLE)).table;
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
            ProcessSlotState::Runnable,
        );
        st.install_slot(
            SLOT_CONSOLE,
            console_desc,
            2,
            ProcessRealm::UserSession,
            ProcessSlotState::Runnable,
        );
        if crate::proc::proc_lifecycle::is_desktop_boot_session() {
            st.set_slot_label(SLOT_CONSOLE, b"DESKTOP.ELF");
        }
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
                ProcessSlotState::Empty,
            );
        }
        register_boot_drivers(st);
        waitset::reset_all();
        crate::proc::proc_lifecycle::init_ring1_trusted_overlay(sysd_desc.page_table_root_phys);
        // Register lazy-backed 256 KiB RW+NX user scratch VMA above CONSOLE stack.
        demand_paging::register_user_rw_vma(
            SLOT_CONSOLE,
            os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_VA,
            os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_BYTES,
            st.hot[SLOT_CONSOLE].domain_id as u16,
        );
        stamp_percpu_slot(percpu, &st.hot[SLOT_SYSD]);
    }
    true
}

/// Tear down CPL3 process table after returning cleanly to Ring 0 `_start`.
#[cold]
pub fn finish_multi_cpl3(percpu: &mut PerCpuArea) {
    revoke_all_drivers();
    // SAFETY: Single-BSP teardown after CPL3 exit right before orderly kernel halt.
    let k_pml4 = unsafe {
        let st = &mut (*(&raw mut PROC_TABLE)).table;
        st.active = false;
        st.kernel_pml4_phys
    };
    if k_pml4 != 0 {
        // SAFETY: Restoring validated kernel higher-half PML4 at CPL0.
        unsafe {
            write_cr3_with_pcid(k_pml4, 0, false);
        }
        percpu.active_pml4_phys = k_pml4;
    }
}

fn maybe_log_watchdog_rerender(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    if !st.logged_watchdog_ok && console_bridge::is_watchdog_rerender_acked() {
        st.logged_watchdog_ok = true;
        log_com1(KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK);
    }
}

/// Handle a CPL3 syscall under hardware-isolated Multi-CPL3 (`SYSD` / `CONSOLE` / `BLKDRV`).
pub fn handle_multi_cpl3_syscall(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut (*(&raw mut PROC_TABLE)).table };
    if !st.active {
        return false;
    }
    let op = frame.rax;
    let caller_pid = percpu.active_pid;
    let caller_domain = percpu.active_domain_id;
    let Some(caller_realm) = os_tcb::sched::validate_cpl3_caller_realm(percpu.active_realm) else {
        reject_escalation(st, frame, percpu);
        return true;
    };

    if op == KERN_USER_EXIT_SYSCALL_OP {
        if frame.rdi == KERN_USER_EXIT_POWER_HALT {
            if SyscallRealmPolicy::authorize_power_halt(caller_realm).is_err() {
                reject_escalation(st, frame, percpu);
                return true;
            }
            log_com1(KERN_TAG_SYSD_HALT_AUTHORIZED);
            exit_to_kernel_start(st.kernel_pml4_phys, KERN_USER_EXIT_POWER_HALT);
            return true;
        }
        let active = st.active_slot;
        if st.is_user_workload_slot(active) {
            maybe_log_watchdog_rerender(st);
            let tick = st.timer_irq_count;
            let _ = st.latch_slot_exit_flag(
                active,
                caller_pid,
                caller_domain,
                0,
                frame.rdi as i32,
                tick,
            );
            console_bridge::record_proc_exited(caller_domain, caller_pid, frame.rdi as u32);
            crate::proc::cpl3_table::release_user_slot_ephemeral(st, active, caller_pid);
            if let Some(slot) = st.hot.get_mut(active) {
                slot.state = ProcessSlotState::Empty;
            }
            st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_RING2_EXITED, percpu);
        } else if st.is_driver_slot(active) {
            crash_driver_slot(st, active, 0);
            waitset::clear_slot(active);
            st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_DRIVER_FAULT, percpu);
        } else if active == SLOT_SYSD && caller_realm == ProcessRealm::GovernanceControl {
            exit_to_kernel_start(st.kernel_pml4_phys, frame.rdi);
        } else {
            reject_escalation(st, frame, percpu);
        }
        return true;
    }

    let Some(cop) = ClosedSyscallOp::from_u64(op) else {
        frame.rax = u64::MAX;
        return true;
    };
    let is_focus_switch = matches!(cop, ClosedSyscallOp::InputQueueOp);
    if SyscallRealmPolicy::authorize_syscall(caller_realm, cop, None, is_focus_switch).is_err() {
        reject_escalation(st, frame, percpu);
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
            frame.rax = console_bridge::handle_surface_commit(caller_pid, caller_realm, frame.rdi);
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
            frame.rax = crate::proc::proc_lifecycle::handle_proc_lifecycle_op(st, frame);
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
            if st.is_user_workload_slot(active) {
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
                    st.switch_to_slot(frame, SLOT_SYSD, SYSD_WAKE_IDL_REQUEST, percpu);
                }
            } else {
                frame.rax = u64::MAX;
            }
        }
        ClosedSyscallOp::UserWaitNotify => match st.active_slot {
            SLOT_SYSD => {
                let pending = core::mem::take(&mut st.last_user_slot);
                let target = if frame.rdi == 0 {
                    None
                } else if pending > 0 && st.is_workload_runnable(pending) {
                    Some(pending)
                } else if st.is_workload_runnable(st.focused_user_slot) {
                    Some(st.focused_user_slot)
                } else {
                    st.resolve_resume_user_slot(0)
                };
                if let Some(target) = target {
                    waitset::clear_slot(target);
                    st.voluntary_yields = st.voluntary_yields.saturating_add(1);
                    st.switch_to_slot(frame, target, WAKE_KEEP_RAX, percpu);
                } else {
                    let interest = WaitInterestMask::INPUT
                        .union(WaitInterestMask::IPC)
                        .union(WaitInterestMask::UPCALL)
                        .union(WaitInterestMask::TIMER);
                    let (pushed, _) = waitset::wait_until_event_or_deadline(
                        SLOT_SYSD,
                        interest,
                        IDLE_WATCHDOG_DEADLINE_TICKS,
                    );
                    frame.rax = if frame.rdi == 0 { pushed } else { 0 };
                }
            }
            s if st.is_driver_slot(s) => {
                frame.rax = 0;
                let _ = waitset::signal_slot(SLOT_SYSD, WaitInterestMask::DRIVER_IRQ);
                st.voluntary_yields = st.voluntary_yields.saturating_add(1);
                st.switch_to_slot(frame, SLOT_SYSD, 0, percpu);
            }
            active => {
                if (frame.rdi & KERN_WAIT_FLAG_COMMIT_DIRTY) != 0 {
                    let _ = console_bridge::handle_surface_commit(
                        caller_pid,
                        caller_realm,
                        u64::MAX & !os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY,
                    );
                }
                maybe_log_watchdog_rerender(st);
                if active != st.focused_user_slot && st.is_workload_runnable(st.focused_user_slot) {
                    frame.rax = 0;
                    st.switch_to_slot(frame, st.focused_user_slot, WAKE_KEEP_RAX, percpu);
                    return true;
                }
                let interest = WaitInterestMask::INPUT
                    .union(WaitInterestMask::UPCALL)
                    .union(WaitInterestMask::STORAGE_WATCH)
                    .union(WaitInterestMask::TIMER);
                let (pushed, outcome) = waitset::wait_until_event_or_deadline(
                    active,
                    interest,
                    IDLE_WATCHDOG_DEADLINE_TICKS,
                );
                if let Some(slot) = st.hot.get_mut(active) {
                    slot.slice_ticks = 0;
                }
                if outcome.reason == WaitWakeReason::UpcallReady
                    || console_bridge::has_pending_ring1_upcall_or_modal()
                    || (pushed == 0 && outcome.reason == WaitWakeReason::TimerExpired)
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
    // SAFETY: Single-core BSP interrupt handler (`IF=0` via IDT interrupt gate).
    let st = unsafe { &mut (*(&raw mut PROC_TABLE)).table };
    if !st.active {
        return;
    }
    let pushed = console_bridge::pump_input_events();
    if pushed > 0 {
        let fslot = st.focused_user_slot;
        st.boost_interactive_slot(fslot);
    }
    let _ = waitset::on_timer_tick(pushed);
    st.timer_irq_count = st.timer_irq_count.saturating_add(1);
    let sample_mem = (st.timer_irq_count & 15) == 0;
    let active = st.active_slot;
    if st.is_user_workload_slot(active) && st.hot[active].sched_class != 0 {
        st.hot[active].vtime_ticks = st.hot[active].vtime_ticks.saturating_add(1);
        st.hot[active].slice_ticks = st.hot[active].slice_ticks.saturating_add(1);
        let quantum = u32::from(st.hot[active].quantum_ticks.max(1));
        if st.hot[active].slice_ticks >= quantum {
            if !st.logged_timer_preempt_ok {
                st.logged_timer_preempt_ok = true;
                log_com1(KERN_TAG_KERNEL_TIMER_PREEMPT_OK);
            }
            st.preempt_switches = st.preempt_switches.saturating_add(1);
            let next = st.pick_next_eevdf_user_slot(active);
            let wake = if next.is_some() {
                WAKE_KEEP_RAX
            } else {
                SYSD_WAKE_WATCHDOG_TICK
            };
            st.switch_to_slot(frame, next.unwrap_or(SLOT_SYSD), wake, percpu);
        }
    }
    if sample_mem {
        console_bridge::record_mem_event(os_abi::mem_monitor::KernelMemEventKind::Periodic);
    }
}

/// Publish installed Ring 0 + CPL3 slots into Domain A `KernelProcessTableSnapshot` and store
/// live scheduler counters directly into `rt` words `0..3`. Returns `Some((counts_u64, slot_meta_u32))`.
#[inline(never)]
pub fn publish_process_table_snapshot(
    tick_seq: u64,
    blocked_mask: u64,
    dst: &KernelProcessTableSnapshot,
    rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry,
) -> Option<(u64, u32)> {
    // SAFETY: Single-core BSP read of `.bss` `PROC_TABLE` inside Ring 0 telemetry publication.
    let st = unsafe { &*core::ptr::addr_of!((*(&raw const PROC_TABLE)).table) };
    if st.active {
        rt.store_word(0, st.timer_irq_count);
        rt.store_word(1, st.preempt_switches);
        rt.store_word(2, st.voluntary_yields);
        let q_ticks = st
            .hot
            .get(st.focused_user_slot)
            .map_or(2u8, |h| h.quantum_ticks.max(1));
        rt.store_word(
            22,
            u64::from(st.sched_wakeup_boosts)
                | (u64::from(q_ticks) << 32)
                | (u64::from(st.sched_profile) << 40)
                | (u64::from(st.idle_hlt_cycles) << 48),
        );
        Some(st.publish_process_snapshot_with_waitset(tick_seq, blocked_mask, dst))
    } else {
        None
    }
}

#[cold]
#[inline(never)]
pub fn contain_cpl3_fault(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    // SAFETY: Single-core BSP exception handler.
    let st = unsafe { &mut (*(&raw mut PROC_TABLE)).table };
    contain_cpl3_fault_inner(st, frame, percpu)
}
