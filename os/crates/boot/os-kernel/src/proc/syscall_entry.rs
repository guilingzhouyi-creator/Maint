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

use self::waitset::IDLE_WATCHDOG_DEADLINE_TICKS;
use crate::boot::arch_bringup::log_com1;
use crate::drivers::driver_slots::{crash_driver_slot, handle_driver_grant_bind};
use crate::ipc::portal_bridge as console_bridge;
use crate::proc::context_switch::proc_table_ptr;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
    WAKE_KEEP_RAX, exit_to_kernel_start, reject_escalation,
};

#[inline(never)]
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
                        (target, wake) = (ret, ret_rax);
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

// ── Consolidated Submodule: `waitset` ─────────────────────────────────────
/// Ring 0 unified waitset bridge backed by `os_tcb::waitset::KernelWaitsetTable<MAX_CPL3_SLOTS>`
/// (`#![cfg(target_os = "none")]`).
///
/// Eliminates fixed 16-spin busy loops and modulo polling counters: sleeps with a single `HLT`
/// cycle per armed wait and exits immediately when any interested event (`INPUT`/`IPC`/`UPCALL`/
/// `TIMER`/`DRIVER_IRQ`/`STORAGE_WATCH`) fires.
pub mod waitset {
    #![cfg(target_os = "none")]

    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome, WaitWakeReason};
    use os_arch_x86_64::trap::halt_until_irq;
    use os_tcb::waitset::KernelWaitsetTable;

    use crate::boot::arch_bringup;
    use crate::ipc::portal_bridge as console_bridge;
    use crate::proc::cpl3_table::{MAX_CPL3_SLOTS, SLOT_SYSD};

    /// Default idle watchdog deadline span (in LAPIC timer ticks) before waking Ring 1 watchdog.
    pub const IDLE_WATCHDOG_DEADLINE_TICKS: u64 = 4;

    /// Bitmask of input-producing hardware IRQ/MSI vectors (`0x21` PS/2, `0x24` COM1, `0x30` VirtIO-Input).
    const INPUT_IRQ_PENDING_MASK: u32 =
        (1u32 << (0x21 - 0x20)) | (1u32 << (0x24 - 0x20)) | (1u32 << (0x30 - 0x20));

    static mut WAITSET: KernelWaitsetTable<MAX_CPL3_SLOTS> = KernelWaitsetTable::new();
    static WAITSET_TICK: AtomicU64 = AtomicU64::new(0);
    static HLT_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
    static HW_IRQ_PENDING: AtomicU32 = AtomicU32::new(0);
    static INPUT_MSI_ARMED: AtomicBool = AtomicBool::new(false);

    /// Lock-free LAPIC timer IRQ counter bumped when a timer IRQ wakes Ring 0 `halt_until_irq()`
    /// (`!frame.from_user_mode()`), avoiding any mutable aliasing of `PROC_TABLE`/`WAITSET`.
    #[inline]
    pub fn record_kernel_timer_irq() {
        HLT_IRQ_TICKS.fetch_add(1, Ordering::Release);
    }

    /// Lock-free edge-triggered hardware IRQ / PCIe MSI-X latch (`0x21`/`0x24`/`0x30..=0x32`).
    #[inline]
    pub fn record_hw_irq(vector: u8) {
        let bit = 1u32 << (vector.wrapping_sub(0x20) & 31);
        HW_IRQ_PENDING.fetch_or(bit, Ordering::Release);
    }

    #[inline]
    pub fn set_input_msi_armed(armed: bool) {
        INPUT_MSI_ARMED.store(armed, Ordering::Release);
    }

    #[inline]
    pub fn is_input_msi_armed() -> bool {
        INPUT_MSI_ARMED.load(Ordering::Acquire)
    }

    /// Reset waitset state on single-BSP boot or teardown.
    #[cold]
    pub fn reset_all() {
        let ptr = &raw mut WAITSET;
        WAITSET_TICK.store(0, Ordering::Release);
        HLT_IRQ_TICKS.store(0, Ordering::Release);
        HW_IRQ_PENDING.store(0, Ordering::Release);
        INPUT_MSI_ARMED.store(false, Ordering::Release);
        // SAFETY: Single-BSP Ring 0 initialization/teardown with interrupts masked (`WAITSET` is zero-init).
        unsafe { core::ptr::write_bytes(ptr, 0, 1) };
    }

    /// Signal `events` to a single CPL3 slot.
    #[inline(never)]
    pub fn signal_slot(slot: usize, events: WaitInterestMask) -> bool {
        let ptr = &raw mut WAITSET;
        // SAFETY: Single-BSP Ring 0 syscall/IRQ context (`IF=0`).
        unsafe { (*ptr).signal_interest(slot, events) }
    }

    /// Current waitset waiting-slot bitmask for truthful Domain A `Blocked` telemetry.
    #[inline]
    pub fn waiting_bitmap() -> u64 {
        let ptr = &raw const WAITSET;
        // SAFETY: Single-BSP Ring 0 read of `.bss` waitset bitmap (`IF=0`).
        unsafe { (*ptr).waiting_bitmap() }
    }

    /// Clear armed/pending wait state when a CPL3 slot is torn down or reset.
    #[inline(never)]
    pub fn clear_slot(slot: usize) {
        let ptr = &raw mut WAITSET;
        // SAFETY: Single-BSP Ring 0 syscall/IRQ context (`IF=0`).
        unsafe { (*ptr).clear_slot(slot) }
    }

    /// Advance monotonic waitset tick on LAPIC Vector `0x20` IRQ and expire due wait deadlines.
    #[inline]
    pub fn on_timer_tick() {
        let ptr = &raw mut WAITSET;
        let now = WAITSET_TICK.load(Ordering::Relaxed).wrapping_add(1);
        WAITSET_TICK.store(now, Ordering::Release);
        // SAFETY: Single-BSP Ring 0 IDT interrupt gate (`IF=0`).
        unsafe {
            let _ = (*ptr).expire_deadlines(now);
        }
    }

    /// Wake all slots waiting on `WaitInterestMask::INPUT`.
    #[inline]
    pub fn broadcast_input() {
        let ptr = &raw mut WAITSET;
        // SAFETY: Single-BSP Ring 0 IDT interrupt gate (`IF=0`).
        unsafe {
            let _ = (*ptr).broadcast_interest(WaitInterestMask::INPUT);
        }
    }

    #[inline(never)]
    fn poll_and_signal(slot: usize, focused_slot: usize, pushed: &mut u64) -> bool {
        let irq_hit = (HW_IRQ_PENDING.swap(0, Ordering::Acquire) & INPUT_IRQ_PENDING_MASK) != 0;
        if irq_hit {
            let _ = signal_slot(slot, WaitInterestMask::INPUT);
        }
        let delta = console_bridge::pump_input_events();
        if delta > 0 {
            *pushed = pushed.wrapping_add(delta);
            let _ = signal_slot(slot, WaitInterestMask::INPUT);
            if focused_slot != slot {
                let _ = signal_slot(focused_slot, WaitInterestMask::INPUT);
            }
        }
        if console_bridge::has_pending_ring1_work(slot != SLOT_SYSD) {
            let _ = signal_slot(slot, WaitInterestMask::UPCALL);
        }
        irq_hit
    }

    #[inline(never)]
    fn finalize_wake_outcome(
        mut outcome: WaitWakeOutcome,
        woke_by_input_irq: bool,
        pushed: u64,
    ) -> WaitWakeOutcome {
        if woke_by_input_irq && outcome.reason != WaitWakeReason::UpcallReady {
            outcome = WaitWakeOutcome {
                reason: WaitWakeReason::DriverIrq,
                ready_mask: WaitInterestMask(outcome.ready_mask.0 | WaitInterestMask::DRIVER_IRQ.0),
            };
        } else if outcome.reason == WaitWakeReason::None && pushed > 0 {
            outcome = WaitWakeOutcome {
                reason: WaitWakeReason::InputReady,
                ready_mask: WaitInterestMask::INPUT,
            };
        }
        outcome
    }

    /// Event-driven idle wait for `slot`: drains live input immediately, or arms the kernel waitset
    /// with `deadline_delta_ticks` and enters low-power `HLT` until any interested event arrives.
    /// Returns `(pushed_input, wake_outcome, hlt_timer_ticks_elapsed)`.
    pub fn wait_until_event_or_deadline(
        slot: usize,
        focused_slot: usize,
        interest: WaitInterestMask,
        deadline_delta_ticks: u64,
    ) -> (u64, WaitWakeOutcome, u64) {
        let mut pushed = 0u64;
        let mut hlt_ticks = 0u64;
        let mut woke_by_input_irq = poll_and_signal(slot, focused_slot, &mut pushed);

        let ptr = &raw mut WAITSET;
        let now = WAITSET_TICK.load(Ordering::Acquire);
        let inp_active = crate::drivers::vtd_blk::is_inputdrv_bound();
        let msi_driven = inp_active && is_input_msi_armed();
        // When VirtIO-Input has PCIe MSI-X armed, restore full idle backoff and avoid 200 Hz polling;
        // any hardware key/pointer event wakes HLT immediately via MSI-X vector `0x30`.
        let eff_delta = if inp_active && !msi_driven && deadline_delta_ticks > 1 {
            1
        } else {
            deadline_delta_ticks
        };
        let deadline = if eff_delta > 0 {
            now.wrapping_add(eff_delta)
        } else {
            0
        };
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        if let Some(outcome) = unsafe { (*ptr).arm_wait(slot, interest, deadline) } {
            return (
                pushed,
                finalize_wake_outcome(outcome, woke_by_input_irq, 0),
                0,
            );
        }

        if !arch_bringup::is_timer_armed() {
            // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
            let outcome = unsafe { (*ptr).take_ready(slot) };
            return (pushed, outcome, 0);
        }

        if !inp_active || msi_driven {
            arch_bringup::set_timer_idle_backoff(true);
        }
        // Sleep on hardware `HLT` until waitset transitions this slot out of `waiting_bitmap`
        // (woken immediately by input, IPC, Ring 1 upcall, driver IRQ/MSI-X, or timer deadline).
        loop {
            // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`, IDT & LAPIC timer armed).
            unsafe { halt_until_irq() };
            let irq_delta = HLT_IRQ_TICKS.swap(0, Ordering::Acquire);
            if irq_delta > 0 {
                hlt_ticks = hlt_ticks.wrapping_add(irq_delta);
                let next_tick = WAITSET_TICK.load(Ordering::Relaxed).wrapping_add(irq_delta);
                WAITSET_TICK.store(next_tick, Ordering::Release);
                // SAFETY: Single-BSP Ring 0 (`IF=0` immediately after `halt_until_irq()`).
                unsafe {
                    let _ = (*ptr).expire_deadlines(next_tick);
                }
            }
            woke_by_input_irq |= poll_and_signal(slot, focused_slot, &mut pushed);
            // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
            if !unsafe { (*ptr).is_waiting(slot) } {
                break;
            }
        }
        arch_bringup::set_timer_idle_backoff(false);

        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        let outcome = unsafe { (*ptr).take_ready(slot) };
        (
            pushed,
            finalize_wake_outcome(outcome, woke_by_input_irq, pushed),
            hlt_ticks,
        )
    }
}
