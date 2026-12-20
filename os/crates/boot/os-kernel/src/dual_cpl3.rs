//! Dual-CPL3 hardware CR3/ASID context switcher, Ring 0 syscall realm enforcement, and
//! isolated Ring 2 fault recovery (`#![cfg(target_os = "none")]`).
//!
//! Coordinates two hardware-isolated CPL3 processes under Ring 0:
//! - Slot 0: Ring 1 `\EFI\OS\SYSD.ELF` (`CR3 #1 / ASID=1`, `ProcessRealm::GovernanceControl`, PID=1)
//! - Slot 1: Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`, `ProcessRealm::UserSession`, PID=2)

#![cfg(target_os = "none")]

use os_abi::compositor_abi::InitUserProcessDescV2;
use os_abi::console_shm::{
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SYSCALL_OP, SYSD_WAKE_IDL_REQUEST,
    SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED, KERN_TAG_KERNEL_RING2_FAULT_RECOVERED,
    KERN_TAG_KERNEL_TIMER_PREEMPT_OK, KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK,
    KERN_TAG_SYSD_HALT_AUTHORIZED, KERN_USER_RFLAGS_IRQ_ENABLED,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::syscall_abi::ClosedSyscallOp;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::cpu::{CpuFeatures, PerCpuArea, USER_CS_SEL, USER_DS_SEL, write_cr3_with_pcid};
use os_arch_x86_64::trap::{
    TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame, halt_until_irq, signal_cpl3_selftest_complete,
};
use os_tcb::ipc::SyscallRealmPolicy;

use crate::{arch_bringup, console_bridge};

#[derive(Clone, Copy)]
struct Cpl3ProcessSlot {
    pml4_phys: u64,
    entry_vaddr: u64,
    stack_top_vaddr: u64,
    shm_portal_vaddr: u64,
    asid: u16,
    pid: u16,
    domain_id: u32,
    realm: u8,
}

const EMPTY_SLOT: Cpl3ProcessSlot = Cpl3ProcessSlot {
    pml4_phys: 0,
    entry_vaddr: 0,
    stack_top_vaddr: 0,
    shm_portal_vaddr: 0,
    asid: 0,
    pid: 0,
    domain_id: 0,
    realm: 0,
};

struct DualCpl3Scheduler {
    active: bool,
    pcid_enabled: bool,
    flush_slot_mask: u8,
    active_slot: usize,
    kernel_pml4_phys: u64,
    slots: [Cpl3ProcessSlot; 2],
    saved_frames: [TrapFrame; 2],
    ring2_wait_polls: u32,
    ring2_slice_ticks: u32,
    logged_escalation_blocked: bool,
    logged_watchdog_ok: bool,
    logged_timer_preempt_ok: bool,
}

static mut DUAL_SCHED: DualCpl3Scheduler = DualCpl3Scheduler {
    active: false,
    pcid_enabled: false,
    flush_slot_mask: 0,
    active_slot: 0,
    kernel_pml4_phys: 0,
    slots: [EMPTY_SLOT; 2],
    saved_frames: [TrapFrame::ZERO; 2],
    ring2_wait_polls: 0,
    ring2_slice_ticks: 0,
    logged_escalation_blocked: false,
    logged_watchdog_ok: false,
    logged_timer_preempt_ok: false,
};

const fn initial_user_frame(slot: &Cpl3ProcessSlot) -> TrapFrame {
    TrapFrame {
        rdi: slot.shm_portal_vaddr,
        vector: TRAP_VECTOR_SYSCALL_SWITCH,
        rip: slot.entry_vaddr,
        cs: USER_CS_SEL as u64,
        rflags: KERN_USER_RFLAGS_IRQ_ENABLED,
        rsp: slot.stack_top_vaddr,
        ss: USER_DS_SEL as u64,
        ..TrapFrame::ZERO
    }
}

fn stamp_percpu_slot(percpu: &mut PerCpuArea, slot: &Cpl3ProcessSlot) {
    percpu.active_pml4_phys = slot.pml4_phys;
    percpu.active_asid = slot.asid;
    percpu.active_pid = slot.pid;
    percpu.active_realm = slot.realm;
    percpu.active_domain_id = slot.domain_id;
}

fn slot_from_desc(
    d: &InitUserProcessDescV2,
    default_id: u8,
    default_realm: ProcessRealm,
) -> Cpl3ProcessSlot {
    Cpl3ProcessSlot {
        pml4_phys: d.page_table_root_phys,
        entry_vaddr: d.entry_vaddr,
        stack_top_vaddr: d.stack_top_vaddr,
        shm_portal_vaddr: d.shm_portal_vaddr,
        asid: if d.asid != 0 {
            d.asid
        } else {
            u16::from(default_id)
        },
        pid: u16::from(if d.pid != 0 { d.pid } else { default_id }),
        domain_id: d.domain_id,
        realm: ProcessRealm::from_u8(d.realm).unwrap_or(default_realm) as u8,
    }
}

/// Configure 2-slot Dual-CPL3 scheduler (`slot 0 = SYSD.ELF`, `slot 1 = CONSOLE.ELF`) before entry.
///
/// # Safety
/// Must be called once on single-BSP boot before switching CR3 to `sysd_desc.pml4_phys`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
#[inline(never)]
// SAFETY: Caller invokes once on single-BSP boot with validated disjoint Ring 1 and Ring 2 PML4 roots.
pub unsafe fn prepare_dual_cpl3(
    kernel_pml4_phys: u64,
    sysd_desc: &InitUserProcessDescV2,
    console_desc: &InitUserProcessDescV2,
    percpu: &mut PerCpuArea,
) -> bool {
    if sysd_desc.page_table_root_phys == 0
        || console_desc.page_table_root_phys == 0
        || sysd_desc.page_table_root_phys == console_desc.page_table_root_phys
    {
        return false;
    }
    let s0 = slot_from_desc(sysd_desc, 1, ProcessRealm::GovernanceControl);
    let s1 = slot_from_desc(console_desc, 2, ProcessRealm::UserSession);
    let pcid_enabled = CpuFeatures::detect().has_pcid();
    let ptr = &raw mut DUAL_SCHED;
    // SAFETY: Single-BSP initialization prior to entering CPL3.
    unsafe {
        let st = &mut *ptr;
        st.active = true;
        st.pcid_enabled = pcid_enabled;
        st.flush_slot_mask = 0b11;
        st.active_slot = 0;
        st.kernel_pml4_phys = kernel_pml4_phys;
        st.slots = [s0, s1];
        st.saved_frames = [initial_user_frame(&s0), initial_user_frame(&s1)];
        st.ring2_wait_polls = 0;
        st.ring2_slice_ticks = 0;
        st.logged_escalation_blocked = false;
        st.logged_watchdog_ok = false;
        st.logged_timer_preempt_ok = false;
    }
    stamp_percpu_slot(percpu, &s0);
    true
}

/// Tear down Dual-CPL3 scheduler flag after returning cleanly to Ring 0 `_start`.
#[cold]
#[inline(never)]
pub fn finish_dual_cpl3(percpu: &mut PerCpuArea) {
    let ptr = &raw mut DUAL_SCHED;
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

fn switch_to_slot(
    st: &mut DualCpl3Scheduler,
    frame: &mut TrapFrame,
    next_slot: usize,
    wake_rax: Option<u64>,
    percpu: &mut PerCpuArea,
) {
    let cur = st.active_slot;
    st.saved_frames[cur] = *frame;
    st.active_slot = next_slot;
    st.ring2_slice_ticks = 0;
    let target = st.slots[next_slot];
    stamp_percpu_slot(percpu, &target);
    let slot_bit = 1u8 << (next_slot as u8);
    let no_flush = (st.flush_slot_mask & slot_bit) == 0;
    st.flush_slot_mask &= !slot_bit;
    // SAFETY: `target.pml4_phys` was strictly W^X audited by `os-boot-uefi` with shared higher-half kernel;
    // `CR4.PCIDE` was activated by `enable_cpu_security_and_pat` whenever `st.pcid_enabled` is true.
    unsafe {
        let pcid = if st.pcid_enabled { target.asid } else { 0 };
        write_cr3_with_pcid(target.pml4_phys, pcid, st.pcid_enabled && no_flush);
    }
    *frame = st.saved_frames[next_slot];
    if let Some(v) = wake_rax {
        frame.rax = v;
    }
    frame.vector = TRAP_VECTOR_SYSCALL_SWITCH;
}

fn maybe_log_watchdog_rerender(st: &mut DualCpl3Scheduler) {
    if !st.logged_watchdog_ok && console_bridge::read_heartbeat_render_epoch() >= 2 {
        st.logged_watchdog_ok = true;
        Uart16550::com1().write_str(KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK);
    }
}

#[cold]
#[inline(never)]
fn reject_ring2_escalation(
    st: &mut DualCpl3Scheduler,
    frame: &mut TrapFrame,
    caller_domain: u32,
    caller_pid: u16,
    op_code: u32,
) {
    console_bridge::record_security_violation(caller_domain, caller_pid, op_code);
    if !st.logged_escalation_blocked {
        st.logged_escalation_blocked = true;
        Uart16550::com1().write_str(KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED);
    }
    frame.rax = u64::MAX;
}

/// Handle a CPL3 syscall under Dual-CPL3 isolation (`CR3 #1 SYSD` <-> `CR3 #2 CONSOLE`).
/// Returns `true` when handled, or `false` to fall back to early boot single-CPL3 probe.
pub fn handle_dual_syscall(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    let ptr = &raw mut DUAL_SCHED;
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
                reject_ring2_escalation(st, frame, caller_domain, caller_pid, op as u32);
                return true;
            }
            Uart16550::com1().write_str(KERN_TAG_SYSD_HALT_AUTHORIZED);
            // SAFETY: Restoring kernel CR3 and signaling clean return to `_start`.
            unsafe {
                write_cr3_with_pcid(st.kernel_pml4_phys, 0, false);
                signal_cpl3_selftest_complete(KERN_USER_EXIT_POWER_HALT);
            }
            return true;
        }
        if st.active_slot == 1 {
            maybe_log_watchdog_rerender(st);
            let _ = console_bridge::teardown_ring2_terminal(caller_pid);
            switch_to_slot(st, frame, 0, Some(SYSD_WAKE_RING2_EXITED), percpu);
            return true;
        }
        // SAFETY: Ring 1 `SYSD.ELF` requested clean completion; restore kernel CR3.
        unsafe {
            write_cr3_with_pcid(st.kernel_pml4_phys, 0, false);
            signal_cpl3_selftest_complete(frame.rdi);
        }
        return true;
    }

    let Some(cop) = ClosedSyscallOp::from_u64(op) else {
        frame.rax = u64::MAX;
        return true;
    };
    let is_focus_switch = matches!(cop, ClosedSyscallOp::InputQueueOp);
    if SyscallRealmPolicy::authorize_syscall(caller_realm, cop, None, is_focus_switch).is_err() {
        reject_ring2_escalation(st, frame, caller_domain, caller_pid, op as u32);
        return true;
    }

    match cop {
        ClosedSyscallOp::ClockRead => {
            // SAFETY: `RDTSC` is architecturally available on x86_64 with no memory side effects.
            let tsc = unsafe { core::arch::x86_64::_rdtsc() };
            frame.rax = tsc.max(1);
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
            frame.rax = console_bridge::handle_surface_commit(frame.rdi);
        }
        ClosedSyscallOp::InputQueueOp => {
            frame.rax = console_bridge::handle_input_focus_bump(frame.rdi);
        }
        ClosedSyscallOp::DriverDmaControl => {
            frame.rax = crate::vtd_blk::handle_driver_dma_control(
                frame.rdi, frame.rsi, frame.rdx, frame.r10,
            );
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
            if st.active_slot == 1 {
                let rc = console_bridge::prepare_idl_handoff(
                    frame.rdi as u16,
                    frame.rsi as u32,
                    frame.r10 as u32,
                    caller_pid,
                    caller_realm,
                );
                frame.rax = rc;
                if rc == 0 {
                    switch_to_slot(st, frame, 0, Some(SYSD_WAKE_IDL_REQUEST), percpu);
                }
            } else {
                frame.rax = 0;
            }
        }
        ClosedSyscallOp::UserWaitNotify => {
            if st.active_slot == 0 {
                if frame.rdi == 0 {
                    let mut pushed = console_bridge::pump_input_events();
                    if pushed == 0 && arch_bringup::is_timer_armed() {
                        // SAFETY: CPL0 syscall handler has `IF=0`, IDT loaded, and LAPIC timer armed.
                        unsafe { halt_until_irq() };
                        pushed = console_bridge::pump_input_events();
                    }
                    frame.rax = pushed;
                } else {
                    switch_to_slot(st, frame, 1, None, percpu);
                }
            } else {
                maybe_log_watchdog_rerender(st);
                let mut pushed = console_bridge::pump_input_events();
                if pushed == 0 && arch_bringup::is_timer_armed() {
                    // SAFETY: CPL0 syscall handler has `IF=0`, IDT loaded, and LAPIC timer armed.
                    unsafe { halt_until_irq() };
                    pushed = console_bridge::pump_input_events();
                }
                st.ring2_wait_polls = st.ring2_wait_polls.wrapping_add(1);
                if pushed == 0 && (st.ring2_wait_polls & 0x0F) == 0 {
                    frame.rax = 0;
                    switch_to_slot(st, frame, 0, Some(SYSD_WAKE_WATCHDOG_TICK), percpu);
                } else {
                    frame.rax = pushed;
                }
            }
        }
        _ => {
            frame.rax = u64::MAX;
        }
    }
    true
}

/// Preempt Ring 2 `CONSOLE.ELF` on hardware LAPIC Vector `0x20` IRQ when its time slice expires.
pub fn on_hardware_timer_irq(frame: &mut TrapFrame, percpu: &mut PerCpuArea) {
    let ptr = &raw mut DUAL_SCHED;
    // SAFETY: Single-core BSP interrupt handler (`IF=0` via IDT interrupt gate).
    let st = unsafe { &mut *ptr };
    if !st.active {
        return;
    }
    let _ = console_bridge::pump_input_events();
    if st.active_slot == 1 {
        st.ring2_slice_ticks = st.ring2_slice_ticks.saturating_add(1);
        if st.ring2_slice_ticks >= 2 {
            if !st.logged_timer_preempt_ok {
                st.logged_timer_preempt_ok = true;
                Uart16550::com1().write_str(KERN_TAG_KERNEL_TIMER_PREEMPT_OK);
            }
            switch_to_slot(st, frame, 0, Some(SYSD_WAKE_WATCHDOG_TICK), percpu);
        }
    }
}

/// Recover cleanly from a Ring 2 CPL3 hardware fault (`#PF`/`#GP`/`#UD`) without halting the OS:
/// tears down Ring 2's terminal anchor and resumes Ring 1 `SYSD.ELF` with `SYSD_WAKE_RING2_FAULTED`.
pub fn try_recover_ring2_fault(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    let ptr = &raw mut DUAL_SCHED;
    // SAFETY: Single-core BSP exception handler.
    let st = unsafe { &mut *ptr };
    if !st.active
        || st.active_slot != 1
        || !frame.from_user_mode()
        || percpu.active_realm != ProcessRealm::UserSession as u8
    {
        return false;
    }
    Uart16550::com1().write_str(KERN_TAG_KERNEL_RING2_FAULT_RECOVERED);
    let _ = console_bridge::teardown_ring2_terminal(percpu.active_pid);
    st.saved_frames[1] = initial_user_frame(&st.slots[1]);
    st.flush_slot_mask |= 1u8 << 1;
    st.active_slot = 0;
    let s0 = st.slots[0];
    stamp_percpu_slot(percpu, &s0);
    // SAFETY: Switching back to audited Ring 1 `SYSD.ELF` PML4 after Ring 2 fault containment.
    unsafe {
        let pcid = if st.pcid_enabled { s0.asid } else { 0 };
        write_cr3_with_pcid(s0.pml4_phys, pcid, st.pcid_enabled);
    }
    *frame = st.saved_frames[0];
    frame.rax = SYSD_WAKE_RING2_FAULTED;
    true
}
