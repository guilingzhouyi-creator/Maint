//! Thin x86_64 CPL3 hardware context-switching glue around `os_tcb::sched::ProcessSlotController`
//! (`#![cfg(target_os = "none")]`).
//!
//! Pure slot state, EEVDF `vtime_ticks` selection, focus arbitration, and Domain A snapshot
//! projection live in zero-unsafe `os-tcb::sched::ProcessSlotController`; this module keeps only
//! `TrapFrame` staging, `PerCpuArea` stamping, and `CR3`/`INVPCID` hardware transitions.

#![cfg(target_os = "none")]

use core::ops::{Deref, DerefMut};

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED, KERN_USER_RFLAGS_IRQ_ENABLED};
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::cpu::{PerCpuArea, USER_CS_SEL, USER_DS_SEL, write_cr3_with_pcid};
use os_arch_x86_64::mm::pcid::{INVPCID_TYPE_SINGLE_CTX, invpcid_hw};
use os_arch_x86_64::trap::{TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame, signal_cpl3_selftest_complete};
use os_tcb::sched::{
    MAX_PROCESS_SLOTS, ProcessSlotCold, ProcessSlotController, ProcessSlotHot, ProcessSlotState,
};

pub use os_tcb::sched::{SLOT_BLKDRV, SLOT_CONSOLE, SLOT_INPUTDRV, SLOT_SYSD};

pub const MAX_CPL3_SLOTS: usize = MAX_PROCESS_SLOTS;
pub const WAKE_KEEP_RAX: u64 = u64::MAX;

pub struct Cpl3ProcessTable<const N: usize = MAX_CPL3_SLOTS> {
    pub active: bool,
    pub pcid_enabled: bool,
    pub invpcid_enabled: bool,
    pub kernel_pml4_phys: u64,
    pub ctrl: ProcessSlotController<N>,
    pub saved_frames: [TrapFrame; N],
    pub logged_escalation_blocked: bool,
    pub logged_watchdog_ok: bool,
    pub logged_timer_preempt_ok: bool,
}

impl<const N: usize> Deref for Cpl3ProcessTable<N> {
    type Target = ProcessSlotController<N>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.ctrl
    }
}

impl<const N: usize> DerefMut for Cpl3ProcessTable<N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ctrl
    }
}

impl<const N: usize> Cpl3ProcessTable<N> {
    pub const fn new_empty() -> Self {
        Self {
            active: false,
            pcid_enabled: false,
            invpcid_enabled: false,
            kernel_pml4_phys: 0,
            ctrl: ProcessSlotController::new_zero(),
            saved_frames: [TrapFrame::ZERO; N],
            logged_escalation_blocked: false,
            logged_watchdog_ok: false,
            logged_timer_preempt_ok: false,
        }
    }

    #[cold]
    #[inline(never)]
    pub fn install_slot(
        &mut self,
        slot_idx: usize,
        desc: &InitUserProcessDesc,
        default_id: u8,
        default_realm: ProcessRealm,
        initial_state: ProcessSlotState,
    ) {
        if self
            .ctrl
            .install_slot(slot_idx, desc, default_id, default_realm, initial_state)
        {
            write_initial_user_frame(&mut self.saved_frames[slot_idx], &self.ctrl.cold[slot_idx]);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn reset_slot_frame(&mut self, slot_idx: usize, new_state: ProcessSlotState) {
        if slot_idx < N && self.ctrl.hot[slot_idx].root_table_phys != 0 {
            self.ctrl.hot[slot_idx].state = new_state;
            write_initial_user_frame(&mut self.saved_frames[slot_idx], &self.ctrl.cold[slot_idx]);
            self.ctrl.flush_slot_mask |= 1u8 << (slot_idx as u8);
        }
    }

    #[inline(never)]
    pub fn activate_slot(
        &mut self,
        frame: &mut TrapFrame,
        next_slot: usize,
        wake_rax: u64,
        percpu: &mut PerCpuArea,
    ) {
        if next_slot >= N {
            return;
        }
        let needs_flush = self.ctrl.record_switch_to(next_slot);
        let target = self.ctrl.hot[next_slot];
        stamp_percpu_slot(percpu, &target);
        // SAFETY: `target.root_table_phys` was W^X audited by `os-boot-uefi` with shared higher-half kernel;
        // `CR4.PCIDE` was activated by `enable_cpu_security_and_pat` whenever `self.pcid_enabled` is true.
        unsafe {
            let pcid = if self.pcid_enabled { target.asid } else { 0 };
            let preserve_tlb = if self.pcid_enabled && needs_flush && self.invpcid_enabled {
                let _ = invpcid_hw(INVPCID_TYPE_SINGLE_CTX, pcid, 0);
                true
            } else {
                self.pcid_enabled && !needs_flush
            };
            write_cr3_with_pcid(target.root_table_phys, pcid, preserve_tlb);
        }
        *frame = self.saved_frames[next_slot];
        if wake_rax != WAKE_KEEP_RAX {
            frame.rax = wake_rax;
        }
        frame.vector = TRAP_VECTOR_SYSCALL_SWITCH;
    }

    #[inline(never)]
    pub fn switch_to_slot(
        &mut self,
        frame: &mut TrapFrame,
        next_slot: usize,
        wake_rax: u64,
        percpu: &mut PerCpuArea,
    ) {
        let current_slot = self.ctrl.active_slot;
        if let Some(saved) = self.saved_frames.get_mut(current_slot) {
            *saved = *frame;
        }
        self.activate_slot(frame, next_slot, wake_rax, percpu);
    }
}

#[cold]
#[inline(never)]
pub fn write_initial_user_frame(dst: &mut TrapFrame, meta: &ProcessSlotCold) {
    *dst = TrapFrame::ZERO;
    dst.rdi = meta.shm_portal_vaddr;
    dst.vector = TRAP_VECTOR_SYSCALL_SWITCH;
    dst.rip = meta.entry_vaddr;
    dst.cs = USER_CS_SEL as u64;
    dst.rflags = KERN_USER_RFLAGS_IRQ_ENABLED;
    dst.rsp = meta.stack_top_vaddr;
    dst.ss = USER_DS_SEL as u64;
}

pub fn stamp_percpu_slot(percpu: &mut PerCpuArea, slot: &ProcessSlotHot) {
    percpu.active_pml4_phys = slot.root_table_phys;
    percpu.active_asid = slot.asid;
    percpu.active_pid = slot.pid;
    percpu.active_realm = slot.realm;
    percpu.active_domain_id = slot.domain_id;
}

#[cold]
#[inline(never)]
pub(crate) fn exit_to_kernel_start(k_pml4: u64, code: u64) {
    // SAFETY: Restoring validated kernel higher-half PML4 at CPL0 and returning cleanly to `_start`.
    unsafe {
        write_cr3_with_pcid(k_pml4, 0, false);
        signal_cpl3_selftest_complete(code);
    }
}

#[cold]
#[inline(never)]
pub(crate) fn reject_escalation(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &mut TrapFrame,
    caller_domain: u32,
    caller_pid: u16,
    op_code: u32,
) {
    crate::ipc::portal_bridge::record_security_violation(caller_domain, caller_pid, op_code);
    if !st.logged_escalation_blocked {
        st.logged_escalation_blocked = true;
        crate::boot::arch_bringup::log_com1(KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED);
    }
    frame.rax = u64::MAX;
}
