//! Thin x86_64 CPL3 hardware context-switching glue around `os_tcb::sched::ProcessSlotController`
//! (`#![cfg(target_os = "none")]`).
//!
//! Pure slot state, EEVDF `vtime_ticks` selection, focus arbitration, and Domain A snapshot
//! projection live in zero-unsafe `os-tcb::sched::ProcessSlotController`; this module keeps only
//! `TrapFrame` staging, `PerCpuArea` stamping, and `CR3`/`INVPCID` hardware transitions.

#![cfg(target_os = "none")]

use core::ops::{Deref, DerefMut};

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::{
    SYSD_WAKE_DAEMON_FAULT, SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_RING2_FAULTED,
};
use os_abi::constants::{
    KERN_TAG_KERNEL_DRIVER_FAULT_CONTAINED, KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED,
    KERN_TAG_KERNEL_RING2_FAULT_RECOVERED, KERN_USER_RFLAGS_IRQ_ENABLED,
};
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::context::{XSaveArea832, restore_user_fpu_state, save_user_fpu_state};
use os_arch_x86_64::cpu::{PerCpuArea, USER_CS_SEL, USER_DS_SEL, write_cr3_with_pcid};
use os_arch_x86_64::mm::pcid::{
    INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL, INVPCID_TYPE_SINGLE_CTX, PcidPool, invpcid_hw,
};
use os_arch_x86_64::trap::{TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame, signal_cpl3_selftest_complete};
use os_tcb::sched::{
    MAX_PROCESS_SLOTS, ProcessSlotCold, ProcessSlotController, ProcessSlotHot, ProcessSlotState,
};

pub use os_tcb::sched::{SLOT_BLKDRV, SLOT_CONSOLE, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD};

pub const MAX_CPL3_SLOTS: usize = MAX_PROCESS_SLOTS;
pub const WAKE_KEEP_RAX: u64 = u64::MAX;

#[repr(C, align(64))]
pub struct Cpl3ProcessTable<const N: usize = MAX_CPL3_SLOTS> {
    pub ctrl: ProcessSlotController<N>,
    pub active: bool,
    pub pcid_enabled: bool,
    pub invpcid_enabled: bool,
    pub xsaveopt_enabled: bool,
    pub logged_escalation_blocked: bool,
    pub logged_watchdog_ok: bool,
    pub logged_timer_preempt_ok: bool,
    pub exit_reconcile_spins: u8,
    pub pcid_pool: PcidPool,
    pub xcr0_user_mask: u64,
    pub kernel_pml4_phys: u64,
    pub input_poll_tick: u64,
    pub last_sysd_watchdog_tick: u64,
    pub input_return_slot: usize,
    pub gpu_return_slot: usize,
    pub gpu_return_rax: u64,
    pub vspace_cpu_masks: [u64; N],
    pub saved_frames: [TrapFrame; N],
    pub saved_xsave: [XSaveArea832; N],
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
            xsaveopt_enabled: false,
            xcr0_user_mask: 0,
            kernel_pml4_phys: 0,
            ctrl: ProcessSlotController::new_zero(),
            vspace_cpu_masks: [0; N],
            saved_frames: [TrapFrame::ZERO; N],
            saved_xsave: [XSaveArea832::ZERO; N],
            input_poll_tick: 0,
            last_sysd_watchdog_tick: 0,
            input_return_slot: 0,
            gpu_return_slot: 0,
            gpu_return_rax: 0,
            logged_escalation_blocked: false,
            logged_watchdog_ok: false,
            logged_timer_preempt_ok: false,
            exit_reconcile_spins: 0,
            pcid_pool: PcidPool::ZERO,
        }
    }

    /// Allocate a fresh monotonic 12-bit hardware PCID (`1..=4095`) for a newly installed or
    /// recycled user address space, triggering a global non-global TLB flush on 12-bit wraparound.
    #[cold]
    #[inline(never)]
    pub fn assign_fresh_pcid(&mut self, slot_idx: usize) -> u16 {
        if !self.pcid_enabled || slot_idx >= N {
            return (slot_idx as u16) + 1;
        }
        let (pcid, wrapped) = self
            .pcid_pool
            .allocate()
            .unwrap_or(((slot_idx as u16) + 1, true));
        if wrapped {
            self.ctrl.flush_slot_mask = u64::MAX;
            if self.invpcid_enabled {
                // SAFETY: CPL0 global non-global PCID epoch flush on 12-bit PCID pool wraparound.
                let _ = unsafe { invpcid_hw(INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL, 0, 0) };
            }
        }
        self.ctrl.hot[slot_idx].asid = pcid;
        pcid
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
            init_clean_xsave_area(&mut self.saved_xsave[slot_idx]);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn reset_slot_frame(&mut self, slot_idx: usize, new_state: ProcessSlotState) {
        if slot_idx < N && self.ctrl.hot[slot_idx].root_table_phys != 0 {
            self.ctrl.hot[slot_idx].state = new_state;
            write_initial_user_frame(&mut self.saved_frames[slot_idx], &self.ctrl.cold[slot_idx]);
            init_clean_xsave_area(&mut self.saved_xsave[slot_idx]);
            self.ctrl.flush_slot_mask |= 1u64 << (slot_idx as u32);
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
        let prev_slot = self.ctrl.active_slot;
        let needs_flush = self.ctrl.record_switch_to(next_slot);
        let cpu_bit = 1u64 << (crate::boot::arch_bringup::current_cpu_id() & 63);
        self.vspace_cpu_masks[next_slot] |= cpu_bit;
        let target = self.ctrl.hot[next_slot];
        stamp_percpu_slot(percpu, &target);
        // SAFETY: `target.root_table_phys` was W^X audited by `os-boot-uefi` with shared higher-half kernel;
        // `CR4.PCIDE` and `CR4.OSFXSR`/`OSXSAVE` were activated by `enable_cpu_security_and_pat`.
        unsafe {
            let pcid = if self.pcid_enabled { target.asid } else { 0 };
            let preserve_tlb = if self.pcid_enabled && needs_flush && self.invpcid_enabled {
                let _ = invpcid_hw(INVPCID_TYPE_SINGLE_CTX, pcid, 0);
                true
            } else {
                self.pcid_enabled && !needs_flush
            };
            write_cr3_with_pcid(target.root_table_phys, pcid, preserve_tlb);
            if prev_slot != next_slot {
                restore_user_fpu_state(&raw const self.saved_xsave[next_slot], self.xcr0_user_mask);
            }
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
        if current_slot < N && current_slot != next_slot {
            // SAFETY: `saved_xsave[current_slot]` is 64 B aligned writable `.bss`; CR4/XCR0 configured at boot.
            unsafe {
                save_user_fpu_state(
                    &raw mut self.saved_xsave[current_slot],
                    self.xcr0_user_mask,
                    self.xsaveopt_enabled,
                );
            }
        }
        self.activate_slot(frame, next_slot, wake_rax, percpu);
    }
}

/// Reset a slot's 64 B aligned FPU/SSE/AVX save area to clean x86_64 defaults (`FCW=0x037F`, `MXCSR=0x1F80`).
#[cold]
#[inline(never)]
pub fn init_clean_xsave_area(dst: &mut XSaveArea832) {
    // SAFETY: `XSaveArea832` is plain `[u8; 832]` bytes; zeroing clears all XMM/YMM & XSTATE_BV.
    unsafe { core::ptr::write_bytes(dst, 0, 1) };
    dst.bytes[0] = 0x7F;
    dst.bytes[1] = 0x03;
    dst.bytes[24] = 0x80;
    dst.bytes[25] = 0x1F;
}

#[cold]
#[inline(never)]
pub fn write_initial_user_frame(dst: &mut TrapFrame, meta: &ProcessSlotCold) {
    // SAFETY: `TrapFrame` is `#[repr(C)]` plain integer registers; all-zeros matches `TrapFrame::ZERO`.
    unsafe { core::ptr::write_bytes(dst, 0, 1) };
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
    percpu: &PerCpuArea,
) {
    crate::ipc::portal_bridge::record_security_violation(
        percpu.active_domain_id,
        percpu.active_pid,
        frame.rax as u32,
    );
    if !st.logged_escalation_blocked {
        st.logged_escalation_blocked = true;
        crate::boot::arch_bringup::log_com1(KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED);
    }
    frame.rax = u64::MAX;
}

#[cold]
#[inline(never)]
pub(crate) fn release_user_slot_ephemeral(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot_idx: usize,
    pid: u16,
) {
    if pid != 0 {
        let _ = crate::ipc::portal_bridge::teardown_ring2_terminal(pid);
    }
    crate::mm::demand_paging::teardown_slot(st, slot_idx);
    crate::proc::waitset::clear_slot(slot_idx);
}

#[cold]
#[inline(never)]
pub(crate) fn contain_cpl3_fault_inner(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &mut TrapFrame,
    percpu: &mut PerCpuArea,
) -> bool {
    if !st.active || !frame.from_user_mode() || st.active_slot >= MAX_CPL3_SLOTS {
        return false;
    }
    let active = st.active_slot;
    let cr2 = if frame.vector == 14 {
        // SAFETY: Reading `CR2` inside CPL0 `#PF` exception handler has no side effects.
        let v = unsafe {
            let mut r: u64;
            core::arch::asm!("mov {}, cr2", out(reg) r, options(nomem, nostack, preserves_flags));
            r
        };
        if st.is_user_workload_slot(active)
            && crate::mm::demand_paging::try_handle_user_page_fault(st, active, v, frame.error_code)
        {
            return true;
        }
        v
    } else {
        0
    };
    let fault_cr2 = cr2;
    st.cold[active].fault_count = st.cold[active].fault_count.wrapping_add(1);
    let realm = percpu.active_realm;
    let is_drv = realm == ProcessRealm::DriverHost as u8;
    let is_daemon = realm == ProcessRealm::SystemDaemon as u8;
    let is_sys = is_drv || is_daemon;
    if !is_sys && !os_tcb::sched::is_user_workload_realm(realm) {
        return false;
    }
    crate::ipc::rescue_io::publish_cpl3_fault_diag(is_sys, percpu, active, frame, fault_cr2);
    let (wake, tag) = if is_sys {
        let w = if is_drv {
            crate::drivers::driver_slots::crash_driver_slot(st, active, frame.vector as u32);
            SYSD_WAKE_DRIVER_FAULT
        } else {
            crate::drivers::vtd_blk::revoke_blk_owner_slot(active, st.hot[active].root_table_phys);
            st.record_slot_fault(active, true);
            SYSD_WAKE_DAEMON_FAULT
        };
        crate::proc::waitset::clear_slot(active);
        crate::ipc::portal_bridge::push_domain_upcall(
            os_abi::upcall_abi::KernelUpcallKind::DomainFault,
            percpu.active_domain_id,
            percpu.active_pid,
            frame.vector as u32,
        );
        (w, KERN_TAG_KERNEL_DRIVER_FAULT_CONTAINED)
    } else {
        release_user_slot_ephemeral(st, active, percpu.active_pid);
        st.reset_slot_frame(active, ProcessSlotState::Runnable);
        (
            SYSD_WAKE_RING2_FAULTED,
            KERN_TAG_KERNEL_RING2_FAULT_RECOVERED,
        )
    };
    crate::boot::arch_bringup::log_com1(tag);
    st.activate_slot(frame, SLOT_SYSD, wake, percpu);
    true
}
