//! Multi-CPL3 CR3/ASID context switcher, syscall realm enforcement, and fault containment.

#![cfg(target_os = "none")]

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::SYSD_WAKE_WATCHDOG_TICK;
use os_abi::constants::KERN_TAG_KERNEL_TIMER_PREEMPT_OK;
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::proc_snapshot_ext::KernelProcessTableExtSlots;
use os_arch_x86_64::cpu::{CpuFeatures, PerCpuArea, write_cr3_with_pcid};
use os_arch_x86_64::trap::TrapFrame;
use os_tcb::sched::ProcessSlotState;

use crate::boot::arch_bringup::log_com1;
use crate::drivers::driver_slots::{register_boot_drivers, revoke_all_drivers};
use crate::ipc::portal_bridge as console_bridge;
use crate::mm::demand_paging;
use crate::proc::cpl3_table::{
    Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_CONSOLE, SLOT_SYSD, WAKE_KEEP_RAX,
    contain_cpl3_fault_inner, stamp_percpu_slot,
};
use crate::proc::waitset;

struct ProcTableBundle {
    table: Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    lifecycle: core::mem::MaybeUninit<crate::proc::proc_lifecycle::ProcLifecycleState>,
}
static mut PROC_TABLE: ProcTableBundle = ProcTableBundle {
    table: Cpl3ProcessTable::new_empty(),
    lifecycle: core::mem::MaybeUninit::zeroed(),
};
#[inline(always)]
pub(crate) fn proc_table_ptr() -> *mut Cpl3ProcessTable<MAX_CPL3_SLOTS> {
    // SAFETY: Projects raw pointer into `.bss` `PROC_TABLE.table`.
    unsafe { core::ptr::addr_of_mut!((*(&raw mut PROC_TABLE)).table) }
}
#[inline]
pub(crate) fn proc_lifecycle_mut() -> &'static mut crate::proc::proc_lifecycle::ProcLifecycleState {
    // SAFETY: Single-BSP Ring 0 boot/syscall context has exclusive mutable access; `.bss` zeroed.
    unsafe { &mut *core::ptr::addr_of_mut!((*(&raw mut PROC_TABLE)).lifecycle).cast() }
}
/// Configure N-slot CPL3 process table (`SYSD.ELF`, `CONSOLE.ELF`, optional `BLKDRV.ELF`).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment, clippy::missing_safety_doc)]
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
        st.xsaveopt_enabled = feats.has_xsaveopt();
        st.xcr0_user_mask = os_arch_x86_64::cpu::compute_xcr0_user_mask(feats);
        st.flush_slot_mask = 0b111;
        st.active_slot = SLOT_SYSD;
        st.vspace_cpu_masks[SLOT_SYSD] = 1u64;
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
            st.set_slot_identity(
                SLOT_CONSOLE,
                os_abi::service_identity::CanonicalUnitId::UiDesktop,
                0,
            );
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
        crate::proc::proc_lifecycle::init_ring1_trusted_overlay(
            sysd_desc.page_table_root_phys,
            console_desc.page_table_root_phys,
        );
        // Register lazy-backed 256 KiB RW+NX user scratch VMA above CONSOLE stack.
        let _vma_ok = demand_paging::register_user_scratch_vma(
            SLOT_CONSOLE,
            st.hot[SLOT_CONSOLE].domain_id as u16,
        );
        stamp_percpu_slot(percpu, &st.hot[SLOT_SYSD]);
        // Load clean initial FPU/SSE/AVX state for `SLOT_SYSD` so it never inherits dirty
        // UEFI/bootloader XMM/MXCSR registers and primes `XRSTOR_INFO` for `xsaveopt64`.
        os_arch_x86_64::context::restore_user_fpu_state(
            &raw const st.saved_xsave[SLOT_SYSD],
            st.xcr0_user_mask,
        );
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

#[cold]
fn sample_active_ring2_leaks(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
    let tick_lo = st.timer_irq_count as u32;
    let mut si = 1usize;
    while si < MAX_CPL3_SLOTS {
        let h = st.hot[si];
        if h.root_table_phys != 0
            && h.state == ProcessSlotState::Runnable
            && os_tcb::sched::is_user_workload_realm(h.realm)
        {
            let v = crate::mm::mem_domain::on_slot_mem_transition(
                (si as u64) | (4u64 << 8) | (u64::from(h.pid) << 16),
                st.cold[si].committed_pages,
                st.exit_latch.generations[si],
                tick_lo,
            );
            let bit = os_abi::service_identity::UNIT_HEALTH_LEAK_SUSPECT;
            st.cold[si].health_flags =
                (st.cold[si].health_flags & !bit) | if v >= 2 { bit } else { 0 };
        }
        si += 1;
    }
    console_bridge::record_mem_event(os_abi::mem_monitor::KernelMemEventKind::Periodic);
}

/// Preempt Ring 2 `CONSOLE.ELF` on hardware LAPIC Vector `0x20` IRQ when its time slice expires.
pub fn on_hardware_timer_irq(frame: &mut TrapFrame, percpu: &mut PerCpuArea) {
    // SAFETY: Single-core BSP interrupt handler (`IF=0` via IDT interrupt gate).
    let st = unsafe { &mut (*(&raw mut PROC_TABLE)).table };
    if !st.active {
        return;
    }
    let pushed = console_bridge::pump_input_events();
    waitset::on_timer_tick();
    if pushed > 0 {
        let fslot = st.focused_user_slot;
        st.boost_interactive_slot(fslot);
        waitset::broadcast_input();
    }
    st.timer_irq_count = st.timer_irq_count.wrapping_add(1);
    let sample_mem = (st.timer_irq_count & os_abi::constants::MEM_MONITOR_SAMPLE_TICK_MASK) == 0;
    let active = st.active_slot;
    if st.is_user_workload_slot(active)
        && let Some(h) = st.hot.get_mut(active)
        && h.sched_class != 0
    {
        h.vtime_ticks = h.vtime_ticks.wrapping_add(1);
        h.slice_ticks = h.slice_ticks.wrapping_add(1);
        if h.slice_ticks >= u32::from(h.quantum_ticks.max(1)) {
            if !st.logged_timer_preempt_ok {
                st.logged_timer_preempt_ok = true;
                log_com1(KERN_TAG_KERNEL_TIMER_PREEMPT_OK);
            }
            st.preempt_switches = st.preempt_switches.wrapping_add(1);
            let (tgt, wake) = st
                .pick_next_eevdf_user_slot(active)
                .map_or((SLOT_SYSD, SYSD_WAKE_WATCHDOG_TICK), |s| (s, WAKE_KEEP_RAX));
            if tgt == SLOT_SYSD {
                st.last_sysd_watchdog_tick = st.timer_irq_count;
            }
            st.switch_to_slot(frame, tgt, wake, percpu);
        }
    }
    if sample_mem {
        sample_active_ring2_leaks(st);
    }
}

/// Publish installed Ring 0 + CPL3 slots (`0..16`) into Domain A + Domain B process snapshot and `rt[0..3]`.
#[inline(never)]
pub fn publish_process_table_snapshot(
    tick_seq: u64,
    blocked_mask: u64,
    dst: &KernelProcessTableSnapshot,
    ext: Option<&KernelProcessTableExtSlots>,
    rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry,
) -> (u64, u32) {
    // SAFETY: Single-core BSP read of `.bss` `PROC_TABLE` inside Ring 0 telemetry publication.
    let st = unsafe { &*core::ptr::addr_of!((*(&raw const PROC_TABLE)).table) };
    if !st.active {
        return (0, 0);
    }
    rt.store_word(0, st.timer_irq_count);
    rt.store_word(1, st.preempt_switches);
    rt.store_word(2, st.voluntary_yields);
    let q_ticks = st.hot[st.focused_user_slot & (MAX_CPL3_SLOTS - 1)]
        .quantum_ticks
        .max(1);
    let w22 = u64::from(st.sched_wakeup_boosts)
        | (u64::from(q_ticks) << 32)
        | (u64::from(st.sched_profile) << 40)
        | (u64::from(st.idle_hlt_cycles) << 48);
    rt.store_word(22, w22);
    st.publish_process_snapshot_with_waitset_ext(tick_seq, blocked_mask, dst, ext)
}

#[cold]
pub fn contain_cpl3_fault(frame: &mut TrapFrame, percpu: &mut PerCpuArea) -> bool {
    // SAFETY: Single-core BSP exception handler.
    contain_cpl3_fault_inner(
        unsafe { &mut (*(&raw mut PROC_TABLE)).table },
        frame,
        percpu,
    )
}

// ── Consolidated Submodule: `cpl3_table` ─────────────────────────────────────
/// Thin x86_64 CPL3 hardware context-switching glue around `os_tcb::sched::ProcessSlotController`
/// (`#![cfg(target_os = "none")]`).
///
/// Pure slot state, EEVDF `vtime_ticks` selection, focus arbitration, and Domain A snapshot
/// projection live in zero-unsafe `os-tcb::sched::ProcessSlotController`; this module keeps only
/// `TrapFrame` staging, `PerCpuArea` stamping, and `CR3`/`INVPCID` hardware transitions.
pub mod cpl3_table {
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
    use os_arch_x86_64::mm::pcid::{INVPCID_TYPE_SINGLE_CTX, PcidPool, invpcid_hw};
    use os_arch_x86_64::trap::{
        TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame, signal_cpl3_selftest_complete,
    };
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

        /// Allocate a fresh monotonic 12-bit hardware PCID (`1..=4095`) disjoint from all live
        /// slots (`SLOT_SYSD`, boot slots, and active dynamic slots), broadcasting a full SMP
        /// non-global TLB shootdown across all online cores on 12-bit pool wraparound.
        #[cold]
        #[inline(never)]
        pub fn assign_fresh_pcid(&mut self, slot_idx: usize) -> u16 {
            if !self.pcid_enabled || slot_idx >= N {
                return (slot_idx as u16) + 1;
            }
            let mut chosen = (slot_idx as u16) + 1;
            let mut wrapped_any = false;
            let mut attempts = 0usize;
            while attempts <= usize::from(os_arch_x86_64::mm::pcid::MAX_PCID) {
                let (cand, wrapped) = self
                    .pcid_pool
                    .allocate()
                    .unwrap_or(((slot_idx as u16) + 1, true));
                wrapped_any |= wrapped;
                let mut collision = false;
                let mut j = 0usize;
                while j < N {
                    if j != slot_idx
                        && self.ctrl.hot[j].root_table_phys != 0
                        && self.ctrl.hot[j].asid == cand
                    {
                        collision = true;
                        break;
                    }
                    j += 1;
                }
                if !collision {
                    chosen = cand;
                    break;
                }
                attempts += 1;
            }
            if wrapped_any {
                self.ctrl.flush_slot_mask = u64::MAX;
                let _ = crate::boot::smp::shootdown_all_online_cpus(0);
            }
            self.ctrl.hot[slot_idx].asid = chosen;
            chosen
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
                write_initial_user_frame(
                    &mut self.saved_frames[slot_idx],
                    &self.ctrl.cold[slot_idx],
                );
                init_clean_xsave_area(&mut self.saved_xsave[slot_idx]);
            }
        }

        #[cold]
        #[inline(never)]
        pub fn reset_slot_frame(&mut self, slot_idx: usize, new_state: ProcessSlotState) {
            if slot_idx < N && self.ctrl.hot[slot_idx].root_table_phys != 0 {
                self.ctrl.hot[slot_idx].state = new_state;
                write_initial_user_frame(
                    &mut self.saved_frames[slot_idx],
                    &self.ctrl.cold[slot_idx],
                );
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
                    restore_user_fpu_state(
                        &raw const self.saved_xsave[next_slot],
                        self.xcr0_user_mask,
                    );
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
                && crate::mm::demand_paging::try_handle_user_page_fault(
                    st,
                    active,
                    v,
                    frame.error_code,
                )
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
                crate::drivers::vtd_blk::revoke_blk_owner_slot(
                    active,
                    st.hot[active].root_table_phys,
                );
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
}
