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
