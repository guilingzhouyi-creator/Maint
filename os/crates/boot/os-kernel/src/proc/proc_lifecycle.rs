//! Ultra-compact Ring 0 dynamic CPL3 process instantiation & Zero-on-Free reclamation (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::arch_port::FrameId;
use os_abi::boot_image_catalog::{
    ABI_BOOT_IMAGE_CATALOG_MAGIC, BOOT_IMAGE_CATALOG_CAP, BOOT_IMAGE_ID_DESKTOP, BootImageCatalog,
};
use os_abi::client_mailbox::{
    ClientControlMailbox, MAILBOX_WIN_FLAG_FOCUSED, MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_VERSION, DOMAIN_CONSOLE, KERN_BOOT_FLAG_DESKTOP_SESSION,
    KERN_BOOT_FLAG_HAS_IMAGE_CATALOG, KERN_BOOT_INFO_IMAGE_CATALOG_OFF,
    KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_RING1_CLIENT_PORTAL_BASE_VA, KERN_RING1_CLIENT_PORTAL_STRIDE, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::syscall_abi::{
    PROC_LIFECYCLE_SUBOP_REAP_SLOT, PROC_LIFECYCLE_SUBOP_SET_FOCUS,
    PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE, PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT,
};
use os_arch_x86_64::cpu::write_cr3_with_pcid;
use os_arch_x86_64::trap::TrapFrame;
use os_arch_x86_64::user_vspace::{map_run, spawn_user_image_vspace, unmap_ring1_client_portal};
use os_tcb::mm::{PROC_PAGE_LEDGER_CAP, ProcessPageLedger};
use os_tcb::sched::{ProcessSlotCold, ProcessSlotHot, ProcessSlotState, SLOT_SYSD};

use crate::ipc::portal_bridge as console_bridge;
use crate::mm::{demand_paging, mem_domain};
use crate::proc::cpl3_table::{Cpl3ProcessTable, MAX_CPL3_SLOTS, write_initial_user_frame};

pub(crate) struct ProcLifecycleState {
    pub(crate) catalog_valid: bool,
    pub(crate) desktop_boot_session: bool,
    pub(crate) next_pid: u16,
    pub(crate) catalog: BootImageCatalog,
    pub(crate) ledgers: [ProcessPageLedger<PROC_PAGE_LEDGER_CAP>; MAX_CPL3_SLOTS],
}

/// Read and validate `BootImageCatalog` from `boot_info_ptr + KERN_BOOT_INFO_IMAGE_CATALOG_OFF`.
#[cold]
pub fn init_boot_image_catalog(boot_info_ptr: u64, boot_flags: u64) {
    let lc = crate::proc::context_switch::proc_lifecycle_mut();
    lc.next_pid = 16;
    lc.desktop_boot_session = (boot_flags & KERN_BOOT_FLAG_DESKTOP_SESSION) != 0;
    if (boot_flags & KERN_BOOT_FLAG_HAS_IMAGE_CATALOG) == 0 || boot_info_ptr == 0 {
        return;
    }
    // SAFETY: Bootloader wrote a 336 B `BootImageCatalog` at `boot_info + 3712` within the 4 KiB page.
    let cat = unsafe {
        core::ptr::read_unaligned(
            boot_info_ptr.wrapping_add(KERN_BOOT_INFO_IMAGE_CATALOG_OFF) as *const BootImageCatalog
        )
    };
    if cat.magic == ABI_BOOT_IMAGE_CATALOG_MAGIC
        && cat.abi_version == ABI_VERSION
        && usize::from(cat.entry_count) <= BOOT_IMAGE_CATALOG_CAP
    {
        lc.catalog = cat;
        lc.catalog_valid = true;
    }
}

#[inline]
#[must_use]
pub fn is_desktop_boot_session() -> bool {
    crate::proc::context_switch::proc_lifecycle_mut().desktop_boot_session
}

/// Allocate and map Ring 1's exclusive 256 KiB `TrustedOverlaySurface` strictly into `sysd_pml4`.
#[cold]
pub fn init_ring1_trusted_overlay(sysd_pml4: u64) {
    let hhdm = mem_domain::hhdm_offset();
    let pages = os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PAGES;
    let Ok(base) =
        mem_domain::alloc_contiguous_zeroed_frames_for(os_abi::constants::DOMAIN_GOV, pages)
    else {
        return;
    };
    let rw =
        u32::from(os_abi::constants::KERN_PAGE_PERM_READ | os_abi::constants::KERN_PAGE_PERM_WRITE);
    if map_run(
        hhdm,
        sysd_pml4,
        os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_VA,
        base.0,
        (pages as u32) | (rw << 16),
        &mut crate::drivers::vtd_blk::alloc_kernel_frame,
    )
    .is_ok()
    {
        console_bridge::register_trusted_overlay(hhdm.wrapping_add(base.0));
    }
}

/// Immediately invalidate `SLOT_SYSD`'s TLB after mutating `sysd_pml4` while executing in `SYSD`.
#[cold]
#[inline(never)]
fn flush_sysd_tlb_now(sysd_pml4: u64, pcid_enabled: bool) {
    if sysd_pml4 == 0 {
        return;
    }
    let pcid = if pcid_enabled {
        (SLOT_SYSD as u16) + 1
    } else {
        0
    };
    // SAFETY: `sysd_pml4` is the active validated Ring 1 PML4 root; reloading CR3 with `no_flush=false`
    // flushes stale entries for the current `SLOT_SYSD` before `SYSRET`.
    unsafe {
        write_cr3_with_pcid(sysd_pml4, pcid, false);
    }
}

#[cold]
fn cleanup_ledger(lc: &mut ProcLifecycleState, sysd_pml4: u64, slot_idx: usize) -> usize {
    let ledger = &mut lc.ledgers[slot_idx];
    unmap_ring1_client_portal(
        mem_domain::hhdm_offset(),
        sysd_pml4,
        ledger.ring1_portal_va,
        usize::from(ledger.ring1_portal_pages),
    );
    ledger.drain_all(mem_domain::free_and_scrub_frame_for)
}

#[cold]
fn spawn_from_image(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    lc: &mut ProcLifecycleState,
    frame: &TrapFrame,
) -> u64 {
    if !lc.catalog_valid {
        return u64::MAX;
    }
    let image_id = frame.rsi as u16;
    let realm =
        ProcessRealm::from_u8((frame.rsi >> 16) as u8).unwrap_or(ProcessRealm::UserApplication);
    let Some(&entry) = lc.catalog.find(image_id) else {
        return u64::MAX;
    };
    let Some(slot_idx) = st.find_free_user_slot(((frame.rdx >> 16) & 0xFFFF) as usize) else {
        return u64::MAX;
    };
    let hhdm = mem_domain::hhdm_offset();
    let (domain_a_phys, surf_bytes, _) = console_bridge::boot_portal_geometry();
    if hhdm == 0 || domain_a_phys == 0 {
        return u64::MAX;
    }
    let priv_pages = 14usize.saturating_add((surf_bytes as usize).div_ceil(ABI_PAGE_BYTES).max(1));
    let dom = entry.domain_id.max(DOMAIN_CONSOLE);
    let Ok(priv_base) = mem_domain::alloc_contiguous_zeroed_frames_for(dom, priv_pages) else {
        return u64::MAX;
    };
    let r1_va = KERN_RING1_CLIENT_PORTAL_BASE_VA
        .wrapping_add((slot_idx as u64).wrapping_mul(KERN_RING1_CLIENT_PORTAL_STRIDE));
    let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
    let ledger = &mut lc.ledgers[slot_idx];
    ledger.domain_id = dom;
    ledger.ring1_portal_va = r1_va;
    ledger.ring1_portal_pages = 16;
    ledger.set_contiguous_range(priv_base.0, priv_pages as u16);
    let mut alloc_fn = || -> Result<FrameId, os_abi::error::KernelErrorCode> {
        let f = mem_domain::alloc_zeroed_frame_for(dom)?;
        if let Err(e) = lc.ledgers[slot_idx].push(f) {
            let _ = mem_domain::free_and_scrub_frame_for(dom, f);
            return Err(e);
        }
        Ok(f)
    };
    let Some((pml4, stack_top, instance_gen)) = spawn_user_image_vspace(
        hhdm,
        st.kernel_pml4_phys,
        sysd_pml4,
        domain_a_phys,
        priv_base.0,
        priv_pages,
        r1_va,
        &entry,
        &mut alloc_fn,
    )
    .ok()
    .and_then(|(p, s)| {
        st.exit_latch
            .arm_slot_generation(slot_idx)
            .map(|g| (p, s, g))
    }) else {
        let _ = cleanup_ledger(lc, sysd_pml4, slot_idx);
        return u64::MAX;
    };
    let pid = lc.next_pid.max(16);
    lc.next_pid = pid.wrapping_add(1).max(16);
    let client_va = hhdm.wrapping_add(priv_base.0).wrapping_sub(8_192);
    let win_rect = DirtyRect {
        x: frame.r10 as u16,
        y: (frame.r10 >> 16) as u16,
        width: (frame.r10 >> 32) as u16,
        height: (frame.r10 >> 48) as u16,
    };
    let wflags = MAILBOX_WIN_FLAG_FOCUSED
        | if realm == ProcessRealm::UserApplication {
            MAILBOX_WIN_FLAG_WINDOWED
        } else {
            0
        };
    // SAFETY: `priv_base` is a freshly allocated contiguous zeroed private portal (`>= 15` pages) under HHDM.
    unsafe {
        let hb = &*(client_va.wrapping_add(KERN_CONSOLE_SHM_HEARTBEAT_OFF as u64)
            as *const StreamRenderHeartbeat);
        hb.render_epoch
            .store(1, core::sync::atomic::Ordering::Release);
        hb.watchdog_requested_epoch
            .store(1, core::sync::atomic::Ordering::Release);
        (&*(client_va.wrapping_add(KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF as u64)
            as *const ClientControlMailbox))
            .init_viewport(pid, instance_gen, win_rect, wflags, 0);
    }
    st.hot[slot_idx] = ProcessSlotHot {
        root_table_phys: pml4,
        vtime_ticks: 0,
        slice_ticks: 0,
        domain_id: u32::from(dom),
        asid: (slot_idx as u16) + 1,
        pid,
        state: ProcessSlotState::Runnable,
        sched_class: 1,
        quantum_ticks: 2,
        realm: realm as u8,
    };
    st.cold[slot_idx] = ProcessSlotCold {
        entry_vaddr: entry.entry_vaddr,
        stack_top_vaddr: stack_top,
        shm_portal_vaddr: KERN_USER_CONSOLE_SHM_VA,
        committed_pages: lc.ledgers[slot_idx].len() as u32,
        quota_pages: 512,
        fault_count: 0,
        name_len: 0,
        name: [0; 24],
    };
    st.set_slot_label(
        slot_idx,
        if image_id == BOOT_IMAGE_ID_DESKTOP {
            b"DESKTOP.ELF"
        } else {
            b"CONSOLE.ELF"
        },
    );
    write_initial_user_frame(&mut st.saved_frames[slot_idx], &st.ctrl.cold[slot_idx]);
    st.flush_slot_mask |= (1u8 << (slot_idx as u8)) | (1u8 << (SLOT_SYSD as u8));
    flush_sysd_tlb_now(sysd_pml4, st.pcid_enabled);
    let _ = console_bridge::register_client_portal(pid, client_va);
    demand_paging::register_user_rw_vma(
        slot_idx,
        os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_VA,
        os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_BYTES,
        dom,
    );
    let _ = st.set_window_focus_slot(slot_idx);
    console_bridge::record_mem_event(os_abi::mem_monitor::KernelMemEventKind::Spawn);
    u64::from(pid) | ((slot_idx as u64) << 16) | (u64::from(instance_gen) << 32)
}

/// Dispatch Ring 1-only `ClosedSyscallOp::ProcLifecycleOp` (#17).
#[cold]
#[inline(never)]
pub fn handle_proc_lifecycle_op(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &TrapFrame,
) -> u64 {
    let lc = crate::proc::context_switch::proc_lifecycle_mut();
    let slot_idx = (frame.rsi & 0xFFFF) as usize;
    match frame.rdi {
        PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE => spawn_from_image(st, lc, frame),
        PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT | PROC_LIFECYCLE_SUBOP_REAP_SLOT => {
            if slot_idx == SLOT_SYSD || slot_idx >= MAX_CPL3_SLOTS {
                return u64::MAX;
            }
            let pid = st.hot[slot_idx].pid;
            crate::proc::cpl3_table::release_user_slot_ephemeral(st, slot_idx, pid);
            if frame.rdi == PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT {
                let dom_id = st.hot[slot_idx].domain_id;
                let tick = st.timer_irq_count;
                let _ = st.latch_slot_exit_flag(
                    slot_idx,
                    pid,
                    dom_id,
                    (frame.rsi >> 16) as u16,
                    0,
                    tick,
                );
                st.hot[slot_idx].state = ProcessSlotState::Empty;
                return 0;
            }
            let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
            let freed = cleanup_ledger(lc, sysd_pml4, slot_idx);
            st.flush_slot_mask |= 1u8 << (SLOT_SYSD as u8);
            flush_sysd_tlb_now(sysd_pml4, st.pcid_enabled);
            let _ = st.teardown_slot(slot_idx, (frame.rsi >> 16) as u32);
            console_bridge::record_mem_event(os_abi::mem_monitor::KernelMemEventKind::Reap);
            freed as u64
        }
        PROC_LIFECYCLE_SUBOP_SET_FOCUS => {
            if frame.rsi == u64::MAX {
                st.cycle_window_focus_slot()
                    .map_or(0, |s| u64::from(st.hot[s].pid))
            } else if st.set_window_focus_slot(slot_idx) {
                u64::from(st.hot[slot_idx].pid)
            } else {
                u64::MAX
            }
        }
        _ => u64::MAX,
    }
}
