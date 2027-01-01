//! Ring 0 Controlled `#PF` Demand Paging Bridge (`#![cfg(target_os = "none")]`).
//!
//! Backs `os_tcb::mm::DemandPagingController` with real x86_64 4-level page-table mapping,
//! Zero-on-Alloc physical frame allocation (`mem_domain`), strict W^X validation, single-context
//! `INVPCID` flush, live `committed_pages` accounting, and deterministic Zero-on-Free teardown.

#![cfg(target_os = "none")]

use os_abi::arch_port::PagePerms;
use os_abi::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_tcb::mm::DemandPagingController;

use crate::drivers::vtd_blk::{map_run_kernel, unmap_4k_page};
use crate::mm::mem_domain;
use crate::proc::cpl3_table::{Cpl3ProcessTable, MAX_CPL3_SLOTS};

static mut DEMAND_CTRL: DemandPagingController<MAX_CPL3_SLOTS, 4, 64> =
    DemandPagingController::new();
static DEMAND_FAULTS_RESOLVED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
static DEMAND_TOTAL_MAPPED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static DEMAND_TOTAL_REJECTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Live demand-paging counters `(mapped_pages, faults_resolved, faults_rejected)`.
#[inline]
pub fn telemetry() -> (u32, u32, u32) {
    use core::sync::atomic::Ordering::Relaxed;
    (
        DEMAND_TOTAL_MAPPED.load(Relaxed),
        DEMAND_FAULTS_RESOLVED.load(Relaxed),
        DEMAND_TOTAL_REJECTED.load(Relaxed),
    )
}

/// Register the standard lazy-backed RW+NX user scratch heap VMA for `slot`.
#[cold]
pub fn register_user_scratch_vma(slot: usize, mem_domain_id: u16) -> bool {
    let ptr = &raw mut DEMAND_CTRL;
    let perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    // SAFETY: Single-BSP Ring 0 boot/lifecycle context (`IF=0`).
    unsafe {
        (*ptr)
            .register_vma(
                slot,
                os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_VA,
                os_abi::constants::USER_CONSOLE_LAZY_SCRATCH_BYTES,
                perms,
                mem_domain_id.max(1),
            )
            .is_ok()
    }
}

#[cold]
#[inline(never)]
fn unmap_and_free(
    hhdm: u64,
    pml4_phys: u64,
    page_va: u64,
    dom: u16,
    frame: os_abi::arch_port::FrameId,
) -> bool {
    if hhdm == 0
        || pml4_phys == 0
        || (unmap_4k_page(hhdm, pml4_phys, page_va)
            && crate::boot::smp::shootdown_all_online_cpus(page_va))
    {
        mem_domain::free_and_scrub_frame_for(dom, frame)
    } else {
        mem_domain::record_quarantined_frame();
        false
    }
}

/// Attempt to satisfy a CPL3 `#PF` (`vector == 14`) via VMA-checked Zero-on-Alloc demand paging.
/// Returns `true` if mapped cleanly (caller resumes CPL3 immediately); returns `false` on any
/// W^X violation, out-of-VMA access, present-page fault, or quota breach (fail-closed!).
#[cold]
pub fn try_handle_user_page_fault(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    fault_va: u64,
    err_code: u64,
) -> bool {
    let hhdm = mem_domain::hhdm_offset();
    let pml4_phys = st.hot.get(slot).map_or(0, |s| s.root_table_phys);
    if hhdm == 0 || pml4_phys == 0 {
        return false;
    }
    let ptr = &raw mut DEMAND_CTRL;
    // SAFETY: Single-BSP Ring 0 `#PF` exception gate (`IF=0`).
    let ctrl = unsafe { &mut *ptr };
    let Ok(action) = ctrl.classify_page_fault(slot, fault_va, err_code) else {
        DEMAND_TOTAL_REJECTED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return false;
    };
    let frame_phys = mem_domain::alloc_zeroed_frame_phys(action.mem_domain_id);
    if frame_phys == 0 {
        return false;
    }
    let frame = os_abi::arch_port::FrameId(frame_phys);
    let mapped = map_run_kernel(
        pml4_phys,
        action.page_va,
        frame.0,
        1u32 | (u32::from(action.perms.bits()) << 16),
    );
    if mapped
        && ctrl
            .record_mapped_page(slot, action.page_va, frame, action.mem_domain_id)
            .is_ok()
    {
        st.cold[slot].committed_pages = st.cold[slot].committed_pages.saturating_add(1);
        DEMAND_TOTAL_MAPPED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        DEMAND_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return true;
    }
    let _ = unmap_and_free(
        hhdm,
        if mapped { pml4_phys } else { 0 },
        action.page_va,
        action.mem_domain_id,
        frame,
    );
    false
}

#[cold]
#[inline(never)]
fn reclaim_slot_impl(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    max_pages: usize,
    only_zero: bool,
) -> usize {
    let Some(h) = st.hot.get(slot) else {
        return 0;
    };
    let hhdm = mem_domain::hhdm_offset();
    let pml4_phys = h.root_table_phys;
    if only_zero && (hhdm == 0 || pml4_phys == 0) {
        return 0;
    }
    let ptr = &raw mut DEMAND_CTRL;
    // SAFETY: Single-BSP Ring 0 teardown/compaction (`IF=0`), `frame.0` is valid HHDM WB-RAM.
    let freed = unsafe {
        (*ptr).reclaim_slot_pages(slot, max_pages, !only_zero, |page_va, dom, frame| {
            if only_zero {
                let p = hhdm.wrapping_add(frame.0) as *const u64;
                let (mut acc, mut i) = (0u64, 0usize);
                while i < 512 {
                    acc |= core::ptr::read(p.add(i));
                    i += 1;
                }
                if acc != 0 {
                    return false;
                }
            }
            unmap_and_free(hhdm, pml4_phys, page_va, dom, frame)
        })
    };
    if freed > 0 {
        let cur = DEMAND_TOTAL_MAPPED.load(core::sync::atomic::Ordering::Relaxed);
        DEMAND_TOTAL_MAPPED.store(
            cur.saturating_sub(freed as u32),
            core::sync::atomic::Ordering::Relaxed,
        );
        if let Some(c) = st.cold.get_mut(slot) {
            c.committed_pages = c.committed_pages.saturating_sub(freed as u32);
        }
        if only_zero {
            st.flush_slot_mask |= 1u64 << (slot as u32);
        }
    }
    freed
}

/// Scan active user slots and fold/reclaim all-zero mapped demand pages (real working-set
/// trimming while preserving VMAs so future writes cleanly demand-fault a fresh zero frame).
#[cold]
pub fn fold_zero_pages_across_slots(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    max_pages: usize,
) -> u32 {
    let (mut total_folded, mut slot) = (0usize, 1usize);
    while slot < MAX_CPL3_SLOTS && total_folded < max_pages {
        total_folded += reclaim_slot_impl(st, slot, max_pages - total_folded, true);
        slot += 1;
    }
    if total_folded > 0 {
        mem_domain::record_compaction_pass(total_folded as u32);
    }
    total_folded as u32
}

/// Unmap and Zero-on-Free scrub all demand-paged frames owned by `slot` on exit or crash.
#[cold]
pub fn teardown_slot(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>, slot: usize) {
    let _ = reclaim_slot_impl(st, slot, 64, false);
}
