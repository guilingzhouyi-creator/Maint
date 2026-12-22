//! Ring 0 Controlled `#PF` Demand Paging Bridge (`#![cfg(target_os = "none")]`).
//!
//! Backs `os_tcb::mm::DemandPagingController` with real x86_64 4-level page-table mapping,
//! Zero-on-Alloc physical frame allocation (`mem_domain`), strict W^X validation, single-context
//! `INVPCID` flush, live `committed_pages` accounting, and deterministic Zero-on-Free teardown.

#![cfg(target_os = "none")]

use os_abi::arch_port::PagePerms;
use os_abi::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_arch_x86_64::mm::pcid::{INVPCID_TYPE_SINGLE_CTX, invpcid_hw};
use os_arch_x86_64::paging::{map_page_4k_alloc, unmap_page_4k};
use os_tcb::mm::DemandPagingController;

use crate::mm::mem_domain;
use crate::proc::cpl3_table::{Cpl3ProcessTable, MAX_CPL3_SLOTS};

static mut DEMAND_CTRL: DemandPagingController<MAX_CPL3_SLOTS, 8, 64> =
    DemandPagingController::new();

/// Reset demand paging controller state on single-BSP boot or teardown.
#[cold]
pub fn reset_all() {
    let ptr = &raw mut DEMAND_CTRL;
    // SAFETY: Single-BSP Ring 0 initialization/teardown with interrupts masked.
    unsafe { *ptr = DemandPagingController::new() };
}

/// Register a lazy-backed RW+NX user VMA (e.g. Ring 2 scratch heap) for `slot`.
#[cold]
pub fn register_user_rw_vma(slot: usize, start_va: u64, len_bytes: u64, mem_domain_id: u16) {
    let ptr = &raw mut DEMAND_CTRL;
    let perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    // SAFETY: Single-BSP Ring 0 boot/lifecycle context (`IF=0`).
    unsafe {
        let _ = (*ptr).register_vma(slot, start_va, len_bytes, perms, mem_domain_id.max(1));
    }
}

/// Attempt to satisfy a CPL3 `#PF` (`vector == 14`) via VMA-checked Zero-on-Alloc demand paging.
/// Returns `true` if mapped cleanly (caller resumes CPL3 immediately); returns `false` on any
/// W^X violation, out-of-VMA access, present-page fault, or quota breach (fail-closed!).
#[inline(never)]
pub fn try_handle_user_page_fault(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    slot: usize,
    fault_va: u64,
    err_code: u64,
) -> bool {
    let hhdm = mem_domain::hhdm_offset();
    let pml4_phys = st.slots.get(slot).map_or(0, |s| s.pml4_phys);
    if hhdm == 0 || pml4_phys == 0 {
        return false;
    }
    let ptr = &raw mut DEMAND_CTRL;
    // SAFETY: Single-BSP Ring 0 `#PF` exception gate (`IF=0`).
    let ctrl = unsafe { &mut *ptr };
    let Ok(action) = ctrl.classify_page_fault(slot, fault_va, err_code) else {
        return false;
    };
    let Ok(frame) = mem_domain::alloc_zeroed_frame_for(action.mem_domain_id) else {
        return false;
    };
    let mut pt_alloc = || mem_domain::alloc_zeroed_frame_for(action.mem_domain_id);
    if map_page_4k_alloc(
        hhdm,
        pml4_phys,
        action.page_va,
        frame,
        action.perms,
        false,
        &mut pt_alloc,
    )
    .is_err()
    {
        let _ = mem_domain::free_and_scrub_frame_for(action.mem_domain_id, frame);
        return false;
    }
    if ctrl
        .record_mapped_page(slot, action.page_va, frame, action.mem_domain_id)
        .is_err()
    {
        let _ = unmap_page_4k(hhdm, pml4_phys, action.page_va);
        let _ = mem_domain::free_and_scrub_frame_for(action.mem_domain_id, frame);
        return false;
    }
    st.boot_meta[slot].committed_pages = st.boot_meta[slot].committed_pages.saturating_add(1);
    if st.pcid_enabled && st.invpcid_enabled {
        // SAFETY: Single-context INVPCID invalidation at CPL0 for this slot's ASID.
        unsafe {
            let _ = invpcid_hw(INVPCID_TYPE_SINGLE_CTX, st.slots[slot].asid, 0);
        }
    }
    true
}

/// Unmap and Zero-on-Free scrub all demand-paged frames owned by `slot` on exit or crash.
#[cold]
pub fn teardown_slot(st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>, slot: usize) {
    let hhdm = mem_domain::hhdm_offset();
    let pml4_phys = st.slots.get(slot).map_or(0, |s| s.pml4_phys);
    let ptr = &raw mut DEMAND_CTRL;
    // SAFETY: Single-BSP Ring 0 teardown (`IF=0`).
    let freed = unsafe {
        (*ptr).teardown_slot(slot, |page_va, domain_id, frame| {
            if hhdm != 0 && pml4_phys != 0 {
                let _ = unmap_page_4k(hhdm, pml4_phys, page_va);
            }
            let _ = mem_domain::free_and_scrub_frame_for(domain_id, frame);
        })
    };
    if freed > 0 && slot < MAX_CPL3_SLOTS {
        st.boot_meta[slot].committed_pages = st.boot_meta[slot]
            .committed_pages
            .saturating_sub(freed as u32);
    }
}
