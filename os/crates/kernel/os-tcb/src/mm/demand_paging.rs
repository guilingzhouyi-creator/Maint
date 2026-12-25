//! Controlled per-process VMA & `#PF` demand paging policy (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, strict W^X, zero-overcommit quota enforcement, and zero-on-free frame tracking).

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
};
use os_abi::error::KernelErrorCode;

/// x86_64 `#PF` error code bitmasks.
pub const PF_ERR_PRESENT: u64 = 1 << 0;
pub const PF_ERR_WRITE: u64 = 1 << 1;
pub const PF_ERR_USER: u64 = 1 << 2;
pub const PF_ERR_INSTR_FETCH: u64 = 1 << 4;

/// Single page-aligned Virtual Memory Area descriptor (`32 B`, strict W^X validated on install).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandVmaEntry {
    pub start_va: u64,
    pub len_bytes: u64,
    pub perms: PagePerms,
    pub active: u8,
    pub mem_domain_id: u16,
    pub reserved0: u32,
    pub reserved1: u64,
}

const _: () = assert!(core::mem::size_of::<DemandVmaEntry>() == 32);

impl DemandVmaEntry {
    pub const EMPTY: Self = Self {
        start_va: 0,
        len_bytes: 0,
        perms: PagePerms::NONE,
        active: 0,
        mem_domain_id: 0,
        reserved0: 0,
        reserved1: 0,
    };

    #[inline]
    #[must_use]
    pub const fn end_va(&self) -> u64 {
        self.start_va.saturating_add(self.len_bytes)
    }

    #[inline]
    #[must_use]
    pub const fn contains_page(&self, page_va: u64) -> bool {
        self.active != 0 && page_va >= self.start_va && page_va < self.end_va()
    }
}

/// Action approved by [`DemandPagingController::classify_page_fault`] for Ring 0 `#PF` handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandPageAction {
    pub page_va: u64,
    pub perms: PagePerms,
    pub mem_domain_id: u16,
}

/// Compact per-slot committed physical frame record for deterministic Zero-on-Free teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MappedDemandPage {
    page_va: u64,
    frame: FrameId,
    mem_domain_id: u16,
}

impl MappedDemandPage {
    const EMPTY: Self = Self {
        page_va: 0,
        frame: FrameId(0),
        mem_domain_id: 0,
    };
}

/// Per-process bounded VMA & demand-paged frame tracker.
#[derive(Debug, Clone, Copy)]
pub struct SlotDemandState<const MAX_VMAS: usize = 8, const MAX_PAGES: usize = 64> {
    vmas: [DemandVmaEntry; MAX_VMAS],
    pages: [MappedDemandPage; MAX_PAGES],
    quota_pages: u32,
    committed_pages: u32,
    rejected_faults: u32,
}

impl<const MAX_VMAS: usize, const MAX_PAGES: usize> SlotDemandState<MAX_VMAS, MAX_PAGES> {
    pub const EMPTY: Self = Self {
        vmas: [DemandVmaEntry::EMPTY; MAX_VMAS],
        pages: [MappedDemandPage::EMPTY; MAX_PAGES],
        quota_pages: 0,
        committed_pages: 0,
        rejected_faults: 0,
    };

    #[inline(always)]
    const fn effective_quota(&self) -> u32 {
        if self.quota_pages == 0 {
            MAX_PAGES as u32
        } else {
            self.quota_pages
        }
    }
}

/// Arch-neutral controlled demand paging policy engine across all `MAX_SLOTS` CPL3 processes.
#[derive(Debug, Clone, Copy)]
pub struct DemandPagingController<
    const MAX_SLOTS: usize = 8,
    const MAX_VMAS: usize = 8,
    const MAX_PAGES: usize = 64,
> {
    slots: [SlotDemandState<MAX_VMAS, MAX_PAGES>; MAX_SLOTS],
}

impl<const MAX_SLOTS: usize, const MAX_VMAS: usize, const MAX_PAGES: usize> Default
    for DemandPagingController<MAX_SLOTS, MAX_VMAS, MAX_PAGES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SLOTS: usize, const MAX_VMAS: usize, const MAX_PAGES: usize>
    DemandPagingController<MAX_SLOTS, MAX_VMAS, MAX_PAGES>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [SlotDemandState::EMPTY; MAX_SLOTS],
        }
    }

    pub fn set_slot_quota(&mut self, slot: usize, quota_pages: u32) -> Result<(), KernelErrorCode> {
        let Some(st) = self.slots.get_mut(slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        st.quota_pages = quota_pages.min(MAX_PAGES as u32);
        Ok(())
    }

    #[must_use]
    pub fn committed_pages(&self, slot: usize) -> u32 {
        self.slots.get(slot).map_or(0, |s| s.committed_pages)
    }

    #[must_use]
    pub fn rejected_faults(&self, slot: usize) -> u32 {
        self.slots.get(slot).map_or(0, |s| s.rejected_faults)
    }

    /// Aggregate `(total_mapped_pages, total_rejected_faults)` across all CPL3 slots.
    #[must_use]
    pub fn summary(&self) -> (u32, u32) {
        let (mut mapped, mut rejected) = (0u32, 0u32);
        for slot in &self.slots {
            mapped = mapped.saturating_add(slot.committed_pages);
            rejected = rejected.saturating_add(slot.rejected_faults);
        }
        (mapped, rejected)
    }

    /// Register a non-overlapping, page-aligned, strictly W^X VMA for `slot`.
    #[cold]
    pub fn register_vma(
        &mut self,
        slot: usize,
        start_va: u64,
        len_bytes: u64,
        perms: PagePerms,
        mem_domain_id: u16,
    ) -> Result<(), KernelErrorCode> {
        let Some(st) = self.slots.get_mut(slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if start_va == 0
            || len_bytes == 0
            || ((start_va | len_bytes) & (ABI_PAGE_BYTES_U64 - 1)) != 0
            || mem_domain_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        // Strict hardware W^X: writable + executable VMA is unconditionally rejected fail-closed.
        if !perms.is_valid() || perms.has_write_exec() || (perms.bits() & KERN_PAGE_PERM_READ) == 0
        {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let end_va = start_va
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::Overrun)?;
        let mut free_idx = MAX_VMAS;
        for (i, existing) in st.vmas.iter().enumerate() {
            if existing.active == 0 {
                if free_idx == MAX_VMAS {
                    free_idx = i;
                }
                continue;
            }
            if start_va < existing.end_va() && existing.start_va < end_va {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        if free_idx >= MAX_VMAS {
            return Err(KernelErrorCode::CapTableFull);
        }
        st.vmas[free_idx] = DemandVmaEntry {
            start_va,
            len_bytes,
            perms,
            mem_domain_id,
            active: 1,
            reserved0: 0,
            reserved1: 0,
        };
        Ok(())
    }

    /// Validate a `#PF` (`fault_va`, `err_code`) against `slot`'s VMA table, W^X perms, and quota.
    #[cold]
    pub fn classify_page_fault(
        &mut self,
        slot: usize,
        fault_va: u64,
        err_code: u64,
    ) -> Result<DemandPageAction, KernelErrorCode> {
        let Some(st) = self.slots.get_mut(slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        let mut err = KernelErrorCode::PermissionDenied;
        if (err_code & PF_ERR_PRESENT) == 0
            && (err_code & PF_ERR_USER) != 0
            && fault_va >= ABI_PAGE_BYTES_U64
        {
            let page_va = fault_va & !(ABI_PAGE_BYTES_U64 - 1);
            let mut vi = 0usize;
            while vi < MAX_VMAS && !st.vmas[vi].contains_page(page_va) {
                vi += 1;
            }
            if vi >= MAX_VMAS {
                err = KernelErrorCode::ResourceNotFound;
            } else {
                let vma = &st.vmas[vi];
                let allow_w = (vma.perms.bits() & KERN_PAGE_PERM_WRITE) != 0;
                let allow_x = (vma.perms.bits() & KERN_PAGE_PERM_EXEC) != 0;
                let bad_w = (err_code & PF_ERR_WRITE) != 0 && !allow_w;
                let bad_x = (err_code & PF_ERR_INSTR_FETCH) != 0 && !allow_x;
                if !bad_w && !bad_x {
                    if st.committed_pages < st.effective_quota()
                        && (st.committed_pages as usize) < MAX_PAGES
                    {
                        return Ok(DemandPageAction {
                            page_va,
                            perms: vma.perms,
                            mem_domain_id: vma.mem_domain_id,
                        });
                    }
                    err = KernelErrorCode::QuotaExceeded;
                }
            }
        }
        st.rejected_faults = st.rejected_faults.saturating_add(1);
        Err(err)
    }

    /// Record a freshly zero-allocated & mapped demand page in O(1) for deterministic teardown.
    #[cold]
    pub fn record_mapped_page(
        &mut self,
        slot: usize,
        page_va: u64,
        frame: FrameId,
        mem_domain_id: u16,
    ) -> Result<u32, KernelErrorCode> {
        let Some(st) = self.slots.get_mut(slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        let idx = st.committed_pages as usize;
        if idx >= MAX_PAGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        st.pages[idx] = MappedDemandPage {
            page_va,
            frame,
            mem_domain_id,
        };
        st.committed_pages = st.committed_pages.saturating_add(1);
        Ok(st.committed_pages)
    }

    /// Shared slot-page reclamation loop used by both [`Self::fold_zero_pages`] and
    /// [`Self::teardown_slot`] (single monomorphization when called directly).
    #[cold]
    pub fn reclaim_slot_pages<F>(
        &mut self,
        slot: usize,
        max_reclaim: usize,
        clear_vmas: bool,
        mut pred: F,
    ) -> usize
    where
        F: FnMut(u64, u16, FrameId) -> bool,
    {
        if slot >= MAX_SLOTS {
            return 0;
        }
        let st = &mut self.slots[slot];
        let count = (st.committed_pages as usize).min(MAX_PAGES);
        let (mut reclaimed, mut write_idx, mut i) = (0usize, 0usize, 0usize);
        while i < count {
            let p = st.pages[i];
            if reclaimed < max_reclaim && pred(p.page_va, p.mem_domain_id, p.frame) {
                reclaimed += 1;
            } else if !clear_vmas && write_idx < MAX_PAGES {
                st.pages[write_idx] = p;
                write_idx += 1;
            }
            i += 1;
        }
        if clear_vmas {
            let mut v = 0usize;
            while v < MAX_VMAS {
                st.vmas[v].active = 0;
                v += 1;
            }
            st.committed_pages = 0;
            count
        } else {
            st.committed_pages = write_idx as u32;
            reclaimed
        }
    }

    /// Reclaim all-zero mapped demand pages for `slot` (zero-page folding / working-set trim)
    /// while keeping registered VMAs intact so future writes fault cleanly back in.
    #[cold]
    pub fn fold_zero_pages<F>(&mut self, slot: usize, max_reclaim: usize, try_fold_fn: F) -> usize
    where
        F: FnMut(u64, u16, FrameId) -> bool,
    {
        self.reclaim_slot_pages(slot, max_reclaim, false, try_fold_fn)
    }

    /// Reclaim every demand-paged frame owned by `slot` via `reclaim_fn(page_va, domain_id, frame)`.
    /// Returns the number of frames scrubbed & released.
    #[cold]
    pub fn teardown_slot<F>(&mut self, slot: usize, mut reclaim_fn: F) -> usize
    where
        F: FnMut(u64, u16, FrameId),
    {
        self.reclaim_slot_pages(slot, MAX_PAGES, true, |va, dom, frame| {
            reclaim_fn(va, dom, frame);
            true
        })
    }
}
