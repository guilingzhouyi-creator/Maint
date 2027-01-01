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
                    if st.committed_pages < st.effective_quota() {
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

// ── Consolidated Submodule: `shared_ops` ─────────────────────────────────────
/// Shared physical backing regions (single global charge, zero private double-charging)
/// and deterministic VMA / domain zero-leak teardown for [`MemoryCommitController`].
pub mod shared_ops {
    use os_abi::arch_port::PagePerms;
    use os_abi::error::KernelErrorCode;

    use super::super::commit_pool::MemoryCommitController;
    use super::super::types::{
        MemoryClass, PAGE_BYTES, SharedRegionEntry, SharedRegionHandle, VmaEntry, VmaHandle,
    };

    impl<const DOMAINS: usize, const VMAS: usize, const SHARED: usize>
        MemoryCommitController<DOMAINS, VMAS, SHARED>
    {
        /// Create a refcounted shared physical backing region charged ONCE to `total_shared_pages`.
        pub fn create_shared_region(
            &mut self,
            owner_domain_id: u32,
            pages: u64,
        ) -> Result<SharedRegionHandle, KernelErrorCode> {
            if pages == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let d_idx = self
                .find_domain_idx(owner_domain_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let next_owned = self.domains[d_idx]
                .shared_owned_pages
                .checked_add(pages)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            if next_owned > self.domains[d_idx].max_shared_pages {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            let free_mask =
                (!self.active_shared_mask) & (!self.retired_shared_mask) & Self::SHARED_VALID_MASK;
            if free_mask == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = free_mask.trailing_zeros() as usize;
            let next_gen = self.shared[slot]
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::CapRetired)?;
            self.ensure_physical_capacity(pages)?;
            self.active_shared_mask |= 1u64 << slot;
            self.shared[slot] = SharedRegionEntry {
                active: true,
                generation: next_gen,
                owner_domain_id,
                owner_held: true,
                pages,
                refcount: 1,
            };
            self.domains[d_idx].shared_owned_pages = next_owned;
            self.total_shared_pages += pages;
            Ok(SharedRegionHandle {
                slot: slot as u16,
                generation: next_gen,
            })
        }

        /// Attach a shared backing region into `target_domain`: increments refcount, charges **0**
        /// additional physical pages and **0** private commit (zero double-charging).
        pub fn attach_shared_vma(
            &mut self,
            region: SharedRegionHandle,
            target_domain_id: u32,
            base_vaddr: u64,
            perms: PagePerms,
        ) -> Result<VmaHandle, KernelErrorCode> {
            let s_idx = usize::from(region.slot);
            if s_idx >= SHARED
                || !self.shared[s_idx].active
                || self.shared[s_idx].generation != region.generation
            {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let pages = self.shared[s_idx].pages;
            let d_idx = self
                .find_domain_idx(target_domain_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let next_shared_mapped = self.domains[d_idx]
                .shared_mapped_pages
                .checked_add(pages)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            if next_shared_mapped > self.domains[d_idx].max_shared_pages {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            let v_slot = self.check_va_non_overlap(target_domain_id, base_vaddr, pages, perms)?;
            let next_rc = self.shared[s_idx]
                .refcount
                .checked_add(1)
                .ok_or(KernelErrorCode::Overrun)?;
            self.shared[s_idx].refcount = next_rc;
            self.domains[d_idx].shared_mapped_pages = next_shared_mapped;
            self.domains[d_idx].reserved_virtual_pages = self.domains[d_idx]
                .reserved_virtual_pages
                .saturating_add(pages);
            self.total_reserved_virtual_pages =
                self.total_reserved_virtual_pages.saturating_add(pages);
            let v_gen = self.vmas[v_slot]
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::CapRetired)?;
            let end_vaddr = base_vaddr.saturating_add(pages.saturating_mul(PAGE_BYTES));
            self.vma_index
                .insert(target_domain_id, base_vaddr, end_vaddr, v_slot as u16)?;
            self.active_vma_mask |= 1u64 << v_slot;
            self.vmas[v_slot] = VmaEntry {
                active: true,
                generation: v_gen,
                domain_id: target_domain_id,
                base_vaddr,
                reserved_pages: pages,
                committed_pages: pages,
                class: MemoryClass::Shared,
                perms,
                shared_slot: region.slot,
                shared_gen: region.generation,
            };
            Ok(VmaHandle {
                slot: v_slot as u16,
                generation: v_gen,
                domain_id: target_domain_id,
            })
        }

        pub(in super::super) fn dec_shared_ref(&mut self, s_idx: usize, expected_gen: u32) -> u64 {
            if s_idx >= SHARED
                || !self.shared[s_idx].active
                || self.shared[s_idx].generation != expected_gen
            {
                return 0;
            }
            self.shared[s_idx].refcount = self.shared[s_idx].refcount.saturating_sub(1);
            if self.shared[s_idx].refcount == 0 {
                let pages = self.shared[s_idx].pages;
                let owner = self.shared[s_idx].owner_domain_id;
                if let Some(o_idx) = self.find_domain_idx(owner) {
                    self.domains[o_idx].shared_owned_pages =
                        self.domains[o_idx].shared_owned_pages.saturating_sub(pages);
                }
                self.total_shared_pages -= pages;
                self.active_shared_mask &= !(1u64 << s_idx);
                if self.shared[s_idx].generation == u32::MAX {
                    self.retired_shared_mask |= 1u64 << s_idx;
                }
                self.shared[s_idx].active = false;
                self.shared[s_idx].owner_held = false;
                self.shared[s_idx].pages = 0;
                return pages;
            }
            0
        }

        fn release_vma_inner(
            &mut self,
            handle: VmaHandle,
            update_index: bool,
        ) -> Result<u64, KernelErrorCode> {
            let idx = self.validate_vma(handle)?;
            let v = self.vmas[idx];
            let d_idx = self
                .find_domain_idx(v.domain_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let freed_phys = match v.class {
                MemoryClass::Private | MemoryClass::PrivateCow => {
                    self.domains[d_idx].private_committed_pages -= v.committed_pages;
                    self.total_private_pages -= v.committed_pages;
                    v.committed_pages
                }
                MemoryClass::Pinned => {
                    self.domains[d_idx].pinned_committed_pages -= v.committed_pages;
                    self.total_pinned_pages -= v.committed_pages;
                    v.committed_pages
                }
                MemoryClass::ReclaimableCache => {
                    self.domains[d_idx].reclaimable_committed_pages -= v.committed_pages;
                    self.total_reclaimable_pages -= v.committed_pages;
                    v.committed_pages
                }
                MemoryClass::Shared => {
                    self.domains[d_idx].shared_mapped_pages -= v.reserved_pages;
                    self.dec_shared_ref(usize::from(v.shared_slot), v.shared_gen)
                }
            };
            self.domains[d_idx].reserved_virtual_pages -= v.reserved_pages;
            self.total_reserved_virtual_pages -= v.reserved_pages;
            if update_index {
                self.vma_index.remove(v.domain_id, v.base_vaddr, idx as u16);
            }
            self.active_vma_mask &= !(1u64 << idx);
            if self.vmas[idx].generation == u32::MAX {
                self.retired_vma_mask |= 1u64 << idx;
            }
            self.vmas[idx].active = false;
            self.vmas[idx].committed_pages = 0;
            self.vmas[idx].reserved_pages = 0;
            Ok(freed_phys)
        }

        /// Release one VMA and return the exact count of physical pages freed back to the global pool.
        pub fn release_vma(&mut self, handle: VmaHandle) -> Result<u64, KernelErrorCode> {
            self.release_vma_inner(handle, true)
        }

        /// Deterministic domain teardown: releases every VMA and owner-held shared reference of
        /// `domain_id`, returning total physical pages reclaimed (zero-leak guarantee).
        pub fn release_domain_all(&mut self, domain_id: u32) -> Result<u64, KernelErrorCode> {
            let d_idx = self
                .find_domain_idx(domain_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let mut freed = 0u64;
            let mut scan_v = self.active_vma_mask;
            while scan_v != 0 {
                let i = scan_v.trailing_zeros() as usize;
                scan_v &= scan_v - 1;
                if self.vmas[i].domain_id == domain_id {
                    let h = VmaHandle {
                        slot: i as u16,
                        generation: self.vmas[i].generation,
                        domain_id,
                    };
                    freed += self.release_vma_inner(h, false)?;
                }
            }
            let mut scan_s = self.active_shared_mask;
            while scan_s != 0 {
                let s = scan_s.trailing_zeros() as usize;
                scan_s &= scan_s - 1;
                if self.shared[s].owner_domain_id == domain_id && self.shared[s].owner_held {
                    self.shared[s].owner_held = false;
                    let g = self.shared[s].generation;
                    freed += self.dec_shared_ref(s, g);
                }
            }
            self.domains[d_idx].active = false;
            self.domain_active_mask &= !(1u64 << d_idx);
            self.domain_ids[d_idx] = 0;
            let _ = self.vma_index.remove_domain(domain_id);
            Ok(freed)
        }

        /// O(log N) virtual-address-to-VMA lookup backed by [`super::vma_index::VmaRangeIndex`].
        #[must_use]
        pub fn lookup_vma_by_vaddr(&self, domain_id: u32, vaddr: u64) -> Option<VmaHandle> {
            let slot = self.vma_index.find_containing(domain_id, vaddr)?;
            let v = &self.vmas[usize::from(slot)];
            if v.active && v.domain_id == domain_id {
                Some(VmaHandle {
                    slot,
                    generation: v.generation,
                    domain_id,
                })
            } else {
                None
            }
        }

        /// Atomically commit a batch of `(VmaHandle, pages)` requests; rolls back earlier entries on error.
        pub fn commit_batch(&mut self, reqs: &[(VmaHandle, u64)]) -> Result<u64, KernelErrorCode> {
            let mut total = 0u64;
            for (idx, &(handle, pages)) in reqs.iter().enumerate() {
                match self.commit_pages(handle, pages) {
                    Ok(n) => total = total.saturating_add(n),
                    Err(err) => {
                        for &(prev_h, prev_p) in reqs[..idx].iter().rev() {
                            let _ = self.decommit_pages(prev_h, prev_p);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(total)
        }
    }
}
