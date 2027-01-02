//! Two-Phase Private / Committed / Shared Memory Controller (`MemoryCommitController`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, arch-neutral, zero heap:
//! - Phase 1 (`reserve_vma`): allocates non-overlapping W^X virtual spans consuming **0** physical pages.
//! - Phase 2 (`commit_pages` / `cow_break_page`): binds physical pages under `StrictNoOvercommit`
//!   or `BoundedReclaimable` (deterministic `ReclaimableCache` shedding; `Pinned` never evicted).
//! - Shared backing regions & deterministic teardown live in `shared_ops.rs`.

use os_abi::arch_port::PagePerms;
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use super::types::{
    CommitPolicy, DomainMemoryLedger, GlobalMemoryAccounting, MemoryClass, PAGE_BYTES,
    SharedRegionEntry, VmaEntry, VmaHandle,
};
use super::vma_index::VmaRangeIndex;

/// Fixed-capacity arch-neutral Private / Committed / Shared memory conservation controller.
#[derive(Debug, Clone)]
pub struct MemoryCommitController<
    const DOMAINS: usize = 16,
    const VMAS: usize = 64,
    const SHARED: usize = 32,
> {
    pub(super) total_physical_pages: u64,
    pub(super) policy: CommitPolicy,
    pub(super) total_private_pages: u64,
    pub(super) total_pinned_pages: u64,
    pub(super) total_shared_pages: u64,
    pub(super) total_reclaimable_pages: u64,
    pub(super) total_reserved_virtual_pages: u64,
    pub(super) total_reclaimed_events: u64,
    pub(super) active_vma_mask: u64,
    pub(super) retired_vma_mask: u64,
    pub(super) active_shared_mask: u64,
    pub(super) retired_shared_mask: u64,
    pub(super) domain_active_mask: u64,
    pub(super) domain_ids: [u32; DOMAINS],
    pub(super) domains: [DomainMemoryLedger; DOMAINS],
    pub(super) vmas: [VmaEntry; VMAS],
    pub(super) shared: [SharedRegionEntry; SHARED],
    pub(super) vma_index: VmaRangeIndex<VMAS>,
}

impl<const DOMAINS: usize, const VMAS: usize, const SHARED: usize>
    MemoryCommitController<DOMAINS, VMAS, SHARED>
{
    pub(super) const DOMAIN_VALID_MASK: u64 = valid_mask_u64(DOMAINS);
    pub(super) const VMA_VALID_MASK: u64 = valid_mask_u64(VMAS);
    pub(super) const SHARED_VALID_MASK: u64 = valid_mask_u64(SHARED);

    pub const fn new(
        total_physical_pages: u64,
        policy: CommitPolicy,
    ) -> Result<Self, KernelErrorCode> {
        let _ = (
            Self::DOMAIN_VALID_MASK,
            Self::VMA_VALID_MASK,
            Self::SHARED_VALID_MASK,
        );
        if total_physical_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            total_physical_pages,
            policy,
            total_private_pages: 0,
            total_pinned_pages: 0,
            total_shared_pages: 0,
            total_reclaimable_pages: 0,
            total_reserved_virtual_pages: 0,
            total_reclaimed_events: 0,
            active_vma_mask: 0,
            retired_vma_mask: 0,
            active_shared_mask: 0,
            retired_shared_mask: 0,
            domain_active_mask: 0,
            domain_ids: [0u32; DOMAINS],
            domains: [const { DomainMemoryLedger::empty() }; DOMAINS],
            vmas: [const { VmaEntry::empty() }; VMAS],
            shared: [const { SharedRegionEntry::empty() }; SHARED],
            vma_index: VmaRangeIndex::new(),
        })
    }

    #[inline(always)]
    #[must_use]
    pub const fn policy(&self) -> CommitPolicy {
        self.policy
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_committed_pages(&self) -> u64 {
        self.total_private_pages
            + self.total_pinned_pages
            + self.total_shared_pages
            + self.total_reclaimable_pages
    }

    #[inline(always)]
    #[must_use]
    pub const fn free_physical_pages(&self) -> u64 {
        self.total_physical_pages
            .saturating_sub(self.total_committed_pages())
    }

    #[must_use]
    pub const fn snapshot_accounting(&self) -> GlobalMemoryAccounting {
        GlobalMemoryAccounting {
            total_physical_pages: self.total_physical_pages,
            total_private_pages: self.total_private_pages,
            total_pinned_pages: self.total_pinned_pages,
            total_shared_pages: self.total_shared_pages,
            total_reclaimable_pages: self.total_reclaimable_pages,
            free_physical_pages: self.free_physical_pages(),
            total_reserved_virtual_pages: self.total_reserved_virtual_pages,
            total_reclaimed_events: self.total_reclaimed_events,
        }
    }

    #[inline]
    pub(super) fn find_domain_idx(&self, domain_id: u32) -> Option<usize> {
        let mut mask = self.domain_active_mask & Self::DOMAIN_VALID_MASK;
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domain_ids[i] == domain_id {
                return Some(i);
            }
        }
        None
    }

    #[must_use]
    pub fn domain_ledger(&self, domain_id: u32) -> Option<DomainMemoryLedger> {
        let idx = self.find_domain_idx(domain_id)?;
        Some(self.domains[idx])
    }

    /// Register a domain with explicit per-class physical memory ceilings (`O(1)` bit-scan).
    pub fn register_domain(
        &mut self,
        domain_id: u32,
        max_private_pages: u64,
        max_pinned_pages: u64,
        max_shared_pages: u64,
    ) -> Result<usize, KernelErrorCode> {
        if domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_domain_idx(domain_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.domain_active_mask) & Self::DOMAIN_VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let i = free.trailing_zeros() as usize;
        self.domain_active_mask |= 1u64 << i;
        self.domain_ids[i] = domain_id;
        self.domains[i] = DomainMemoryLedger {
            active: true,
            domain_id,
            max_private_pages,
            max_pinned_pages,
            max_shared_pages,
            reserved_virtual_pages: 0,
            private_committed_pages: 0,
            pinned_committed_pages: 0,
            shared_owned_pages: 0,
            shared_mapped_pages: 0,
            reclaimable_committed_pages: 0,
        };
        Ok(i)
    }

    pub(super) fn ensure_physical_capacity(&mut self, needed: u64) -> Result<(), KernelErrorCode> {
        if self.free_physical_pages() >= needed {
            return Ok(());
        }
        if self.policy != CommitPolicy::BoundedReclaimable {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let deficit = needed.saturating_sub(self.free_physical_pages());
        if self.total_reclaimable_pages < deficit {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let mut remaining = deficit;
        let mut scan = self.active_vma_mask;
        while scan != 0 && remaining > 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.vmas[i].class == MemoryClass::ReclaimableCache
                && self.vmas[i].committed_pages > 0
            {
                let take = self.vmas[i].committed_pages.min(remaining);
                self.vmas[i].committed_pages -= take;
                self.total_reclaimable_pages -= take;
                if let Some(d_idx) = self.find_domain_idx(self.vmas[i].domain_id) {
                    self.domains[d_idx].reclaimable_committed_pages -= take;
                }
                remaining -= take;
                self.total_reclaimed_events = self.total_reclaimed_events.saturating_add(1);
            }
        }
        if self.free_physical_pages() >= needed {
            Ok(())
        } else {
            Err(KernelErrorCode::BudgetExhausted)
        }
    }

    pub(super) fn check_va_non_overlap(
        &self,
        domain_id: u32,
        base_vaddr: u64,
        page_count: u64,
        perms: PagePerms,
    ) -> Result<usize, KernelErrorCode> {
        if base_vaddr < PAGE_BYTES
            || !base_vaddr.is_multiple_of(PAGE_BYTES)
            || page_count == 0
            || !perms.is_valid()
            || perms.has_write_exec()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(end_vaddr) = page_count
            .checked_mul(PAGE_BYTES)
            .and_then(|bytes| base_vaddr.checked_add(bytes))
        else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let free_mask = (!self.active_vma_mask) & (!self.retired_vma_mask) & Self::VMA_VALID_MASK;
        if free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if self.vma_index.has_overlap(domain_id, base_vaddr, end_vaddr) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        Ok(free_mask.trailing_zeros() as usize)
    }

    pub(super) fn validate_vma(&self, handle: VmaHandle) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= VMAS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let v = &self.vmas[idx];
        if !v.active || v.generation != handle.generation || v.domain_id != handle.domain_id {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    /// Phase 1 (`Reserve`): allocate a W^X virtual address range consuming **0** physical pages.
    pub fn reserve_vma(
        &mut self,
        domain_id: u32,
        base_vaddr: u64,
        page_count: u64,
        class: MemoryClass,
        perms: PagePerms,
    ) -> Result<VmaHandle, KernelErrorCode> {
        if class == MemoryClass::Shared {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let d_idx = self
            .find_domain_idx(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let slot = self.check_va_non_overlap(domain_id, base_vaddr, page_count, perms)?;
        let next_gen = self.vmas[slot]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let end_vaddr = base_vaddr.saturating_add(page_count.saturating_mul(PAGE_BYTES));
        self.vma_index
            .insert(domain_id, base_vaddr, end_vaddr, slot as u16)?;
        self.active_vma_mask |= 1u64 << slot;
        self.vmas[slot] = VmaEntry {
            active: true,
            generation: next_gen,
            domain_id,
            base_vaddr,
            reserved_pages: page_count,
            committed_pages: 0,
            class,
            perms,
            shared_slot: u16::MAX,
            shared_gen: 0,
        };
        self.domains[d_idx].reserved_virtual_pages = self.domains[d_idx]
            .reserved_virtual_pages
            .saturating_add(page_count);
        self.total_reserved_virtual_pages =
            self.total_reserved_virtual_pages.saturating_add(page_count);
        Ok(VmaHandle {
            slot: slot as u16,
            generation: next_gen,
            domain_id,
        })
    }

    /// Phase 2 (`Commit`): bind `pages` of physical memory against domain & global zero-overcommit limits.
    pub fn commit_pages(&mut self, handle: VmaHandle, pages: u64) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if matches!(v.class, MemoryClass::Shared | MemoryClass::PrivateCow) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_vma = v
            .committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if next_vma > v.reserved_pages {
            return Err(KernelErrorCode::Overrun);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        match v.class {
            MemoryClass::Private => {
                let next_priv = self.domains[d_idx]
                    .private_committed_pages
                    .checked_add(pages)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                if next_priv > self.domains[d_idx].max_private_pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.ensure_physical_capacity(pages)?;
                self.domains[d_idx].private_committed_pages = next_priv;
                self.total_private_pages += pages;
            }
            MemoryClass::Pinned => {
                let next_pin = self.domains[d_idx]
                    .pinned_committed_pages
                    .checked_add(pages)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                if next_pin > self.domains[d_idx].max_pinned_pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.ensure_physical_capacity(pages)?;
                self.domains[d_idx].pinned_committed_pages = next_pin;
                self.total_pinned_pages += pages;
            }
            MemoryClass::ReclaimableCache => {
                if self.free_physical_pages() < pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.domains[d_idx].reclaimable_committed_pages += pages;
                self.total_reclaimable_pages += pages;
            }
            MemoryClass::PrivateCow | MemoryClass::Shared => {
                return Err(KernelErrorCode::InvalidRequest);
            }
        }
        self.vmas[idx].committed_pages = next_vma;
        Ok(next_vma)
    }

    /// Break `pages` of a `PrivateCow` mapping into exclusive `Private` committed pages.
    pub fn cow_break_page(
        &mut self,
        handle: VmaHandle,
        pages: u64,
    ) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if v.class != MemoryClass::PrivateCow {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_vma = v
            .committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if next_vma > v.reserved_pages {
            return Err(KernelErrorCode::Overrun);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_priv = self.domains[d_idx]
            .private_committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next_priv > self.domains[d_idx].max_private_pages {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.ensure_physical_capacity(pages)?;
        self.domains[d_idx].private_committed_pages = next_priv;
        self.total_private_pages += pages;
        self.vmas[idx].committed_pages = next_vma;
        Ok(next_vma)
    }

    /// Decommit `pages` from a non-shared VMA, immediately returning physical pages to the global pool.
    pub fn decommit_pages(
        &mut self,
        handle: VmaHandle,
        pages: u64,
    ) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if v.class == MemoryClass::Shared || pages > v.committed_pages {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        match v.class {
            MemoryClass::Private | MemoryClass::PrivateCow => {
                self.domains[d_idx].private_committed_pages -= pages;
                self.total_private_pages -= pages;
            }
            MemoryClass::Pinned => {
                self.domains[d_idx].pinned_committed_pages -= pages;
                self.total_pinned_pages -= pages;
            }
            MemoryClass::ReclaimableCache => {
                self.domains[d_idx].reclaimable_committed_pages -= pages;
                self.total_reclaimable_pages -= pages;
            }
            MemoryClass::Shared => return Err(KernelErrorCode::InvalidRequest),
        }
        self.vmas[idx].committed_pages -= pages;
        Ok(self.vmas[idx].committed_pages)
    }
}

// ── Consolidated Submodule: `coordinator` ─────────────────────────────────────
/// Unified zero-heap, zero-unsafe Ring 0 memory coordinator (`MemoryCoordinator`).
///
/// Coordinates physical frame allocation (`PagePoolController`), demand-paged user VMAs
/// (`DemandPagingController`), pressure-triggered `BlockCachePort` R1 reclamation, and
/// atomic Zero-on-Free teardown on domain exit or fault quarantine.
pub mod coordinator {
    use os_abi::arch_port::FrameId;
    use os_abi::error::KernelErrorCode;
    use os_abi::ports::{BlockCachePort, MemoryPressureLevel};

    use super::super::demand_paging::{DemandPageAction, DemandPagingController};
    use super::super::page_pool::{PagePoolController, PagePoolStats};

    /// Report returned by `MemoryCoordinator::reclaim_under_pressure`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct MemoryReclaimReport {
        pub pressure_before: MemoryPressureLevel,
        pub pressure_after: MemoryPressureLevel,
        pub cache_blocks_reclaimed: usize,
        pub dirty_frames_scrubbed: usize,
    }

    /// Report returned by `MemoryCoordinator::teardown_slot_memory`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DomainTeardownReport {
        pub pages_unmapped: usize,
        pub frames_returned: usize,
        pub frames_scrubbed: usize,
    }

    /// Result of resolving a demand `#PF` and allocating a zeroed physical frame.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DemandFaultAllocation {
        pub action: DemandPageAction,
        pub frame: FrameId,
    }

    /// Unified zero-heap memory coordinator tying together page pool, demand paging, and cache reclaim.
    #[derive(Debug)]
    pub struct MemoryCoordinator<
        const POOL_WORDS: usize = 8,
        const MAX_DOMAINS: usize = 16,
        const SLOTS: usize = 8,
        const MAX_VMAS: usize = 4,
        const MAX_PAGES: usize = 64,
    > {
        page_pool: PagePoolController<POOL_WORDS, MAX_DOMAINS>,
        demand_paging: DemandPagingController<SLOTS, MAX_VMAS, MAX_PAGES>,
        total_reclaim_rounds: u64,
        total_demand_allocs: u64,
    }

    impl<
        const POOL_WORDS: usize,
        const MAX_DOMAINS: usize,
        const SLOTS: usize,
        const MAX_VMAS: usize,
        const MAX_PAGES: usize,
    > Default for MemoryCoordinator<POOL_WORDS, MAX_DOMAINS, SLOTS, MAX_VMAS, MAX_PAGES>
    {
        fn default() -> Self {
            Self::new_zero()
        }
    }

    impl<
        const POOL_WORDS: usize,
        const MAX_DOMAINS: usize,
        const SLOTS: usize,
        const MAX_VMAS: usize,
        const MAX_PAGES: usize,
    > MemoryCoordinator<POOL_WORDS, MAX_DOMAINS, SLOTS, MAX_VMAS, MAX_PAGES>
    {
        /// All-zero constructor safe for static `.bss` placement.
        #[must_use]
        pub const fn new_zero() -> Self {
            Self {
                page_pool: PagePoolController::new_zero(),
                demand_paging: DemandPagingController::new(),
                total_reclaim_rounds: 0,
                total_demand_allocs: 0,
            }
        }

        #[must_use]
        pub const fn page_pool(&self) -> &PagePoolController<POOL_WORDS, MAX_DOMAINS> {
            &self.page_pool
        }

        pub fn page_pool_mut(&mut self) -> &mut PagePoolController<POOL_WORDS, MAX_DOMAINS> {
            &mut self.page_pool
        }

        #[must_use]
        pub const fn demand_paging(&self) -> &DemandPagingController<SLOTS, MAX_VMAS, MAX_PAGES> {
            &self.demand_paging
        }

        pub fn demand_paging_mut(
            &mut self,
        ) -> &mut DemandPagingController<SLOTS, MAX_VMAS, MAX_PAGES> {
            &mut self.demand_paging
        }

        #[must_use]
        pub const fn pool_stats(&self) -> PagePoolStats {
            self.page_pool.stats()
        }

        #[must_use]
        pub const fn total_reclaim_rounds(&self) -> u64 {
            self.total_reclaim_rounds
        }

        #[must_use]
        pub const fn total_demand_allocs(&self) -> u64 {
            self.total_demand_allocs
        }

        /// Resolve a user `#PF` against registered VMAs, allocate a quota-checked zeroed frame, and
        /// commit the page mapping into `DemandPagingController`. Rolls back frame on commit failure.
        pub fn fault_and_alloc_page<F>(
            &mut self,
            slot: usize,
            fault_va: u64,
            pf_error_code: u64,
            mut zero_frame_fn: F,
        ) -> Result<DemandFaultAllocation, KernelErrorCode>
        where
            F: FnMut(FrameId),
        {
            let action = self
                .demand_paging
                .classify_page_fault(slot, fault_va, pf_error_code)?;
            let (frame, _needs_scrub) = self.page_pool.alloc_frame_for(action.mem_domain_id)?;
            // Always guarantee Zero-on-Alloc for user demand-paged memory.
            zero_frame_fn(frame);
            if let Err(err) = self.demand_paging.record_mapped_page(
                slot,
                action.page_va,
                frame,
                action.mem_domain_id,
            ) {
                let _ = self
                    .page_pool
                    .free_frame_for(action.mem_domain_id, frame, true);
                return Err(err);
            }
            self.total_demand_allocs = self.total_demand_allocs.saturating_add(1);
            Ok(DemandFaultAllocation { action, frame })
        }

        /// Coordinate memory pressure across `PagePoolController` and a Ring 1 `BlockCachePort`
        /// (e.g., `S3FifoBlockCache`), reclaiming clean R1 cache blocks while protecting dirty R2 data.
        pub fn reclaim_under_pressure<C, F>(
            &mut self,
            cache: &mut C,
            max_cache_blocks: usize,
            max_scrub_frames: usize,
            zero_frame_fn: F,
        ) -> MemoryReclaimReport
        where
            C: BlockCachePort,
            F: FnMut(FrameId),
        {
            let pressure_before = self.page_pool.pressure_level();
            let cache_blocks_reclaimed = if pressure_before != MemoryPressureLevel::Normal {
                cache.reclaim_under_pressure(pressure_before, max_cache_blocks)
            } else {
                0
            };
            let dirty_frames_scrubbed = self
                .page_pool
                .scrub_dirty_batch(max_scrub_frames, zero_frame_fn);
            if cache_blocks_reclaimed > 0 || dirty_frames_scrubbed > 0 {
                self.total_reclaim_rounds = self.total_reclaim_rounds.saturating_add(1);
            }
            MemoryReclaimReport {
                pressure_before,
                pressure_after: self.page_pool.pressure_level(),
                cache_blocks_reclaimed,
                dirty_frames_scrubbed,
            }
        }

        /// Atomically unmap all demand-paged frames for `slot`, scrub each frame Zero-on-Free, and
        /// credit every frame back to its owning domain in `PagePoolController`.
        pub fn teardown_slot_memory<U, Z>(
            &mut self,
            slot: usize,
            mut unmap_page_fn: U,
            mut zero_frame_fn: Z,
        ) -> DomainTeardownReport
        where
            U: FnMut(u64),
            Z: FnMut(FrameId),
        {
            let mut pages_unmapped = 0usize;
            let mut frames_returned = 0usize;
            let mut frames_scrubbed = 0usize;
            let pool = &mut self.page_pool;
            let _ = self
                .demand_paging
                .teardown_slot(slot, |page_va, domain_id, frame| {
                    unmap_page_fn(page_va);
                    pages_unmapped += 1;
                    zero_frame_fn(frame);
                    frames_scrubbed += 1;
                    if pool.free_frame_for(domain_id, frame, true) {
                        frames_returned += 1;
                    }
                });
            DomainTeardownReport {
                pages_unmapped,
                frames_returned,
                frames_scrubbed,
            }
        }
    }
}
