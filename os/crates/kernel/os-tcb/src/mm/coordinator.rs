//! Unified zero-heap, zero-unsafe Ring 0 memory coordinator (`MemoryCoordinator`).
//!
//! Coordinates physical frame allocation (`PagePoolController`), demand-paged user VMAs
//! (`DemandPagingController`), pressure-triggered `BlockCachePort` R1 reclamation, and
//! atomic Zero-on-Free teardown on domain exit or fault quarantine.

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;
use os_abi::ports::{BlockCachePort, MemoryPressureLevel};

use super::demand_paging::{DemandPageAction, DemandPagingController};
use super::page_pool::{PagePoolController, PagePoolStats};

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

    pub fn demand_paging_mut(&mut self) -> &mut DemandPagingController<SLOTS, MAX_VMAS, MAX_PAGES> {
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
        if let Err(err) =
            self.demand_paging
                .record_mapped_page(slot, action.page_va, frame, action.mem_domain_id)
        {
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
