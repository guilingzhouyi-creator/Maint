//! Arch-neutral two-phase virtual/physical memory accounting (`Reserve -> Commit`) enforcing
//! strict zero-overcommit, CoW isolation, non-evictable pinning, and single-charged shared regions.

pub mod commit_pool;
pub use commit_pool::coordinator;
pub use leak_detector::controller;
pub use zone_pool::compaction;
pub mod demand_paging;
pub mod leak_detector;
pub use page_pool::page_ledger;
pub mod page_pool;
pub use demand_paging::shared_ops;
pub use page_pool::types;
pub use zone_pool::vma_index;
pub mod zone_pool;

pub use commit_pool::MemoryCommitController;
pub use compaction::{COMPACT_DEFAULT_TICK_BUDGET_PAGES, CompactionReport, MemoryCompactionEngine};
pub use controller::{KernelMemoryController, MemCgWatermarks, MemoryPressurePlan};
pub use coordinator::{
    DemandFaultAllocation, DomainTeardownReport, MemoryCoordinator, MemoryReclaimReport,
};
pub use demand_paging::{
    DemandPageAction, DemandPagingController, DemandVmaEntry, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT,
    PF_ERR_USER, PF_ERR_WRITE,
};
pub use leak_detector::{
    LEAK_QUARANTINE_STREAK_MIN, LEAK_SUSPECT_STREAK_MIN, LeakVerdict, LeakVictimChoice,
    SlotLeakDetector, SlotLeakRecord,
};
pub use page_ledger::{
    LEDGER_OVERFLOW_ENTRIES_PER_PAGE, LedgerOverflowAccess, PROC_PAGE_LEDGER_CAP, ProcessPageLedger,
};
pub use page_pool::{
    POOL_DEFAULT_DOMAIN_QUOTA, POOL_RESCUE_DOMAIN_ID, POOL_RESCUE_RESERVE_PAGES,
    PagePoolController, PagePoolStats,
};
pub use types::{
    CommitPolicy, DomainMemoryLedger, GlobalMemoryAccounting, MemoryClass, SharedRegionHandle,
    VmaHandle,
};
pub use vma_index::{VmaRangeEntry, VmaRangeIndex};
pub use zone_pool::{
    DynamicPoolStats, DynamicZonePool, MAX_PHYS_ZONES, PhysZoneMeta, ZONE_MAX_RESCUE_RESERVE_PAGES,
    ZONE_MIN_RESCUE_RESERVE_PAGES, ZONE_RESCUE_DOMAIN_ID, ZoneBitmapAccess, derive_domain_quota,
    required_bitmap_pages, required_bitmap_words,
};
