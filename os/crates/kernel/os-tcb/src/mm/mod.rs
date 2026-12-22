//! Arch-neutral two-phase virtual/physical memory accounting (`Reserve -> Commit`) enforcing
//! strict zero-overcommit, CoW isolation, non-evictable pinning, and single-charged shared regions.

pub mod commit_pool;
pub mod demand_paging;
pub mod shared_ops;
pub mod types;
pub mod vma_index;

pub use commit_pool::MemoryCommitController;
pub use demand_paging::{
    DemandPageAction, DemandPagingController, DemandVmaEntry, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT,
    PF_ERR_USER, PF_ERR_WRITE,
};
pub use types::{
    CommitPolicy, DomainMemoryLedger, GlobalMemoryAccounting, MemoryClass, SharedRegionHandle,
    VmaHandle,
};
pub use vma_index::{VmaRangeEntry, VmaRangeIndex};
