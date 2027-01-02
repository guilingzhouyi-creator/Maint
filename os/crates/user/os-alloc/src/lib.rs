//! `os-alloc`: High-throughput domain-isolated CPL3 sharded slab allocator (`#![no_std]`,
//! strictly forbidden in Ring 0 / drivers / `os-svc-bus` by `os-gates` Gate #15).
//!
//! Design synthesis:
//! - `mimalloc` 3-list per-page sharding + temporal cadence batch remote harvesting
//! - `snmalloc` domain treasury backing (`DomainTreasuryPort` -> Ring 0 `MemCommitOp`)
//! - Strict `SLAB_NO_MERGE` (`ArenaTag` isolation) rejecting Linux SLUB cross-cache aliasing.

#![no_std]
#![doc(hidden)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod global_shim;
pub use global_shim::governed_treasury;
pub use global_shim::page_meta;
pub mod sharded_core;
pub use global_shim::size_class;

pub use global_shim::OsDomainAllocator;
pub use governed_treasury::GovernedZoneTreasury;
pub use page_meta::{
    ArenaTag, BoundedMockTreasury, DomainTreasuryPort, FREE_LIST_EMPTY, SlabPageMeta,
};
pub use sharded_core::{AllocStats, OfflineReclaimReport, ShardedSlabCore, SlabAllocHandle};
pub use size_class::{
    MAX_SLAB_CLASS_BYTES, NUM_SIZE_CLASSES, SIZE_CLASS_BYTES, SLAB_PAGE_BYTES, size_to_class_idx,
    slots_for_class,
};
