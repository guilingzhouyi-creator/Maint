//! `os-svc-storage`: CPL3 Ring 1 pure logical 6-layer object storage pool and crash-durable
//! S0/G2/B3 object storage engine (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Whitelisted Ring 1 consumer of read-only `maint-data-core` (`ObjectMetaV1` / `ReplicaTier`).
//! Hardware block drivers live strictly in isolated `crates/drivers/os-drv-block`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

#[cfg(feature = "alloc-bridge")]
extern crate alloc;

pub mod block_backend;
#[cfg(feature = "alloc-bridge")]
pub mod core_index;
pub mod mount_table;
#[cfg(feature = "alloc-bridge")]
pub mod query_service;
pub mod s0_superblock;
#[cfg(feature = "alloc-bridge")]
pub mod storage_contract;
#[cfg(feature = "alloc-bridge")]
pub mod storage_engine;
#[cfg(feature = "alloc-bridge")]
pub mod storage_pool;
#[cfg(feature = "alloc-bridge")]
pub mod storage_recovery;
#[cfg(feature = "alloc-bridge")]
pub mod storage_types;
#[cfg(feature = "alloc-bridge")]
pub mod storage_views;

pub use block_backend::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_MAX_OBJECT_BYTES,
    BLOCK_POOL_SB_SLOT_A_LBA, BLOCK_POOL_SB_SLOT_B_LBA, BLOCK_POOL_SECTOR_BYTES, BlockPoolStore,
    BlockRecoveryReport, PersistedLogRecordV2,
};
#[cfg(feature = "alloc-bridge")]
pub use core_index::{
    ExtentEytzingerMap, MappedExtent, Mfr1WalCodec, OidFuseFilter, StorageSchemaUpcaster,
};
pub use mount_table::{ActiveMount, MemoryVolume, MemoryVolumeTable, MountPlan};
#[cfg(feature = "alloc-bridge")]
pub use query_service::{DiskStorageQueryService, StorageGrowthAttributionEntry};
pub use s0_superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, S0SuperblockV2};
#[cfg(feature = "alloc-bridge")]
pub use storage_contract::{StoragePurposeCap, StoragePurposeId};
#[cfg(feature = "alloc-bridge")]
pub use storage_engine::{GcReclaimReport, OutboxEntry, OutboxState, PutObjectReq, StorageEngine};
