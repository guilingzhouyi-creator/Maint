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
pub mod catalog_journal;
pub mod catalog_tree;
#[cfg(feature = "alloc-bridge")]
pub mod core_index;
pub mod data_window;
pub mod extent_pool;
pub mod extent_record;
pub mod gpt_probe;
pub mod mount_table;
mod mount_types;
pub mod query_service;
pub mod storage_contract;
#[cfg(feature = "alloc-bridge")]
pub mod storage_engine;
pub mod storage_pool;
pub mod storage_recovery;
pub mod storage_types;
pub mod storage_views;
pub mod superblock;

pub use block_backend::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_MAX_OBJECT_BYTES,
    BLOCK_POOL_SB_SLOT_A_LBA, BLOCK_POOL_SB_SLOT_B_LBA, BLOCK_POOL_SECTOR_BYTES, BlockPoolStore,
    BlockRecoveryReport, PersistedLogRecord,
};
pub use catalog_tree::{
    CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, CatalogTreeSizeSummary, validate_entry_name,
};
#[cfg(feature = "alloc-bridge")]
pub use core_index::{
    ExtentEytzingerMap, MappedExtent, Mfr1WalCodec, OidFuseFilter, StorageSchemaUpcaster,
};
pub use data_window::StorageDataWindow;
pub use extent_pool::MultiExtentPool;
pub use extent_record::{
    BlockBitmapAllocator, EXTENT_BLOCK_BYTES, EXTENT_FLAG_TOMBSTONE, EXTENT_POOL_MAX_EXTENTS,
    ExtentDesc, ExtentManifestRecord,
};
pub use gpt_probe::{crc32_ieee, crc32_ieee_update, probe_partition_table};
pub use mount_table::{ActiveMount, MemoryVolume, MemoryVolumeTable, MountPlan};
pub use query_service::{DiskStorageQueryService, StorageGrowthAttributionEntry};
pub use storage_contract::{StoragePurposeCap, StoragePurposeId};
#[cfg(feature = "alloc-bridge")]
pub use storage_engine::{GcReclaimReport, OutboxEntry, OutboxState, PutObjectReq, StorageEngine};
pub use storage_pool::NativeStoragePool;
pub use storage_types::{
    BlockMediaProfileId, CommitLogEntry, DEFAULT_POOL_UUID, LogicalObjectRecord, PhysicalDevice,
    PoolCapacitySummary, PowerCutPoint, ReconnectReport, StorageClass, StorageCommitSpec,
};
pub use storage_views::{LegacyFatVolume, StorageControlBus};
pub use superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};
