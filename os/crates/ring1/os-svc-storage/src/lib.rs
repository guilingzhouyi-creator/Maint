//! `os-svc-storage`: CPL3 Ring 1 layered object storage architecture
//! (`contract` -> `catalog` -> `cache` -> `pool` -> `media`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Whitelisted Ring 1 consumer of read-only `maint-data-core` (`ObjectMetaV1` / `ReplicaTier`).
//! Hardware block drivers live strictly in isolated `crates/drivers/os-drv-block`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

#[cfg(feature = "alloc-bridge")]
extern crate alloc;

pub mod cache;
pub mod catalog;
pub mod contract;
pub mod media;
pub mod pool;

pub use cache::{
    CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, S3FifoBlockCache, S3FifoStats,
    StorageDataWindow,
};
pub use catalog::journal::{CATALOG_JOURNAL_MAX_BYTES, CatalogRecoveryState};
pub use catalog::{
    ActiveMount, CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, CatalogTreeSizeSummary,
    DiskStorageQueryService, GrowthLedgerSlot, GrowthPurposeKind, MOUNT_NS_PERM_READ,
    MOUNT_NS_PERM_WRITE, MemoryVolume, MemoryVolumeTable, MountNsBinding, MountPlan,
    StorageGrowthAttributionEntry, StorageGrowthLedger, journal as catalog_journal,
    validate_entry_name,
};
pub use contract::{LegacyFatVolume, StorageControlBus, StoragePurposeCap, StoragePurposeId};
pub use media::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_MAX_OBJECT_BYTES,
    BLOCK_POOL_SB_SLOT_A_LBA, BLOCK_POOL_SB_SLOT_B_LBA, BLOCK_POOL_SECTOR_BYTES, BlockPoolStore,
    BlockRecoveryReport, PersistedLogRecord, StaticGcReport, StaticOutboxEntry, ZeroAllocCowEngine,
    crc32_ieee, crc32_ieee_update, probe_partition_table,
};
#[cfg(feature = "alloc-bridge")]
pub use media::{GcReclaimReport, OutboxEntry, OutboxState, PutObjectReq, StorageEngine};
pub use pool::{
    BlockBitmapAllocator, BlockMediaProfileId, CommitLogEntry, DEFAULT_POOL_UUID,
    EXTENT_BLOCK_BYTES, EXTENT_FLAG_TOMBSTONE, EXTENT_POOL_MAX_EXTENTS, ExtentDesc,
    ExtentManifestRecord, LogicalObjectRecord, MultiExtentPool, NativeStoragePool, PhysicalDevice,
    PoolCapacitySummary, PoolSnapshotPin, PowerCutPoint, ReconnectReport, S0_FORMAT_VERSION,
    S0_SUPERBLOCK_MAGIC, StorageClass, StorageCommitSpec, SuperblockRecord,
};
#[cfg(feature = "alloc-bridge")]
pub use pool::{
    ExtentEytzingerMap, MappedExtent, Mfr1WalCodec, OidFuseFilter, StorageSchemaUpcaster,
};
