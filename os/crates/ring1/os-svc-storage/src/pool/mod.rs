//! Asymmetric multi-domain extent pool, CoW extent records, crash recovery, superblock, and indexes.

pub mod asymmetric_pool;
#[cfg(feature = "alloc-bridge")]
pub mod core_index;
pub mod extent_pool;
pub mod extent_record;
pub mod recovery;
pub mod superblock;
pub mod types;

pub use asymmetric_pool::NativeStoragePool;
#[cfg(feature = "alloc-bridge")]
pub use core_index::{
    ExtentEytzingerMap, MappedExtent, Mfr1WalCodec, OidFuseFilter, StorageSchemaUpcaster,
};
pub use extent_pool::{MultiExtentPool, PoolSnapshotPin};
pub use extent_record::{
    BlockBitmapAllocator, EXTENT_BLOCK_BYTES, EXTENT_FLAG_TOMBSTONE, EXTENT_POOL_MAX_EXTENTS,
    ExtentDesc, ExtentManifestRecord,
};
pub use superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};
pub use types::{
    BlockMediaProfileId, CommitLogEntry, DEFAULT_POOL_UUID, DEFAULT_ZNS_MAX_OPEN_ZONES,
    LogicalObjectRecord, PhysicalDevice, PoolCapacitySummary, PowerCutPoint, ReconnectReport,
    StorageClass, StorageCommitSpec,
};
