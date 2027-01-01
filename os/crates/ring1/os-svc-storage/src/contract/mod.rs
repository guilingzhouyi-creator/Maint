//! First-write storage purpose contracts, capability views, and legacy FAT read-only projection.

pub mod purpose;
pub use purpose::views;

pub use purpose::{StoragePurposeCap, StoragePurposeId};
pub use views::{
    LegacyFatVolume, STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE,
    STORAGE_CAP_DESTRUCTIVE_FORMAT, STORAGE_CAP_POOL_ADMIN, STORAGE_CAP_POOL_INSPECT,
    STORAGE_CAP_SNAPSHOT, StorageControlBus, StorageWriteSpec,
};
