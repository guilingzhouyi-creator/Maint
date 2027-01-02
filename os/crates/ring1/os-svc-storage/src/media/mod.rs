//! Media-agnostic block backend, GPT/MBR read-only partition prober, and unified storage engine.

pub mod block_backend;
pub mod engine;
pub use block_backend::gpt_probe;
pub use engine::engine_static;

pub use block_backend::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_MAX_OBJECT_BYTES,
    BLOCK_POOL_SB_SLOT_A_LBA, BLOCK_POOL_SB_SLOT_B_LBA, BLOCK_POOL_SECTOR_BYTES, BlockPoolStore,
    BlockRecoveryReport, PersistedLogRecord,
};
#[cfg(feature = "alloc-bridge")]
pub use engine::{GcReclaimReport, OutboxEntry, OutboxState, PutObjectReq, StorageEngine};
pub use engine_static::{StaticGcReport, StaticOutboxEntry, ZeroAllocCowEngine};
pub use gpt_probe::{crc32_ieee, crc32_ieee_update, probe_partition_table};
