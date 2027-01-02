//! Bounded data-window staging and scan-resistant zero-heap block/object cache layer.

pub use s3_fifo::data_window;
pub mod s3_fifo;

pub use data_window::StorageDataWindow;
pub use s3_fifo::{
    CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, S3FifoBlockCache, S3FifoStats,
};
