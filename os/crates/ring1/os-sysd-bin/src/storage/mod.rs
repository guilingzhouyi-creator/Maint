//! Ring 1 persistent `.bss` storage state and isolated CPL3 `BLKDRV.ELF` transport.

pub use logd_cutover::lifecycle_log;
pub use storaged_cutover::diag_persist;
pub use trace_sink::blk_transport;
pub mod logd_cutover;
pub mod state;
pub mod storaged_cutover;
pub mod trace_sink;
