//! Ring 1 persistent `.bss` storage state and isolated CPL3 `BLKDRV.ELF` transport.

pub mod blk_transport;
pub mod diag_persist;
pub mod lifecycle_log;
pub mod logd_cutover;
pub mod state;
pub mod storaged_cutover;
#[cfg(feature = "dev-mode")]
mod storaged_selfcheck;
pub mod trace_sink;
