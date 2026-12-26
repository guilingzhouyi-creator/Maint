//! `os-svc-rescue`: strictly architecture-neutral zero-alloc offline rescue session engine
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero PTY/ANSI/Shell).
//!
//! Optional `pkg-txn` feature enables immutable multi-version package transactions and L0 72h
//! disk-growth attribution without pulling `alloc` into bare-metal offline rescue paths.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

#[cfg(feature = "pkg-txn")]
extern crate alloc;

pub mod auth;
pub mod dispatcher;
#[cfg(feature = "pkg-txn")]
pub mod pkg_txn;
pub mod pkg_txn_static;

pub use auth::{MAX_AUTH_FAILURES, OfflineRescueAuth, compute_challenge_response};
pub use dispatcher::{RescueBackendPort, RescueHealthSummary, RescueSession};
#[cfg(feature = "pkg-txn")]
pub use pkg_txn::{
    DiskGrowthAttributionLedger, GrowthSample, ImmutablePkgStore, PkgInstallSpec,
    PkgUninstallReport,
};
pub use pkg_txn_static::{
    FixedLabel32, StaticGrowthSample, StaticPkgSpec, StaticUninstallReport, ZeroAllocGrowthLedger,
    ZeroAllocPkgStore,
};
