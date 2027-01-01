//! `os-obs`: Million-scale Pure-Rust GateOS `GOS1` Observability, Flight Recorder,
//! Frame-Stream Diff & Export, Deterministic Input Replay, and 21-Mode QEMU CI Engine.
//!
//! Zero external crates.io dependencies (`os-abi` + Rust `std` only), `#![forbid(unsafe_code)]`,
//! compile-time SSOT over `os_abi::gos1` / `os_abi::diag_site` / `os_abi::trace_log`.

#![forbid(unsafe_code)]

pub mod codec;
pub mod engine;
pub mod frame;
pub mod modes;
pub mod monitor;
pub mod runtime;
