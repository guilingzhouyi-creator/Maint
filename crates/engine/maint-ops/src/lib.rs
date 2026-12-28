//! Application control-plane, orchestration, UAC elevation, deployment, and shared MCP kernel services.
//! Kept strictly free of CLI argument parsing and stdout/stdin transport logic (`maint-cli`).

#![forbid(unsafe_code)]

pub mod agent_ops;
#[cfg(windows)]
pub mod companion;
pub mod config;
pub mod config_doctor;
#[cfg(windows)]
pub mod deploy;
pub mod governance_gate;
pub mod handle_scan_entry;
pub mod manual;
pub mod mcp;
pub mod net_stacks;
pub mod persist;
#[cfg(not(windows))]
mod portable_facades;
mod repo_root;
pub mod services;
#[cfg(windows)]
pub mod tasks;
#[cfg(windows)]
pub mod uac_worker;
#[cfg(windows)]
pub mod verify;

#[cfg(not(windows))]
pub use portable_facades::{companion, deploy, tasks, uac_worker, verify};
