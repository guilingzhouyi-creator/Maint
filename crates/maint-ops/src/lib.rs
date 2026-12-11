//! Application control-plane, orchestration, UAC elevation, deployment, and shared MCP kernel services.
//! Kept strictly free of CLI argument parsing and stdout/stdin transport logic (`maint-cli`).

pub mod agent_ops;
pub mod companion;
pub mod config;
pub mod config_doctor;
pub mod deploy;
pub mod manual;
pub mod mcp;
pub mod net_stacks;
pub mod tasks;
pub mod uac_worker;
pub mod verify;
