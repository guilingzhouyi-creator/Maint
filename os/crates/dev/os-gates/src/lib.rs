//! Library entrypoint for `os-gates` exposing boundary and density checkers for contract tests.

#![forbid(unsafe_code)]

pub mod arch_kani;
pub mod checks;
pub mod compat_sunset;
pub mod density;
pub mod driver_hygiene;
pub mod isolation_dod;
pub mod obs_hygiene;
pub mod security_gates;
pub mod telemetry_gates;
pub mod user_idl_gates;
