//! Ring 1 `SYSD.ELF` `.bss` state initialization, route tables, and core service wiring.

pub mod boot_init;
pub mod client_wake;
pub mod mem_pressure;
pub mod modular_daemons_cutover;
pub mod route_registry;
pub mod services;
pub mod session_focus;
pub mod session_reap;
pub mod session_runtime;
pub mod session_spawn;
pub mod state_init;
pub mod watchdog_wake;
