//! `os-tcb`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation
//! Ring0 Trusted Computing Base (seL4-equivalent capability model, Plan 9 namespace/plumber,
//! D4=B tighten-only governance, D7 approval channel, native bus dispatch).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod async_port;
pub mod batch_pump;
pub mod bus_frame;
pub mod cspace;
pub mod dispatch_fastpath;
pub mod dispatch_native;
mod dispatch_native_receipt;
pub mod driver_slots;
pub mod endpoint_ctx;
pub mod governance;
pub mod ipc;
pub mod manifest;
pub mod mm;
pub mod namespace;
pub mod objects;
pub mod preauth;
mod preauth_ctrl;
pub mod preauth_types;
pub mod sched;
pub mod slab;
pub mod state;
pub mod state_boot;
pub mod untyped;
pub mod waitset;

pub use os_abi::error::KernelErrorCode;
pub use state::KernelState;
