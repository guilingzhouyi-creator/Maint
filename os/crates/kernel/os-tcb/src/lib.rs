//! `os-tcb`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation
//! Ring0 Trusted Computing Base (capability model, namespace/plumber,
//! tighten-only governance, approval channel, native bus dispatch).
//!
//! Organized into layered domain submodules (`cspace`, `dispatch`, `governance`, `ipc`,
//! `mm`, `objects`, `preauth`, `runtime`, `sched`) with root aliases for concise paths.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod cspace;
pub mod dispatch;
pub mod governance;
pub mod ipc;
pub mod mm;
pub mod objects;
pub mod preauth;
pub mod runtime;
pub mod sched;

pub use dispatch::{
    batch_pump, bus_frame, endpoint_ctx, fastpath as dispatch_fastpath, native as dispatch_native,
};
pub use preauth::types as preauth_types;
pub use runtime::{
    async_port, driver_slots, manifest, namespace, slab, state, state_boot, untyped, waitset,
};

pub use os_abi::error::KernelErrorCode;
pub use runtime::state::KernelState;
