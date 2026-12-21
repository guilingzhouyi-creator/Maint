//! `os-user-rt`: Audited CPL3 user-space `SYSCALL` thin runtime & zero-copy
//! `ConsoleShmPortalView` (`#![no_std]`, depends strictly on `os-abi`).
//!
//! Strictly confined to `crates/user/` and audited by `os-gates::OS_USER_ALLOC_ISOLATION`
//! (`<= 4` audited `unsafe` items total; forbidden in Ring 0 / arch / boot / drivers / Ring 1).

#![no_std]
#![doc(hidden)]

pub mod app_rt;
pub mod bss_slot;
pub mod idl_client;
pub mod portal;
pub mod syscall;

pub use app_rt::{FrameBandContext, Ring2App, Ring2LoopHost, run_ring2_app_loop};
pub use bss_slot::StaticBssSlot;
pub use idl_client::{IdlCallSpec, invoke_ring1_idl};
pub use portal::{Ring1PortalRegions, Ring1PortalView, Ring2PortalRegions, Ring2PortalView};
pub use syscall::{
    pack_dirty_rect_arg, sys_clock_read, sys_driver_dma_control, sys_driver_grant_bind,
    sys_exit_console, sys_idl_channel_call, sys_idl_query_live, sys_input_focus_bump,
    sys_power_halt_request, sys_preauth_batch_submit, sys_service_bind_channel,
    sys_surface_commit_batch, sys_wait_notify, user_monotonic_ticks,
};
