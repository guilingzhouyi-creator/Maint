//! `os-user-rt`: Audited CPL3 user-space `SYSCALL` thin runtime & zero-copy
//! `ConsoleShmPortalView` (`#![no_std]`, depends strictly on `os-abi`).
//!
//! Strictly confined to `crates/user/` and audited by `os-gates::OS_USER_ALLOC_ISOLATION`
//! (`<= 4` audited `unsafe` items total; forbidden in Ring 0 / arch / boot / drivers / Ring 1).

#![no_std]
#![doc(hidden)]

pub mod app_rt;
pub use app_rt::idl_client;
pub use portal::bss_slot;
pub use portal_views::headless;
pub mod portal;
mod portal_views;
pub use portal::service_client;
pub use syscall::storage;
pub mod syscall;

/// Emit the canonical bare-metal `#[panic_handler]` for CPL3 GateOS ELF64 binaries.
/// Exits cleanly through `sys_exit_console(KERN_USER_EXIT_PORTAL_ERR)` with zero panic formatting.
#[macro_export]
macro_rules! define_baremetal_panic_handler {
    () => {
        #[cfg(target_os = "none")]
        #[panic_handler]
        fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
            $crate::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
        }
    };
}

/// Ring 2-safe CPL3 syscall wrappers (`0` Ring 1 broker symbols).
pub mod sys {
    pub use crate::syscall::{
        pack_dirty_rect_arg, sys_clock_read, sys_exit_console, sys_idl_channel_call,
        sys_surface_commit_batch, sys_wait_notify, user_monotonic_ticks,
    };
}

/// Typed Ring 2 -> Ring 1 IDL channel client (`IdlCallSpec`, `invoke_ring1_idl`, `cancel_ring1_job`).
pub mod idl {
    pub use crate::idl_client::{
        IDL_CLIENT_MAX_WIRE_ARGS, IdlCallSpec, cancel_ring1_job, invoke_ring1_idl,
        try_invoke_ring1_idl,
    };
}

/// Orthogonal Ring 2 application runtime traits and loop host (`Ring2AppCore` + `Ring2RenderSurface`).
pub mod app {
    pub use crate::app_rt::{
        FrameBandContext, HeadlessApp, MAX_INPUT_EVENTS_PER_STEP, Ring2AppCore, Ring2LoopHost,
        Ring2RenderSurface, run_ring2_app_loop,
    };
}

/// Zero-`.data` exclusive `.bss` application slot (`StaticBssSlot`).
pub mod mem {
    pub use crate::bss_slot::StaticBssSlot;
}

/// Ring 2 negative privilege-isolation self-check probe (returns `bool`, exposes 0 broker APIs).
pub mod selftest {
    pub use crate::syscall::verify_ring2_escalation_denied;
}

/// Ring 1-only governance broker portal & syscalls (strictly gated behind `feature = "ring1-broker"`).
#[cfg(feature = "ring1-broker")]
pub mod broker {
    pub use crate::portal::{
        DaemonClientRegions, DaemonPortalClientView, Ring1PortalRegions, Ring1PortalView,
    };
    pub use crate::syscall::{
        sys_driver_dma_control, sys_driver_grant_bind, sys_driver_transfer_blk_owner,
        sys_input_focus_bump, sys_power_halt_request, sys_preauth_batch_submit, sys_proc_clock_ctl,
        sys_proc_compact_mem, sys_proc_query_exit, sys_proc_reap_slot, sys_proc_set_focus,
        sys_proc_spawn_image, sys_proc_step_daemon, sys_proc_terminate_slot,
        sys_proc_terminate_slot_gen, sys_service_bind_channel, sys_trusted_overlay_commit_batch,
    };
}

pub use app_rt::{
    FrameBandContext, HeadlessApp, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface,
    run_ring2_app_loop,
};
pub use bss_slot::StaticBssSlot;
pub use idl_client::{
    IDL_CLIENT_MAX_WIRE_ARGS, IdlCallSpec, cancel_ring1_job, invoke_ring1_idl, try_invoke_ring1_idl,
};
#[cfg(feature = "ring1-broker")]
pub use portal::{
    DaemonClientRegions, DaemonPortalClientView, Ring1PortalRegions, Ring1PortalView,
};
pub use portal::{
    DaemonPortalServerView, DaemonServerRegions, Ring2PortalRegions, Ring2PortalView,
};
pub use service_client::{ServiceClusterRow, decode_svc_list_row};
#[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
pub use syscall::sys_driver_grant_bind;
pub use syscall::{
    pack_dirty_rect_arg, sys_clock_read, sys_exit_console, sys_idl_channel_call,
    sys_surface_commit_batch, sys_wait_notify, user_monotonic_ticks, verify_daemon_overlay_denied,
};
#[cfg(feature = "ring1-broker")]
pub use syscall::{
    sys_driver_dma_control, sys_driver_transfer_blk_owner, sys_input_focus_bump,
    sys_input_focus_switch, sys_power_halt_request, sys_preauth_batch_submit, sys_proc_clock_ctl,
    sys_proc_compact_mem, sys_proc_emit_gos1, sys_proc_query_exit, sys_proc_reap_slot,
    sys_proc_set_focus, sys_proc_spawn_image, sys_proc_step_daemon, sys_proc_terminate_slot,
    sys_proc_terminate_slot_gen, sys_service_bind_channel, sys_trusted_overlay_commit_batch,
};
