//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` strict ABI
//! for non-POSIX, Zero-PTY, capability-governed native Rust kernels (`os-abi`).
//!
//! Organized into 11 layered domain submodules (`codec`, `constants`, `display`, `driver`, `idl`,
//! `input`, `ipc`, `ports`, `process`, `storage`, `sync`) with flat module aliases re-exported at root.
//!
//! Design invariants:
//! - Zero heap allocation, zero `unsafe`, zero OS-specific `cfg`.
//! - Every wire/SHM descriptor carries explicit `#[repr(C)]` layout locks and CRC32C/version verification.
//! - Shared across Ring 0 (`os-kernel`/`os-tcb`), Ring 1 (`os-sysd-bin`/daemons), drivers, and Ring 2 clients.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

// ── Public Domain Submodules ────────────────────────────────────────────────
pub mod codec;
pub mod constants;
pub mod display;
pub mod driver;
pub mod idl;
pub mod input;
pub mod ipc;
pub mod ports;
pub mod process;
pub mod storage;
pub mod sync;

// ── Layered Submodule Aliases ───────────────────────────────────────────────
// Exposed at crate root for concise downstream paths across Ring 0/1/2/driver crates.
pub use codec::{
    ascii_fmt, audit, crc32c, crypto, error, locale_abi, name_index, path_name, policy,
    policy_desc, text_ref, tlv, units, uri, utf8,
};
pub(crate) use codec::{codec_bytes, locale_messages};
pub use display::{
    anim_curve, appearance_abi, color_abi, compositor_abi, cursor_config, cursor_plane,
    display_abi, display_geom, display_scale, display_scale_spec, focus_lease, render_partition,
    stream_abi, surface_lease, swapchain_abi,
};
pub(crate) use driver::driver_id;
pub use driver::{
    accel_grant, blkdrv_shm, block_abi, device_abi, dma_nvme, driver_grant, driver_loop,
    driver_ports, gpudrv_shm, hw_inventory_snapshot, inputdrv_shm, nvme, passthrough_abi,
};
pub use idl::{catalog_view, typed_table_reply};
pub use input::{input_abi, pointer_abi, ps2_emergency};
pub(crate) use ipc::plan_fsm;
pub use ipc::{
    async_abi, batch_ipc, bus_frame, bus_payload, bus_reply, client_mailbox, console_shm,
    daemon_portal, descriptors, fast_ipc, lease, native_bus, operation_abi, pipe_stage_abi,
    pipeline_abi, public_notify, service_channel, upcall_abi,
};
pub(crate) use process::init_proc_abi;
pub use process::{
    addressing, arch_port, boot, boot_handoff, boot_image_catalog, boot_info, cap_obj, clock_abi,
    diag_site, durable_receipt, fast_status, firmware_abi, gos1, gos1_types, kernel_diag,
    mem_monitor, op_dag, page_grant, proc_snapshot, proc_snapshot_ext, procmgr_abi, pt_xray,
    rescue_diag, rescue_port, runtime_telemetry, service_identity, session_mux, sys_config,
    sys_log, syscall_abi, system_settings, thread_abi, topology, trace_log, upgrade_fsm,
    version_upgrade,
};
pub use storage::storage_fs_abi;
pub use sync::{
    bitset_pool, circuit_breaker, config_dag, fixed_ring, hsm, lockfree, mpsc_ring, shared_epoch,
    shm_ring, shm_slot, shm_spsc, slot_mask, state_machine,
};

// ── Core ABI Flat Root Re-exports (Delegated per Domain) ────────────────────
pub use codec::utf8::root_exports::*;
pub use constants::*;
pub use display::cursor_config::root_exports::*;
pub use driver::driver_ports::root_exports::*;
pub use idl::wire::root_exports::*;
pub use input::input_abi::root_exports::*;
pub use ipc::daemon_portal::root_exports::*;
pub use ports::root_exports::*;
pub use process::upgrade_fsm::root_exports::*;
pub use sync::shm_ring::root_exports::*;
