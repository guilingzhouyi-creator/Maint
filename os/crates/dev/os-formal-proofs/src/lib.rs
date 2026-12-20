//! Dedicated Kani symbolic verification harnesses for the independent `os/` workspace.

#![forbid(unsafe_code)]

#[cfg(kani)]
pub mod kani_ring0_tcb;

#[cfg(kani)]
pub mod kani_ring1_services;

#[cfg(kani)]
pub mod kani_idl_display_alloc;

#[cfg(kani)]
pub mod kani_compositor_async_sched;

#[cfg(kani)]
pub mod kani_procmgr_pipeline_mm;

#[cfg(kani)]
pub mod kani_color_stream_isolation;

/// Anchor references so `cargo clippy` keeps Kani-only crate dependencies live on host builds.
#[must_use]
pub const fn verified_os_surface_anchors() -> usize {
    core::mem::size_of::<os_abi::ZnsObjectZoneHintV2>()
        + core::mem::size_of::<os_tcb::cspace::CapEntry>()
        + core::mem::size_of::<os_alloc::SlabPageMeta>()
        + core::mem::size_of::<os_svc_bus::QueryProviderRegistry<4>>()
        + core::mem::size_of::<os_svc_procmgr::BitDependencyDag<4>>()
        + core::mem::size_of::<os_svc_governance::audit_seal::AuditBatchSealer>()
        + core::mem::size_of::<os_svc_devmgr::DriverMatchTable<4>>()
        + core::mem::size_of::<os_svc_storage::storage_contract::StoragePurposeCap>()
        + core::mem::size_of::<os_svc_compositor::LayerScene<4>>()
        + core::mem::size_of::<os_drv_block::IsolatedBlockDomain<4>>()
        + core::mem::size_of::<os_drv_accel::AccelClassManager<4>>()
        + core::mem::size_of::<os_drv_platform::PlatformDriverHost<4>>()
        + core::mem::size_of::<os_drv_display::DamageCoalescer<4>>()
        + core::mem::size_of::<os_drv_input::ScancodeSet1Fsm>()
        + core::mem::size_of::<os_user_procmgr::UserProcessManager<4, 2>>()
        + core::mem::size_of::<os_console::console::ConsoleParseErrorKind>()
        + core::mem::size_of::<os_wire_proto::JsonValue>()
        + core::mem::size_of::<os_mcp_bridge::McpSession>()
        + core::mem::size_of::<maint_primitives::ring_cursor::SpscRingCursor<4>>()
}
