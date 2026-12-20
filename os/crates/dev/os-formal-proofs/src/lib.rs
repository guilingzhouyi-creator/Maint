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

/// Deterministic O(1) zero-loop CRC32C word-slice stub for structural Kani harnesses
/// that already stub `os_abi::codec::crc32c_abi`; real Castagnoli CRC32C is verified
/// by `os-abi` unit suites and golden vectors.
#[cfg(kani)]
pub(crate) fn stub_hasher_write_u32_words(hasher: &mut os_abi::codec::Crc32cHasher, words: &[u32]) {
    let mut h = (!hasher.finish()).rotate_left(5) ^ (words.len() as u32);
    if let Some(&w0) = words.first() {
        h ^= w0;
    }
    if let Some(&w_mid) = words.get(words.len() / 2) {
        h ^= w_mid.rotate_left(7);
    }
    if let Some(&w_last) = words.last() {
        h ^= w_last.rotate_left(13);
    }
    *hasher = os_abi::codec::Crc32cHasher::from_raw_seed(h);
}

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
