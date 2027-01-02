//! Dedicated Kani symbolic verification harnesses for the independent `os/` workspace.

#![forbid(unsafe_code)]
#![cfg_attr(kani, allow(dead_code))]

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

#[cfg(kani)]
pub mod kani_core_mm_sched;

#[cfg(kani)]
pub mod kani_core_drv_log;

#[cfg(kani)]
pub mod kani_lifecycle_activation;

#[cfg(kani)]
pub mod kani_desktop_session_gc;

#[cfg(kani)]
pub mod kani_config_partition;

#[cfg(kani)]
pub mod kani_anim_async_diag;

#[cfg(kani)]
pub mod kani_hsm_cursor_dag;

#[cfg(kani)]
pub mod kani_gos1_codec_and_seq_map;

#[cfg(kani)]
pub mod kani_upgrade_receipt_and_audit;

#[cfg(kani)]
pub mod kani_smp_alloc_and_clock;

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

/// Deterministic O(1) zero-loop CRC32C single-word step stub for `Crc32cHasher` harnesses.
#[cfg(kani)]
pub(crate) fn stub_crc32c_step_u32(crc_inv: u32, word_le: u32) -> u32 {
    crc_inv.rotate_left(5) ^ word_le
}

/// Deterministic O(1) zero-loop CRC32C stub for 10-word seeded ABI envelopes (`AsyncCqe`).
#[cfg(kani)]
pub(crate) fn stub_crc32c_words10_seeded(seed_inv: u32, w: [u32; 10]) -> u32 {
    !(seed_inv
        ^ w[0].rotate_left(1)
        ^ w[1].rotate_left(4)
        ^ w[2].rotate_left(7)
        ^ w[3].rotate_left(10)
        ^ w[4].rotate_left(13)
        ^ w[5].rotate_left(16)
        ^ w[6].rotate_left(19)
        ^ w[7].rotate_left(22)
        ^ w[8].rotate_left(25)
        ^ w[9].rotate_left(28))
}

/// Deterministic O(1) zero-loop CRC32C stub for 14-word seeded ABI envelopes (`AsyncSqe`).
#[cfg(kani)]
pub(crate) fn stub_crc32c_words14_seeded(seed_inv: u32, w: [u32; 14]) -> u32 {
    !(seed_inv
        ^ w[0].rotate_left(1)
        ^ w[1].rotate_left(3)
        ^ w[2].rotate_left(5)
        ^ w[3].rotate_left(7)
        ^ w[4].rotate_left(9)
        ^ w[5].rotate_left(11)
        ^ w[6].rotate_left(13)
        ^ w[7].rotate_left(15)
        ^ w[8].rotate_left(17)
        ^ w[9].rotate_left(19)
        ^ w[10].rotate_left(21)
        ^ w[11].rotate_left(23)
        ^ w[12].rotate_left(25)
        ^ w[13].rotate_left(27))
}

/// Anchor references so `cargo clippy` keeps Kani-only crate dependencies live on host builds.
#[must_use]
pub const fn verified_os_surface_anchors() -> usize {
    core::mem::size_of::<os_abi::ZnsObjectZoneHint>()
        + core::mem::size_of::<os_arch_x86_64::mm::pcid::PcidPool>()
        + core::mem::size_of::<os_tcb::cspace::CapEntry>()
        + core::mem::size_of::<os_alloc::SlabPageMeta>()
        + core::mem::size_of::<os_svc_bus::QueryProviderRegistry<4>>()
        + core::mem::size_of::<os_svc_procmgr::BitDependencyDag<4>>()
        + core::mem::size_of::<os_svc_governance::audit_seal::AuditBatchSealer>()
        + core::mem::size_of::<os_svc_devmgr::DriverMatchTable<4>>()
        + core::mem::size_of::<os_svc_storage::contract::StoragePurposeCap>()
        + core::mem::size_of::<os_svc_compositor::LayerScene<4>>()
        + core::mem::size_of::<os_svc_time::TimeAuthorityState>()
        + core::mem::size_of::<os_drv_core::DriverTelemetrySnapshot>()
        + core::mem::size_of::<os_drv_block::IsolatedBlockDomain<4>>()
        + core::mem::size_of::<os_drv_accel::AccelClassManager<4>>()
        + core::mem::size_of::<os_drv_platform::PlatformDriverHost<4>>()
        + core::mem::size_of::<os_drv_display::DamageCoalescer<4>>()
        + core::mem::size_of::<os_drv_input::ScancodeSet1Fsm>()
        + core::mem::size_of::<os_user_procmgr::UserProcessManager<4, 2>>()
        + core::mem::size_of::<os_console::parse::command::ConsoleParseErrorKind>()
        + core::mem::size_of::<os_wire_proto::JsonValue>()
        + core::mem::size_of::<os_mcp_bridge::McpSession>()
        + core::mem::size_of::<maint_primitives::ring_cursor::SpscRingCursor<4>>()
}
