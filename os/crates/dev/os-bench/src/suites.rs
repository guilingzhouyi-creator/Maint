//! 16 zero-alloc hot-path microbenchmarks, 6 struct footprint invariants, and 2 bare-metal
//! binary ceiling checks for `os-bench`.

use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use os_abi::accel_grant::AccelQueueGrant;
use os_abi::arch_port::{
    ArchPort, ArchStub, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId,
};
use os_abi::batch_ipc::BatchSqe;
use os_abi::boot::{BootRingTable, MemoryMapEntry};
use os_abi::boot_info::KernelBootInfo;
use os_abi::bus_frame::OperationManifest;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_FAST_IPC_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, DOMAIN_GOV, DOMAIN_NS,
    DOMAIN_STORAGE, KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY,
    KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE, KERN_OBJ_ENDPOINT,
    KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER, KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING,
    OP_STORAGE_READ, SVC_MANIFEST_READ_ONLY, SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use os_abi::driver_grant::DriverGrantBundle;
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::FastIpcCapCall;
use os_abi::lockfree::SeqLockWords;
use os_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativePrincipalRole, ObjectId, ObjectVersion,
};
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::shm_ring::{LocalSpscConsumer, LocalSpscProducer, ShmRingHeader};
use os_abi::uri::CanonicalUri;
use os_arch_x86_64::mm::{BuddyFrameAllocator, PerCpuFrameMagazine, PerCpuPcidCache};
use os_arch_x86_64::{crc32c_gpr, sha256_rfc6962_node_accel};
use os_console::parse::command::parse_idl_command;
use os_svc_storage::pool::{BlockMediaProfileId, NativeStoragePool, StorageClass};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, CapSpace, HotCapSlot, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::governance::receipt::{ReceiptEntry, ReceiptKey, ReceiptTable};
use os_tcb::governance::{AuditRing, PolicyState};
use os_tcb::ipc::Notification;
use os_tcb::manifest::ConstManifestIndex;
use os_tcb::namespace::{NS_PERM_CONFIGURE, NS_PERM_READ, NamespaceTable};
use os_tcb::objects::{DriverAuthorityTable, SchedulingContext};
use os_tcb::preauth::HotPreAuthLane;
use os_tcb::sched::{
    DirectIpcScheduler, HotProcState, IpcTcbMeta, PerCpuRunQueue, PerCpuWakeupInbox, ProcSpawnSpec,
    ProcessArena, TcbSchedState, TopologySmpScheduler,
};

use crate::alloc_counter::{begin_zero_alloc_window, end_zero_alloc_window};
use crate::envelope::{BinaryCheck, FootprintCheck, MetricSample};
use crate::sampler::measure_adaptive_rounds;

#[derive(Debug, Default)]
struct BenchArch;

impl ArchPort for BenchArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _: VSpaceId,
        _: u64,
        _: FrameId,
        _: u8,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _: VSpaceId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _: VSpaceId,
        _: u16,
        _: u64,
        _: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _: VSpaceId, _: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _: IommuDomainId,
        _: u64,
        _: FrameId,
        _: u64,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
    fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub(crate) fn measure_7_rounds<F>(
    name: &'static str,
    iters: u64,
    target_max_ns: f64,
    body: F,
) -> MetricSample
where
    F: FnMut(u64) -> (u64, u64),
{
    measure_adaptive_rounds(name, iters, target_max_ns, body)
}

fn prefix(raw: &str) -> StaticUriPrefix {
    CanonicalUri::from_raw(raw)
        .and_then(|c| StaticUriPrefix::from_canonical(&c))
        .unwrap_or_else(|_| StaticUriPrefix::empty())
}

fn make_boot_policy() -> StaticPolicyDesc {
    let mut desc = StaticPolicyDesc::zeroed();
    desc.profile_id[..5].copy_from_slice(b"bench");
    desc.profile_id_len = 5;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBinding {
        mount_prefix: prefix("kern.storage://pool"),
        provider_scheme: prefix("kern.storage://"),
        target_root: prefix("kern.storage://pool"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    desc.ceiling_count = 2;
    for (idx, kind) in [SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_HUMAN_CLI]
        .into_iter()
        .enumerate()
    {
        desc.ceilings[idx] = PrincipalCeiling {
            kind,
            max_tier: SVC_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 100_000_000,
            max_bytes: 1 << 40,
            max_deletes: 100_000,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    desc.seal();
    desc
}

fn make_boot_info() -> KernelBootInfo {
    KernelBootInfo {
        magic: ABI_BOOT_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        page_shift: ABI_PAGE_SHIFT_4K,
        hw_caps_flags: 0,
        reserved0: 0,
        mem_map_entries: 1,
        mem_map_phys_addr: 0x1000,
        boot_ring_table_phys: 0x2000,
        root_cnode_phys: 0x3000,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_or_dtb_phys: 0x4000,
        boot_epoch_secs: 1,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 64,
        root_cnode_radix_bits: 6,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(5)),
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0x7000,
        kernel_cmd_ring_len: 64,
        reserved2: 0,
        framebuffer_desc_phys: 0,
        init_bundle_phys: 0,
        init_bundle_len: 0,
        reserved3_tail: [0; 12],
        header_crc32c: 0,
        reserved4: 0,
    }
    .seal_const()
}

static BENCH_MANIFESTS: [OperationManifest; 1] = [OperationManifest::new_sealed(
    DOMAIN_STORAGE,
    OP_STORAGE_READ,
    SVC_TIER_T0_READ_ONLY,
    SVC_MANIFEST_READ_ONLY,
    512,
    2,
    [0x11; 32],
)];

const fn build_bench_eytzinger() -> Result<ConstManifestIndex<16>, KernelErrorCode> {
    let mut entries = [OperationManifest::new_sealed(
        DOMAIN_STORAGE,
        1,
        SVC_TIER_T0_READ_ONLY,
        SVC_MANIFEST_READ_ONLY,
        256,
        1,
        [0x22; 32],
    ); 16];
    let mut i = 0usize;
    while i < 16 {
        let dom = if i < 6 {
            DOMAIN_GOV
        } else if i < 11 {
            DOMAIN_NS
        } else {
            DOMAIN_STORAGE
        };
        entries[i] = OperationManifest::new_sealed(
            dom,
            0x0100 + (i as u32),
            SVC_TIER_T0_READ_ONLY,
            SVC_MANIFEST_READ_ONLY,
            256,
            1,
            [(i as u8) + 1; 32],
        );
        i += 1;
    }
    ConstManifestIndex::from_entries(entries)
}

static BENCH_EYTZINGER: Result<ConstManifestIndex<16>, KernelErrorCode> = build_bench_eytzinger();

pub fn collect_footprints() -> Vec<FootprintCheck> {
    use core::mem::{align_of, size_of};
    vec![
        FootprintCheck {
            name: "HotCapSlot",
            actual_bytes: size_of::<HotCapSlot>(),
            actual_align: align_of::<HotCapSlot>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(32),
        },
        FootprintCheck {
            name: "FastIpcCapCall",
            actual_bytes: size_of::<FastIpcCapCall>(),
            actual_align: align_of::<FastIpcCapCall>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "DriverGrantBundle",
            actual_bytes: size_of::<DriverGrantBundle>(),
            actual_align: align_of::<DriverGrantBundle>(),
            exact_bytes: Some(96),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "ShmRingHeader",
            actual_bytes: size_of::<ShmRingHeader>(),
            actual_align: align_of::<ShmRingHeader>(),
            exact_bytes: Some(192),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "PerCpuRunQueue64",
            actual_bytes: size_of::<PerCpuRunQueue<64>>(),
            actual_align: align_of::<PerCpuRunQueue<64>>(),
            exact_bytes: None,
            max_bytes: Some(768),
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "KernelState64_32_16",
            actual_bytes: size_of::<KernelState<ArchStub, 64, 32, 16>>(),
            actual_align: align_of::<KernelState<ArchStub, 64, 32, 16>>(),
            exact_bytes: None,
            max_bytes: Some(19_456),
            exact_align: None,
        },
        FootprintCheck {
            name: "HotProcState",
            actual_bytes: size_of::<HotProcState>(),
            actual_align: align_of::<HotProcState>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(32),
        },
        FootprintCheck {
            name: "PerCpuWakeupInbox",
            actual_bytes: size_of::<PerCpuWakeupInbox>(),
            actual_align: align_of::<PerCpuWakeupInbox>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "PerCpuFrameMagazine32",
            actual_bytes: size_of::<PerCpuFrameMagazine<32>>(),
            actual_align: align_of::<PerCpuFrameMagazine<32>>(),
            exact_bytes: None,
            max_bytes: Some(320),
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "HotPreAuthLane",
            actual_bytes: size_of::<HotPreAuthLane>(),
            actual_align: align_of::<HotPreAuthLane>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "BatchSqe",
            actual_bytes: size_of::<BatchSqe>(),
            actual_align: align_of::<BatchSqe>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "AccelQueueGrant",
            actual_bytes: size_of::<AccelQueueGrant>(),
            actual_align: align_of::<AccelQueueGrant>(),
            exact_bytes: Some(96),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "ContextFrame",
            actual_bytes: size_of::<os_arch_x86_64::context::ContextFrame>(),
            actual_align: align_of::<os_arch_x86_64::context::ContextFrame>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "HotTcbState",
            actual_bytes: size_of::<os_tcb::sched::HotTcbState>(),
            actual_align: align_of::<os_tcb::sched::HotTcbState>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(32),
        },
        FootprintCheck {
            name: "ServiceChannelDesc",
            actual_bytes: size_of::<os_abi::service_channel::ServiceChannelDesc>(),
            actual_align: align_of::<os_abi::service_channel::ServiceChannelDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "FirmwareNodeDesc",
            actual_bytes: size_of::<os_abi::firmware_abi::FirmwareNodeDesc>(),
            actual_align: align_of::<os_abi::firmware_abi::FirmwareNodeDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "DriverPassthroughGrant",
            actual_bytes: size_of::<os_abi::passthrough_abi::DriverPassthroughGrant>(),
            actual_align: align_of::<os_abi::passthrough_abi::DriverPassthroughGrant>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "IdlMessageHeader",
            actual_bytes: size_of::<os_abi::idl::IdlMessageHeader>(),
            actual_align: align_of::<os_abi::idl::IdlMessageHeader>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "BootFramebufferDesc",
            actual_bytes: size_of::<os_abi::display_abi::BootFramebufferDesc>(),
            actual_align: align_of::<os_abi::display_abi::BootFramebufferDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "KeyEvent",
            actual_bytes: size_of::<os_abi::input_abi::KeyEvent>(),
            actual_align: align_of::<os_abi::input_abi::KeyEvent>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "SlabPageMeta",
            actual_bytes: size_of::<os_alloc::SlabPageMeta>(),
            actual_align: align_of::<os_alloc::SlabPageMeta>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "DisplaySurfaceGrant",
            actual_bytes: size_of::<os_abi::display_abi::DisplaySurfaceGrant>(),
            actual_align: align_of::<os_abi::display_abi::DisplaySurfaceGrant>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "SurfaceLayerDesc",
            actual_bytes: size_of::<os_abi::compositor_abi::SurfaceLayerDesc>(),
            actual_align: align_of::<os_abi::compositor_abi::SurfaceLayerDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "ConsoleShmPortalHeader",
            actual_bytes: size_of::<os_abi::compositor_abi::ConsoleShmPortalHeader>(),
            actual_align: align_of::<os_abi::compositor_abi::ConsoleShmPortalHeader>(),
            exact_bytes: Some(128),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "InitUserProcessDesc",
            actual_bytes: size_of::<os_abi::compositor_abi::InitUserProcessDesc>(),
            actual_align: align_of::<os_abi::compositor_abi::InitUserProcessDesc>(),
            exact_bytes: Some(128),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "AsyncSqe",
            actual_bytes: size_of::<os_abi::async_abi::AsyncSqe>(),
            actual_align: align_of::<os_abi::async_abi::AsyncSqe>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "KernelUpcallEvent",
            actual_bytes: size_of::<os_abi::upcall_abi::KernelUpcallEvent>(),
            actual_align: align_of::<os_abi::upcall_abi::KernelUpcallEvent>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "UserSessionScope",
            actual_bytes: size_of::<os_abi::pipeline_abi::UserSessionScope>(),
            actual_align: align_of::<os_abi::pipeline_abi::UserSessionScope>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "StreamChunkHeader",
            actual_bytes: size_of::<os_abi::stream_abi::StreamChunkHeader>(),
            actual_align: align_of::<os_abi::stream_abi::StreamChunkHeader>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "StreamRenderHeartbeat",
            actual_bytes: size_of::<os_abi::stream_abi::StreamRenderHeartbeat>(),
            actual_align: align_of::<os_abi::stream_abi::StreamRenderHeartbeat>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "AuthenticatedPeer",
            actual_bytes: size_of::<os_abi::operation_abi::AuthenticatedPeer>(),
            actual_align: align_of::<os_abi::operation_abi::AuthenticatedPeer>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(8),
        },
        FootprintCheck {
            name: "TerminalLifecycleAnchor",
            actual_bytes: size_of::<os_abi::operation_abi::TerminalLifecycleAnchor>(),
            actual_align: align_of::<os_abi::operation_abi::TerminalLifecycleAnchor>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(4),
        },
        FootprintCheck {
            name: "ClientPalette",
            actual_bytes: size_of::<os_abi::color_abi::ClientPalette>(),
            actual_align: align_of::<os_abi::color_abi::ClientPalette>(),
            exact_bytes: Some(92),
            max_bytes: None,
            exact_align: Some(4),
        },
        FootprintCheck {
            name: "TrustedPalette",
            actual_bytes: size_of::<os_abi::color_abi::TrustedPalette>(),
            actual_align: align_of::<os_abi::color_abi::TrustedPalette>(),
            exact_bytes: Some(32),
            max_bytes: None,
            exact_align: Some(4),
        },
        FootprintCheck {
            name: "DeviceDesc",
            actual_bytes: size_of::<os_abi::device_abi::DeviceDesc>(),
            actual_align: align_of::<os_abi::device_abi::DeviceDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "GpuCommandDesc",
            actual_bytes: size_of::<os_abi::gpudrv_shm::GpuCommandDesc>(),
            actual_align: align_of::<os_abi::gpudrv_shm::GpuCommandDesc>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "PageTableFaultSnapshot",
            actual_bytes: size_of::<os_abi::pt_xray::PageTableFaultSnapshot>(),
            actual_align: align_of::<os_abi::pt_xray::PageTableFaultSnapshot>(),
            exact_bytes: Some(128),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "NormalLogEntry",
            actual_bytes: size_of::<os_abi::sys_log::NormalLogEntry>(),
            actual_align: align_of::<os_abi::sys_log::NormalLogEntry>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "AnomalyLogRecord",
            actual_bytes: size_of::<os_abi::sys_log::AnomalyLogRecord>(),
            actual_align: align_of::<os_abi::sys_log::AnomalyLogRecord>(),
            exact_bytes: Some(96),
            max_bytes: None,
            exact_align: Some(32),
        },
        FootprintCheck {
            name: "CircuitBreakerCell",
            actual_bytes: size_of::<os_abi::circuit_breaker::CircuitBreakerCell>(),
            actual_align: align_of::<os_abi::circuit_breaker::CircuitBreakerCell>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "DriverTelemetrySnapshot",
            actual_bytes: size_of::<os_drv_core::DriverTelemetrySnapshot>(),
            actual_align: align_of::<os_drv_core::DriverTelemetrySnapshot>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "PagePoolController8x16",
            actual_bytes: size_of::<os_tcb::mm::PagePoolController<8, 16>>(),
            actual_align: align_of::<os_tcb::mm::PagePoolController<8, 16>>(),
            exact_bytes: None,
            max_bytes: Some(256),
            exact_align: None,
        },
        FootprintCheck {
            name: "KernelRuntimeTelemetry",
            actual_bytes: size_of::<os_abi::runtime_telemetry::KernelRuntimeTelemetry>(),
            actual_align: align_of::<os_abi::runtime_telemetry::KernelRuntimeTelemetry>(),
            exact_bytes: Some(256),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "HardwareInventorySnapshot24",
            actual_bytes: size_of::<os_abi::hw_inventory_snapshot::HardwareInventorySnapshot<24>>(),
            actual_align: align_of::<os_abi::hw_inventory_snapshot::HardwareInventorySnapshot<24>>(
            ),
            exact_bytes: Some(1600),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "KernelFirmwareSnapshot8",
            actual_bytes: size_of::<os_abi::firmware_abi::KernelFirmwareSnapshot<8>>(),
            actual_align: align_of::<os_abi::firmware_abi::KernelFirmwareSnapshot<8>>(),
            exact_bytes: Some(576),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "ProcessSlotCold",
            actual_bytes: size_of::<os_tcb::sched::ProcessSlotCold>(),
            actual_align: align_of::<os_tcb::sched::ProcessSlotCold>(),
            exact_bytes: Some(64),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "XSaveArea832",
            actual_bytes: size_of::<os_arch_x86_64::context::XSaveArea832>(),
            actual_align: align_of::<os_arch_x86_64::context::XSaveArea832>(),
            exact_bytes: Some(832),
            max_bytes: None,
            exact_align: Some(64),
        },
        FootprintCheck {
            name: "ScrollCanvasRing",
            actual_bytes: size_of::<os_console::ScrollCanvasRing>(),
            actual_align: align_of::<os_console::ScrollCanvasRing>(),
            exact_bytes: Some(20),
            max_bytes: None,
            exact_align: Some(4),
        },
    ]
}

struct ElfSectionInfo {
    text_bytes: Option<u64>,
    rodata_bytes: Option<u64>,
    data_bytes: Option<u64>,
    bss_bytes: Option<u64>,
    wx_violations: u32,
}

fn inspect_elf64_sections(bytes: &[u8]) -> ElfSectionInfo {
    let empty = ElfSectionInfo {
        text_bytes: None,
        rodata_bytes: None,
        data_bytes: None,
        bss_bytes: None,
        wx_violations: 0,
    };
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 {
        return empty;
    }
    let rd16 = |off: usize| -> Option<u16> {
        bytes
            .get(off..off + 2)
            .and_then(|s| s.try_into().ok())
            .map(u16::from_le_bytes)
    };
    let rd32 = |off: usize| -> Option<u32> {
        bytes
            .get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let rd64 = |off: usize| -> Option<u64> {
        bytes
            .get(off..off + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
    };

    let e_phoff = rd64(32).unwrap_or(0) as usize;
    let e_shoff = rd64(40).unwrap_or(0) as usize;
    let e_phentsize = usize::from(rd16(54).unwrap_or(0));
    let e_phnum = usize::from(rd16(56).unwrap_or(0));
    let e_shentsize = usize::from(rd16(58).unwrap_or(0));
    let e_shnum = usize::from(rd16(60).unwrap_or(0));
    let e_shstrndx = usize::from(rd16(62).unwrap_or(0));

    let mut wx_violations = 0u32;
    for i in 0..e_phnum {
        let base = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
        let p_type = rd32(base).unwrap_or(0);
        let p_flags = rd32(base + 4).unwrap_or(0);
        // PT_LOAD == 1, PF_X == 1, PF_W == 2
        if p_type == 1 && (p_flags & 3) == 3 {
            wx_violations += 1;
        }
    }

    let mut text_bytes = Some(0u64);
    let mut rodata_bytes = Some(0u64);
    let mut data_bytes = Some(0u64);
    let mut bss_bytes = Some(0u64);
    if e_shoff > 0 && e_shentsize >= 64 && e_shstrndx < e_shnum {
        let str_sh = e_shoff.saturating_add(e_shstrndx.saturating_mul(e_shentsize));
        let str_off = rd64(str_sh + 24).unwrap_or(0) as usize;
        let str_len = rd64(str_sh + 32).unwrap_or(0) as usize;
        if let Some(strtab) = bytes.get(str_off..str_off.saturating_add(str_len)) {
            for i in 0..e_shnum {
                let sh = e_shoff.saturating_add(i.saturating_mul(e_shentsize));
                let name_off = rd32(sh).unwrap_or(0) as usize;
                let sh_size = rd64(sh + 32).unwrap_or(0);
                if let Some(rest) = strtab.get(name_off..) {
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    match &rest[..end] {
                        b".text" => {
                            text_bytes = Some(text_bytes.unwrap_or(0).saturating_add(sh_size))
                        }
                        b".rodata" => {
                            rodata_bytes = Some(rodata_bytes.unwrap_or(0).saturating_add(sh_size))
                        }
                        b".data" => {
                            data_bytes = Some(data_bytes.unwrap_or(0).saturating_add(sh_size))
                        }
                        b".bss" => bss_bytes = Some(bss_bytes.unwrap_or(0).saturating_add(sh_size)),
                        _ => {}
                    }
                }
            }
        }
    }
    ElfSectionInfo {
        text_bytes,
        rodata_bytes,
        data_bytes,
        bss_bytes,
        wx_violations,
    }
}

pub fn collect_binaries(os_root: &Path) -> Vec<BinaryCheck> {
    // Epoch-3 ratified +30% 1 KiB-aligned ceilings (paired with ELF_CARRYING_DENSITY & ELF_RODATA_RATIO).
    let defs = [
        (
            "os-boot-uefi.efi",
            "target/x86_64-unknown-uefi/release-baremetal/os-boot-uefi.efi",
            51_200u64,
            0u64,
            false,
        ),
        (
            "os-kernel",
            "target/x86_64-unknown-none/release-baremetal/os-kernel",
            76_800u64,
            512 * 1024u64,
            true,
        ),
        (
            "os-sysd-bin",
            "target/x86_64-unknown-none/release-baremetal/os-sysd-bin",
            233_472u64,
            512 * 1024u64,
            true,
        ),
        (
            "os-console-bin",
            "target/x86_64-unknown-none/release-baremetal/os-console-bin",
            191_488u64,
            512 * 1024u64,
            true,
        ),
        (
            "os-desktop-bin",
            "target/x86_64-unknown-none/release-baremetal/os-desktop-bin",
            47_104u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-explorer-bin",
            "target/x86_64-unknown-none/release-baremetal/os-explorer-bin",
            39_936u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-blkdrv-bin",
            "target/x86_64-unknown-none/release-baremetal/os-blkdrv-bin",
            33_792u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-inputdrv-bin",
            "target/x86_64-unknown-none/release-baremetal/os-inputdrv-bin",
            33_792u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-gpudrv-bin",
            "target/x86_64-unknown-none/release-baremetal/os-gpudrv-bin",
            26_624u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-storaged-bin",
            "target/x86_64-unknown-none/release-baremetal/os-storaged-bin",
            81_920u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-logd-bin",
            "target/x86_64-unknown-none/release-baremetal/os-logd-bin",
            53_248u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-compd-bin",
            "target/x86_64-unknown-none/release-baremetal/os-compd-bin",
            53_248u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-devmgrd-bin",
            "target/x86_64-unknown-none/release-baremetal/os-devmgrd-bin",
            36_864u64,
            256 * 1024u64,
            true,
        ),
        (
            "os-fontd-bin",
            "target/x86_64-unknown-none/release-baremetal/os-fontd-bin",
            41_984u64,
            256 * 1024u64,
            true,
        ),
    ];
    defs.into_iter()
        .map(|(name, rel_path, max_bytes, max_bss_bytes, is_elf)| {
            let full = os_root.join(rel_path);
            let actual_bytes = std::fs::metadata(&full).ok().map(|m| m.len());
            let sec = if is_elf && actual_bytes.is_some() {
                std::fs::read(&full)
                    .map(|b| inspect_elf64_sections(&b))
                    .unwrap_or(ElfSectionInfo {
                        text_bytes: None,
                        rodata_bytes: None,
                        data_bytes: None,
                        bss_bytes: None,
                        wx_violations: 0,
                    })
            } else {
                ElfSectionInfo {
                    text_bytes: None,
                    rodata_bytes: None,
                    data_bytes: None,
                    bss_bytes: None,
                    wx_violations: 0,
                }
            };
            BinaryCheck {
                name,
                rel_path,
                max_bytes,
                max_bss_bytes,
                actual_bytes,
                is_elf,
                elf_text_bytes: sec.text_bytes,
                elf_rodata_bytes: sec.rodata_bytes,
                elf_data_bytes: sec.data_bytes,
                elf_bss_bytes: sec.bss_bytes,
                elf_wx_violations: sec.wx_violations,
            }
        })
        .collect()
}

pub fn run_all_benchmarks() -> Result<Vec<MetricSample>, String> {
    let mut out = Vec::with_capacity(32);

    // 1 & 2. Path 0 Zero-Hash Fastpath & Path 1 Single-Pass SipHash Mutation
    let boot = make_boot_info();
    let policy_desc = make_boot_policy();
    let mut kstate = KernelState::<BenchArch, 64, 64, 16>::from_boot_info(
        &boot,
        policy_desc,
        &BENCH_MANIFESTS,
        BenchArch,
        9001,
    )
    .map_err(|e| format!("boot state failed: {e:?}"))?;
    let ep = kstate
        .register_endpoint(RegisteredEndpoint {
            session_badge: 55,
            owner_domain_id: 1,
            role: EndpointRole::Caller,
            principal_role: NativePrincipalRole::Human,
            frontend: FrontendKind::TypedConsole,
            approval_authority: ApprovalAuthority::None,
        })
        .map_err(|e| format!("register_endpoint: {e:?}"))?;
    let cap = kstate
        .install_root_cap(CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: KERN_OBJ_DEVICE,
            owner_domain_id: 1,
            rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
            flags: KERN_CAP_FLAG_LIVE,
            badge: 55,
            object_ref: 0xCAFE,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 1,
            uri_sha256_prefix: 0,
        })
        .map_err(|e| format!("install_root_cap: {e:?}"))?;

    let read_call = FastIpcCapCall {
        magic: ABI_FAST_IPC_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        required_rights: KERN_CAP_RIGHT_READ,
        domain_id: DOMAIN_STORAGE,
        object_kind: KERN_OBJ_DEVICE,
        operation_id: OP_STORAGE_READ,
        budget_charge_bytes: 0,
        request_id: 1,
        words: [1, 2, 3],
    };
    out.push(measure_7_rounds(
        "ring0_path0_zero_hash_fastpath",
        200_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                match kstate.invoke_fast_cap_call(ep, black_box(&read_call), |e| {
                    Ok([e.object_ref, e.badge])
                }) {
                    Ok(r) => {
                        black_box(r);
                        ok += 1;
                    }
                    Err(_) => err += 1,
                }
            }
            (ok, err)
        },
    ));

    let mut write_call = read_call;
    write_call.flags = os_abi::constants::KERN_FAST_IPC_FLAG_MUTATING;
    write_call.required_rights = KERN_CAP_RIGHT_WRITE;
    write_call.budget_charge_bytes = 64;
    out.push(measure_7_rounds(
        "ring0_path1_siphash_mutation",
        10_000,
        260.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut batch_start = kstate.audit().next_seq();
            for _ in 0..iters {
                kstate.budget_mut().consumed_targets = 0;
                kstate.budget_mut().consumed_bytes = 0;
                if !kstate.audit().can_append() {
                    let last = kstate.audit().next_seq() - 1;
                    if kstate.ack_audit_batch(batch_start, last).is_ok() {
                        batch_start = last + 1;
                    }
                }
                match kstate.invoke_fast_cap_call(ep, black_box(&write_call), |e| {
                    Ok([e.object_ref, e.badge])
                }) {
                    Ok(r) => {
                        black_box(r);
                        ok += 1;
                    }
                    Err(_) => err += 1,
                }
            }
            if kstate.audit().unsealed_len() > 0 {
                let last = kstate.audit().next_seq() - 1;
                let _ = kstate.ack_audit_batch(batch_start, last);
            }
            (ok, err)
        },
    ));

    // 3. AuditRing::append
    let mut ring: AuditRing<64> = AuditRing::new_configured([0x5A; 32], 1, 1, 0);
    let mut drain_start = 1u64;
    out.push(measure_7_rounds(
        "ring0_audit_ring_append",
        50_000,
        190.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if !ring.can_append() {
                    let last = ring.next_seq() - 1;
                    let _ = ring.ack_batch(drain_start, last);
                    drain_start = last + 1;
                }
                match ring.append(1, 2, 1, 0, 1, [i as u8; 16], [0xAA; 16]) {
                    Ok(v) => {
                        black_box(v);
                        ok += 1;
                    }
                    Err(_) => err += 1,
                }
            }
            (ok, err)
        },
    ));

    // 4. CapSpace::revoke(32 descendants) — measure strictly revoke() (not tree mint setup!)
    {
        let mut spaces: Vec<(CapSpace<64, 64>, u32, u32)> = Vec::with_capacity(256);
        let build_space = || -> Result<(CapSpace<64, 64>, u32, u32), String> {
            let mut cs: CapSpace<64, 64> = CapSpace::new();
            let root = cs
                .install_root(CapEntry {
                    cap_id: NO_CAP,
                    generation: 0,
                    kind: KERN_OBJ_ENDPOINT,
                    owner_domain_id: 1,
                    rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                    flags: KERN_CAP_FLAG_LIVE,
                    badge: 1,
                    object_ref: 1,
                    parent_cap_id: NO_CAP,
                    parent_generation: 0,
                    revocation_epoch: 1,
                    uri_sha256_prefix: 0,
                })
                .map_err(|e| format!("root: {e:?}"))?;
            let mut children = [CapEntry::zeroed(); 32];
            for i in 0..32 {
                let parent = if i == 0 { root } else { children[i / 2] };
                children[i] = cs
                    .mint(
                        parent.cap_id,
                        parent.generation,
                        KERN_CAP_RIGHT_READ,
                        i as u64,
                    )
                    .map_err(|e| format!("mint: {e:?}"))?;
            }
            Ok((cs, root.cap_id, root.generation))
        };
        let template = build_space()?;
        for _ in 0..256 {
            spaces.push(template.clone());
        }
        let mut samples_ns = [0.0f64; 7];
        let mut total_ok = 0u64;
        let mut total_err = 0u64;
        let mut total_allocs = 0u64;
        for slot in &mut samples_ns {
            for item in &mut spaces {
                *item = template.clone();
            }
            begin_zero_alloc_window();
            let t0 = Instant::now();
            for (cs, rid, rgen) in &mut spaces {
                match cs.revoke(*rid, *rgen, 2) {
                    Ok(33) => total_ok += 1,
                    _ => total_err += 1,
                }
            }
            let dt = t0.elapsed().as_nanos() as f64;
            total_allocs += end_zero_alloc_window();
            *slot = dt / (spaces.len() as f64);
        }
        samples_ns.sort_by(f64::total_cmp);
        let p50 = samples_ns[3];
        let mut devs = [0.0f64; 7];
        for i in 0..7 {
            devs[i] = (samples_ns[i] - p50).abs();
        }
        devs.sort_by(f64::total_cmp);
        out.push(MetricSample {
            name: "ring0_cspace_revoke_32_descendants",
            p50_ns: p50,
            p95_ns: samples_ns[5],
            p99_ns: samples_ns[6],
            mad_ns: devs[3],
            cycles_per_op: 0.0,
            iqr_ratio: (samples_ns[5] - samples_ns[1]) / p50.max(0.01),
            ok_count: total_ok,
            err_count: total_err,
            alloc_calls: total_allocs,
            target_max_ns: 600.0,
        });
    }

    // 5. LocalSpsc 1T 64-msg batch (vs 933.25 ns/op Phase 1 regression!)
    let spsc1 = ShmRingHeader::new(64, 256, 16384);
    let mut prod1 =
        LocalSpscProducer::<64>::new(&spsc1).map_err(|e| format!("spsc1 prod: {e:?}"))?;
    let mut cons1 =
        LocalSpscConsumer::<64>::new(&spsc1).map_err(|e| format!("spsc1 cons: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_local_spsc_1t_64msg_batch",
        200_000,
        80.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some((s, 64)) = prod1.try_reserve_batch(64) {
                    black_box(s);
                    prod1.commit();
                    if let Some((c, 64)) = cons1.try_reserve_batch(64) {
                        black_box(c);
                        cons1.commit();
                        ok += 1;
                    } else {
                        err += 1;
                    }
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 6. LocalSpsc 2T cross-core msg latency (pre-spawned worker -> zero allocs inside timed window!)
    let spsc2 = ShmRingHeader::new(64, 256, 16384);
    let round_target = AtomicU64::new(0);
    let round_done = AtomicU64::new(0);
    let stop_worker = AtomicBool::new(false);
    let spsc2_sample = std::thread::scope(|scope| -> Result<MetricSample, String> {
        let mut cons2 =
            LocalSpscConsumer::<64>::new(&spsc2).map_err(|e| format!("spsc2 cons: {e:?}"))?;
        let mut prod2 =
            LocalSpscProducer::<64>::new(&spsc2).map_err(|e| format!("spsc2 prod: {e:?}"))?;
        let target_ref = &round_target;
        let done_ref = &round_done;
        let stop_ref = &stop_worker;
        scope.spawn(move || {
            let mut consumed = 0u64;
            while !stop_ref.load(Ordering::Acquire) {
                let tgt = target_ref.load(Ordering::Acquire);
                while consumed < tgt {
                    if let Some((_, n)) = cons2.try_reserve_batch(32) {
                        cons2.commit();
                        consumed += n as u64;
                    } else {
                        core::hint::spin_loop();
                    }
                }
                done_ref.store(consumed, Ordering::Release);
                core::hint::spin_loop();
            }
        });
        let mut sent = 0u64;
        let sample = measure_7_rounds(
            "ring0_local_spsc_2t_cross_core_msg",
            100_000,
            6.0,
            |iters| {
                let goal = sent + iters;
                target_ref.store(goal, Ordering::Release);
                while sent < goal {
                    let rem = (goal - sent).min(32) as usize;
                    if let Some((_, n)) = prod2.try_reserve_batch(rem) {
                        prod2.commit();
                        sent += n as u64;
                    } else {
                        core::hint::spin_loop();
                    }
                }
                while done_ref.load(Ordering::Acquire) < goal {
                    core::hint::spin_loop();
                }
                (iters, 0)
            },
        );
        stop_ref.store(true, Ordering::Release);
        Ok(sample)
    })?;
    out.push(spsc2_sample);

    // 7. PerCpuRunQueue::pick_next (O(1) BitSet64 leading_zeros)
    let mut rq: PerCpuRunQueue<64> = PerCpuRunQueue::new(0);
    out.push(measure_7_rounds(
        "ring0_sched_per_cpu_pick_next",
        200_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let prio = (i & 63) as u8;
                if rq.enqueue(1, prio, 1, 0).is_ok() && rq.pick_next() == Some((1, prio)) {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 8. DirectIpcScheduler call_and_donate + reply_and_return
    let sc0 = SchedulingContext::new(1, 1, 1000, 1000, 0, 60).map_err(|e| format!("sc0: {e:?}"))?;
    let sc1 = SchedulingContext::new(2, 1, 1000, 1000, 0, 30).map_err(|e| format!("sc1: {e:?}"))?;
    let mut sc_tbl = [sc0, sc1];
    let mut caller =
        IpcTcbMeta::new(1, 50, 0, TcbSchedState::Running).map_err(|e| format!("{e:?}"))?;
    let mut server =
        IpcTcbMeta::new(2, 10, 1, TcbSchedState::BlockedOnRecv).map_err(|e| format!("{e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_sched_direct_ipc_donate_reply",
        200_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(d1) =
                    DirectIpcScheduler::call_and_donate(&mut caller, &mut server, &mut sc_tbl)
                    && let Ok(d2) =
                        DirectIpcScheduler::reply_and_return(&mut server, &mut caller, &mut sc_tbl)
                {
                    black_box((d1, d2));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 9. DriverAuthorityTable::on_hardware_irq + ack (O(1) irq_to_slot[256])
    let mut drv_cs: CapSpace<16, 16> = CapSpace::new();
    let mut mk = |kind: u16, rights: u32| -> Result<CapEntry, String> {
        drv_cs
            .install_root(CapEntry {
                cap_id: NO_CAP,
                generation: 0,
                kind,
                owner_domain_id: 77,
                rights,
                flags: KERN_CAP_FLAG_LIVE,
                badge: 1,
                object_ref: 1,
                parent_cap_id: NO_CAP,
                parent_generation: 0,
                revocation_epoch: 1,
                uri_sha256_prefix: 0,
            })
            .map_err(|e| format!("drv cap: {e:?}"))
    };
    let bar_c = mk(KERN_OBJ_DEVICE, KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE)?;
    let irq_c = mk(
        KERN_OBJ_IRQ_HANDLER,
        KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE,
    )?;
    let iommu_c = mk(
        KERN_OBJ_IOMMU_DOMAIN,
        KERN_CAP_RIGHT_MAP | KERN_CAP_RIGHT_CONFIGURE,
    )?;
    let shm_c = mk(
        KERN_OBJ_SHM_RING,
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
    )?;
    let notif_c = mk(
        KERN_OBJ_NOTIFICATION,
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
    )?;
    let bundle = DriverGrantBundle {
        magic: 0,
        abi_version: 0,
        pcie_bdf: 0x0100,
        driver_domain_id: 77,
        driver_generation: 1,
        acs_group_id: 2,
        irq_line: 42,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        irq_signal_bit: 1,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFE00_0000,
        mmio_bar_len: 0x4000,
        iommu_domain_id: 5,
        dma_budget_bytes: 65536,
        bar_cap_slot: bar_c.cap_id,
        bar_cap_gen: bar_c.generation,
        irq_cap_slot: irq_c.cap_id,
        irq_cap_gen: irq_c.generation,
        iommu_cap_slot: iommu_c.cap_id,
        iommu_cap_gen: iommu_c.generation,
        shm_cap_slot: shm_c.cap_id,
        notif_cap_slot: notif_c.cap_id,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed();
    let mut drivers: DriverAuthorityTable<8> = DriverAuthorityTable::new();
    drivers
        .register_driver(&bundle, 0, &drv_cs, &[])
        .map_err(|e| format!("register_driver: {e:?}"))?;
    let mut notifs = [
        Notification::new(notif_c.cap_id, notif_c.generation, 77, 1, 0xFFFF)
            .map_err(|e| format!("notif: {e:?}"))?,
    ];
    let mut drv_arch = BenchArch;
    out.push(measure_7_rounds(
        "ring0_driver_on_hardware_irq_o1",
        200_000,
        30.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(r) = drivers.on_hardware_irq(42, &mut drv_arch, &mut notifs)
                    && drivers.ack_driver_irq(77, 42, &mut drv_arch).is_ok()
                {
                    black_box(r);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 10. ConstManifestIndex<16>::lookup (compile-time Eytzinger)
    let eytzinger = BENCH_EYTZINGER
        .as_ref()
        .map_err(|e| format!("eytzinger init: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_const_manifest_eytzinger_lookup",
        300_000,
        15.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let idx = (i & 15) as u32;
                let dom = if idx < 6 {
                    DOMAIN_GOV
                } else if idx < 11 {
                    DOMAIN_NS
                } else {
                    DOMAIN_STORAGE
                };
                if let Ok(m) = eytzinger.lookup(black_box(dom), black_box(0x0100 + idx)) {
                    black_box(m.tool_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 11. ReceiptTable<32> full-table miss scan (SoA 4 cache lines)
    let mut receipts: ReceiptTable<32> = ReceiptTable::new();
    for i in 1..=32u64 {
        let mut rec = ReceiptEntry {
            key: ReceiptKey {
                boot_generation: 1,
                session_badge: 55,
                domain_id: 1,
                tool_id: 1,
                uri_sha256: [i as u8; 32],
                idempotency_key: i * 17,
            },
            intent_sha256: [0; 32],
            phase: os_abi::native_bus::OperationPhase::Applied,
            status: KernelErrorCode::Ok,
            receipt_seq: i,
            audit_chain_prefix: 0,
            approval_id: 0,
            permit_id: i,
            rev_before: 0,
            rev_after: 1,
            delivery_confirmed: true,
            updated_tick: i,
        };
        rec.key.idempotency_key = i * 17;
        receipts
            .record(rec)
            .map_err(|e| format!("receipt: {e:?}"))?;
    }
    let miss_key = ReceiptKey {
        boot_generation: 1,
        session_badge: 55,
        domain_id: 1,
        tool_id: 1,
        uri_sha256: [0xFF; 32],
        idempotency_key: 0xDEAD_BEEF,
    };
    out.push(measure_7_rounds(
        "ring0_receipt_table_32_miss_lookup",
        200_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if receipts.lookup(black_box(&miss_key)).is_none() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 12. NamespaceTable<16>::lookup (SoA 8-byte pre-filter)
    let mut ns: NamespaceTable<16> = NamespaceTable::new(1, 1);
    for (idx, p) in [
        "kern.storage://pool/alpha",
        "kern.storage://pool/beta",
        "kern.gov://policy/active",
        "kern.vfs://workspace/docs",
        "kern.net://dns/upstream",
        "kern.dev://nvme/ctrl0",
    ]
    .into_iter()
    .enumerate()
    {
        let sp = prefix(p);
        ns.bind(
            &sp,
            10 + idx as u32,
            1 + idx as u32,
            1,
            1,
            NS_PERM_READ | NS_PERM_CONFIGURE,
        )
        .map_err(|e| format!("ns bind: {e:?}"))?;
    }
    let target_uri =
        CanonicalUri::from_raw("kern.dev://nvme/ctrl0/ns1").map_err(|e| format!("uri: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_namespace_table_lookup",
        200_000,
        45.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(m) = ns.lookup(black_box(&target_uri)) {
                    black_box(m.provider_domain_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 13. PolicyState::ceiling_for O(1) LUT
    let pol = PolicyState::from_desc(policy_desc, 1).map_err(|e| format!("policy: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_policy_ceiling_lut",
        500_000,
        10.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let kind = if (i & 1) == 0 {
                    SVC_PRINCIPAL_HUMAN_CLI
                } else {
                    SVC_PRINCIPAL_AI_AGENT
                };
                if let Ok(c) = pol.ceiling_for(black_box(kind)) {
                    black_box(c.max_tier);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 14. arch crc32c_gpr over 4096 B page (0 B LUT, GPR-only)
    let page_buf = [0xA5u8; 4096];
    out.push(measure_7_rounds(
        "arch_crc32c_gpr_4096b",
        50_000,
        400.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let c = crc32c_gpr(black_box(&page_buf));
                if c != 0 {
                    black_box(c);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 15. Ring 1 NativeStoragePool::commit_object_version
    let mut pool: NativeStoragePool<4, 8, 64> = NativeStoragePool::new();
    pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 100_000)
        .map_err(|e| format!("dev1: {e:?}"))?;
    pool.attach_device(2, 20, BlockMediaProfileId::CONVENTIONAL, 100_000)
        .map_err(|e| format!("dev2: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring1_storage_pool_commit_version",
        5_000,
        400.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut ver = 0u64;
            for i in 0..iters {
                if i.is_multiple_of(32) {
                    pool = NativeStoragePool::new();
                    let _ = pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 100_000);
                    let _ = pool.attach_device(2, 20, BlockMediaProfileId::CONVENTIONAL, 100_000);
                    ver = 0;
                }
                match pool.commit_object_version(
                    1,
                    ObjectId(1),
                    ObjectVersion(ver),
                    StorageClass::R2Dual,
                    [i as u8; 32],
                    2,
                ) {
                    Ok((_, next)) => {
                        ver = next.0;
                        ok += 1;
                    }
                    Err(_) => err += 1,
                }
            }
            (ok, err)
        },
    ));

    // 16. Ring 2 console::parse_idl_command (keeps legacy baseline key for check-baseline continuity)
    let idl_reg_16 =
        os_svc_bus::IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins(
        )
        .map_err(|e| format!("idl16: {e:?}"))?;
    let mut cat_16 = os_abi::catalog_view::CatalogProjectionView::<
        { os_abi::constants::CONSOLE_CATALOG_CAP },
    >::new();
    let _ = os_svc_bus::project_registry_to_view(
        &idl_reg_16,
        SVC_TIER_MAX,
        os_abi::constants::KERN_CAP_RIGHT_ALL,
        u32::MAX,
        &mut cat_16,
    );
    let mut wire_16 = [0u8; 128];
    out.push(measure_7_rounds(
        "ring2_console_parse_typed_command",
        100_000,
        400.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(cmd) = parse_idl_command(
                    black_box("storage.cache.plan --older-than 30d --limit 10GiB"),
                    &cat_16,
                    &mut wire_16,
                ) {
                    black_box(cmd.header.operation_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 17. Ring 0 lock-free SeqLockWords<4>::try_read_consistent (0 reader atomic RMWs)
    let seqlock = SeqLockWords::new([0x1111, 0x2222, 0x3333, 0x4444]);
    out.push(measure_7_rounds(
        "ring0_lockfree_seqlock_read",
        400_000,
        15.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some((vals, seq)) = black_box(&seqlock).try_read_consistent() {
                    black_box((vals[0], seq));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 18. Ring 0 TopologySmpScheduler lock-free wakeup inbox coalesce + drain
    let smp: TopologySmpScheduler<8> = TopologySmpScheduler::new_symmetric(8);
    out.push(measure_7_rounds(
        "ring0_smp_wakeup_inbox_coalesce",
        200_000,
        30.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let tcb = (i & 63) as u16;
                if smp.wake_remote(1, tcb).is_ok()
                    && let Ok(mask) = smp.drain_inbox(1)
                    && mask != 0
                {
                    black_box(mask);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 19. Ring 0 DOD SoA ProcessArena<64>::prepare_switch (32 B HotProcState)
    let mut procs: ProcessArena<64> = ProcessArena::new();
    let spec_a = ProcSpawnSpec {
        vspace_id: 1,
        page_table_root_phys: 0x20_0000,
        domain_id: 1,
        asid: 1,
        active_sc_idx: 0,
        home_cpu: 0,
        prio: 20,
        parent: None,
        cspace_root_cap: 1,
        ipc_buffer_vaddr: 0x1000_0000,
        affinity_mask: 0xFF,
    };
    let mut spec_b = spec_a;
    spec_b.vspace_id = 2;
    spec_b.page_table_root_phys = 0x30_0000;
    spec_b.asid = 2;
    let proc_a = procs.spawn(&spec_a).map_err(|e| format!("proc_a: {e:?}"))?;
    let proc_b = procs.spawn(&spec_b).map_err(|e| format!("proc_b: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_proc_arena_prepare_switch",
        300_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(p1) = procs.prepare_switch(Some(proc_a), proc_b)
                    && let Ok(p2) = procs.prepare_switch(Some(proc_b), proc_a)
                {
                    black_box((p1.to_asid, p2.to_asid));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 20. Arch BuddyFrameAllocator + PerCpuFrameMagazine<32> hot 4 KiB alloc/free pair
    let mut buddy =
        BuddyFrameAllocator::new_zone(0x20_0000, 512).map_err(|e| format!("buddy: {e:?}"))?;
    let mut mag: PerCpuFrameMagazine<32> = PerCpuFrameMagazine::new();
    let warm = mag
        .alloc_4k(&mut buddy)
        .map_err(|e| format!("mag warm: {e:?}"))?;
    mag.free_4k(warm, &mut buddy)
        .map_err(|e| format!("mag free: {e:?}"))?;
    out.push(measure_7_rounds(
        "arch_buddy_magazine_alloc_free",
        300_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(f) = mag.alloc_4k(&mut buddy)
                    && mag.free_4k(f, &mut buddy).is_ok()
                {
                    black_box(f.0);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 21. Arch PerCpuPcidCache<16>::plan_switch hot PCID hit (CR3_PCID_NO_FLUSH)
    let mut pcid_cache: PerCpuPcidCache<16> = PerCpuPcidCache::new();
    let _ = pcid_cache
        .plan_switch(1, 0x20_0000)
        .map_err(|e| format!("pcid1: {e:?}"))?;
    let _ = pcid_cache
        .plan_switch(2, 0x30_0000)
        .map_err(|e| format!("pcid2: {e:?}"))?;
    out.push(measure_7_rounds(
        "arch_pcid_cache_switch_hit",
        300_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let (vs, root) = if (i & 1) == 0 {
                    (1u64, 0x20_0000u64)
                } else {
                    (2u64, 0x30_0000u64)
                };
                if let Ok(plan) = pcid_cache.plan_switch(black_box(vs), root)
                    && plan.cache_hit
                {
                    black_box(plan.cr3_value);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 22. Arch hardware-accelerated RFC 6962 Merkle node hash (SHA-NI when present)
    let m_left = [0x33u8; 32];
    let m_right = [0x77u8; 32];
    out.push(measure_7_rounds(
        "arch_sha256_rfc6962_node_accel",
        50_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let h = sha256_rfc6962_node_accel(black_box(&m_left), black_box(&m_right));
                if h[0] != 0 || h[1] != 0 {
                    black_box(h[0]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    crate::suites_mm_preauth::append_mm_preauth_benchmarks(&mut out, &mut kstate, ep, cap)?;
    crate::suites_smp_pools::append_hybrid_benchmarks(&mut out)?;
    crate::suites_control_plane::append_closed_loop_benchmarks(&mut out)?;
    crate::suites_drivers::append_driver_tier_benchmarks(&mut out)?;
    crate::suites_idl_alloc::append_cpl3_idl_alloc_benchmarks(&mut out)?;
    crate::suites_compositor_sched::append_compositor_sched_benchmarks(&mut out)?;
    crate::suites_pipeline_procmgr::append_unification_pipeline_benchmarks(&mut out)?;
    crate::suites_color_stream::append_color_stream_isolation_benchmarks(&mut out)?;
    crate::suites_arch_subsystems::append_arch_subsystem_benchmarks(&mut out)?;
    crate::suites_controllers_sdk::append_controllers_sdk_benchmarks(&mut out)?;
    crate::suites_render_simd::append_render_simd_benchmarks(&mut out)?;

    Ok(out)
}
