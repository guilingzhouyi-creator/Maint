//! Host contract tests for `os-kernel` closed 8-primitive syscall dispatcher.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_FAST_IPC_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, DOMAIN_STORAGE,
    KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_CAP_FLAG_LIVE,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP, KERN_CAP_RIGHT_READ,
    KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE, KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER,
    KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING, OP_STORAGE_READ, SVC_MANIFEST_READ_ONLY,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::FastIpcCapCallV2;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_abi::uri::CanonicalUriV2;
use os_kernel::{
    ClosedSyscallOp, KernelSyscallArgs, KernelSyscallResult, dispatch_closed_syscall,
    dispatch_driver_syscall,
};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::ipc::Notification;
use os_tcb::objects::{DriverAuthorityTable, IommuDomain};

#[derive(Debug, Default)]
struct KernelTestArch;

impl ArchPort for KernelTestArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _f: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _v: VSpaceId,
        _va: u64,
        _f: FrameId,
        _s: u8,
        _p: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _v: VSpaceId, _va: u64, _l: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _v: VSpaceId,
        _a: u16,
        _va: u64,
        _l: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _v: VSpaceId, _p: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _d: IommuDomainId,
        _i: u64,
        _f: FrameId,
        _l: u64,
        _p: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _d: IommuDomainId, _i: u64, _l: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _d: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _cpu: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(13);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
    fn audit_root_extend(&mut self, _root: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn prefix(raw: &str) -> StaticUriPrefixV2 {
    CanonicalUriV2::from_raw(raw)
        .and_then(|c| StaticUriPrefixV2::from_canonical(&c))
        .unwrap_or_else(|_| StaticUriPrefixV2::empty())
}

#[test]
fn closed_8_primitive_syscall_dispatch_end_to_end() {
    assert_eq!(
        ClosedSyscallOp::from_u64(1),
        Some(ClosedSyscallOp::CapInvokeFast)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(8),
        Some(ClosedSyscallOp::RescueProbe)
    );
    assert_eq!(ClosedSyscallOp::from_u64(0), None);
    assert_eq!(
        ClosedSyscallOp::from_u64(9),
        Some(ClosedSyscallOp::DriverDmaControl)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(10),
        Some(ClosedSyscallOp::IrqAckWait)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(11),
        Some(ClosedSyscallOp::CapInvokeBatch)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(12),
        Some(ClosedSyscallOp::PreAuthBatchSubmit)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(13),
        Some(ClosedSyscallOp::ServiceBindChannel)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(14),
        Some(ClosedSyscallOp::MemCommitOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(15),
        Some(ClosedSyscallOp::ThreadSchedOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(16),
        Some(ClosedSyscallOp::TopologyQuery)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(17),
        Some(ClosedSyscallOp::ProcLifecycleOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(18),
        Some(ClosedSyscallOp::DeviceInventoryQuery)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(19),
        Some(ClosedSyscallOp::DriverGrantBind)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(20),
        Some(ClosedSyscallOp::FirmwareQuery)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(21),
        Some(ClosedSyscallOp::SurfaceCommitOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(22),
        Some(ClosedSyscallOp::InputQueueOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(23),
        Some(ClosedSyscallOp::IdlChannelCall)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(24),
        Some(ClosedSyscallOp::UserWaitNotify)
    );
    assert_eq!(ClosedSyscallOp::from_u64(25), None);

    let mut desc = StaticPolicyDescV2::zeroed();
    desc.profile_id[..6].copy_from_slice(b"kernel");
    desc.profile_id_len = 6;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBindingV2 {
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
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind,
            max_tier: SVC_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 100,
            max_bytes: 65536,
            max_deletes: 10,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    let mut boot = KernelBootInfoV2 {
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
        boot_epoch_secs: 555,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x29; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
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
    };
    let raw = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&raw[..184]);
    static MANIFESTS: std::sync::OnceLock<[OperationManifestV2; 1]> = std::sync::OnceLock::new();
    let manifests = MANIFESTS.get_or_init(|| {
        let mut m = OperationManifestV2 {
            tool_id: OP_STORAGE_READ,
            domain_id: DOMAIN_STORAGE,
            required_tier: SVC_TIER_T0_READ_ONLY,
            reserved0: 0,
            manifest_flags: SVC_MANIFEST_READ_ONLY,
            max_args_bytes: 512,
            max_cap_slots: 2,
            reserved1: [0; 3],
            schema_sha256: [0x11; 32],
            name_sha256_prefix: [1; 8],
            reserved2: 0,
            manifest_crc32c: 0,
        };
        let b = m.to_le_bytes();
        m.manifest_crc32c = crc32c_abi(&b[..60]);
        [m]
    });

    let Ok(mut state) = KernelState::<KernelTestArch, 16, 16, 8>::from_boot_info(
        &boot,
        desc,
        manifests,
        KernelTestArch,
        9001,
    ) else {
        std::process::exit(101);
    };
    let Ok(ep) = state.register_endpoint(RegisteredEndpoint {
        session_badge: 55,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(cap) = state.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 55,
        object_ref: 0xBEEF,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let call = FastIpcCapCallV2 {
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
        words: [0; 3],
    };
    let res = dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::CapInvokeFast(&call));
    assert!(matches!(res, Ok(KernelSyscallResult::FastReply(r)) if r.words == [0xBEEF, 55]));
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::ClockRead),
        Ok(KernelSyscallResult::Ticks(555))
    );
    let probe = RescueFrameV2::empty(1, RescueOpcode::InspectHealth);
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::RescueProbe(&probe)),
        Ok(KernelSyscallResult::RescueOk(RescueOpcode::ReplyOk))
    );
    let stop = RescueFrameV2::empty(2, RescueOpcode::StopService);
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::RescueProbe(&stop)),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        dispatch_closed_syscall(
            &mut state,
            ep,
            KernelSyscallArgs::CapRevoke {
                slot: cap.cap_id,
                generation: cap.generation,
            }
        ),
        Ok(KernelSyscallResult::Count(1))
    );

    // Stage W5: DriverAuthorityTable + DriverGrantBundleV2 + closed syscalls 9 & 10 + quarantine.
    let mut mint_cap = |kind: u16, rights: u32, owner: u32| -> CapEntry {
        state
            .install_root_cap(CapEntry {
                cap_id: NO_CAP,
                generation: 0,
                kind,
                owner_domain_id: owner,
                rights,
                flags: KERN_CAP_FLAG_LIVE,
                badge: 100 + u64::from(kind),
                object_ref: u64::from(kind) << 12,
                parent_cap_id: NO_CAP,
                parent_generation: 0,
                revocation_epoch: 1,
                uri_sha256_prefix: 0,
            })
            .unwrap_or_else(|_| std::process::exit(101))
    };
    let bar_c = mint_cap(
        KERN_OBJ_DEVICE,
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        77,
    );
    let irq_c = mint_cap(
        KERN_OBJ_IRQ_HANDLER,
        KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE,
        77,
    );
    let iommu_c = mint_cap(
        KERN_OBJ_IOMMU_DOMAIN,
        KERN_CAP_RIGHT_MAP | KERN_CAP_RIGHT_CONFIGURE,
        77,
    );
    let shm_c = mint_cap(
        KERN_OBJ_SHM_RING,
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        77,
    );
    let notif_c = mint_cap(
        KERN_OBJ_NOTIFICATION,
        KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        77,
    );

    let bundle = DriverGrantBundleV2 {
        magic: 0,
        abi_version: 0,
        pcie_bdf: 0x0100,
        driver_domain_id: 77,
        driver_generation: 1,
        acs_group_id: 4,
        irq_line: 42,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        irq_signal_bit: 3,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFE00_0000,
        mmio_bar_len: 0x4000,
        iommu_domain_id: 9,
        dma_budget_bytes: 16 * 4096,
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
    assert!(bundle.validate().is_ok());

    let mut drivers: DriverAuthorityTable<8> = DriverAuthorityTable::new();
    // Kernel RAM overlap fails closed.
    assert_eq!(
        drivers.register_driver(&bundle, 0, state.cspace(), &[(0xFE00_0000, 0x1000)]),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        drivers.register_driver(&bundle, 0, state.cspace(), &[(0x0010_0000, 0x0020_0000)]),
        Ok(0)
    );

    // O(1) IRQ capture -> Notification signal -> syscall #10 IrqAckWait -> syscall #9 DMA control.
    let Ok(notif0) = Notification::new(notif_c.cap_id, notif_c.generation, 77, 1, 0xFFFF) else {
        std::process::exit(101);
    };
    let mut notifs = [notif0];
    let mut arch = KernelTestArch;
    let Ok(fwd) = drivers.on_hardware_irq(42, &mut arch, &mut notifs) else {
        std::process::exit(101);
    };
    assert_eq!(fwd.driver_domain_id, 77);
    assert_eq!(fwd.pending_signals, 1u64 << 3);
    assert_eq!(
        dispatch_driver_syscall(
            &state,
            &mut drivers,
            &mut arch,
            KernelSyscallArgs::IrqAckWait {
                driver_domain_id: 77,
                irq_cap_slot: irq_c.cap_id,
                irq_cap_gen: irq_c.generation,
                irq_line: 42,
            }
        ),
        Ok(KernelSyscallResult::IrqAcked(42))
    );
    assert_eq!(
        dispatch_driver_syscall(
            &state,
            &mut drivers,
            &mut arch,
            KernelSyscallArgs::DriverDmaControl {
                driver_domain_id: 77,
                iommu_cap_slot: iommu_c.cap_id,
                iommu_cap_gen: iommu_c.generation,
                len_bytes: 8 * 4096,
            }
        ),
        Ok(KernelSyscallResult::DriverDmaDomain(9))
    );

    // Atomic single-call quarantine: masks IRQ, flushes IOMMU, revokes BAR/IRQ/IOMMU caps.
    let mut iommu: IommuDomain<KernelTestArch, 4> =
        IommuDomain::new(IommuDomainId(9), 77, KernelTestArch);
    let Ok(q_rep) = drivers.quarantine_driver(77, state.cspace_mut(), &mut iommu, &mut arch) else {
        std::process::exit(101);
    };
    assert!(q_rep.irq_masked);
    assert_eq!(q_rep.caps_revoked, 3);
    assert_eq!(q_rep.new_generation, 2);
    assert!(
        state
            .cspace()
            .lookup_hot(bar_c.cap_id, bar_c.generation)
            .is_none()
    );
    assert!(
        state
            .cspace()
            .lookup_hot(irq_c.cap_id, irq_c.generation)
            .is_none()
    );
    assert!(
        state
            .cspace()
            .lookup_hot(iommu_c.cap_id, iommu_c.generation)
            .is_none()
    );
}

#[test]
fn unified_16op_kernel_runtime_end_to_end() {
    use os_abi::audit::MacAuditEntry;
    use os_abi::constants::{
        ABI_SERVICE_CHANNEL_MAGIC, KERN_CAP_RIGHT_READ, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    };
    use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
    use os_abi::thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2};
    use os_abi::topology::CoreTopologyTable;
    use os_kernel::{KernelRuntime, MemCommitAction, ThreadSchedAction};
    use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};
    use os_tcb::objects::{DriverAuthorityTable, FixedBufTable};
    use os_tcb::preauth::PreAuthLaneTable;
    use os_tcb::sched::ThreadArena;

    let mut desc = StaticPolicyDescV2::zeroed();
    desc.profile_id[..6].copy_from_slice(b"kernel");
    desc.profile_id_len = 6;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBindingV2 {
        mount_prefix: prefix("kern.storage://pool"),
        provider_scheme: prefix("kern.storage://"),
        target_root: prefix("kern.storage://pool"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    desc.ceiling_count = 1;
    desc.ceilings[0] = PrincipalCeilingV2 {
        kind: SVC_PRINCIPAL_AI_AGENT,
        max_tier: SVC_TIER_MAX,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 100,
        max_bytes: 65536,
        max_deletes: 10,
        max_subprocesses: 0,
        reserved: 0,
    };
    desc.deny_agent_subprocesses = 1;
    desc.fail_closed_ledger = 1;
    desc.seal();

    let mut boot = KernelBootInfoV2 {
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
        boot_epoch_secs: 555,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x29; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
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
    };
    let raw = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&raw[..184]);
    let mut state: KernelState<KernelTestArch, 16, 16, 4> =
        match KernelState::from_boot_info(&boot, desc, &[], KernelTestArch, 777) {
            Ok(s) => s,
            Err(_) => std::process::exit(101),
        };
    let Ok(caller) = state.register_endpoint(RegisteredEndpoint {
        session_badge: 42,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(root_cap) = state.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_INVOKE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 42,
        object_ref: 0xCAFE,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };

    let mut lanes: PreAuthLaneTable<4> = PreAuthLaneTable::new();
    let mut fbufs: FixedBufTable<4> = FixedBufTable::new();
    let mut drivers: DriverAuthorityTable<4> = DriverAuthorityTable::new();
    let mut accel: os_tcb::objects::AccelAuthorityTable<4> =
        os_tcb::objects::AccelAuthorityTable::new();
    let mut passthrough: os_tcb::objects::DriverPassthroughTable<4> =
        os_tcb::objects::DriverPassthroughTable::new();
    let mut inventory: os_tcb::objects::DeviceInventoryTable<8> =
        os_tcb::objects::DeviceInventoryTable::new();
    let mut firmware: os_tcb::objects::FirmwareInventoryTable<4> =
        os_tcb::objects::FirmwareInventoryTable::new();
    let fw_node = os_abi::firmware_abi::FirmwareNodeDescV2 {
        node_uid: 901,
        node_kind: os_abi::constants::SVC_FW_NODE_TPM2_TIS,
        acpi_sig: *os_abi::constants::ACPI_SIG_TPM2,
        compat_hash: os_abi::constants::SVC_COMPAT_TPM2_TIS,
        reg_base_phys: 0xFED4_0000,
        reg_len: 0x5000,
        ..os_abi::firmware_abi::FirmwareNodeDescV2::empty()
    }
    .seal();
    assert!(firmware.register_boot_node(fw_node).is_ok());
    firmware.seal_boot_firmware();
    assert_eq!(
        firmware.register_boot_node(fw_node),
        Err(KernelErrorCode::PermissionDenied)
    );
    let sample_dev = os_abi::device_abi::DeviceDescV2 {
        device_uid: 77,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0010,
        ..os_abi::device_abi::DeviceDescV2::empty()
    }
    .seal();
    assert!(inventory.register_boot_device(sample_dev).is_ok());
    inventory.seal_boot_inventory();
    let mut d_arch = KernelTestArch;
    let Ok(mut mem) = MemoryCommitController::<4, 8, 4>::new(64, CommitPolicy::StrictNoOvercommit)
    else {
        std::process::exit(101);
    };
    assert!(mem.register_domain(1, 16, 4, 4).is_ok());
    let mut procs: os_tcb::sched::ProcessArena<8> = os_tcb::sched::ProcessArena::new();
    let mut threads: ThreadArena<8> = ThreadArena::new();
    let topo: CoreTopologyTable<8> = CoreTopologyTable::new_symmetric(4);

    let mut rt = KernelRuntime {
        state: &mut state,
        lanes: &mut lanes,
        fixed_bufs: &mut fbufs,
        drivers: &mut drivers,
        accel: &mut accel,
        passthrough: &mut passthrough,
        inventory: &inventory,
        firmware: &firmware,
        driver_arch: &mut d_arch,
        mem: &mut mem,
        procs: &mut procs,
        threads: &mut threads,
        topology: &topo,
    };

    // Op 2: CapAttenuate
    assert!(matches!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::CapAttenuate {
                parent_cap_id: root_cap.cap_id,
                parent_generation: root_cap.generation,
                requested_rights: KERN_CAP_RIGHT_READ,
                badge: 42,
            }
        ),
        Ok(KernelSyscallResult::CapMinted { .. })
    ));

    // Op 4: BudgetDerive
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::BudgetDerive {
                child_id: 2,
                child_generation: 1,
                child_targets: 10,
                child_bytes: 4096,
                child_deletes: 2,
            }
        ),
        Ok(KernelSyscallResult::BudgetDerived {
            id: 2,
            generation: 1,
            max_targets: 10,
        })
    );

    // Op 5: AuditDrain
    let mut drained = [MacAuditEntry::default(); 4];
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::AuditDrain {
                out_entries: &mut drained,
            }
        ),
        Ok(KernelSyscallResult::AuditDrained(None))
    );

    // Op 13: ServiceBindChannel
    let chan = ServiceChannelDescV2 {
        magic: ABI_SERVICE_CHANNEL_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        service_id: 7,
        domain_id: 1,
        generation: 1,
        endpoint_gen: 1,
        preauth_lane_gen: 1,
        sq_shm_region_id: 1,
        cq_shm_region_id: 2,
        endpoint_slot: 1,
        preauth_lane_id: 0,
        fixed_buf_base_slot: 0,
        fixed_buf_count: 1,
        placement_class: TaskPlacementClass::ThroughputCompute as u8,
        state: ServiceStateV2::Running as u8,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
    }
    .seal();
    assert_eq!(
        rt.dispatch_syscall(caller, KernelSyscallArgs::ServiceBindChannel(&chan)),
        Ok(KernelSyscallResult::ServiceChannelBound {
            service_id: 7,
            generation: 1,
        })
    );

    // Op 14: MemCommitOp (Reserve -> Commit -> Release)
    let Ok(KernelSyscallResult::VmaReserved(vma)) = rt.dispatch_syscall(
        caller,
        KernelSyscallArgs::MemCommitOp(MemCommitAction::Reserve {
            domain_id: 1,
            base_vaddr: 0x10_0000,
            pages: 4,
            class: MemoryClass::Private,
            perms: PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE),
        }),
    ) else {
        std::process::exit(101);
    };
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::MemCommitOp(MemCommitAction::Commit { vma, pages: 4 })
        ),
        Ok(KernelSyscallResult::Count(4))
    );
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::MemCommitOp(MemCommitAction::Release { vma })
        ),
        Ok(KernelSyscallResult::Count(4))
    );

    // Op 15: ThreadSchedOp (Spawn -> BeginDrain -> ReapReady)
    let tdesc = ThreadSpawnDescV2 {
        entry_rip: 0x40_1000,
        stack_top: 0x7FFF_0000,
        tls_fs_base: 0,
        affinity_mask: 0xF,
        ipc_buffer_vaddr: 0x1000_0000,
        owner_gen: 1,
        slice_ticks: 4,
        owner_pid: 0,
        home_sc_idx: 0,
        prio: 10,
        nice_idx: 20,
        placement_class: TaskPlacementClass::ThroughputCompute as u8,
        sched_band: SchedBandV2::FairEevdf as u8,
        home_cpu: 0,
        flags: 0,
        reserved0: 0,
        reserved1: 0,
    };
    let Ok(KernelSyscallResult::ThreadSpawned(th)) = rt.dispatch_syscall(
        caller,
        KernelSyscallArgs::ThreadSchedOp(ThreadSchedAction::Spawn(&tdesc)),
    ) else {
        std::process::exit(101);
    };
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::ThreadSchedOp(ThreadSchedAction::BeginDrain {
                handle: th,
                retire_epoch: 1,
                exit_code: 0,
            })
        ),
        Ok(KernelSyscallResult::Count(1))
    );
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::ThreadSchedOp(ThreadSchedAction::ReapReady {
                min_active_epoch: 1,
            })
        ),
        Ok(KernelSyscallResult::Count(1))
    );

    // Op 16: TopologyQuery
    assert_eq!(
        rt.dispatch_syscall(caller, KernelSyscallArgs::TopologyQuery),
        Ok(KernelSyscallResult::TopologySummary {
            online_cpus: 4,
            p_cores: 4,
            e_cores: 0,
            lpe_cores: 0,
        })
    );

    // Op 19: DriverGrantBind (admitted mediated grant + denied verdict fail-closed + teardown revoke)
    let admitted_verdict = os_abi::driver_ports::DeviceAdmissionVerdictV2 {
        admitted: 1,
        policy_epoch: 1,
        device_uid: 901,
        approved_dma_mb: 16,
        audit_seq: 1,
        ..os_abi::driver_ports::DeviceAdmissionVerdictV2::empty()
    }
    .seal();
    let denied_verdict = os_abi::driver_ports::DeviceAdmissionVerdictV2 {
        admitted: 0,
        deny_reason: os_abi::constants::SVC_DENY_REASON_NO_POLICY_RULE,
        policy_epoch: 1,
        device_uid: 901,
        audit_seq: 2,
        ..os_abi::driver_ports::DeviceAdmissionVerdictV2::empty()
    }
    .seal();
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::DriverGrantBind(os_kernel::DriverGrantBindAction::BindMediated {
                device_uid: 901,
                domain_id: 1,
                class_id: os_abi::device_abi::DriverClassId::FIRMWARE_PLATFORM,
                verdict: &denied_verdict,
                mode: os_abi::passthrough_abi::PassthroughMode::KernelMediated,
                irq_notif_slot: 0,
            }),
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(matches!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::DriverGrantBind(os_kernel::DriverGrantBindAction::BindMediated {
                device_uid: 901,
                domain_id: 1,
                class_id: os_abi::device_abi::DriverClassId::FIRMWARE_PLATFORM,
                verdict: &admitted_verdict,
                mode: os_abi::passthrough_abi::PassthroughMode::KernelMediated,
                irq_notif_slot: 0,
            }),
        ),
        Ok(KernelSyscallResult::PassthroughGranted(g)) if g.device_uid == 901 && g.validate().is_ok()
    ));

    // Op 20: FirmwareQuery (Snapshot + LookupUid)
    let mut fw_snap = [os_abi::firmware_abi::FirmwareNodeDescV2::empty(); 4];
    assert!(matches!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::FirmwareQuery(os_kernel::FirmwareQueryAction::Snapshot {
                kind_filter: Some(os_abi::firmware_abi::FirmwareNodeKind::TPM2_TIS),
                out: &mut fw_snap,
            }),
        ),
        Ok(KernelSyscallResult::FirmwareRead { count: 1, .. })
    ));
    assert_eq!(fw_snap[0].node_uid, 901);

    // Op 17: ProcLifecycleOp (Spawn -> TeardownCascade revokes passthrough too -> Reap)
    let spawn_req = os_abi::procmgr_abi::ProcSpawnRequestV2 {
        unit_kind: os_abi::constants::SVC_UNIT_KIND_DRIVER,
        unit_id: 77,
        domain_id: 1,
        service_id: 500,
        cspace_root_cap: 1,
        vspace_id: 10,
        page_table_root_phys: 0x0020_0000,
        affinity_mask: 0xF,
        asid: 2,
        home_cpu: 0,
        prio: 4,
        placement_class: TaskPlacementClass::RtLatencyPinned as u8,
        policy_epoch: 1,
        ..os_abi::procmgr_abi::ProcSpawnRequestV2::empty()
    }
    .seal();
    let Ok(KernelSyscallResult::ProcSpawned(ph)) = rt.dispatch_syscall(
        caller,
        KernelSyscallArgs::ProcLifecycleOp(os_kernel::ProcLifecycleAction::Spawn(&spawn_req)),
    ) else {
        std::process::exit(101);
    };
    assert!(matches!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::ProcLifecycleOp(os_kernel::ProcLifecycleAction::TeardownCascade {
                handle: ph,
                retire_epoch: 2,
                exit_code: -9,
            })
        ),
        Ok(KernelSyscallResult::ProcCascadeExited(n)) if n.domain_id == 1
    ));
    assert_eq!(rt.passthrough.live_count(), 0);
    assert_eq!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::ProcLifecycleOp(os_kernel::ProcLifecycleAction::Reap { handle: ph })
        ),
        Ok(KernelSyscallResult::Count(1))
    );

    // Op 18: DeviceInventoryQuery (Snapshot + LookupUid)
    let mut snap = [os_abi::device_abi::DeviceDescV2::empty(); 4];
    assert!(matches!(
        rt.dispatch_syscall(
            caller,
            KernelSyscallArgs::DeviceInventoryQuery(os_kernel::DeviceInventoryAction::Snapshot {
                bus_filter: Some(os_abi::device_abi::BusKind::PCIE_ECAM),
                out: &mut snap,
            })
        ),
        Ok(KernelSyscallResult::InventoryRead { count: 1, .. })
    ));
    assert_eq!(snap[0].device_uid, 77);

    // Standardized KernelMainLoop self-check loop verification (with firmware nodes)
    let mut kloop: os_kernel::KernelMainLoop<8, 8, 4, 8, 4> =
        os_kernel::KernelMainLoop::from_boot_info(&boot, 2);
    assert!(
        kloop
            .bootstrap_control_plane_with_firmware(&[sample_dev], &[fw_node])
            .is_ok()
    );
    assert!(kloop.firmware.is_boot_sealed());
    assert_eq!(kloop.firmware.live_count(), 1);
    let mut notifs: [Notification; 0] = [];
    let mut arch_loop = KernelTestArch;
    let tel = kloop.run_selfcheck_ticks(false, 8, &mut notifs, &mut arch_loop, |_| {});
    assert!(tel.is_ok());
    if let Ok(t) = tel {
        assert_eq!(t.ticks_executed, 8);
        assert_eq!(t.active_procs, 3);
        assert_eq!(t.inventory_devs, 1);
    }
}
