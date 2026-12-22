//! Contracts for `PreAuthLaneTable` (Path 0B/1B pass-through, O(1) epoch kill-switch,
//! budget conservation) and `FixedBufTable` (capability-bound zero-copy buffer resolution).

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::batch_ipc::{
    BatchCqe, BatchSqe, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE,
    FixedBufDesc, KERN_BATCH_SQE_FLAG_FIXED_BUF, KERN_BATCH_SQE_FLAG_MUTATING,
    KERN_BATCH_SQE_FLAG_WRITE_BUF,
};
use os_abi::boot::{BootRingTable, MemoryMapEntry};
use os_abi::boot_info::KernelBootInfo;
use os_abi::bus_frame::OperationManifest;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, DOMAIN_STORAGE, KERN_ARCH_X86_64,
    KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_READ,
    KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE, OP_STORAGE_READ, SVC_MANIFEST_READ_ONLY,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::objects::FixedBufTable;
use os_tcb::preauth::{PreAuthLaneTable, PreAuthOpenSpec};

static MANIFESTS: [OperationManifest; 1] = [OperationManifest::new_sealed(
    DOMAIN_STORAGE,
    OP_STORAGE_READ,
    SVC_TIER_T0_READ_ONLY,
    SVC_MANIFEST_READ_ONLY,
    512,
    2,
    [0x11; 32],
)];

fn prefix(raw: &str) -> StaticUriPrefix {
    CanonicalUri::from_raw(raw)
        .and_then(|c| StaticUriPrefix::from_canonical(&c))
        .unwrap_or_else(|_| StaticUriPrefix::empty())
}

#[derive(Debug, Default)]
struct TestArch;

impl ArchPort for TestArch {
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
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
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

fn boot_kernel_state() -> KernelState<TestArch, 64, 64, 16> {
    let mut desc = StaticPolicyDesc::zeroed();
    desc.profile_id[..4].copy_from_slice(b"test");
    desc.profile_id_len = 4;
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
            max_targets: 100_000,
            max_bytes: 1 << 30,
            max_deletes: 1000,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    desc.seal();

    let boot = KernelBootInfo {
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
        entropy_seed: core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7)),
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
    .seal_const();
    match KernelState::from_boot_info(&boot, desc, &MANIFESTS, TestArch, 9001) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("boot failed: {e:?}");
            std::process::exit(101);
        }
    }
}

#[test]
fn preauth_lane_batch_folded_audit_fixed_buf_and_instant_epoch_kill_switch() {
    let mut kstate = boot_kernel_state();
    let Ok(ep) = kstate.register_endpoint(RegisteredEndpoint {
        session_badge: 42,
        owner_domain_id: 7,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(cap) = kstate.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 7,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 42,
        object_ref: 0xBEEF,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };

    // Register a pinned zero-copy FixedBufTable slot bound to `cap`.
    let mut fixed_bufs: FixedBufTable<16> = FixedBufTable::new();
    let fb_desc = FixedBufDesc {
        base_vaddr: 0x2000_0000,
        len_bytes: 65_536,
        owner_domain_id: 7,
        cap_slot: cap.cap_id,
        cap_gen: cap.generation,
        flags: FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED,
        page_shift: 12,
        active: 1,
    };
    let Ok(buf_slot) = fixed_bufs.register(&fb_desc, kstate.cspace()) else {
        std::process::exit(101);
    };
    assert_eq!(
        fixed_bufs.resolve_slice_fast(buf_slot, 7, 4096, 512, true),
        Ok(0x2000_1000)
    );
    assert_eq!(
        fixed_bufs.resolve_slice_fast(buf_slot, 99, 0, 64, false),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // Open a pre-authorized mutating + fixed-buf pass-through lane.
    let mut lanes: PreAuthLaneTable<16> = PreAuthLaneTable::new();
    let Ok(handle) = lanes.open_lane(
        &mut kstate,
        ep,
        &PreAuthOpenSpec {
            cap_slot: cap.cap_id,
            cap_generation: cap.generation,
            domain_id: DOMAIN_STORAGE,
            object_kind: KERN_OBJ_DEVICE,
            required_rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
            allow_mutating: true,
            allow_fixed_buf: true,
            quota_ops: 128,
            quota_bytes: 16_384,
        },
    ) else {
        std::process::exit(101);
    };

    // Submit 16 Path 0B read ops -> 0 audit appends!
    let mut read_sqes = [BatchSqe::default(); 16];
    for (i, sqe) in read_sqes.iter_mut().enumerate() {
        *sqe = BatchSqe {
            lane_handle: u32::from(handle.lane_id),
            lane_gen: handle.generation,
            buf_slot,
            op_flags: KERN_BATCH_SQE_FLAG_FIXED_BUF,
            operation_id: OP_STORAGE_READ,
            buf_offset: (i as u32) * 256,
            buf_len: 256,
            request_id: (i as u64) + 1,
            words: [i as u64, 0, 0],
            reserved: 0,
        };
    }
    let mut cqes = [BatchCqe::default(); 16];
    let audit_before = kstate.audit().next_seq();
    let Ok(r_sum) = lanes.execute_preauth_batch(
        &mut kstate,
        handle,
        &read_sqes,
        Some(&fixed_bufs),
        &mut cqes,
        |_, _, va| Ok([va.unwrap_or(0), 1]),
    ) else {
        std::process::exit(101);
    };
    assert_eq!(r_sum.succeeded, 16);
    assert_eq!(r_sum.failed, 0);
    assert_eq!(r_sum.audit_seq, 0);
    assert_eq!(kstate.audit().next_seq(), audit_before);

    // Submit 16 Path 1B mutating ops -> EXACTLY 1 folded SipHash-128 batch audit entry!
    let mut mut_sqes = read_sqes;
    for sqe in &mut mut_sqes {
        sqe.op_flags = KERN_BATCH_SQE_FLAG_MUTATING
            | KERN_BATCH_SQE_FLAG_FIXED_BUF
            | KERN_BATCH_SQE_FLAG_WRITE_BUF;
    }
    let Ok(m_sum) = lanes.execute_preauth_batch(
        &mut kstate,
        handle,
        &mut_sqes,
        Some(&fixed_bufs),
        &mut cqes,
        |_, _, va| Ok([va.unwrap_or(0), 2]),
    ) else {
        std::process::exit(101);
    };
    assert_eq!(m_sum.succeeded, 16);
    assert_eq!(m_sum.mutating_succeeded, 16);
    assert_eq!(m_sum.audit_seq, audit_before);
    assert_eq!(kstate.audit().next_seq(), audit_before + 1);
    assert!(kstate.audit().verify_chain());

    // O(1) instant kill-switch invalidates the lane immediately without walking queues!
    let new_seal = lanes.invalidate_all_lanes();
    assert!(new_seal > handle.seal_epoch);
    assert_eq!(
        lanes.execute_preauth_batch(
            &mut kstate,
            handle,
            &read_sqes[..1],
            Some(&fixed_bufs),
            &mut cqes[..1],
            |_, _, _| Ok([0, 0]),
        ),
        Err(KernelErrorCode::InvalidGeneration)
    );

    // Regression: FixedBufTable::register MUST fail closed if desc requests WRITE on a READ-only cap.
    let Ok(ro_cap) = kstate.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 7,
        rights: KERN_CAP_RIGHT_READ,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 42,
        object_ref: 0x1234,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let escalated_fb = FixedBufDesc {
        cap_slot: ro_cap.cap_id,
        cap_gen: ro_cap.generation,
        flags: FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED,
        ..fb_desc
    };
    assert_eq!(
        fixed_bufs.register(&escalated_fb, kstate.cspace()),
        Err(KernelErrorCode::InvalidRights)
    );

    // Regression: PreAuth batch MUST reject mismatched SQE lane_handle/lane_gen AND auto-revoke
    // on underlying CNode capability revocation (zero TOCTOU).
    let Ok(h2) = lanes.open_lane(
        &mut kstate,
        ep,
        &PreAuthOpenSpec {
            cap_slot: ro_cap.cap_id,
            cap_generation: ro_cap.generation,
            domain_id: DOMAIN_STORAGE,
            object_kind: KERN_OBJ_DEVICE,
            required_rights: KERN_CAP_RIGHT_READ,
            allow_mutating: false,
            allow_fixed_buf: false,
            quota_ops: 8,
            quota_bytes: 0,
        },
    ) else {
        std::process::exit(101);
    };
    let mut bad_sqe = read_sqes[0];
    bad_sqe.op_flags = 0;
    bad_sqe.lane_handle = u32::from(h2.lane_id) + 1;
    bad_sqe.lane_gen = h2.generation;
    let no_fb: Option<&FixedBufTable<16>> = None;
    assert_eq!(
        lanes.execute_preauth_batch(
            &mut kstate,
            h2,
            &[bad_sqe],
            no_fb,
            &mut cqes[..1],
            |_, _, _| { Ok([0, 0]) }
        ),
        Err(KernelErrorCode::InvalidGeneration)
    );
    // Revoking the backing capability in CSpace MUST fail closed on next batch submit!
    let epoch = kstate.policy().epoch();
    assert!(
        kstate
            .cspace_mut()
            .revoke(ro_cap.cap_id, ro_cap.generation, epoch)
            .is_ok()
    );
    let mut good_sqe = bad_sqe;
    good_sqe.lane_handle = u32::from(h2.lane_id);
    assert_eq!(
        lanes.execute_preauth_batch(
            &mut kstate,
            h2,
            &[good_sqe],
            no_fb,
            &mut cqes[..1],
            |_, _, _| Ok([0, 0])
        ),
        Err(KernelErrorCode::InvalidGeneration)
    );
}
