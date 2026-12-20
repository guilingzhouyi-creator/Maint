//! Phase 1 Ring 0 TCB hardening contracts:
//! - LD-6 Path 0 zero-hash fastpath & Path 1 single-pass SipHash state transition
//! - A3 Conserved budget delegation & single-refund reclaim + MCS SchedulingContext
//! - A4 Explicit opt-in UserApp / Automation principals (fail closed unless configured)
//! - B1 PublicDiscovery vs ProtectedRead capability enforcement
//! - C2 Urgent audit tail reserve & keyed batch lease verification
//! - Tock CallerGrantRegion & Theseus affine tokens

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::audit::MacAuditEntry;
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_FAST_IPC_MAGIC, ABI_NATIVE_INLINE_PAYLOAD_MAX, ABI_PAGE_SHIFT_4K,
    ABI_VERSION, DOMAIN_STORAGE, KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI,
    KERN_BOOT_FLAG_ZERO_PTY, KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE,
    KERN_FAST_IPC_FLAG_MUTATING, KERN_OBJ_DEVICE, OP_STORAGE_LIST, OP_STORAGE_READ,
    SVC_MANIFEST_PUBLIC_DISCOVERY, SVC_MANIFEST_READ_ONLY, SVC_PRINCIPAL_AI_AGENT,
    SVC_PRINCIPAL_AUTOMATION, SVC_PRINCIPAL_HUMAN_CLI, SVC_PRINCIPAL_USER_APP, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::FastIpcCapCallV2;
use os_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativeCapRef, NativeOpKind, NativePrincipalRole,
    NativeRequestV2,
};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::uri::CanonicalUriV2;
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::governance::SeqMacAuditRing;
use os_tcb::objects::{
    CallerGrantRegion, DmaGrantToken, IrqToken, MAX_IPC_DONATION_DEPTH, ReplyToken,
    SchedulingContext, unacked_irq_drops, unconsumed_reply_drops, unreleased_dma_drops,
};

#[derive(Debug, Default)]
struct TestArch;

impl ArchPort for TestArch {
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
            *b = (i as u8).wrapping_mul(53).wrapping_add(7);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        10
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

fn make_manifest(tool_id: u32, flags: u16) -> OperationManifestV2 {
    let mut m = OperationManifestV2 {
        tool_id,
        domain_id: DOMAIN_STORAGE,
        required_tier: SVC_TIER_T0_READ_ONLY,
        reserved0: 0,
        manifest_flags: flags,
        max_args_bytes: 512,
        max_cap_slots: 2,
        reserved1: [0; 3],
        schema_sha256: [0x11; 32],
        name_sha256_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let raw = m.to_le_bytes();
    m.manifest_crc32c = crc32c_abi(&raw[..60]);
    m
}

fn build_kernel(grant_user_app: bool) -> KernelState<TestArch, 32, 16, 8> {
    let mut desc = StaticPolicyDescV2::zeroed();
    desc.profile_id[..6].copy_from_slice(b"phase1");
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
    let base_ceiling = |kind: u8, tier: u8| PrincipalCeilingV2 {
        kind,
        max_tier: tier,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 1000,
        max_bytes: 1_048_576,
        max_deletes: 100,
        max_subprocesses: 0,
        reserved: 0,
    };
    desc.ceilings[0] = base_ceiling(SVC_PRINCIPAL_AI_AGENT, SVC_TIER_T1_REVERSIBLE);
    desc.ceilings[1] = base_ceiling(SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX);
    desc.ceiling_count = 2;
    if grant_user_app {
        desc.ceilings[2] = base_ceiling(SVC_PRINCIPAL_USER_APP, SVC_TIER_T0_READ_ONLY);
        desc.ceilings[3] = base_ceiling(SVC_PRINCIPAL_AUTOMATION, SVC_TIER_T1_REVERSIBLE);
        desc.ceiling_count = 4;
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
        boot_epoch_secs: 100,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x42; 32],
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
    static MANIFESTS: std::sync::OnceLock<[OperationManifestV2; 2]> = std::sync::OnceLock::new();
    let manifests = MANIFESTS.get_or_init(|| {
        [
            make_manifest(
                OP_STORAGE_LIST,
                SVC_MANIFEST_READ_ONLY | SVC_MANIFEST_PUBLIC_DISCOVERY,
            ),
            make_manifest(OP_STORAGE_READ, SVC_MANIFEST_READ_ONLY),
        ]
    });
    match KernelState::from_boot_info(&boot, desc, manifests, TestArch, 9001) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("boot failed: {e:?}");
            std::process::exit(101);
        }
    }
}

#[test]
fn path0_zero_hash_fastpath_and_path1_transition_contracts() {
    let mut k = build_kernel(false);
    let Ok(ep) = k.register_endpoint(RegisteredEndpoint {
        session_badge: 77,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(cap) = k.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 77,
        object_ref: 0xCAFE,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };

    // Path 0 read: 100 consecutive calls succeed with zero audit ring growth.
    let read_call = FastIpcCapCallV2 {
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
        words: [10, 20, 30],
    };
    for _ in 0..100 {
        let rep = k.invoke_fast_cap_call(ep, &read_call, |entry| Ok([entry.object_ref, 99]));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.audit_seq, 0);
            assert_eq!(r.words, [0xCAFE, 99]);
        }
    }
    assert_eq!(k.audit().len(), 0);

    // Denied Path 0 call (stale generation) MUST fail closed AND record 1 denial audit entry.
    let bad_call = FastIpcCapCallV2 {
        cap_generation: cap.generation + 1,
        ..read_call
    };
    assert_eq!(
        k.invoke_fast_cap_call(ep, &bad_call, |_| Ok([0, 0])),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(k.audit().len(), 1);

    // Path 1 mutating call: pre-charges budget and appends exactly 1 keyed MAC audit record.
    let write_call = FastIpcCapCallV2 {
        flags: KERN_FAST_IPC_FLAG_MUTATING,
        required_rights: KERN_CAP_RIGHT_WRITE,
        budget_charge_bytes: 256,
        request_id: 2,
        ..read_call
    };
    let wrep = k.invoke_fast_cap_call(ep, &write_call, |_| Ok([1, 2]));
    assert!(wrep.is_ok());
    if let Ok(r) = wrep {
        assert_eq!(r.audit_seq, 2);
    }
    assert_eq!(k.budget().consumed_bytes, 256);
    assert_eq!(k.audit().len(), 2);
    assert!(k.audit().verify_chain());
}

#[test]
fn b1_protected_read_vs_public_discovery_and_a4_explicit_principals() {
    // 1. B1: ProtectedRead (no PUBLIC_DISCOVERY flag) rejects empty caps; PublicDiscovery allows.
    let mut k = build_kernel(false);
    let Ok(human_ep) = k.register_endpoint(RegisteredEndpoint {
        session_badge: 10,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc1") else {
        std::process::exit(101);
    };
    let base_req = NativeRequestV2 {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_READ,
        op_kind: NativeOpKind::Read,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 0,
        approval_id: 0,
        target_uri: uri,
        cap_count: 0,
        caps: [NativeCapRef::default(); 4],
        args_len: 0,
        args_tlv: [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX],
    };
    assert_eq!(
        k.invoke_native_with_commit(human_ep, &base_req, |_| Ok((0, 0, [0; 16], 0))),
        Err(KernelErrorCode::PermissionDenied)
    );
    let public_req = NativeRequestV2 {
        operation_id: OP_STORAGE_LIST,
        request_id: 2,
        ..base_req
    };
    assert!(
        k.invoke_native_with_commit(human_ep, &public_req, |_| Ok((0, 0, [0; 16], 0)))
            .is_ok()
    );

    // 2. A4: UserApp & Automation fail closed when absent from policy ceilings.
    let Ok(app_ep) = k.register_endpoint(RegisteredEndpoint {
        session_badge: 20,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::UserApp,
        frontend: FrontendKind::AppRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    assert_eq!(
        k.invoke_native_with_commit(app_ep, &public_req, |_| Ok((0, 0, [0; 16], 0))),
        Err(KernelErrorCode::PrincipalDenied)
    );

    // With explicit UserApp/Automation ceilings, policy authorizes them cleanly up to their tier.
    let mut k_opt = build_kernel(true);
    let Ok(opt_app_ep) = k_opt.register_endpoint(RegisteredEndpoint {
        session_badge: 21,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::UserApp,
        frontend: FrontendKind::AppRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    assert!(
        k_opt
            .invoke_native_with_commit(opt_app_ep, &public_req, |_| Ok((0, 0, [0; 16], 0)))
            .is_ok()
    );
}

#[test]
fn c2_urgent_audit_tail_reserve_and_keyed_lease_verification() {
    let mut ring: SeqMacAuditRing<6> = SeqMacAuditRing::new_configured([0x77; 32], 42, 3, 2);
    // Normal traffic can fill 4 slots (6 - 2 reserved), then hits fail-closed backpressure.
    for i in 0..4u32 {
        assert!(
            ring.append(1, 0x0501 + i, 1, 0, 1, [i as u8; 16], [1; 16])
                .is_ok()
        );
    }
    assert_eq!(
        ring.append(1, 0x0599, 1, 0, 1, [0; 16], [1; 16]),
        Err(KernelErrorCode::ReceiptSeqOverflow)
    );
    // Urgent revocation/rescue events STILL succeed using the 2 reserved tail slots.
    assert!(
        ring.append_urgent(1, 0x9991, 1, 0, 1, [9; 16], [2; 16])
            .is_ok()
    );
    assert!(
        ring.append_urgent(1, 0x9992, 1, 0, 1, [9; 16], [3; 16])
            .is_ok()
    );
    assert_eq!(
        ring.append_urgent(1, 0x9993, 1, 0, 1, [9; 16], [4; 16]),
        Err(KernelErrorCode::ReceiptSeqOverflow)
    );
    let mut buf = [MacAuditEntry::default(); 6];
    let Some(lease) = ring.borrow_batch(&mut buf) else {
        std::process::exit(101);
    };
    assert_eq!(lease.boot_generation, 42);
    assert_eq!(lease.stream_id, 3);
    assert_eq!(lease.count, 6);
    assert!(ring.verify_batch_lease(&lease, &buf));
    let mut bad_lease = lease;
    bad_lease.boot_generation = 99;
    assert!(!ring.verify_batch_lease(&bad_lease, &buf));
    assert_eq!(
        ring.ack_batch_checked(&bad_lease),
        Err(KernelErrorCode::IdentityMismatch)
    );
    assert_eq!(ring.ack_batch_checked(&lease), Ok(6));
    assert_eq!(ring.ack_batch_checked(&lease), Ok(0));
}

#[test]
fn mcs_scheduling_caller_grants_and_affine_tokens_contracts() {
    let Ok(mut sc) = SchedulingContext::new(1, 1, 100, 500, 1000, 10) else {
        std::process::exit(101);
    };
    assert_eq!(sc.charge_ticks(1010, 60), Ok(40));
    assert_eq!(
        sc.charge_ticks(1020, 50),
        Err(KernelErrorCode::BudgetExhausted)
    );
    for d in 1..=MAX_IPC_DONATION_DEPTH {
        assert_eq!(sc.donate_to_server(), Ok(d));
    }
    assert_eq!(sc.donate_to_server(), Err(KernelErrorCode::QuotaExceeded));
    for _ in 0..MAX_IPC_DONATION_DEPTH {
        assert!(sc.return_donation().is_ok());
    }
    // After 1 period (500 ticks), budget refills automatically.
    assert_eq!(sc.charge_ticks(1500, 90), Ok(10));

    // CallerGrantRegion: per-domain page budget & zero-leak revoke_domain.
    let mut grants: CallerGrantRegion<8> = CallerGrantRegion::new(2);
    assert!(grants.allow(10, 1, 1, 0x2000, 4096, true).is_ok());
    assert!(grants.allow(10, 1, 2, 0x4000, 4096, false).is_ok());
    assert_eq!(
        grants.allow(10, 1, 3, 0x6000, 4096, false),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert_eq!(grants.revoke_domain(10), 2);
    assert_eq!(grants.active_count(), 0);

    // Affine tokens: explicit consumption produces zero drop leaks; dropping increments counter.
    let irq_before = unacked_irq_drops();
    let dma_before = unreleased_dma_drops();
    let rep_before = unconsumed_reply_drops();
    if let Ok(t) = IrqToken::issue(5, 1) {
        assert_eq!(t.ack(), 5);
    }
    if let Ok(t) = DmaGrantToken::issue(1, 0x1000, 4096) {
        assert_eq!(t.release_unmap(), (1, 0x1000, 4096));
    }
    if let Ok(t) = ReplyToken::issue(1, 1) {
        assert_eq!(t.send_reply(), (1, 1));
    }
    assert_eq!(unacked_irq_drops(), irq_before);
    assert_eq!(unreleased_dma_drops(), dma_before);
    assert_eq!(unconsumed_reply_drops(), rep_before);
    let _leaked_irq = IrqToken::issue(6, 1);
    drop(_leaked_irq);
    assert_eq!(unacked_irq_drops(), irq_before + 1);
}

#[test]
fn w2_amortized_fast_cap_batch_folds_audit_and_preserves_fail_closed() {
    use os_abi::fast_ipc::FastIpcReplyV2;

    let mut k = build_kernel(false);
    let Ok(ep) = k.register_endpoint(RegisteredEndpoint {
        session_badge: 88,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(cap) = k.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 88,
        object_ref: 0xBEEF,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };

    let read_call = FastIpcCapCallV2 {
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
        request_id: 10,
        words: [1, 2, 3],
    };
    let write1 = FastIpcCapCallV2 {
        flags: KERN_FAST_IPC_FLAG_MUTATING,
        required_rights: KERN_CAP_RIGHT_WRITE,
        budget_charge_bytes: 128,
        request_id: 11,
        words: [4, 5, 6],
        ..read_call
    };
    let bad_gen = FastIpcCapCallV2 {
        cap_generation: cap.generation + 9,
        request_id: 12,
        ..write1
    };
    let write2 = FastIpcCapCallV2 {
        budget_charge_bytes: 64,
        request_id: 13,
        words: [7, 8, 9],
        ..write1
    };

    let calls = [read_call, write1, bad_gen, write2];
    let mut replies = [FastIpcReplyV2::ok(0, 0, 0, [0, 0]); 4];
    let mut executed_reqs = 0usize;
    let ok_count = k.invoke_fast_cap_batch(ep, &calls, &mut replies, |entry, call| {
        executed_reqs += 1;
        Ok([entry.object_ref, call.request_id])
    });
    assert_eq!(ok_count, Ok(3));
    assert_eq!(executed_reqs, 3);
    // Path 0 read keeps audit_seq == 0; both Path 1 mutations share ONE folded audit seq.
    assert_eq!(replies[0].status, 0);
    assert_eq!(replies[0].audit_seq, 0);
    assert_eq!(replies[0].words, [0xBEEF, 10]);
    assert_eq!(replies[1].status, 0);
    assert_eq!(replies[2].status, KernelErrorCode::InvalidGeneration as u16);
    assert_eq!(replies[3].status, 0);
    assert!(replies[1].audit_seq > 0);
    assert_eq!(replies[1].audit_seq, replies[3].audit_seq);
    // Audit ring grew by 2 total: 1 denial audit + 1 folded batch mutation audit (not 2!).
    assert_eq!(k.audit().len(), 2);
    assert_eq!(k.budget().consumed_bytes, 192);
    assert!(k.audit().verify_chain());

    // Fail-closed slot reservation: fill until exactly 1 normal audit slot remains, then submit
    // [mutating_ok, bad_gen_reject, mutating_ok]; final folded audit MUST still commit cleanly.
    while k.audit().remaining_normal_slots() > 1 {
        assert!(k.invoke_fast_cap_call(ep, &write1, |_| Ok([1, 1])).is_ok());
    }
    assert_eq!(k.audit().remaining_normal_slots(), 1);
    let edge_calls = [write1, bad_gen, write2];
    let mut edge_replies = [FastIpcReplyV2::ok(0, 0, 0, [0, 0]); 3];
    let edge_ok = k.invoke_fast_cap_batch(ep, &edge_calls, &mut edge_replies, |_, c| {
        Ok([c.request_id, 0])
    });
    assert_eq!(edge_ok, Ok(2));
    assert_eq!(edge_replies[0].status, 0);
    assert_eq!(
        edge_replies[1].status,
        KernelErrorCode::InvalidGeneration as u16
    );
    assert_eq!(edge_replies[2].status, 0);
    assert_eq!(edge_replies[0].audit_seq, edge_replies[2].audit_seq);
    assert!(edge_replies[0].audit_seq > 0);
    assert_eq!(k.audit().remaining_normal_slots(), 0);
    assert!(k.audit().verify_chain());
}
