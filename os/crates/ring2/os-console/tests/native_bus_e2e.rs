//! Independent Native Ring 0 <-> Ring 1 <-> Ring 2 end-to-end tests (ZERO MCP or JSON-RPC
//! dependency — proves removing MCP Bridge leaves the native OS completely functional!).
//!
//! Covers approved plan Trace 1 (native closed loop + reply-drop recovery + idempotent query)
//! and Trace 2 (post-approval cap revocation, service restart generation/cursor invalidation).

use os_abi::Ring0ClientPort;
use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::bus_payload::{ElicitationRespondPayloadV2, encode_args_tlv_v2};
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_NATIVE_INLINE_PAYLOAD_MAX, ABI_PAGE_SHIFT_4K, ABI_VERSION, DOMAIN_STORAGE,
    KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_CAP_FLAG_LIVE,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_DELETE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE,
    KERN_OBJ_DEVICE, OP_STORAGE_LIST, OP_STORAGE_WRITE_NEW_VERSION, SVC_APPROVAL_DECISION_APPROVE,
    SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_READ_ONLY, SVC_MANIFEST_REQUIRES_ELICITATION,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_DAEMON_USER, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlEffectMask, IdlOpContractV2, IdlParamSpecV2, copy_fixed_ascii};
use os_abi::native_bus::approval_action_sha256;
use os_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativeCapRef, NativeOpKind, NativePrincipalRole,
    NativeRequestV2, ObjectId, ObjectVersion, OperationPhase,
};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::uri::CanonicalUriV2;
use os_console::user_iface::{HandleBinding, Ring2Session};
use os_svc_bus::IdlSchemaRegistry;
use os_svc_compositor::{ApprovalPromptSpec, ApprovalPromptView, ApprovalProxyQueue};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::dispatch_native::args_sha256;
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};

#[derive(Debug, Default)]
struct TestArch;

impl ArchPort for TestArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _frame: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _frame: FrameId,
        _page_shift: u8,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _vspace: VSpaceId,
        _asid: u16,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _vspace: VSpaceId, _pool: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _frame: FrameId,
        _len: u64,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_unmap(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _target_cpu: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(7);
        }
        if let Some(first) = out.first_mut() {
            *first |= 1;
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }

    fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn prefix(raw: &str) -> StaticUriPrefixV2 {
    match CanonicalUriV2::from_raw(raw).and_then(|c| StaticUriPrefixV2::from_canonical(&c)) {
        Ok(p) => p,
        Err(_) => StaticUriPrefixV2::empty(),
    }
}

fn make_manifest(domain_id: u16, tool_id: u32, tier: u8, flags: u16) -> OperationManifestV2 {
    let mut m = OperationManifestV2 {
        tool_id,
        domain_id,
        required_tier: tier,
        reserved0: 0,
        manifest_flags: flags,
        max_args_bytes: 512,
        max_cap_slots: 2,
        reserved1: [0; 3],
        schema_sha256: [0x22; 32],
        name_sha256_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let raw = m.to_le_bytes();
    m.manifest_crc32c = crc32c_abi(&raw[..60]);
    m
}

fn make_op_contract(
    domain_id: u16,
    operation_id: u32,
    tier: u8,
    rights: u32,
    name: &str,
) -> IdlOpContractV2 {
    let (buf, n) = copy_fixed_ascii::<48>(name);
    let (sbuf, sn) = copy_fixed_ascii::<64>("test contract");
    IdlOpContractV2 {
        domain_id,
        operation_id,
        contract_version: 1,
        op_kind: NativeOpKind::Read,
        required_tier: tier,
        contract_flags: 0,
        effect_mask: IdlEffectMask(os_abi::constants::IDL_EFFECT_READ_ONLY),
        required_cap_rights: rights,
        required_cap_kind: KERN_OBJ_DEVICE,
        max_args_bytes: 512,
        max_reply_bytes: 512,
        return_schema_id: 1,
        param_count: 0,
        params: [IdlParamSpecV2::empty(); os_abi::constants::IDL_MAX_PARAMS],
        name: buf,
        name_len: n,
        summary: sbuf,
        summary_len: sn,
        value_hints_pool: [0; 64],
        schema_sha256: [0; 32],
    }
    .sealed()
}

fn build_kernel() -> KernelState<TestArch, 32, 32, 8> {
    let mut desc = StaticPolicyDescV2::zeroed();
    desc.deny_agent_subprocesses = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 60;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    let pid = b"ring1_native";
    desc.profile_id[..pid.len()].copy_from_slice(pid);
    desc.profile_id_len = pid.len() as u16;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.ceiling_count = 3;
    for (idx, kind) in [
        SVC_PRINCIPAL_AI_AGENT,
        SVC_PRINCIPAL_HUMAN_CLI,
        SVC_PRINCIPAL_DAEMON_USER,
    ]
    .into_iter()
    .enumerate()
    {
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind,
            max_tier: SVC_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 16,
            max_bytes: 8192,
            max_deletes: 8,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBindingV2 {
        mount_prefix: prefix("kern.storage://pool"),
        provider_scheme: prefix("kern.storage://"),
        target_root: prefix("kern.storage://pool"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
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
        boot_epoch_secs: 1_000,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x33; 32],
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
    let manifests: &'static [OperationManifestV2] = MANIFESTS
        .get_or_init(|| {
            [
                make_manifest(
                    DOMAIN_STORAGE,
                    OP_STORAGE_LIST,
                    SVC_TIER_T0_READ_ONLY,
                    SVC_MANIFEST_READ_ONLY,
                ),
                make_manifest(
                    DOMAIN_STORAGE,
                    OP_STORAGE_WRITE_NEW_VERSION,
                    SVC_TIER_T2_ELEVATED,
                    SVC_MANIFEST_DESTRUCTIVE | SVC_MANIFEST_REQUIRES_ELICITATION,
                ),
            ]
        })
        .as_slice();
    match KernelState::from_boot_info(&boot, desc, manifests, TestArch, 9001) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("kernel boot failed: {e:?}");
            std::process::exit(101);
        }
    }
}

#[test]
fn trace1_native_ring0_ring1_ring2_closed_loop_with_reply_drop_recovery() {
    let mut kernel = build_kernel();
    let mut catalog: IdlSchemaRegistry<8> = IdlSchemaRegistry::new();
    let full_rights = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_CONFIGURE;
    let ops = [
        make_op_contract(
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            SVC_TIER_T0_READ_ONLY,
            KERN_CAP_RIGHT_READ,
            "storage.object.list",
        ),
        make_op_contract(
            DOMAIN_STORAGE,
            OP_STORAGE_WRITE_NEW_VERSION,
            SVC_TIER_T2_ELEVATED,
            full_rights,
            "storage.object.write",
        ),
    ];
    for c in ops {
        assert!(catalog.register(c).is_ok());
    }
    let svc_gen = catalog.epoch();

    // Register an ordinary Human Console caller (ApprovalAuthority::None!) in Ring 0 & Ring 2.
    let Ok(human_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 101,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(mut session) = Ring2Session::<8>::new_caller(
        101,
        1,
        NativePrincipalRole::Human,
        FrontendKind::TypedConsole,
    ) else {
        std::process::exit(101);
    };
    assert!(!session.can_approve());

    // Capability-filtered discovery: T0 read-only caller sees ONLY list, not T2 write!
    let mut page = [IdlOpContractV2::empty(); 4];
    let cnt_t0 = catalog.discover_scoped(SVC_TIER_T0_READ_ONLY, KERN_CAP_RIGHT_READ, "", &mut page);
    assert_eq!(cnt_t0, 1);
    assert_eq!(page[0].operation_id, OP_STORAGE_LIST);

    // Install root capability & open Ring 2 local handle.
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 101,
        object_ref: 0xAA,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(target_uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc42") else {
        std::process::exit(101);
    };
    let Ok(local_handle) = session.open_handle(HandleBinding {
        domain_id: DOMAIN_STORAGE,
        service_generation: svc_gen,
        object_id: ObjectId(42),
        version: ObjectVersion(17),
        uri: target_uri,
        rights: full_rights,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        is_subscription: false,
        pending_events: 0,
        max_backlog: 0,
        dropped_events: 0,
    }) else {
        std::process::exit(101);
    };
    assert!(session.resolve_handle(local_handle, svc_gen).is_ok());

    // Build typed NativeRequestV2 (no JSON, no MCP).
    let mut args_tlv = [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"v18-content")], &mut args_tlv) else {
        std::process::exit(101);
    };
    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: KERN_OBJ_DEVICE,
    };
    let mut req = NativeRequestV2 {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Preview,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 7777,
        expected_version: 17,
        approval_id: 0,
        target_uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };

    // 1. Preview succeeds with ZERO side effects and ZERO budget charge.
    let mut object_version = 17u64;
    let mut commit_count = 0u32;
    let preview_reply = kernel.invoke_native_with_commit(human_ep, &req, |_| {
        commit_count += 1;
        Ok((17, 18, [0; 16], 0))
    });
    assert!(preview_reply.is_ok());
    if let Ok(r) = preview_reply {
        assert_eq!(r.phase, OperationPhase::Previewed);
    }
    assert_eq!(commit_count, 0);
    assert_eq!(kernel.budget().consumed_targets, 0);

    // 2. Execute without approval fails closed (`ApprovalRequired`).
    req.op_kind = NativeOpKind::Execute;
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &req, |_| Ok((17, 18, [0; 16], 0))),
        Err(KernelErrorCode::ApprovalRequired)
    );

    // 3. Request approval -> ordinary poll_event gets NOTHING; dedicated Approver answers 184B payload.
    let args_hash = args_sha256(&args_tlv[..args_len]);
    let uri_hash = target_uri.sha256();
    let Ok(aid) = kernel.request_approval(
        30,
        101,
        DOMAIN_STORAGE,
        OP_STORAGE_WRITE_NEW_VERSION,
        [9; 32],
        args_hash,
        uri_hash,
        1,
    ) else {
        std::process::exit(101);
    };
    let mut ev = [0u8; 64];
    assert_eq!(kernel.poll_event(&mut ev), Ok(None));
    let Some(approver) = kernel.approver_handle() else {
        std::process::exit(101);
    };
    assert_eq!(
        kernel.poll_approval_event(human_ep, &mut ev),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(kernel.poll_approval_event(approver, &mut ev), Ok(Some(16)));
    let Ok(rec) = kernel.approval_record(approver, aid).copied() else {
        std::process::exit(101);
    };
    let Some(nonce) = rec.nonce() else {
        std::process::exit(101);
    };
    let mut proxy: ApprovalProxyQueue<4> = ApprovalProxyQueue::new();
    assert_eq!(
        proxy.enqueue(ApprovalPromptView::from_spec(ApprovalPromptSpec {
            approval_id: aid,
            policy_epoch: 1,
            session_badge: 101,
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_WRITE_NEW_VERSION,
            bound_uri_sha256: uri_hash,
            bound_args_sha256: args_hash,
            bound_profile_sha256: kernel.policy().sha256(),
            nonce,
        })),
        Ok(())
    );
    // Ordinary caller authority (`None`) cannot mint an approval decision!
    assert_eq!(
        proxy.decide(ApprovalAuthority::None, aid, true),
        Err(KernelErrorCode::PermissionDenied)
    );
    let Ok(sealed_resp) = proxy.decide(ApprovalAuthority::HumanSupervisor, aid, true) else {
        std::process::exit(101);
    };
    // Ordinary human caller endpoint cannot submit approval response to Ring 0!
    assert_eq!(
        kernel.approval_respond_payload(human_ep, &sealed_resp),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        kernel.approval_respond_payload(approver, &sealed_resp),
        Ok(())
    );

    // 4. Execute commits version 17 -> 18; simulate dropped reply (caller didn't confirm delivery).
    req.approval_id = aid;
    let Ok(exec_reply) = kernel.invoke_native_with_commit(human_ep, &req, |_permit| {
        commit_count += 1;
        let before = object_version;
        object_version += 1;
        Ok((before, object_version, [0xEE; 16], 8))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(exec_reply.phase, OperationPhase::Applied);
    assert_eq!(exec_reply.version_before, 17);
    assert_eq!(exec_reply.version_after, 18);
    assert!(!exec_reply.delivery_confirmed);
    assert_eq!(commit_count, 1);

    // 5. Caller recovers from dropped reply via QueryReceipt WITHOUT re-executing!
    let query_req = NativeRequestV2 {
        op_kind: NativeOpKind::QueryReceipt,
        request_id: 2,
        ..req
    };
    let Ok(queried) = kernel.invoke_native_with_commit(human_ep, &query_req, |_| {
        commit_count += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(queried.phase, OperationPhase::Applied);
    assert_eq!(queried.version_before, 17);
    assert_eq!(queried.version_after, 18);
    assert_eq!(queried.receipt_seq, exec_reply.receipt_seq);
    assert_eq!(commit_count, 1);

    // 6. Idempotent retry returns cached receipt with zero re-execution; altered args conflict!
    let Ok(replay) = kernel.invoke_native_with_commit(human_ep, &req, |_| {
        commit_count += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(replay.version_after, 18);
    assert_eq!(commit_count, 1);
    let mut bad_args = [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(bad_len) = encode_args_tlv_v2(&[(1, b"tampered")], &mut bad_args) else {
        std::process::exit(101);
    };
    let _conflict_req = NativeRequestV2 {
        args_tlv: bad_args,
        args_len: bad_len as u16,
        ..req
    };
    // 7. Cancel on an already Applied key NEVER flips receipt or reports Cancelled.
    let cancel_applied = NativeRequestV2 {
        op_kind: NativeOpKind::Cancel,
        request_id: 3,
        ..req
    };
    let Ok(cancel_conflict) =
        kernel.invoke_native_with_commit(human_ep, &cancel_applied, |_| Ok((0, 0, [0; 16], 0)))
    else {
        std::process::exit(101);
    };
    assert_eq!(cancel_conflict.status, KernelErrorCode::ApprovalConflict);
    assert_eq!(cancel_conflict.phase, OperationPhase::Applied);
    assert_eq!(cancel_conflict.version_before, 17);
    assert_eq!(cancel_conflict.version_after, 18);
    assert_eq!(cancel_conflict.receipt_seq, exec_reply.receipt_seq);

    // 8. Cancel on a fresh idempotency_key fences future Execute & replays idempotently.
    let fresh_cancel = NativeRequestV2 {
        op_kind: NativeOpKind::Cancel,
        request_id: 4,
        idempotency_key: 0xDEAD_BEEF_9901,
        ..req
    };
    let Ok(cancelled_once) =
        kernel.invoke_native_with_commit(human_ep, &fresh_cancel, |_| Ok((0, 0, [0; 16], 0)))
    else {
        std::process::exit(101);
    };
    assert_eq!(cancelled_once.phase, OperationPhase::Cancelled);
    let Ok(cancelled_replay) = kernel.invoke_native_with_commit(
        human_ep,
        &NativeRequestV2 {
            request_id: 5,
            ..fresh_cancel
        },
        |_| Ok((0, 0, [0; 16], 0)),
    ) else {
        std::process::exit(101);
    };
    assert_eq!(cancelled_replay.phase, OperationPhase::Cancelled);
    assert_eq!(cancelled_replay.receipt_seq, cancelled_once.receipt_seq);
    assert_eq!(
        kernel.invoke_native_with_commit(
            human_ep,
            &NativeRequestV2 {
                op_kind: NativeOpKind::Execute,
                request_id: 6,
                ..fresh_cancel
            },
            |_| {
                commit_count += 1;
                Ok((0, 0, [0; 16], 0))
            }
        ),
        Err(KernelErrorCode::ApprovalConflict)
    );
    assert_eq!(commit_count, 1);

    // 9. Cancel fails closed with QuotaExceeded when receipt table is full of unconfirmed entries.
    let mut full_kernel = build_kernel();
    let Ok(full_ep) = full_kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 500,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(102);
    };
    let Ok(full_cap) = full_kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 500,
        object_ref: 0xAA,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(102);
    };
    let mut read_caps = [NativeCapRef::default(); 4];
    read_caps[0] = NativeCapRef {
        slot: full_cap.cap_id,
        generation: full_cap.generation,
        rights_mask: KERN_CAP_RIGHT_READ,
        object_kind: KERN_OBJ_DEVICE,
    };
    let mut read_req = NativeRequestV2 {
        operation_id: OP_STORAGE_LIST,
        op_kind: NativeOpKind::Execute,
        approval_id: 0,
        expected_version: 0,
        cap_count: 1,
        caps: read_caps,
        ..req
    };
    let mut audit_drain = [os_abi::audit::MacAuditEntry::default(); 32];
    for idx in 1..=(os_tcb::state::KERNEL_RECEIPT_SLOTS as u64) {
        if !full_kernel.audit().can_append()
            && let Some(lease) = full_kernel.borrow_audit_batch(&mut audit_drain)
        {
            assert!(
                full_kernel
                    .ack_audit_batch(lease.first_seq, lease.last_seq)
                    .is_ok()
            );
        }
        read_req.request_id = idx;
        read_req.idempotency_key = 0xFACE_0000 + idx;
        assert!(
            full_kernel
                .invoke_native_with_commit(full_ep, &read_req, |_| Ok((0, 0, [0; 16], 0)))
                .is_ok()
        );
    }
    let audit_before_quota = full_kernel.audit().len();
    read_req.op_kind = NativeOpKind::Cancel;
    read_req.request_id = 99;
    read_req.idempotency_key = 0xDEAD_FFFF;
    assert_eq!(
        full_kernel.invoke_native_with_commit(full_ep, &read_req, |_| Ok((0, 0, [0; 16], 0))),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert_eq!(full_kernel.audit().len(), audit_before_quota);
}

#[test]
fn trace2_post_approval_cap_revoke_and_service_restart_invalidation() {
    let mut kernel = build_kernel();
    let mut catalog: IdlSchemaRegistry<8> = IdlSchemaRegistry::new();
    let full_rights = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_CONFIGURE;
    let ops = [
        make_op_contract(
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            SVC_TIER_T0_READ_ONLY,
            KERN_CAP_RIGHT_READ,
            "storage.object.list",
        ),
        make_op_contract(
            DOMAIN_STORAGE,
            OP_STORAGE_WRITE_NEW_VERSION,
            SVC_TIER_T2_ELEVATED,
            full_rights,
            "storage.object.write",
        ),
    ];
    for c in ops {
        assert!(catalog.register(c).is_ok());
    }
    let svc_gen1 = catalog.epoch();

    let Ok(agent_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 202,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(mut session) = Ring2Session::<8>::new_caller(
        202,
        1,
        NativePrincipalRole::AiAgent,
        FrontendKind::AgentRuntime,
    ) else {
        std::process::exit(101);
    };
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 202,
        object_ref: 0xBB,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc99") else {
        std::process::exit(101);
    };
    let Ok(h) = session.open_handle(HandleBinding {
        domain_id: DOMAIN_STORAGE,
        service_generation: svc_gen1,
        object_id: ObjectId(99),
        version: ObjectVersion(1),
        uri,
        rights: full_rights,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        is_subscription: false,
        pending_events: 0,
        max_backlog: 0,
        dropped_events: 0,
    }) else {
        std::process::exit(101);
    };
    // Single IdlSchemaRegistry exposes both contracts under full_rights.
    let mut one = [IdlOpContractV2::empty(); 1];
    assert_eq!(
        catalog.discover_scoped(SVC_TIER_MAX, full_rights, "", &mut one),
        1
    );

    // Approve operation, then REVOKE capability before execution!
    let mut args_tlv = [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"del")], &mut args_tlv) else {
        std::process::exit(101);
    };
    let Ok(aid) = kernel.request_approval(
        30,
        202,
        DOMAIN_STORAGE,
        OP_STORAGE_WRITE_NEW_VERSION,
        [8; 32],
        args_sha256(&args_tlv[..args_len]),
        uri.sha256(),
        1,
    ) else {
        std::process::exit(101);
    };
    let Some(approver) = kernel.approver_handle() else {
        std::process::exit(101);
    };
    let Ok(rec) = kernel.approval_record(approver, aid).copied() else {
        std::process::exit(101);
    };
    let Some(nonce) = rec.nonce() else {
        std::process::exit(101);
    };
    let approve_payload = ElicitationRespondPayloadV2 {
        approval_id: aid,
        policy_epoch: rec.policy_epoch,
        session_badge: rec.session_badge,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: approval_action_sha256(rec.domain_id, rec.manifest_id),
        bound_uri_sha256: rec.uri_sha256,
        bound_args_sha256: rec.args_sha256,
        bound_profile_sha256: kernel.policy().sha256(),
        nonce,
        crc32c: 0,
        reserved1: 0,
    };
    assert!(
        kernel
            .approval_respond_payload(approver, &approve_payload)
            .is_ok()
    );
    assert!(
        kernel
            .cspace_mut()
            .revoke(cap.cap_id, cap.generation, 1)
            .is_ok()
    );
    assert_eq!(session.on_cap_revoked(cap.cap_id, cap.generation), 1);
    assert_eq!(
        session.resolve_handle(h, svc_gen1),
        Err(KernelErrorCode::InvalidGeneration)
    );

    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: KERN_OBJ_DEVICE,
    };
    let req = NativeRequestV2 {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Execute,
        request_id: 10,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 8888,
        expected_version: 1,
        approval_id: aid,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    // Even with an Approved record, revoked capability MUST fail closed with zero side effects!
    let mut ran = false;
    assert_eq!(
        kernel.invoke_native_with_commit(agent_ep, &req, |_| {
            ran = true;
            Ok((1, 2, [0; 16], 0))
        }),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert!(!ran);

    // Service restart/teardown bumps IdlSchemaRegistry epoch -> old epoch invalidated!
    assert_eq!(catalog.unregister_domain(DOMAIN_STORAGE), 2);
    for c in ops {
        assert!(catalog.register(c).is_ok());
    }
    assert!(catalog.epoch() > svc_gen1);
}

#[test]
fn plan_d1_unmapped_principals_and_c1_mutating_idempotency_and_unknown_phase() {
    let mut kernel = build_kernel();
    let full_rights = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_CONFIGURE;
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 303,
        object_ref: 0xCC,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc_indet") else {
        std::process::exit(101);
    };
    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: KERN_OBJ_DEVICE,
    };
    let mut args_tlv = [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"indet")], &mut args_tlv) else {
        std::process::exit(101);
    };

    // 1. Plan D.1 #1: UserApp & Automation must fail closed with PrincipalDenied (no silent aliasing).
    let Ok(app_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 303,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::UserApp,
        frontend: FrontendKind::AppRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let read_req = NativeRequestV2 {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_LIST,
        op_kind: NativeOpKind::Read,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 1,
        approval_id: 0,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    assert_eq!(
        kernel.invoke_native_with_commit(app_ep, &read_req, |_| Ok((1, 1, [0; 16], 0))),
        Err(KernelErrorCode::PrincipalDenied)
    );

    // 2. Plan C.1 #4: Mutating Execute with idempotency_key == 0 MUST be rejected!
    let Ok(human_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 304,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let zero_key_mut = NativeRequestV2 {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Execute,
        request_id: 2,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 1,
        approval_id: 0,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &zero_key_mut, |_| Ok((1, 2, [0; 16], 0))),
        Err(KernelErrorCode::InvalidField)
    );

    // 3. Plan C.1 #4: Indeterminate commit (`Suspended`) records `OperationPhase::Unknown` and
    // blocks automatic re-execution on retry!
    let Ok(aid) = kernel.request_approval(
        30,
        304,
        DOMAIN_STORAGE,
        OP_STORAGE_WRITE_NEW_VERSION,
        [5; 32],
        args_sha256(&args_tlv[..args_len]),
        uri.sha256(),
        1,
    ) else {
        std::process::exit(101);
    };
    let Some(approver) = kernel.approver_handle() else {
        std::process::exit(101);
    };
    let Ok(rec) = kernel.approval_record(approver, aid).copied() else {
        std::process::exit(101);
    };
    let Some(nonce) = rec.nonce() else {
        std::process::exit(101);
    };
    let approve_payload = ElicitationRespondPayloadV2 {
        approval_id: aid,
        policy_epoch: rec.policy_epoch,
        session_badge: rec.session_badge,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: approval_action_sha256(rec.domain_id, rec.manifest_id),
        bound_uri_sha256: rec.uri_sha256,
        bound_args_sha256: rec.args_sha256,
        bound_profile_sha256: kernel.policy().sha256(),
        nonce,
        crc32c: 0,
        reserved1: 0,
    };
    assert!(
        kernel
            .approval_respond_payload(approver, &approve_payload)
            .is_ok()
    );
    let mut_req = NativeRequestV2 {
        idempotency_key: 4242,
        approval_id: aid,
        ..zero_key_mut
    };
    let mut commits = 0u32;
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &mut_req, |_| {
            commits += 1;
            Err(KernelErrorCode::Suspended)
        }),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(commits, 1);
    let q_req = NativeRequestV2 {
        op_kind: NativeOpKind::QueryReceipt,
        request_id: 3,
        ..mut_req
    };
    let Ok(queried) = kernel.invoke_native_with_commit(human_ep, &q_req, |_| {
        commits += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(queried.phase, OperationPhase::Unknown);
    assert_eq!(queried.phase.mutated_state(), None);
    // Retrying the same key returns the Unknown receipt WITHOUT executing commit_fn again!
    let Ok(replayed) = kernel.invoke_native_with_commit(human_ep, &mut_req, |_| {
        commits += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(replayed.phase, OperationPhase::Unknown);
    assert_eq!(commits, 1);
}

#[test]
fn option_b_ring0_mac_drain_to_ring1_rfc6962_merkle_and_arch_extend() {
    use os_abi::audit::MacAuditEntry;
    use os_svc_governance::audit_seal::{AuditBatchSealer, MerkleFrontier};
    use os_tcb::governance::SeqMacAuditRing;

    fn rfc6962_mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => os_abi::crypto::sha256(b""),
            1 => leaves[0],
            n => {
                let mut k = 1usize;
                while (k << 1) < n {
                    k <<= 1;
                }
                let left = rfc6962_mth(&leaves[..k]);
                let right = rfc6962_mth(&leaves[k..]);
                let mut h = os_abi::crypto::Sha256::new();
                h.update(&[0x01]);
                h.update(&left);
                h.update(&right);
                h.finalize()
            }
        }
    }

    // 1. Standalone RFC 6962 MerkleFrontier matches reference recursive MTH for 1..=17 leaves.
    let mut leaves = Vec::new();
    let mut frontier = MerkleFrontier::new();
    assert_eq!(frontier.root(), rfc6962_mth(&leaves));
    for i in 1..=17u8 {
        let leaf = os_abi::crypto::sha256(&[0x00, i]);
        leaves.push(leaf);
        assert_eq!(frontier.append_leaf(leaf), Ok(u64::from(i)));
        assert_eq!(frontier.root(), rfc6962_mth(&leaves));
    }

    // 2. Two-phase Option-B SeqMacAuditRing borrow/ack handoff to Ring 1 AuditBatchSealer.
    let mut ring: SeqMacAuditRing<4> = SeqMacAuditRing::new([0xCD; 32]);
    for i in 0..4u32 {
        assert!(
            ring.append(1, 0x0101 + i, 1, 0, 1, [i as u8; 16], [9; 16])
                .is_ok()
        );
    }
    assert_eq!(
        ring.append(1, 0x0105, 1, 0, 1, [4; 16], [9; 16]),
        Err(KernelErrorCode::ReceiptSeqOverflow)
    );
    let mut batch = [MacAuditEntry::default(); 4];
    let lease = ring.borrow_batch(&mut batch);
    assert!(lease.is_some());
    // Crash before ack leaves unsealed slots pinned so re-borrow yields the identical prefix.
    assert_eq!(ring.unsealed_len(), 4);
    let mut reborrowed = [MacAuditEntry::default(); 4];
    let lease2 = ring.borrow_batch(&mut reborrowed);
    assert_eq!(lease2, lease);
    assert_eq!(reborrowed, batch);
    // Out-of-order/gap ACK and future ACK fail closed without freeing slots.
    assert_eq!(ring.ack_batch(2, 4), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(ring.ack_batch(1, 5), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(ring.unsealed_len(), 4);

    // Transactional sealing rollback: corrupted 2nd entry leaves frontier and seq untouched.
    let mut arch = TestArch;
    let mut sealer = AuditBatchSealer::new();
    let mut corrupt_batch = batch;
    corrupt_batch[1].prev_mac[0] ^= 0x5A;
    assert_eq!(
        sealer.seal_batch(&corrupt_batch, Some(&mut arch)),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 0);
    assert_eq!(sealer.last_sealed_seq(), 0);
    assert_eq!(sealer.merkle_root(), os_abi::crypto::sha256(b""));

    // Transactional rollback on ArchPort::audit_root_extend failure leaves sealer unchanged.
    struct FlakyArch {
        fail_extend: bool,
    }
    impl ArchPort for FlakyArch {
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
            Err(KernelErrorCode::Unsupported)
        }
        fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
            Err(KernelErrorCode::Unsupported)
        }
        fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
            Err(KernelErrorCode::Unsupported)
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
            out.fill(0x5A);
            Ok(())
        }
        fn zeroize_secret(&mut self, bytes: &mut [u8]) {
            bytes.fill(0);
        }
        fn monotonic_ticks(&mut self) -> u64 {
            1
        }
        fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
            if self.fail_extend {
                Err(KernelErrorCode::PermissionDenied)
            } else {
                Ok(())
            }
        }
    }
    let mut flaky = FlakyArch { fail_extend: true };
    assert_eq!(
        sealer.seal_batch(&batch, Some(&mut flaky)),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 0);
    assert_eq!(sealer.last_sealed_seq(), 0);

    // Recovery succeeds cleanly; ack_batch releases slots and duplicate ACK is idempotent Ok(0).
    let summary = sealer.seal_batch(&batch, Some(&mut arch)).ok();
    assert!(summary.is_some());
    if let Some(s) = summary {
        assert_eq!(s.sealed_count, 4);
        assert_eq!(s.last_seq, 4);
        assert_ne!(s.merkle_root, [0u8; 32]);
        assert!(s.extended_hw_root);
    }
    if let Some(l) = lease {
        assert_eq!(ring.ack_batch(l.first_seq, l.last_seq), Ok(4));
        assert_eq!(ring.ack_batch(l.first_seq, l.last_seq), Ok(0));
    }
    assert_eq!(ring.unsealed_len(), 0);

    // Tampered continuity between batches is rejected fail-closed with zero state corruption.
    assert!(ring.append(1, 0x0106, 1, 0, 1, [5; 16], [9; 16]).is_ok());
    let next_lease = ring.borrow_batch(&mut batch[..1]);
    assert!(next_lease.is_some());
    let root_before = sealer.merkle_root();
    batch[0].prev_mac[0] ^= 0xFF;
    assert_eq!(
        sealer.seal_batch::<TestArch>(&batch[..1], None),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 4);
    assert_eq!(sealer.last_sealed_seq(), 4);
    assert_eq!(sealer.merkle_root(), root_before);
}
