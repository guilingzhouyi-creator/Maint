//! Ring0 TCB governance, approval-channel, permit, audit and MCP dispatch contract tests.

use os_abi::Ring0ClientPort;
use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot_info::KernelBootInfo;
use os_abi::bus_frame::{BusFrameHeader, OperationManifest};
use os_abi::bus_payload::{ActionPayloadView, ElicitationRespondPayload};
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_BUS_FRAME_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, BUS_FLAG_CANCEL,
    BUS_OP_ELICITATION_RESPOND, BUS_OP_TOOLS_CALL, KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI,
    KERN_BOOT_FLAG_ZERO_PTY, SVC_APPROVAL_DECISION_APPROVE, SVC_APPROVAL_DECISION_DENY,
    SVC_MANIFEST_PUBLIC_DISCOVERY, SVC_MANIFEST_READ_ONLY, SVC_MANIFEST_REQUIRES_ELICITATION,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
    SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::approval_action_sha256;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;
use os_abi::{BootRingTable, MemoryMapEntry};
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint, TrustedEndpointHandle};
use os_tcb::governance::AuditRing;
use os_tcb::governance::gate::{ChargeVector, GateRequest};
use os_tcb::governance::static_policy::{PolicyDelta, PolicyState, check_anti_downgrade};

fn fail<E: core::fmt::Debug>(e: E) -> ! {
    eprintln!("failure: {e:?}");
    std::process::exit(101);
}

fn fail_msg(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(101);
}

fn register_caller_42<const C: usize, const A: usize, const AP: usize>(
    state: &mut KernelState<MockArch, C, A, AP>,
) -> TrustedEndpointHandle {
    state
        .register_endpoint(RegisteredEndpoint {
            session_badge: 42,
            owner_domain_id: 1,
            role: EndpointRole::Caller,
            principal_role: NativePrincipalRole::AiAgent,
            frontend: FrontendKind::ProtocolAdapter,
            approval_authority: ApprovalAuthority::None,
        })
        .unwrap_or_else(|e| fail(e))
}

fn build_elicit_payload<const C: usize, const A: usize, const AP: usize>(
    state: &KernelState<MockArch, C, A, AP>,
    approver: TrustedEndpointHandle,
    approval_id: u64,
    approve: bool,
) -> ElicitationRespondPayload {
    let rec = *state
        .approval_record(approver, approval_id)
        .unwrap_or_else(|e| fail(e));
    let raw = ElicitationRespondPayload {
        approval_id,
        policy_epoch: rec.policy_epoch,
        session_badge: rec.session_badge,
        decision: if approve {
            SVC_APPROVAL_DECISION_APPROVE
        } else {
            SVC_APPROVAL_DECISION_DENY
        },
        reserved0: [0; 7],
        bound_action_sha256: approval_action_sha256(rec.domain_id, rec.manifest_id),
        bound_uri_sha256: rec.uri_sha256,
        bound_args_sha256: rec.args_sha256,
        bound_profile_sha256: state.policy().sha256(),
        nonce: rec
            .nonce()
            .unwrap_or_else(|| fail_msg("pending approval missing nonce")),
        crc32c: 0,
        reserved1: 0,
    };
    let bytes = raw.to_le_bytes();
    ElicitationRespondPayload::parse(&bytes).unwrap_or_else(|e| fail(e))
}

#[derive(Debug, Default)]
struct MockArch {
    fail_random: bool,
}

impl ArchPort for MockArch {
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
        Ok(())
    }

    fn iommu_unmap(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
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
    fn ipi_send(&mut self, _target_cpu: u16) {}

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        if self.fail_random {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let Some(first) = out.first_mut() else {
            return Err(KernelErrorCode::InvalidLength);
        };
        *first |= 1;
        Ok(())
    }

    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            *b = 0;
        }
    }

    fn monotonic_ticks(&mut self) -> u64 {
        1
    }

    fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn uri(raw: &str) -> Result<CanonicalUri, KernelErrorCode> {
    CanonicalUri::from_raw(raw)
}

fn prefix(raw: &str) -> Result<StaticUriPrefix, KernelErrorCode> {
    StaticUriPrefix::from_canonical(&CanonicalUri::from_raw(raw)?)
}

fn policy_desc() -> Result<StaticPolicyDesc, KernelErrorCode> {
    let mut desc = StaticPolicyDesc::zeroed();
    desc.deny_agent_subprocesses = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 30;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    let id = b"ring0_test";
    desc.profile_id[..id.len()].copy_from_slice(id);
    desc.profile_id_len = id.len() as u16;

    desc.protected_count = 2;
    desc.protected_uri_prefixes[0] = prefix("kern.vfs://system").unwrap_or_else(|e| fail(e));
    desc.protected_uri_prefixes[1] = prefix("kern.gov://").unwrap_or_else(|e| fail(e));
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.vfs://workspace").unwrap_or_else(|e| fail(e));
    desc.ceiling_count = 1;
    desc.ceilings[0] = PrincipalCeiling {
        kind: SVC_PRINCIPAL_AI_AGENT,
        max_tier: SVC_TIER_MAX,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 8,
        max_bytes: 4096,
        max_deletes: 4,
        max_subprocesses: 0,
        reserved: 0,
    };
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBinding {
        mount_prefix: prefix("kern.vfs://workspace")?,
        provider_scheme: prefix("kern.vfs://")?,
        target_root: prefix("kern.vfs://workspace")?,
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    Ok(desc)
}

fn boot_info() -> Result<KernelBootInfo, KernelErrorCode> {
    let mut boot = KernelBootInfo {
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
        entropy_seed: [0x11; 32],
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
    };
    let bytes = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&bytes[..184]);
    Ok(boot)
}

fn manifest(opcode: u16, domain_id: u16, tier: u8, flags: u16) -> OperationManifest {
    let mut m = OperationManifest {
        tool_id: u32::from(opcode),
        domain_id,
        required_tier: tier,
        reserved0: 0,
        manifest_flags: flags,
        max_args_bytes: 512,
        max_cap_slots: 1,
        reserved1: [0; 3],
        schema_sha256: [0x33; 32],
        name_sha256_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let bytes = m.to_le_bytes();
    m.manifest_crc32c = crc32c_abi(&bytes[..60]);
    m
}

#[test]
fn policy_state_enforces_zero_pty_and_anti_downgrade_partial_order() {
    let desc = policy_desc().unwrap_or_else(|e| fail(e));
    let active = PolicyState::from_desc(desc, 1).unwrap_or_else(|e| fail(e));
    let target = uri("kern.vfs://workspace/sub/a.log").unwrap_or_else(|e| fail(e));
    assert!(!active.is_protected(&target));
    assert!(active.mutation_allowed(&target));
    assert!(active.binding_for(&target).is_some());
    assert!(active.ceiling_for(SVC_PRINCIPAL_AI_AGENT).is_ok());
    assert_eq!(
        active.ceiling_for(SVC_PRINCIPAL_HUMAN_CLI).err(),
        Some(KernelErrorCode::PrincipalDenied)
    );

    assert_eq!(check_anti_downgrade(&active, &desc), Ok(PolicyDelta::Equal));
    let mut tighter = desc;
    tighter.default_permit_ttl_secs = 10;
    tighter.protected_count = 3;
    tighter.protected_uri_prefixes[2] = prefix("kern.ns://").unwrap_or_else(|e| fail(e));
    assert_eq!(
        check_anti_downgrade(&active, &tighter),
        Ok(PolicyDelta::Tightened)
    );

    let mut relaxed_ttl = desc;
    relaxed_ttl.default_permit_ttl_secs = 120;
    assert_eq!(
        check_anti_downgrade(&active, &relaxed_ttl),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    let mut removed_protection = desc;
    removed_protection.protected_count = 1;
    removed_protection.protected_uri_prefixes[1] = StaticUriPrefix::empty();
    assert_eq!(
        check_anti_downgrade(&active, &removed_protection),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    let mut widened_mutation = desc;
    widened_mutation.allowed_count = 2;
    widened_mutation.allowed_mutation_prefixes[1] =
        prefix("kern.vfs://").unwrap_or_else(|e| fail(e));
    assert_eq!(
        check_anti_downgrade(&active, &widened_mutation),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    let mut zero_pty_off = spec_with_zero_pty_off().unwrap_or_else(|e| fail(e));
    zero_pty_off.seal();
    assert!(PolicyState::from_desc(zero_pty_off, 2).is_err());

    // Missing agent ceiling must be rejected at compile/install time.
    let mut no_agent = desc;
    no_agent.ceilings[0].kind = SVC_PRINCIPAL_HUMAN_CLI;
    assert_eq!(
        PolicyState::from_desc(no_agent, 2).err(),
        Some(KernelErrorCode::InvalidPolicy)
    );
}

fn spec_with_zero_pty_off() -> Result<StaticPolicyDesc, KernelErrorCode> {
    let mut d = policy_desc().unwrap_or_else(|e| fail(e));
    d.deny_agent_subprocesses = 0;
    Ok(d)
}

#[test]
fn approval_queue_csprng_quota_ttl_and_endpoint_proof() {
    let Ok(boot) = boot_info() else {
        fail_msg("boot info invalid");
    };
    let Ok(desc) = policy_desc() else {
        fail_msg("policy invalid");
    };
    let mut state: KernelState<MockArch, 32, 32, 8> =
        KernelState::from_boot_info(&boot, desc, &[], MockArch::default(), 777)
            .unwrap_or_else(|e| fail(e));
    let args = [5u8; 32];
    let uri_hash = [6u8; 32];
    let approval_id = state
        .request_approval(
            10,
            42,
            1,
            u32::from(BUS_OP_TOOLS_CALL),
            [7u8; 32],
            args,
            uri_hash,
            1,
        )
        .unwrap_or_else(|e| fail(e));
    assert_eq!(approval_id, 1);
    // Pending approval is insufficient for consumption.
    assert_eq!(
        state
            .approvals()
            .verify_binding(
                approval_id,
                42,
                1,
                u32::from(BUS_OP_TOOLS_CALL),
                &args,
                &uri_hash,
                state.policy().epoch(),
                state.budget().id,
                state.budget().generation,
                state.tick(),
            )
            .err(),
        Some(KernelErrorCode::ApprovalRequired)
    );
    let Some(approver) = state.approver_handle() else {
        fail_msg("approver handle missing");
    };
    let caller_ep = register_caller_42(&mut state);
    let approve_payload = build_elicit_payload(&state, approver, approval_id, true);
    let deny_payload = build_elicit_payload(&state, approver, approval_id, false);
    // Agent caller endpoint cannot respond (not the dedicated approval channel).
    assert_eq!(
        state.approval_respond_payload(caller_ep, &approve_payload),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Tampered nonce on approver channel fails closed with ApprovalConflict.
    let mut bad_nonce = approve_payload;
    bad_nonce.nonce[0] ^= 0xFF;
    assert_eq!(
        state.approval_respond_payload(approver, &bad_nonce),
        Err(KernelErrorCode::ApprovalConflict)
    );
    assert_eq!(
        state.approval_respond_payload(approver, &approve_payload),
        Ok(())
    );
    // Idempotent same decision is accepted; conflicting decision is rejected.
    assert_eq!(
        state.approval_respond_payload(approver, &approve_payload),
        Ok(())
    );
    assert_eq!(
        state.approval_respond_payload(approver, &deny_payload),
        Err(KernelErrorCode::ApprovalConflict)
    );
    // Approval event is isolated from ordinary poll_event; only Approver may read it.
    let mut frame = [0u8; 64];
    assert_eq!(state.poll_event(&mut frame), Ok(None));
    let mut short_buf = [0u8; 4];
    assert_eq!(
        state.poll_approval_event(approver, &mut short_buf),
        Err(KernelErrorCode::BufferTooSmall)
    );
    assert_eq!(
        state.poll_approval_event(approver, &mut frame),
        Ok(Some(16))
    );

    // Weak/absent entropy fails closed (never mints an approval nonce).
    let mut queue = os_tcb::governance::ApprovalQueue::<4>::new(777);
    let mut bad_arch = MockArch { fail_random: true };
    assert_eq!(
        queue.request(
            &mut bad_arch,
            1_000,
            10,
            42,
            1,
            u32::from(BUS_OP_TOOLS_CALL),
            [7u8; 32],
            args,
            uri_hash,
            1,
            1,
            1
        ),
        Err(KernelErrorCode::EntropyUnavailable)
    );
    let _ = BUS_OP_ELICITATION_RESPOND;
}

#[test]
fn gate_mints_linear_permit_and_rejects_stale_replay_and_dry_run_execution() {
    let Ok(boot) = boot_info() else {
        fail_msg("boot info invalid");
    };
    let Ok(desc) = policy_desc() else {
        fail_msg("policy invalid");
    };
    let mut state: KernelState<MockArch, 32, 32, 8> =
        KernelState::from_boot_info(&boot, desc, &[], MockArch::default(), 777)
            .unwrap_or_else(|e| fail(e));
    let target = uri("kern.vfs://workspace/a.log").unwrap_or_else(|e| fail(e));
    let args = [9u8; 32];
    let base_req = GateRequest {
        session_badge: 42,
        domain_id: 1,
        manifest_id: u32::from(BUS_OP_TOOLS_CALL),
        principal_kind: SVC_PRINCIPAL_AI_AGENT,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        destructive: false,
        requires_elicitation: false,
        target_uri: &target,
        args_sha256: args,
        charge: ChargeVector {
            targets: 1,
            bytes: 64,
            deletes: 0,
            subprocesses: 0,
        },
        cap_live: true,
        dry_run: false,
        approval_id: None,
    };
    let Ok(permit) = state.evaluate_gate(&base_req) else {
        fail_msg("T1 permit must mint");
    };
    assert_eq!(permit.policy_epoch, 1);
    assert_eq!(permit.domain_id, 1);
    let tick = state.tick();
    let receipt = permit.consume_for_execution_checked(
        1,
        u32::from(BUS_OP_TOOLS_CALL),
        &args,
        &target,
        1,
        tick,
        true,
    );
    assert!(receipt.is_ok());

    // Stale policy epoch fails closed at consumption.
    let Ok(permit) = state.evaluate_gate(&base_req) else {
        fail_msg("T1 permit must mint again");
    };
    assert_eq!(
        permit
            .consume_for_execution_checked(
                1,
                u32::from(BUS_OP_TOOLS_CALL),
                &args,
                &target,
                2,
                tick,
                true
            )
            .err(),
        Some(KernelErrorCode::StalePolicyEpoch)
    );

    // Dry-run plan permit is non-executable and charges no budget.
    let dry = GateRequest {
        dry_run: true,
        ..base_req
    };
    let Ok(plan) = state.evaluate_gate(&dry) else {
        fail_msg("dry-run plan must mint");
    };
    assert!(plan.is_dry_run());
    assert_eq!(
        plan.consume_for_execution_checked(
            1,
            u32::from(BUS_OP_TOOLS_CALL),
            &args,
            &target,
            1,
            tick,
            true
        )
        .err(),
        Some(KernelErrorCode::PermissionDenied)
    );

    // T2 destructive action requires an approved approval record bound to all fields.
    let uri_hash = target.sha256();
    let approval_id = state
        .request_approval(
            10,
            42,
            1,
            u32::from(BUS_OP_TOOLS_CALL),
            [7u8; 32],
            args,
            uri_hash,
            1,
        )
        .unwrap_or_else(|e| fail(e));
    let t2_unapproved = GateRequest {
        required_tier: SVC_TIER_T2_ELEVATED,
        ..base_req
    };
    assert_eq!(
        state.evaluate_gate(&t2_unapproved).err(),
        Some(KernelErrorCode::ApprovalRequired)
    );
    let Some(approver) = state.approver_handle() else {
        fail_msg("approver handle missing");
    };
    let approve_payload = build_elicit_payload(&state, approver, approval_id, true);
    state
        .approval_respond_payload(approver, &approve_payload)
        .unwrap_or_else(|e| fail(e));
    let t2_approved = GateRequest {
        required_tier: SVC_TIER_T2_ELEVATED,
        approval_id: Some(approval_id),
        ..base_req
    };
    let Ok(permit) = state.evaluate_gate(&t2_approved) else {
        fail_msg("approved T2 permit must mint");
    };
    assert!(permit.approved);
    // Approval is one-shot: second T2 request fails closed.
    assert_eq!(
        state.evaluate_gate(&t2_approved).err(),
        Some(KernelErrorCode::ApprovalRequired)
    );
    let _ = SVC_TIER_MAX;
}

fn build_mcp_frame(
    opcode: u16,
    flags: u16,
    request_id: u64,
) -> Result<([u8; 512], usize), KernelErrorCode> {
    let target = uri("kern.vfs://workspace/a.log").unwrap_or_else(|e| fail(e));
    let args_tlv = [0x01u8, 0x00, 0x01, 0x00, 0xAA];
    let view = ActionPayloadView {
        uri: target,
        pre_etag_hash: 0,
        idempotency_key: 9,
        args_tlv: &args_tlv,
    };
    let mut payload = [0u8; 256];
    let payload_len = view.encode_into(&mut payload).unwrap_or_else(|e| fail(e));
    let mut header = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode,
        flags,
        schema_id: 0,
        domain_id: 1,
        reserved0: 0,
        session_badge: 42,
        request_id,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: payload_len as u32,
        cap_slots_count: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&payload[..payload_len]),
        header_crc32c: 0,
    };
    let hb = header.to_le_bytes();
    header.header_crc32c = crc32c_abi(&hb[..60]);
    let mut frame = [0u8; 512];
    frame[..64].copy_from_slice(&header.to_le_bytes());
    frame[64..64 + payload_len].copy_from_slice(&payload[..payload_len]);
    Ok((frame, 64 + payload_len))
}

#[test]
fn mcp_invoke_end_to_end_audits_and_rejects_tamper_and_cancel() {
    let Ok(boot) = boot_info() else {
        fail_msg("boot info invalid");
    };
    let Ok(desc) = policy_desc() else {
        fail_msg("policy invalid");
    };
    static MANIFESTS: std::sync::OnceLock<[OperationManifest; 1]> = std::sync::OnceLock::new();
    let manifests: &'static [OperationManifest] = MANIFESTS
        .get_or_init(|| {
            [manifest(
                BUS_OP_TOOLS_CALL,
                1,
                SVC_TIER_T0_READ_ONLY,
                SVC_MANIFEST_READ_ONLY | SVC_MANIFEST_PUBLIC_DISCOVERY,
            )]
        })
        .as_slice();
    let mut state: KernelState<MockArch, 32, 32, 8> =
        KernelState::from_boot_info(&boot, desc, manifests, MockArch::default(), 777)
            .unwrap_or_else(|e| fail(e));
    // Unregistered session_badge MUST fail closed with PermissionDenied (no anonymous compat fallback).
    let (mut frame, len) = build_mcp_frame(BUS_OP_TOOLS_CALL, 0, 100).unwrap_or_else(|e| fail(e));
    let mut reply = [0u8; 256];
    assert_eq!(
        state.invoke(&frame[..len], &mut reply),
        Err(KernelErrorCode::PermissionDenied)
    );
    let _caller_ep = register_caller_42(&mut state);
    let written = match state.invoke(&frame[..len], &mut reply) {
        Ok(w) => w,
        Err(e) => fail(e),
    };
    assert!(written >= 64 + 16);
    assert_eq!(state.audit().len(), 1);
    assert!(state.audit().verify_chain());
    assert_ne!(state.audit().tail_mac(), [0u8; 16]);
    assert_eq!(state.audit().unsealed_len(), 1);

    // Tampered header CRC fails before side effects / audit append.
    frame[10] ^= 0x55;
    assert_eq!(
        state.invoke(&frame[..len], &mut reply),
        Err(KernelErrorCode::InvalidCrc)
    );
    assert_eq!(state.audit().len(), 1);

    // Cancellation frame terminates with no side effects and is audited.
    let (cancel_frame, cancel_len) =
        build_mcp_frame(BUS_OP_TOOLS_CALL, BUS_FLAG_CANCEL, 101).unwrap_or_else(|e| fail(e));
    assert_eq!(
        state.invoke(&cancel_frame[..cancel_len], &mut reply),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(state.audit().len(), 2);

    // Unknown opcode (no manifest) fails closed with UnknownOpcode.
    let (unknown, unknown_len) = build_mcp_frame(0x0004, 0, 102).unwrap_or_else(|e| fail(e));
    assert_eq!(
        state.invoke(&unknown[..unknown_len], &mut reply),
        Err(KernelErrorCode::UnknownOpcode)
    );
    let _ = (
        SVC_MANIFEST_REQUIRES_ELICITATION,
        manifest(0x30, 1, 0, SVC_MANIFEST_READ_ONLY),
    );
}

#[test]
fn audit_ring_detects_tampering_with_sha256_mac() {
    let mut ring: AuditRing<4> = AuditRing::new([0xAB; 32]);
    let first = ring.append(1, 48, 1, 0, 1, [1; 16], [2; 16]);
    assert!(first.is_ok());
    let second = ring.append(1, 48, 0, 19, 1, [3; 16], [4; 16]);
    assert!(second.is_ok());
    assert!(ring.verify_chain());
    if let Some(entry) = ring.get(0).copied() {
        let mut tampered = entry;
        tampered.error_code ^= 0xFF;
        assert!(!ring.verify(&tampered));
    }
    assert_eq!(ring.unsealed_len(), 2);
}

#[test]
fn audit_ring_verifies_post_wrap_chain_and_backpressure() {
    // Unsealed overflow fails closed with ReceiptSeqOverflow until Ring 1 drains a batch.
    let mut ring: AuditRing<4> = AuditRing::new([0xCD; 32]);
    for i in 0..10u32 {
        if !ring.can_append() {
            assert_eq!(
                ring.append(1, 0x0101 + i, 1, 0, 1, [i as u8; 16], [9; 16]),
                Err(KernelErrorCode::ReceiptSeqOverflow)
            );
            let mut drained = [os_tcb::governance::AuditEntry::default(); 4];
            let lease = ring.borrow_batch(&mut drained);
            assert!(lease.is_some());
            if let Some(lease) = lease {
                assert_eq!(lease.count, 4);
                // Lease is non-destructive until explicitly acknowledged.
                assert_eq!(ring.unsealed_len(), 4);
                assert_eq!(
                    ring.ack_batch(lease.first_seq + 1, lease.last_seq),
                    Err(KernelErrorCode::InvalidRequest)
                );
                assert_eq!(ring.unsealed_len(), 4);
                assert_eq!(
                    ring.ack_batch(lease.first_seq, lease.last_seq + 1),
                    Err(KernelErrorCode::InvalidRequest)
                );
                assert_eq!(ring.ack_batch(lease.first_seq, lease.last_seq), Ok(4));
                assert_eq!(ring.ack_batch(lease.first_seq, lease.last_seq), Ok(0));
            }
        }
        assert!(
            ring.append(1, 0x0101 + i, 1, 0, 1, [i as u8; 16], [9; 16])
                .is_ok()
        );
        assert!(ring.verify_chain());
    }
    let dbg = format!("{ring:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("205, 205"));
    let mut window = [os_tcb::governance::AuditEntry::default(); 4];
    let n = ring.snapshot_window(&mut window);
    assert_eq!(n, 4);
    assert!(ring.verify_window(
        &window[..n],
        ring.window_anchor_prev_mac(),
        ring.next_seq(),
        ring.tail_mac(),
    ));
    let mut bad_prev = window;
    bad_prev[1].prev_mac[0] ^= 1;
    assert!(!ring.verify_window(
        &bad_prev[..n],
        ring.window_anchor_prev_mac(),
        ring.next_seq(),
        ring.tail_mac(),
    ));
    let mut swapped = window;
    swapped.swap(0, 1);
    assert!(!ring.verify_window(
        &swapped[..n],
        ring.window_anchor_prev_mac(),
        ring.next_seq(),
        ring.tail_mac(),
    ));
}

#[test]
fn approval_reclamation_cycles_2_slot_queue_and_verifies_184b_payload() {
    use os_abi::bus_payload::{ElicitationRespondPayload, encode_args_tlv};
    use os_abi::bus_reply::CapTransferDesc;
    use os_abi::constants::{
        ABI_TLV_TAG_APPROVAL_ID, ABI_TLV_TAG_OP_MODE, ABI_TLV_TAG_TOOL_ID,
        BUS_FLAG_APPROVAL_CHANNEL, DOMAIN_VFS, KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_CONFIGURE,
        KERN_CAP_RIGHT_DELETE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE,
        OP_VFS_DELETE, SVC_APPROVAL_DECISION_APPROVE, SVC_MANIFEST_ALLOW_SUBPROCESSES,
        SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_REQUIRES_ELICITATION, SVC_OP_MODE_PREVIEW,
    };
    use os_abi::native_bus::approval_action_sha256;
    use os_tcb::cspace::{CapEntry, NO_CAP};
    use os_tcb::governance::ApprovalQueue;
    use os_tcb::manifest::ManifestTable;

    // 1. Subprocess manifest flag & duplicate (domain, tool_id) rejected at boot.
    let sub_manifest = manifest(
        0x50,
        DOMAIN_VFS,
        SVC_TIER_T1_REVERSIBLE,
        SVC_MANIFEST_ALLOW_SUBPROCESSES,
    );
    assert_eq!(
        ManifestTable::new(&[sub_manifest]).err(),
        Some(KernelErrorCode::PermissionDenied)
    );
    let m1 = manifest(
        0x51,
        DOMAIN_VFS,
        SVC_TIER_T0_READ_ONLY,
        SVC_MANIFEST_READ_ONLY,
    );
    assert_eq!(
        ManifestTable::new(&[m1, m1]).err(),
        Some(KernelErrorCode::ProviderConflict)
    );

    // 2. 2-slot ApprovalQueue cycles 10 sequential approvals after retention reclamation.
    let mut arch = MockArch::default();
    let mut queue: ApprovalQueue<2> = ApprovalQueue::with_retention_ticks(777, 5);
    let mut now = 100u64;
    let mut last_id = 0u64;
    for cycle in 0..10u64 {
        let rec = queue
            .request(
                &mut arch,
                now,
                20,
                42,
                DOMAIN_VFS,
                OP_VFS_DELETE,
                [1; 32],
                [cycle as u8; 32],
                [2; 32],
                1,
                1,
                1,
            )
            .unwrap_or_else(|e| fail(e));
        assert!(rec.approval_id > last_id);
        let dbg = format!("{rec:?}");
        assert!(dbg.contains("<redacted>"));
        last_id = rec.approval_id;
        assert_eq!(queue.cancel(42, rec.approval_id, now + 1), Ok(()));
        now += 7;
    }
    assert_eq!(last_id, 10);

    // 3. Full 184B ElicitationRespondPayload + multi-slot cap check + pre-check BufferTooSmall + Preview.
    let boot = boot_info().unwrap_or_else(|e| fail(e));
    let desc = policy_desc().unwrap_or_else(|e| fail(e));
    let mut t2_manifest = OperationManifest {
        tool_id: OP_VFS_DELETE,
        domain_id: DOMAIN_VFS,
        required_tier: SVC_TIER_T2_ELEVATED,
        reserved0: 0,
        manifest_flags: SVC_MANIFEST_DESTRUCTIVE | SVC_MANIFEST_REQUIRES_ELICITATION,
        max_args_bytes: 512,
        max_cap_slots: 2,
        reserved1: [0; 3],
        schema_sha256: [0x44; 32],
        name_sha256_prefix: [9; 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let mb = t2_manifest.to_le_bytes();
    t2_manifest.manifest_crc32c = crc32c_abi(&mb[..60]);
    static MANIFESTS: std::sync::OnceLock<[OperationManifest; 1]> = std::sync::OnceLock::new();
    let manifests: &'static [OperationManifest] =
        MANIFESTS.get_or_init(|| [t2_manifest]).as_slice();
    let mut state: KernelState<MockArch, 32, 32, 8> =
        KernelState::from_boot_info(&boot, desc, manifests, MockArch::default(), 777)
            .unwrap_or_else(|e| fail(e));
    let _caller_ep = register_caller_42(&mut state);
    let rights = KERN_CAP_RIGHT_READ
        | KERN_CAP_RIGHT_WRITE
        | KERN_CAP_RIGHT_DELETE
        | KERN_CAP_RIGHT_CONFIGURE;
    let cap0 = state
        .install_root_cap(CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: KERN_OBJ_DEVICE,
            owner_domain_id: 1,
            rights,
            flags: KERN_CAP_FLAG_LIVE,
            badge: 42,
            object_ref: 0x100,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 1,
            uri_sha256_prefix: 0,
        })
        .unwrap_or_else(|e| fail(e));
    let target = uri("kern.vfs://workspace/t2.log").unwrap_or_else(|e| fail(e));

    // Preview does NOT consume budget or approval.
    let mut preview_tlv = [0u8; 64];
    let p_len = encode_args_tlv(
        &[
            (1, b"x"),
            (ABI_TLV_TAG_TOOL_ID, &OP_VFS_DELETE.to_le_bytes()),
            (ABI_TLV_TAG_OP_MODE, &[SVC_OP_MODE_PREVIEW]),
        ],
        &mut preview_tlv,
    )
    .unwrap_or_else(|e| fail(e));
    let p_view = ActionPayloadView {
        uri: target,
        pre_etag_hash: 0,
        idempotency_key: 11,
        args_tlv: &preview_tlv[..p_len],
    };
    let mut p_payload = [0u8; 256];
    let pp_len = p_view
        .encode_into(&mut p_payload)
        .unwrap_or_else(|e| fail(e));
    let mut cap_desc0 = CapTransferDesc {
        src_cspace_slot: cap0.cap_id,
        src_generation: cap0.generation,
        dst_cspace_slot: 1,
        rights_mask: rights,
        badge: 42,
        object_kind: KERN_OBJ_DEVICE,
        flags: KERN_CAP_FLAG_LIVE,
        transfer_crc32c: 0,
    };
    cap_desc0 = CapTransferDesc::from_le_bytes(&cap_desc0.to_le_bytes());
    let mut frame_preview = vec![0u8; 64 + pp_len + 32];
    frame_preview[64..64 + pp_len].copy_from_slice(&p_payload[..pp_len]);
    frame_preview[64 + pp_len..].copy_from_slice(&cap_desc0.to_le_bytes());
    let mut hdr = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: BUS_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id: DOMAIN_VFS,
        reserved0: 0,
        session_badge: 42,
        request_id: 200,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: pp_len as u32,
        cap_slots_count: 1,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&frame_preview[64..]),
        header_crc32c: 0,
    };
    let hb = hdr.to_le_bytes();
    hdr.header_crc32c = crc32c_abi(&hb[..60]);
    frame_preview[..64].copy_from_slice(&hdr.to_le_bytes());
    let mut reply = [0u8; 256];
    assert!(state.invoke(&frame_preview, &mut reply).is_ok());
    assert_eq!(state.budget().consumed_targets, 0);

    // Multi-slot rejection: slot 0 valid + slot 1 stale generation MUST reject entire frame!
    let mut cap_bad = cap_desc0;
    cap_bad.src_generation = 999;
    cap_bad = CapTransferDesc::from_le_bytes(&cap_bad.to_le_bytes());
    let mut frame_two_caps = vec![0u8; 64 + pp_len + 64];
    frame_two_caps[64..64 + pp_len].copy_from_slice(&p_payload[..pp_len]);
    frame_two_caps[64 + pp_len..64 + pp_len + 32].copy_from_slice(&cap_desc0.to_le_bytes());
    frame_two_caps[64 + pp_len + 32..].copy_from_slice(&cap_bad.to_le_bytes());
    hdr.cap_slots_count = 2;
    hdr.payload_crc32c = crc32c_abi(&frame_two_caps[64..]);
    let hb2 = hdr.to_le_bytes();
    hdr.header_crc32c = crc32c_abi(&hb2[..60]);
    frame_two_caps[..64].copy_from_slice(&hdr.to_le_bytes());
    assert_eq!(
        state.invoke(&frame_two_caps, &mut reply),
        Err(KernelErrorCode::InvalidGeneration)
    );

    // Request approval and answer via 184B ElicitationRespondPayload over Approver channel.
    let mut exec_tlv = [0u8; 64];
    let aid_preview_len = encode_args_tlv(
        &[
            (1, b"x"),
            (ABI_TLV_TAG_TOOL_ID, &OP_VFS_DELETE.to_le_bytes()),
            (ABI_TLV_TAG_APPROVAL_ID, &1u64.to_le_bytes()),
        ],
        &mut exec_tlv,
    )
    .unwrap_or_else(|e| fail(e));
    let exec_args_hash = os_tcb::dispatch_native::args_sha256(&exec_tlv[..aid_preview_len]);
    let uri_hash = target.sha256();
    let aid = state
        .request_approval(
            20,
            42,
            DOMAIN_VFS,
            OP_VFS_DELETE,
            [7; 32],
            exec_args_hash,
            uri_hash,
            1,
        )
        .unwrap_or_else(|e| fail(e));
    let approver = state
        .approver_handle()
        .unwrap_or_else(|| fail_msg("missing approver"));
    let rec = *state
        .approval_record(approver, aid)
        .unwrap_or_else(|e| fail(e));
    let mut elicit = ElicitationRespondPayload {
        approval_id: aid,
        policy_epoch: 1,
        session_badge: 42,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: approval_action_sha256(DOMAIN_VFS, OP_VFS_DELETE),
        bound_uri_sha256: uri_hash,
        bound_args_sha256: exec_args_hash,
        bound_profile_sha256: state.policy().sha256(),
        nonce: rec
            .nonce()
            .unwrap_or_else(|| fail_msg("pending approval missing nonce")),
        crc32c: 0,
        reserved1: 0,
    };
    let eb = elicit.to_le_bytes();
    elicit = ElicitationRespondPayload::parse(&eb).unwrap_or_else(|e| fail(e));
    let mut bad_elicit = elicit;
    bad_elicit.nonce[0] ^= 0xFF;
    let bad_eb = bad_elicit.to_le_bytes();
    let mut e_hdr = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: BUS_OP_ELICITATION_RESPOND,
        flags: BUS_FLAG_APPROVAL_CHANNEL,
        schema_id: 0,
        domain_id: DOMAIN_VFS,
        reserved0: 0,
        session_badge: 777,
        request_id: 201,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: 184,
        cap_slots_count: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&bad_eb),
        header_crc32c: 0,
    };
    let ehb = e_hdr.to_le_bytes();
    e_hdr.header_crc32c = crc32c_abi(&ehb[..60]);
    let mut bad_eframe = [0u8; 64 + 184];
    bad_eframe[..64].copy_from_slice(&e_hdr.to_le_bytes());
    bad_eframe[64..].copy_from_slice(&bad_eb);
    assert_eq!(
        state.invoke(&bad_eframe, &mut reply),
        Err(KernelErrorCode::ApprovalConflict)
    );
    e_hdr.payload_crc32c = crc32c_abi(&eb);
    let ehb2 = e_hdr.to_le_bytes();
    e_hdr.header_crc32c = crc32c_abi(&ehb2[..60]);
    let mut good_eframe = [0u8; 64 + 184];
    good_eframe[..64].copy_from_slice(&e_hdr.to_le_bytes());
    good_eframe[64..].copy_from_slice(&eb);
    assert!(state.invoke(&good_eframe, &mut reply).is_ok());

    // Pre-check BufferTooSmall MUST NOT charge budget or consume approval!
    let exec_view = ActionPayloadView {
        uri: target,
        pre_etag_hash: 17,
        idempotency_key: 55,
        args_tlv: &exec_tlv[..aid_preview_len],
    };
    let mut exec_payload = [0u8; 256];
    let ep_len = exec_view
        .encode_into(&mut exec_payload)
        .unwrap_or_else(|e| fail(e));
    let mut exec_frame = vec![0u8; 64 + ep_len + 32];
    exec_frame[64..64 + ep_len].copy_from_slice(&exec_payload[..ep_len]);
    exec_frame[64 + ep_len..].copy_from_slice(&cap_desc0.to_le_bytes());
    let mut x_hdr = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: BUS_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id: DOMAIN_VFS,
        reserved0: 0,
        session_badge: 42,
        request_id: 202,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: ep_len as u32,
        cap_slots_count: 1,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&exec_frame[64..]),
        header_crc32c: 0,
    };
    let xhb = x_hdr.to_le_bytes();
    x_hdr.header_crc32c = crc32c_abi(&xhb[..60]);
    exec_frame[..64].copy_from_slice(&x_hdr.to_le_bytes());
    let mut tiny = [0u8; 32];
    assert_eq!(
        state.invoke(&exec_frame, &mut tiny),
        Err(KernelErrorCode::BufferTooSmall)
    );
    assert_eq!(state.budget().consumed_targets, 0);
    assert!(state.invoke(&exec_frame, &mut reply).is_ok());
    assert_eq!(state.budget().consumed_targets, 1);
    assert!(state.invoke(&exec_frame, &mut reply).is_ok());
    assert_eq!(state.budget().consumed_targets, 1);

    // 4. Symmetric approval binding: swapping BudgetContext generation after approval MUST fail!
    let mut b_tlv = [0u8; 64];
    let b_len = encode_args_tlv(
        &[
            (1, b"budget-swap"),
            (ABI_TLV_TAG_TOOL_ID, &OP_VFS_DELETE.to_le_bytes()),
        ],
        &mut b_tlv,
    )
    .unwrap_or_else(|e| fail(e));
    let b_hash = os_tcb::dispatch_native::args_sha256(&b_tlv[..b_len]);
    let b_aid = state
        .request_approval(
            30,
            42,
            DOMAIN_VFS,
            OP_VFS_DELETE,
            [7; 32],
            b_hash,
            target.sha256(),
            1,
        )
        .unwrap_or_else(|e| fail(e));
    let b_payload = build_elicit_payload(&state, approver, b_aid, true);
    assert!(state.approval_respond_payload(approver, &b_payload).is_ok());
    state.budget_mut().generation = state.budget().generation.saturating_add(1);
    assert_eq!(
        state.approvals().verify_binding(
            b_aid,
            42,
            DOMAIN_VFS,
            u32::from(BUS_OP_TOOLS_CALL),
            &b_hash,
            &target.sha256(),
            state.policy().epoch(),
            state.budget().id,
            state.budget().generation,
            state.tick(),
        ),
        Err(KernelErrorCode::ApprovalConflict)
    );
}

#[test]
fn approval_record_redacts_terminal_nonce_and_gate_is_atomic_on_overflow() {
    use os_abi::constants::{DOMAIN_VFS, OP_VFS_DELETE, OP_VFS_WRITE};
    let Ok(boot) = boot_info() else {
        fail_msg("boot info invalid");
    };
    let Ok(desc) = policy_desc() else {
        fail_msg("policy invalid");
    };
    let mut state: KernelState<MockArch, 32, 32, 8> =
        KernelState::from_boot_info(&boot, desc, &[], MockArch::default(), 777)
            .unwrap_or_else(|e| fail(e));
    let Some(approver) = state.approver_handle() else {
        fail_msg("approver handle missing");
    };
    let Ok(target) = CanonicalUri::from_raw("kern.vfs://workspace/atomic.log") else {
        fail_msg("invalid target uri");
    };
    let aid = state
        .request_approval(
            30,
            42,
            DOMAIN_VFS,
            OP_VFS_DELETE,
            [7; 32],
            [5; 32],
            target.sha256(),
            1,
        )
        .unwrap_or_else(|e| fail(e));
    let pending_rec = *state
        .approval_record(approver, aid)
        .unwrap_or_else(|e| fail(e));
    assert!(pending_rec.nonce().is_some());

    // Denying erases nonce to None and rejects zero-nonce replay payloads.
    let deny_payload = build_elicit_payload(&state, approver, aid, false);
    assert_eq!(
        state.approval_respond_payload(approver, &deny_payload),
        Ok(())
    );
    let denied_rec = state
        .approval_record(approver, aid)
        .unwrap_or_else(|e| fail(e));
    assert!(denied_rec.nonce().is_none());
    let mut zero_nonce_payload = deny_payload;
    zero_nonce_payload.nonce = [0u8; 16];
    assert_eq!(
        state.approval_respond_payload(approver, &zero_nonce_payload),
        Err(KernelErrorCode::ApprovalConflict)
    );

    // Gate overflow must NOT charge BudgetContext on ReceiptSeqOverflow or PolicyEpochOverflow.
    let before_targets = state.budget().consumed_targets;
    let before_bytes = state.budget().consumed_bytes;
    let mut approvals = os_tcb::governance::ApprovalQueue::<2>::new(777);
    let mut overflow_budget = *state.budget();
    let mut max_pid = u64::MAX;
    let req = os_tcb::governance::GateRequest {
        session_badge: 42,
        domain_id: DOMAIN_VFS,
        manifest_id: OP_VFS_WRITE,
        principal_kind: SVC_PRINCIPAL_AI_AGENT,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        destructive: false,
        requires_elicitation: false,
        target_uri: &target,
        args_sha256: [3; 32],
        charge: os_tcb::governance::ChargeVector {
            targets: 1,
            bytes: 128,
            deletes: 0,
            subprocesses: 0,
        },
        cap_live: true,
        dry_run: false,
        approval_id: None,
    };
    assert_eq!(
        os_tcb::governance::evaluate_and_mint(
            state.policy(),
            &mut approvals,
            &mut overflow_budget,
            100,
            &mut max_pid,
            &req,
        )
        .err(),
        Some(KernelErrorCode::ReceiptSeqOverflow)
    );
    assert_eq!(overflow_budget.consumed_targets, before_targets);
    assert_eq!(overflow_budget.consumed_bytes, before_bytes);

    let mut normal_pid = 1u64;
    assert_eq!(
        os_tcb::governance::evaluate_and_mint(
            state.policy(),
            &mut approvals,
            &mut overflow_budget,
            u64::MAX,
            &mut normal_pid,
            &req,
        )
        .err(),
        Some(KernelErrorCode::PolicyEpochOverflow)
    );
    assert_eq!(overflow_budget.consumed_targets, before_targets);
    assert_eq!(overflow_budget.consumed_bytes, before_bytes);
}
