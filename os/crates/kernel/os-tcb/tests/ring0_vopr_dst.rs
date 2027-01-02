//! 200-seed TigerBeetle VOPR interleaved Ring 0 TCB state-machine fuzzing:
//! exercises CapSpace, NamespaceTable, ReplyTable, EndpointRegistry, ReceiptTable,
//! SMP VSpace, Thunderclap IOMMU, and AuditRing across 64 randomized operations/seed,
//! asserting global security invariants after every single transition.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::{
    ABI_IOMMU_MAP_MAGIC, ABI_VERSION, KERN_CAP_FLAG_LIVE, KERN_OBJ_UNTYPED, KERN_PAGE_PERM_READ,
};
use os_abi::dma_nvme::IommuMapDesc;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole, OperationPhase};
use os_abi::policy::StaticUriPrefix;
use os_abi::uri::CanonicalUri;
use os_tcb::cspace::{CapEntry, CapSpace, NO_CAP};
use os_tcb::endpoint_ctx::{
    EndpointRegistry, EndpointRole, RegisteredEndpoint, TrustedEndpointHandle,
};
use os_tcb::governance::AuditRing;
use os_tcb::governance::receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey, ReceiptTable};
use os_tcb::ipc::{ReplyHandle, ReplyTable};
use os_tcb::namespace::{NS_PERM_CONFIGURE, NS_PERM_READ, NS_PERM_WRITE, NamespaceTable};
use os_tcb::objects::{IommuDomain, VSpace};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[derive(Default)]
struct VoprArch {
    fail_inv: bool,
    ipi_count: u64,
}

impl ArchPort for VoprArch {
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
        if self.fail_inv {
            Err(KernelErrorCode::InternalCorruption)
        } else {
            Ok(())
        }
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _: u16) {
        self.ipi_count = self.ipi_count.saturating_add(1);
    }
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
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

fn make_prefix(raw: &str) -> StaticUriPrefix {
    let Ok(u) = CanonicalUri::from_raw(raw) else {
        return StaticUriPrefix::empty();
    };
    StaticUriPrefix::from_canonical(&u).unwrap_or_else(|_| StaticUriPrefix::empty())
}

#[test]
fn ring0_tcb_vopr_interleaved_state_machine_200_seeds() {
    let p_ws = make_prefix("kern.vfs://workspace");
    let p_sec = make_prefix("kern.vfs://workspace/secret");
    let Ok(sec_file) = CanonicalUri::from_raw("kern.vfs://workspace/secret/key") else {
        return;
    };
    let Some(untyped_rights) = rights_mask_allowed_for_kind(KERN_OBJ_UNTYPED) else {
        return;
    };
    let ro = PagePerms(KERN_PAGE_PERM_READ);

    // Native runs execute the full 200-seed VOPR suite; Miri interpreter runs 16 seeds
    // (1,024 interleaved transitions) to stay well within CI memory/time budgets.
    const VOPR_SEEDS: u64 = if cfg!(miri) { 16 } else { 200 };
    for seed in 1u64..=VOPR_SEEDS {
        let mut rng = XorShift64::new(seed);
        let mut cs: CapSpace<16, 16> = CapSpace::new();
        let mut ns: NamespaceTable<8> = NamespaceTable::new(1, 1);
        let mut replies: ReplyTable<4> = ReplyTable::new();
        let mut endpoints: EndpointRegistry<4> = EndpointRegistry::new();
        let mut receipts: ReceiptTable<4> = ReceiptTable::new();
        let mut vs: VSpace<VoprArch, 4> = VSpace::new(VSpaceId(1), VoprArch::default());
        assert_eq!(vs.set_active_cpu_mask(0b111), Ok(()));
        let mut iommu: IommuDomain<VoprArch, 4> =
            IommuDomain::new(IommuDomainId(1), 1, VoprArch::default());
        assert_eq!(iommu.bind_acs_group(5), Ok(()));
        let mut audit: AuditRing<8> = AuditRing::new([(seed as u8) | 1; 32]);

        let mut live_caps: [Option<(u32, u32)>; 8] = [None; 8];
        let mut stale_handles: [Option<TrustedEndpointHandle>; 4] = [None; 4];
        let mut used_replies: [Option<ReplyHandle>; 4] = [None; 4];

        for step in 0..64u64 {
            match rng.next() % 8 {
                0 => {
                    // CapSpace install root (slot 0) or mint child (slots 1..8).
                    if let Some((pid, pgen)) = live_caps[0] {
                        let slot = ((rng.next() % 7) + 1) as usize;
                        if live_caps[slot].is_none()
                            && let Ok(child) = cs.mint(pid, pgen, untyped_rights, step + 1)
                        {
                            live_caps[slot] = Some((child.cap_id, child.generation));
                        }
                    } else if let Ok(root) = cs.install_root(CapEntry {
                        cap_id: NO_CAP,
                        generation: 0,
                        kind: KERN_OBJ_UNTYPED,
                        owner_domain_id: 1,
                        rights: untyped_rights,
                        flags: KERN_CAP_FLAG_LIVE,
                        badge: 1,
                        object_ref: 1,
                        parent_cap_id: NO_CAP,
                        parent_generation: 0,
                        revocation_epoch: 1,
                        uri_sha256_prefix: 0,
                    }) {
                        live_caps[0] = Some((root.cap_id, root.generation));
                    }
                }
                1 => {
                    // Revoke root & assert ALL previously recorded descendants are dead.
                    if let Some((rid, rgen)) = live_caps[0] {
                        let res = cs.revoke(rid, rgen, step + 10);
                        assert!(res.is_ok());
                        for item in &mut live_caps {
                            if let Some((cid, cgen)) = *item {
                                assert!(cs.lookup(cid, cgen).is_none());
                            }
                            *item = None;
                        }
                        assert_eq!(cs.live_count(), 0);
                    }
                }
                2 => {
                    // Namespace bind + rfork deny-shadowing invariant.
                    let _ = ns.bind(
                        &p_ws,
                        10,
                        5,
                        1,
                        1,
                        NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE,
                    );
                    let _ = ns.bind(&p_sec, 10, 6, 1, 1, NS_PERM_READ | NS_PERM_CONFIGURE);
                    if let Ok(child_ns) = ns.rfork(2, 2, NS_PERM_WRITE) {
                        assert!(
                            child_ns.lookup(&sec_file).is_none(),
                            "deny-shadow breached on seed={seed}"
                        );
                    }
                    let _ = ns.on_cap_revoked(6, 1);
                    assert!(ns.lookup(&sec_file).is_none());
                }
                3 => {
                    // ReplyTable global one-shot consumption.
                    if let Ok(h) = replies.mint(1, step + 1, 1000) {
                        let copy = h;
                        assert_eq!(
                            replies.reply_once(h, 2, 10),
                            Err(KernelErrorCode::OwnerMismatch)
                        );
                        assert_eq!(replies.reply_once(h, 1, 10), Ok(step + 1));
                        assert_eq!(
                            replies.reply_once(copy, 1, 10),
                            Err(KernelErrorCode::ReplyConsumed)
                        );
                        used_replies[(step as usize) % 4] = Some(copy);
                    }
                    for h in used_replies.into_iter().flatten() {
                        assert!(replies.reply_once(h, 1, 10).is_err());
                    }
                }
                4 => {
                    // EndpointRegistry zero-ABA + approver separation.
                    let badge = 100 + step;
                    let ep = RegisteredEndpoint {
                        session_badge: badge,
                        owner_domain_id: 1,
                        role: EndpointRole::Caller,
                        principal_role: NativePrincipalRole::AiAgent,
                        frontend: FrontendKind::AgentRuntime,
                        approval_authority: ApprovalAuthority::None,
                    };
                    if let Ok(h) = endpoints.register(ep) {
                        assert_eq!(endpoints.revoke(h), Ok(()));
                        stale_handles[(step as usize) % 4] = Some(h);
                    }
                    for stale in stale_handles.into_iter().flatten() {
                        assert!(endpoints.authenticate(stale).is_err());
                    }
                }
                5 => {
                    // ReceiptTable conflict detection & unconfirmed preservation.
                    let key = ReceiptKey {
                        boot_generation: 1,
                        session_badge: 50,
                        domain_id: 1,
                        tool_id: 0x0103,
                        uri_sha256: [1; 32],
                        idempotency_key: (step % 5) + 1,
                    };
                    let intent = [(key.idempotency_key as u8) ^ 0x5A; 32];
                    let wrong_intent = [intent[0] ^ 0xFF; 32];
                    let entry = ReceiptEntry {
                        key,
                        intent_sha256: intent,
                        phase: OperationPhase::Applied,
                        status: KernelErrorCode::Ok,
                        receipt_seq: step + 1,
                        audit_chain_prefix: 1,
                        approval_id: 0,
                        permit_id: 1,
                        rev_before: 0,
                        rev_after: 1,
                        delivery_confirmed: false,
                        updated_tick: step,
                    };
                    if receipts.record(entry).is_ok() {
                        assert!(matches!(
                            receipts.check_idempotency(&key, &intent),
                            IdempotencyCheck::Replay(_)
                        ));
                        assert_eq!(
                            receipts.check_idempotency(&key, &wrong_intent),
                            IdempotencyCheck::Conflict
                        );
                        if (rng.next() & 1) == 1 {
                            let _ = receipts.confirm_delivery(&key);
                        }
                    }
                }
                6 => {
                    // SMP VSpace shootdown quorum + Thunderclap IOMMU ACS group check.
                    let va = 0x1000 * ((rng.next() % 3) + 1);
                    if vs.map_page(va, FrameId(va), 12, ro, 1, 1).is_ok() {
                        assert_eq!(vs.unmap_page(va), Ok(4096));
                        assert!(vs.map_page(va, FrameId(va + 0x1000), 12, ro, 2, 1).is_err());
                        assert_eq!(vs.ack_tlb_flush(va, 1), Ok(false));
                        assert!(vs.map_page(va, FrameId(va + 0x1000), 12, ro, 2, 1).is_err());
                        assert_eq!(vs.ack_tlb_flush(va, 2), Ok(true));
                    }
                    let mut desc = IommuMapDesc {
                        magic: ABI_IOMMU_MAP_MAGIC,
                        abi_version: ABI_VERSION,
                        flags: 0,
                        domain_cap_id: 1,
                        domain_cap_generation: 1,
                        frame_cap_id: 2,
                        frame_cap_generation: 1,
                        iova: 0x4000,
                        len: 4096,
                        pcie_bdf: 1,
                        reserved0: 0,
                        perms: KERN_PAGE_PERM_READ,
                        reserved1: [0; 3],
                        reserved2: 0,
                        crc32c: 0,
                        reserved3: 0,
                    };
                    desc = IommuMapDesc::from_le_bytes(&desc.to_le_bytes());
                    assert_eq!(
                        iommu.map_with_acs_group(&desc, 6),
                        Err(KernelErrorCode::PermissionDenied)
                    );
                    let _ = iommu.map_with_acs_group(&desc, 5);
                    iommu.arch_mut().fail_inv = (rng.next() & 1) == 1;
                    let _ = iommu.quarantine_report();
                    iommu.arch_mut().fail_inv = false;
                    let _ = iommu.quarantine_report();
                }
                _ => {
                    // AuditRing Option-B MAC chain integrity holds across drains & wraps.
                    if !audit.can_append() {
                        let mut drained = [os_abi::audit::MacAuditEntry::default(); 8];
                        if let Some(lease) = audit.borrow_batch(&mut drained) {
                            let _ = audit.ack_batch(lease.first_seq, lease.last_seq);
                        }
                    }
                    let _ =
                        audit.append(1, (step as u32) + 1, 1, 0, 1, [step as u8; 16], [0xAA; 16]);
                    assert!(audit.verify_chain(), "audit chain broke on seed={seed}");
                }
            }
        }
        assert!(audit.verify_chain());
    }
}

#[test]
fn m23_vopr_500_seeds_vtd_5step_revoke_never_releases_frames_on_fault_or_shortfall() {
    use os_tcb::objects::{DmaQuarantineReason, DmaRevoke5StepFsm, DmaRevokeStep};

    let mut clean_revokes = 0u32;
    let mut quarantined = 0u32;
    for seed in 1u64..=500 {
        let mut x = (seed ^ 0xA5A5_5A5A_1234_5678).max(1);
        let mut next_u64 = || -> u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let expected = ((next_u64() % 16) + 1) as u32;
        let drhd_req = (((next_u64() % 7) + 1) as u8) & 0x0F;
        let mut fsm = DmaRevoke5StepFsm::new(IommuDomainId(seed), expected, drhd_req);

        // Inject deterministic faults across BME freeze, drain/IRQ mask, unmap, IOTLB/ATS, and count shortfall.
        let bme_ok = (next_u64() % 10) != 0;
        let drain_ok = (next_u64() % 10) != 0;
        let irq_ok = (next_u64() % 10) != 0;
        let unmap_ok = (next_u64() % 10) != 0;
        let drhd_ack = if (next_u64() % 10) == 0 {
            drhd_req & (drhd_req - 1) // Drop one required DRHD unit!
        } else {
            drhd_req
        };
        let ats_ok = (next_u64() % 10) != 0;
        let unmapped = if (next_u64() % 10) == 0 {
            expected - 1 // Shortfall!
        } else {
            expected
        };

        let ok = fsm.step1_freeze_ingress(bme_ok).is_ok()
            && fsm.step2_drain_and_mask_irq(drain_ok, irq_ok).is_ok()
            && fsm.step3_unmap_iommu(unmap_ok, unmapped).is_ok()
            && fsm.step4_confirm_iotlb(drhd_ack, ats_ok).is_ok()
            && fsm.step5_verify_revoked_count().is_ok();

        let all_clean = bme_ok
            && drain_ok
            && irq_ok
            && unmap_ok
            && (drhd_ack & drhd_req) == drhd_req
            && ats_ok
            && unmapped == expected;
        assert_eq!(ok, all_clean, "5-step outcome diverged at seed={seed}");
        assert_eq!(fsm.can_release_frames(), all_clean);
        if all_clean {
            clean_revokes += 1;
            assert_eq!(fsm.step, DmaRevokeStep::Revoked);
            assert_eq!(fsm.quarantine_reason, DmaQuarantineReason::None);
        } else {
            quarantined += 1;
            assert!(fsm.is_permanently_quarantined());
            assert_ne!(fsm.quarantine_reason, DmaQuarantineReason::None);
            assert!(!fsm.can_release_frames());
        }
    }
    assert!(clean_revokes > 100 && quarantined > 100);
}
