//! Ring0 TCB Kani proof shard (v4.0): untyped retype conservation, cspace rights/owner
//! monotonicity, zero-ABA generations, namespace rfork attenuation, budget checked adds,
//! approval state-machine bindings, linear permit consume, anti-downgrade partial order,
//! and audit ring hash chain.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::{
    KERN_CAP_FLAG_LIVE, KERN_MAX_APPROVAL_TTL_TICKS, KERN_OBJ_ENDPOINT, KERN_OBJ_UNTYPED,
    SVC_PRINCIPAL_AI_AGENT, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;
use os_tcb::cspace::{CapEntry, CapSpace, EpochBitmap, NO_CAP};
use os_tcb::governance::AuditRing;
use os_tcb::governance::approval::ApprovalQueue;
use os_tcb::governance::gate::{ChargeVector, GateRequest, evaluate_and_mint};
use os_tcb::governance::static_policy::{PolicyDelta, PolicyState, check_anti_downgrade};
use os_tcb::namespace::{NS_PERM_CONFIGURE, NS_PERM_READ, NS_PERM_WRITE, NamespaceTable};
use os_tcb::objects::BudgetContext;
use os_tcb::untyped::UntypedRegion;

struct KaniArch;

/// Zero-loop, multiplier-free deterministic CRC stub for structural TCB harnesses (real CRC32C is
/// proven separately in `kani_primitives_data` and `kani_gov_wire`).
fn stub_crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut h = crc_in.rotate_left(5) ^ (bytes.len() as u32);
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&b4) = bytes.get(4) {
        h ^= u32::from(b4) << 8;
    }
    if let Some(&b8) = bytes.get(8) {
        h ^= u32::from(b8) << 16;
    }
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(7) ^ (u32::from(last) << 24);
    }
    h
}

fn stub_crc32c_abi(bytes: &[u8]) -> u32 {
    stub_crc32c_update(0, bytes)
}

/// Zero-loop deterministic domain-hash stub for structural policy/permit/approval TCB harnesses
/// so CBMC verifies state-machine & anti-downgrade invariants without unrolling 42 SHA-256 blocks.
fn stub_domain_hash(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut acc0 = (domain.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (data.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut acc1 = 0x94D0_49BB_1331_11EB_u64;
    let mut acc2 = 0x517C_C1B7_2722_0A95_u64;
    let mut acc3 = 0x2545_F491_4F6C_DD1D_u64;
    if let Some(&d0) = domain.first() {
        acc0 ^= u64::from(d0);
    }
    macro_rules! mix_data {
        ($off:expr) => {
            if let Some(&b) = data.get($off) {
                let v = u64::from(b).wrapping_add($off as u64);
                acc0 = acc0.rotate_left(7) ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                acc1 = acc1.rotate_left(11).wrapping_add(v);
                acc2 = acc2.rotate_left(13) ^ acc0;
                acc3 = acc3.rotate_left(17).wrapping_add(acc1);
            }
        };
    }
    mix_data!(0);
    mix_data!(4);
    mix_data!(8);
    mix_data!(12);
    mix_data!(13);
    mix_data!(14);
    mix_data!(15);
    mix_data!(20);
    mix_data!(24);
    mix_data!(32);
    mix_data!(96);
    mix_data!(98);
    mix_data!(104);
    mix_data!(112);
    mix_data!(116);
    mix_data!(120);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&acc0.to_le_bytes());
    out[8..16].copy_from_slice(&acc1.to_le_bytes());
    out[16..24].copy_from_slice(&acc2.to_le_bytes());
    out[24..32].copy_from_slice(&acc3.to_le_bytes());
    // Embed policy TTL (12..16) and first protected prefix length (96..98) directly so CBMC
    // cannot synthesize spurious hash collisions across symbolic policy edits.
    if let Some(ttl_bytes) = data.get(12..16) {
        out[24..28].copy_from_slice(ttl_bytes);
    }
    if let Some(prefix_len_bytes) = data.get(96..98) {
        out[28..30].copy_from_slice(prefix_len_bytes);
    }
    out
}

/// Zero-loop deterministic full-input mixer stub for `os_abi::crypto::sha256` in
/// `AuditRing` Kani proofs (mixes all 114 bytes of `AuditEntry` MAC / 58B leaf / 65B Merkle node
/// without unrolling SHA-256 padding or 64-round compression loops inside CBMC).
fn stub_sha256(data: &[u8]) -> [u8; 32] {
    let mut s0 =
        0x6a09_e667_bb67_ae85_u64 ^ (data.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut s1 = 0x3c6e_f372_a54f_f53a_u64;
    let mut s2 = 0x510e_527f_9b05_688c_u64;
    let mut s3 = 0x1f83_d9ab_5be0_cd19_u64;
    macro_rules! mix_word {
        ($off:literal) => {{
            if let Some(chunk) = data.get($off..$off + 8) {
                let w = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                s0 = s0
                    .wrapping_add(w ^ 0x9E37_79B9_7F4A_7C15_u64.wrapping_mul(($off as u64) + 1))
                    .rotate_left(13)
                    ^ s3;
                s1 = s1.wrapping_add(s0).rotate_left(19);
                s2 ^= s1.rotate_left(7);
                s3 = s3.wrapping_add(s2).rotate_left(29);
            }
        }};
    }
    mix_word!(0);
    mix_word!(8);
    mix_word!(16);
    mix_word!(24);
    mix_word!(32);
    mix_word!(40);
    mix_word!(48);
    mix_word!(56);
    mix_word!(64);
    mix_word!(72);
    mix_word!(80);
    mix_word!(88);
    mix_word!(96);
    mix_word!(104);
    macro_rules! mix_byte {
        ($off:literal) => {{
            if let Some(&b) = data.get($off) {
                s0 = s0.rotate_left(5) ^ u64::from(b).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                s2 = s2.wrapping_add(s0);
            }
        }};
    }
    mix_byte!(56);
    mix_byte!(57);
    mix_byte!(64);
    mix_byte!(112);
    mix_byte!(113);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&s0.to_le_bytes());
    out[8..16].copy_from_slice(&s1.to_le_bytes());
    out[16..24].copy_from_slice(&s2.to_le_bytes());
    out[24..32].copy_from_slice(&s3.to_le_bytes());
    out
}

impl ArchPort for KaniArch {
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
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        if let Some(first) = out.first_mut() {
            *first |= 1;
        }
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

/// Zero-loop policy digest/seal stubs for structural TCB anti-downgrade & permit proofs
/// (avoids copying 2,720-byte `encode_fields()` arrays 15+ times in CBMC while running 100%
/// of `StaticPolicyDesc::validate()` structural checks and `check_anti_downgrade()`).
fn stub_policy_sha256(desc: &StaticPolicyDesc) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&desc.default_permit_ttl_secs.to_le_bytes());
    out[4..6].copy_from_slice(&desc.protected_count.to_le_bytes());
    out[6..8].copy_from_slice(&desc.allowed_count.to_le_bytes());
    out[8..10].copy_from_slice(&desc.ceiling_count.to_le_bytes());
    out[10..12].copy_from_slice(&desc.binding_count.to_le_bytes());
    out[12..14].copy_from_slice(&desc.protected_uri_prefixes[0].len.to_le_bytes());
    out[14..16].copy_from_slice(&desc.allowed_mutation_prefixes[0].len.to_le_bytes());
    out[16] = desc.deny_agent_subprocesses;
    out[17] = desc.fail_closed_ledger;
    out[18] = desc.max_delegation_depth;
    out[19] = desc.max_budget_depth;
    out[20] = desc.protected_uri_prefixes[0].bytes[10];
    out
}

fn stub_policy_seal(desc: &mut StaticPolicyDesc) {
    desc.policy_sha256 = stub_policy_sha256(desc);
    desc.crc32c = 0x5EA1_C0DE;
}

fn stub_policy_verify_seal(desc: &StaticPolicyDesc) -> Result<(), KernelErrorCode> {
    let expected = stub_policy_sha256(desc);
    if desc.crc32c != 0x5EA1_C0DE
        || u64::from_le_bytes([
            desc.policy_sha256[0],
            desc.policy_sha256[1],
            desc.policy_sha256[2],
            desc.policy_sha256[3],
            desc.policy_sha256[4],
            desc.policy_sha256[5],
            desc.policy_sha256[6],
            desc.policy_sha256[7],
        ]) != u64::from_le_bytes([
            expected[0],
            expected[1],
            expected[2],
            expected[3],
            expected[4],
            expected[5],
            expected[6],
            expected[7],
        ])
    {
        return Err(KernelErrorCode::InvalidCrc);
    }
    Ok(())
}

fn stub_prefix_validate(p: &StaticUriPrefix) -> Result<(), KernelErrorCode> {
    let len = usize::from(p.len);
    if len == 0 || len > 64 {
        return Err(KernelErrorCode::InvalidUri);
    }
    Ok(())
}

const fn const_prefix(raw: &[u8]) -> StaticUriPrefix {
    let mut bytes = [0u8; 64];
    let mut i = 0;
    while i < raw.len() {
        bytes[i] = raw[i];
        i += 1;
    }
    StaticUriPrefix {
        len: raw.len() as u16,
        bytes,
    }
}

const P_SYS: StaticUriPrefix = const_prefix(b"vfs://sys");
const P_SYS_SUB: StaticUriPrefix = const_prefix(b"vfs://sys/x");
const P_W: StaticUriPrefix = const_prefix(b"vfs://w");
const P_W_S: StaticUriPrefix = const_prefix(b"vfs://w/s");
const P_SCHEME: StaticUriPrefix = const_prefix(b"vfs://");

const fn fixed_policy_desc() -> StaticPolicyDesc {
    let mut desc = StaticPolicyDesc::zeroed();
    desc.deny_agent_subprocesses = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 30;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    desc.profile_id[0] = b'p';
    desc.profile_id[1] = b'0';
    desc.profile_id_len = 2;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = P_SYS;
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = P_W;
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
        mount_prefix: P_W,
        provider_scheme: P_SCHEME,
        target_root: P_W,
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    desc
}

const FIXED_POLICY_DESC: StaticPolicyDesc = fixed_policy_desc();

#[kani::proof]
#[kani::unwind(4)]
fn kani_untyped_retype_conservation() {
    let pages: u8 = kani::any();
    kani::assume(pages >= 1 && pages <= 8);
    let req_pages: u8 = kani::any();
    kani::assume(req_pages >= 1 && req_pages <= 8);
    let mut region = UntypedRegion {
        region_id: 1,
        owner_domain_id: 1,
        base_offset: 0,
        size_bytes: u64::from(pages) * 4096,
        free_offset: 0,
        revocation_epoch: 1,
        cap_id: 1,
        cap_generation: 1,
    };
    let result = region.retype(u64::from(req_pages) * 4096, 4096);
    assert!(region.is_conserved());
    if let Ok((offset, len)) = result {
        assert!(offset % 4096 == 0);
        assert!(len == u64::from(req_pages) * 4096);
        assert!(offset + len <= region.size_bytes);
        assert!(region.free_offset == offset + len);
    } else {
        assert!(u64::from(req_pages) > u64::from(pages));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_cspace_rights_monotonic_owner_isolation() {
    let Some(all) = rights_mask_allowed_for_kind(KERN_OBJ_UNTYPED) else {
        return;
    };
    let requested: u32 = kani::any();
    let mut space: CapSpace<4, 4> = CapSpace::new();
    let Ok(root) = space.install_root(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_UNTYPED,
        owner_domain_id: 7,
        rights: all,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 1,
        object_ref: 0x1000,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        return;
    };
    match space.mint(root.cap_id, root.generation, requested, 2) {
        Ok(child) => {
            assert!((requested & !all) == 0);
            assert!(requested != 0);
            assert!(child.rights == requested);
            assert!(child.kind == root.kind);
            assert!(child.object_ref == root.object_ref);
            assert!(child.owner_domain_id == 7);
            assert!(child.parent_cap_id == root.cap_id);
        }
        Err(KernelErrorCode::InvalidRights) => {
            assert!(requested == 0 || (requested & !all) != 0);
        }
        Err(_) => {}
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_cspace_clunk_generation_aba_retirement_u32_max() {
    // 64-epoch window fails closed beyond boundary; in-window epochs are tracked exactly.
    let epoch: u64 = kani::any();
    let mut bitmap = EpochBitmap::new();
    let _ = bitmap.mark(0);
    match bitmap.mark(epoch) {
        Ok(()) => {
            assert!(epoch < 64);
            assert!(bitmap.contains(epoch));
        }
        Err(KernelErrorCode::EpochBitmapFull) => {
            assert!(epoch >= 64);
            assert!(!bitmap.contains(epoch));
        }
        Err(_) => {}
    }

    // Slot reuse bumps generation monotonically; stale generation never resolves (zero ABA).
    let Some(all) = rights_mask_allowed_for_kind(KERN_OBJ_UNTYPED) else {
        return;
    };
    let mut space: CapSpace<4, 4> = CapSpace::new();
    let Ok(root) = space.install_root(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_UNTYPED,
        owner_domain_id: 1,
        rights: all,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 1,
        object_ref: 2,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        return;
    };
    if let Ok(child) = space.mint(root.cap_id, root.generation, all, 3) {
        let old_id = child.cap_id;
        let old_gen = child.generation;
        let _ = space.revoke(child.cap_id, child.generation, 1);
        assert!(!space.verify_cap_live(old_id, old_gen, all));
        if let Ok(reused) = space.mint(root.cap_id, root.generation, all, 4) {
            assert!(reused.generation > old_gen);
            assert!(!space.verify_cap_live(reused.cap_id, old_gen, all));
        }
    }
}

#[kani::proof]
#[kani::unwind(16)]
// ALLOW_REASON: Deterministic O(1) prefix validation stub for fixed canonical constants; full validator is proven separately.
#[kani::stub(os_abi::policy::StaticUriPrefix::validate, stub_prefix_validate)]
fn kani_namespace_rfork_attenuation() {
    let Ok(target) = CanonicalUri::from_canonical_bytes(b"vfs://w/s/a") else {
        return;
    };
    let read = kani::any::<bool>();
    let write = kani::any::<bool>();
    let mut root_perms = NS_PERM_CONFIGURE;
    if read {
        root_perms |= NS_PERM_READ;
    }
    if write {
        root_perms |= NS_PERM_WRITE;
    }
    let mut ns: NamespaceTable<2> = NamespaceTable::new(1, 1);
    if ns.bind(&P_W, 10, 5, 1, 1, root_perms).is_err() {
        return;
    }
    let mask_read = kani::any::<bool>();
    let mask_write = kani::any::<bool>();
    let mut mask = NS_PERM_CONFIGURE;
    if mask_read {
        mask |= NS_PERM_READ;
    }
    if mask_write {
        mask |= NS_PERM_WRITE;
    }
    if let Ok(child) = ns.rfork(2, 2, mask)
        && let Some(mount) = child.lookup(&target)
    {
        assert!(mount.perms & !root_perms == 0);
        assert!(mount.perms & !mask == 0);
        assert!(mount.perms & NS_PERM_CONFIGURE != 0);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_budget_charge_checked_add() {
    let max_bytes: u64 = kani::any();
    let bytes: u64 = kani::any();
    let mut budget = BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        epoch: 0,
        max_targets: 4,
        max_bytes,
        max_deletes: 2,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        delegated_targets: 0,
        delegated_bytes: 0,
        delegated_deletes: 0,
        revoked: false,
        reclaimed: false,
    };
    assert_eq!(
        budget.charge(1, 0, 0, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    let result = budget.charge(1, bytes, 0, 0);
    if result.is_ok() {
        assert!(budget.consumed_bytes == bytes);
        assert!(budget.consumed_bytes <= max_bytes);
    } else {
        assert_eq!(result, Err(KernelErrorCode::BudgetExhausted));
    }
    let expected_second = if bytes == 0 && max_bytes == u64::MAX {
        Ok(())
    } else {
        Err(KernelErrorCode::BudgetExhausted)
    };
    assert_eq!(budget.charge(1, u64::MAX, 0, 0), expected_second);
}

#[kani::proof]
#[kani::unwind(24)]
#[kani::stub(os_abi::crypto::domain_hash, stub_domain_hash)]
fn kani_approval_state_machine_binding() {
    let mut arch = KaniArch;
    let mut queue: ApprovalQueue<2> = ApprovalQueue::new(9);
    let ttl: u64 = kani::any();
    let result = queue.request(
        &mut arch, 100, ttl, 42, 1, 48, [7; 32], [5; 32], [6; 32], 1, 1, 1,
    );
    match result {
        Ok(record) => {
            assert!(ttl >= 1 && ttl <= KERN_MAX_APPROVAL_TTL_TICKS);
            assert!(record.expires_tick == 100 + ttl);
            assert!(record.is_pending());
            // Idempotent identical request returns the same approval id without TTL reset.
            let again = queue.request_with_id(
                &mut arch,
                record.approval_id,
                200,
                ttl,
                42,
                1,
                48,
                [7; 32],
                [5; 32],
                [6; 32],
                1,
                1,
                1,
            );
            if let Ok(existing) = again {
                assert!(existing.expires_tick == record.expires_tick);
            }
            // Any binding mismatch conflicts.
            let mismatch = queue.request_with_id(
                &mut arch,
                record.approval_id,
                100,
                ttl,
                42,
                1,
                49,
                [7; 32],
                [5; 32],
                [6; 32],
                1,
                1,
                1,
            );
            assert_eq!(mismatch, Err(KernelErrorCode::ApprovalConflict));
            // Pending record cannot be verified/consumed as approved.
            assert_eq!(
                queue.verify_binding(
                    record.approval_id,
                    42,
                    1,
                    48,
                    &[5; 32],
                    &[6; 32],
                    1,
                    1,
                    1,
                    100
                ),
                Err(KernelErrorCode::ApprovalRequired)
            );
            assert_eq!(
                queue.consume_verified(record.approval_id, 100),
                Err(KernelErrorCode::ApprovalRequired)
            );
        }
        Err(err) => {
            assert!(
                ttl == 0
                    || ttl > KERN_MAX_APPROVAL_TTL_TICKS
                    || err == KernelErrorCode::InvalidField
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(16)]
// ALLOW_REASON: Fixed policy prefix/seal/hash stubs isolate linear permit epoch invariants; crypto and URI validation are proven separately.
#[kani::stub(os_abi::policy::StaticUriPrefix::validate, stub_prefix_validate)]
#[kani::stub(
    os_abi::policy_desc::StaticPolicyDesc::compute_policy_sha256,
    stub_policy_sha256
)]
// ALLOW_REASON: Deterministic seal stub avoids SHA-256 bit-blasting inside linear permit epoch proof.
#[kani::stub(os_abi::policy_desc::StaticPolicyDesc::seal, stub_policy_seal)]
#[kani::stub(
    os_abi::policy_desc::StaticPolicyDesc::verify_seal,
    stub_policy_verify_seal
)]
#[kani::stub(os_abi::crypto::domain_hash, stub_domain_hash)]
fn kani_permit_linear_consume_epoch() {
    let Ok(policy) = PolicyState::from_desc(FIXED_POLICY_DESC, 1) else {
        return;
    };
    let Ok(uri) = CanonicalUri::from_canonical_bytes(b"vfs://w/a") else {
        return;
    };
    let dry_run: bool = kani::any();
    let cap_live: bool = kani::any();
    let expected_domain: u16 = kani::any();
    let expected_epoch: u64 = kani::any();
    let args = [3u8; 32];
    let mut approvals: ApprovalQueue<1> = ApprovalQueue::new(9);
    let mut budget = BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        epoch: 0,
        max_targets: 4,
        max_bytes: 4096,
        max_deletes: 2,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        delegated_targets: 0,
        delegated_bytes: 0,
        delegated_deletes: 0,
        revoked: false,
        reclaimed: false,
    };
    let mut next_id = 1u64;
    let req = GateRequest {
        session_badge: 42,
        domain_id: 1,
        manifest_id: 48,
        principal_kind: SVC_PRINCIPAL_AI_AGENT,
        required_tier: SVC_TIER_T0_READ_ONLY,
        destructive: false,
        requires_elicitation: false,
        target_uri: &uri,
        args_sha256: args,
        charge: ChargeVector {
            targets: 1,
            bytes: 8,
            deletes: 0,
            subprocesses: 0,
        },
        cap_live,
        dry_run,
        approval_id: None,
    };
    if let Ok(permit) = evaluate_and_mint(
        &policy,
        &mut approvals,
        &mut budget,
        1_000,
        &mut next_id,
        &req,
    ) {
        assert!(permit.is_dry_run() == dry_run);
        let consume = permit.consume_for_execution_checked(
            expected_domain,
            48,
            &args,
            &uri,
            expected_epoch,
            1_000,
            cap_live,
        );
        if dry_run {
            assert_eq!(consume.err(), Some(KernelErrorCode::PermissionDenied));
        } else if expected_domain != 1 {
            assert_eq!(consume.err(), Some(KernelErrorCode::IdentityMismatch));
        } else if expected_epoch != 1 {
            assert_eq!(consume.err(), Some(KernelErrorCode::StalePolicyEpoch));
        } else if !cap_live {
            assert_eq!(consume.err(), Some(KernelErrorCode::PermissionDenied));
        } else {
            assert!(consume.is_ok());
        }
    }
}

#[kani::proof]
#[kani::unwind(16)]
// ALLOW_REASON: Fixed policy prefix/seal/hash stubs isolate anti-downgrade partial-order proof from SHA-256 bit-blasting.
#[kani::stub(os_abi::policy::StaticUriPrefix::validate, stub_prefix_validate)]
#[kani::stub(
    os_abi::policy_desc::StaticPolicyDesc::compute_policy_sha256,
    stub_policy_sha256
)]
// ALLOW_REASON: Deterministic seal stub isolates monotonic policy partial-order check.
#[kani::stub(os_abi::policy_desc::StaticPolicyDesc::seal, stub_policy_seal)]
#[kani::stub(
    os_abi::policy_desc::StaticPolicyDesc::verify_seal,
    stub_policy_verify_seal
)]
fn kani_policy_anti_downgrade_partial_order() {
    let Ok(state) = PolicyState::from_desc(FIXED_POLICY_DESC, 1) else {
        return;
    };
    let mut candidate = FIXED_POLICY_DESC;
    let ttl: u32 = kani::any();
    candidate.default_permit_ttl_secs = ttl;
    candidate.seal();
    let res = check_anti_downgrade(&state, &candidate);
    if ttl == 0 {
        assert_eq!(res, Err(KernelErrorCode::InvalidPolicy));
    } else if ttl > FIXED_POLICY_DESC.default_permit_ttl_secs {
        assert_eq!(res, Err(KernelErrorCode::PolicyDowngradeDenied));
    } else {
        assert!(res.is_ok());
    }
    // Narrowing a protected prefix is always a downgrade.
    let mut dropped = FIXED_POLICY_DESC;
    dropped.protected_uri_prefixes[0] = P_SYS_SUB;
    dropped.seal();
    assert_eq!(
        check_anti_downgrade(&state, &dropped),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    let _ = PolicyDelta::Equal;
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_audit_ring_hash_chain() {
    let decision: u8 = kani::any();
    let error_code: u16 = 0;
    let mut ring: AuditRing<4> = AuditRing::new([0xAB; 32]);
    let Ok(first) = ring.append(1, 48, decision, error_code, 1, [1; 16], [2; 16]) else {
        return;
    };
    let Ok(second) = ring.append(2, 49, decision ^ 1, error_code, 2, [3; 16], [4; 16]) else {
        return;
    };
    assert!(second.0 == first.0 + 1);
    assert!(ring.verify_chain());
    assert!(ring.unsealed_len() == 2);
    assert_ne!(ring.tail_mac(), [0u8; 16]);
    if let Some(entry) = ring.get(0).copied() {
        assert!(ring.verify(&entry));
        let mut tampered = entry;
        tampered.decision ^= 0xFF;
        assert!(!ring.verify(&tampered));
    }
}

#[kani::proof]
#[kani::unwind(24)]
#[kani::stub(os_abi::crypto::domain_hash, stub_domain_hash)]
fn kani_approval_reclamation_never_evicts_pending() {
    let mut arch = KaniArch;
    let mut queue: ApprovalQueue<2> = ApprovalQueue::with_retention_ticks(9, 4);
    let Ok(r1) = queue.request(
        &mut arch, 100, 50, 42, 1, 101, [1; 32], [2; 32], [3; 32], 1, 1, 1,
    ) else {
        return;
    };
    let Ok(r2) = queue.request(
        &mut arch, 101, 50, 42, 1, 102, [1; 32], [4; 32], [3; 32], 1, 1, 1,
    ) else {
        return;
    };
    let _ = queue.cancel(42, r1.approval_id, 102);
    // Reclaiming at tick 110 frees terminal r1 while preserving pending r2.
    let reclaimed = queue.reclaim_terminal(110);
    assert_eq!(reclaimed, 1);
    assert!(queue.find(r1.approval_id).is_none());
    assert!(queue.find(r2.approval_id).is_some_and(|r| r.is_pending()));
}

#[kani::proof]
#[kani::unwind(16)]
// ALLOW_REASON: Deterministic O(1) prefix validation stub for fixed canonical constants in deny-shadow isolation proof.
#[kani::stub(os_abi::policy::StaticUriPrefix::validate, stub_prefix_validate)]
fn kani_namespace_rfork_deny_shadow_no_escalation() {
    let Ok(secret_file) = CanonicalUri::from_canonical_bytes(b"vfs://w/s/k") else {
        return;
    };
    let mut ns: NamespaceTable<2> = NamespaceTable::new(1, 1);
    if ns
        .bind(
            &P_W,
            10,
            5,
            1,
            1,
            NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE,
        )
        .is_err()
        || ns
            .bind(&P_W_S, 10, 6, 1, 1, NS_PERM_READ | NS_PERM_CONFIGURE)
            .is_err()
    {
        return;
    }
    if let Ok(child) = ns.rfork(2, 2, NS_PERM_WRITE) {
        assert!(child.lookup(&secret_file).is_none());
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_audit_ring_post_wrap_chain() {
    let mut ring: AuditRing<1> = AuditRing::new([0x55; 32]);
    assert!(ring.append(1, 100, 1, 0, 1, [0; 16], [7; 16]).is_ok());
    // Fail-closed backpressure before Ring 1 drains unsealed entries.
    assert_eq!(
        ring.append(1, 101, 1, 0, 1, [1; 16], [7; 16]),
        Err(KernelErrorCode::ReceiptSeqOverflow)
    );
    let mut drained = [os_abi::audit::MacAuditEntry::default(); 1];
    let lease = ring.borrow_batch(&mut drained);
    assert!(lease.is_some());
    assert_eq!(ring.unsealed_len(), 1);
    assert_eq!(ring.ack_batch(1, 2), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(ring.ack_batch(1, 1), Ok(1));
    assert_eq!(ring.ack_batch(1, 1), Ok(0));
    assert!(ring.append(1, 101, 1, 0, 1, [1; 16], [7; 16]).is_ok());
    assert!(ring.verify_chain());
    assert_eq!(ring.next_seq(), 3);
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_vspace_pending_flush_blocks_remap() {
    struct FailTlbArch {
        fail_tlb: bool,
    }
    impl ArchPort for FailTlbArch {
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
            if self.fail_tlb {
                Err(KernelErrorCode::InternalCorruption)
            } else {
                Ok(())
            }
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
        fn fill_random(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Ok(())
        }
        fn zeroize_secret(&mut self, _: &mut [u8]) {}
        fn monotonic_ticks(&mut self) -> u64 {
            1
        }
        fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
            Ok(())
        }
    }
    let mut vs: os_tcb::objects::VSpace<FailTlbArch, 2> =
        os_tcb::objects::VSpace::new(VSpaceId(1), FailTlbArch { fail_tlb: true });
    let ro = PagePerms(os_abi::constants::KERN_PAGE_PERM_READ);
    if vs.map_page(0x1000, FrameId(1), 12, ro, 1, 1).is_ok() {
        assert!(vs.unmap_page(0x1000).is_err());
        assert_eq!(vs.live_mappings(), 0);
        assert_eq!(vs.pending_flush_mappings(), 1);
        assert!(vs.map_page(0x1000, FrameId(2), 12, ro, 2, 1).is_err());
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_endpoint_registry_zero_aba_and_approver_isolation() {
    use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
    use os_tcb::endpoint_ctx::{EndpointRegistry, EndpointRole, RegisteredEndpoint};

    let mut reg: EndpointRegistry<2> = EndpointRegistry::new();
    let badge1: u64 = kani::any();
    let badge2: u64 = kani::any();
    kani::assume(badge1 != 0 && badge2 != 0 && badge1 != badge2);

    // Caller endpoint can NEVER carry approval authority.
    let bad_caller = RegisteredEndpoint {
        session_badge: badge1,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::HumanSupervisor,
    };
    assert_eq!(
        reg.register(bad_caller),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Approver endpoint can NEVER carry ApprovalAuthority::None.
    let bad_approver = RegisteredEndpoint {
        session_badge: badge1,
        owner_domain_id: 1,
        role: EndpointRole::Approver,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    };
    assert_eq!(
        reg.register(bad_approver),
        Err(KernelErrorCode::PermissionDenied)
    );

    let caller = RegisteredEndpoint {
        approval_authority: ApprovalAuthority::None,
        ..bad_caller
    };
    let Ok(h1) = reg.register(caller) else {
        return;
    };
    // Duplicate live badge fails closed.
    assert_eq!(reg.register(caller), Err(KernelErrorCode::ProviderConflict));
    assert_eq!(reg.revoke(h1), Ok(()));
    let approver = RegisteredEndpoint {
        session_badge: badge2,
        approval_authority: ApprovalAuthority::HumanSupervisor,
        ..bad_approver
    };
    let Ok(h2) = reg.register(approver) else {
        return;
    };
    assert_eq!(h1.slot, h2.slot);
    assert!(h2.generation > h1.generation);
    // Stale handle from earlier generation MUST fail authentication (zero ABA).
    assert_eq!(
        reg.authenticate(h1),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert!(reg.authenticate(h2).is_ok());
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_reply_table_global_oneshot_consumption() {
    use os_tcb::ipc::ReplyTable;

    let mut table: ReplyTable<2> = ReplyTable::new();
    let owner: u32 = kani::any();
    let other: u32 = kani::any();
    let badge: u64 = kani::any();
    kani::assume(owner != 0 && other != 0 && owner != other);

    let Ok(h) = table.mint(owner, badge, 100) else {
        return;
    };
    let h_copy = h;
    // Wrong owner cannot steal or consume the reply.
    assert_eq!(
        table.reply_once(h, other, 50),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(table.live_count(), 1);
    // Authorized owner succeeds exactly once; copied handle fails closed.
    assert_eq!(table.reply_once(h, owner, 50), Ok(badge));
    assert_eq!(table.live_count(), 0);
    assert_eq!(
        table.reply_once(h_copy, owner, 50),
        Err(KernelErrorCode::ReplyConsumed)
    );
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_receipt_table_idempotency_and_unconfirmed_preservation() {
    use os_abi::native_bus::OperationPhase;
    use os_tcb::governance::receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey, ReceiptTable};

    let mut table: ReceiptTable<2> = ReceiptTable::new();
    let k1 = ReceiptKey {
        boot_generation: 1,
        session_badge: 10,
        domain_id: 1,
        tool_id: 0x0103,
        uri_sha256: [1; 32],
        idempotency_key: 11,
    };
    let k2 = ReceiptKey {
        idempotency_key: 22,
        ..k1
    };
    let k3 = ReceiptKey {
        idempotency_key: 33,
        ..k1
    };
    let intent_a: [u8; 32] = [0xAA; 32];
    let intent_b: [u8; 32] = [0xBB; 32];
    let e1 = ReceiptEntry {
        key: k1,
        intent_sha256: intent_a,
        phase: OperationPhase::Applied,
        status: KernelErrorCode::Ok,
        receipt_seq: 1,
        audit_chain_prefix: 1,
        approval_id: 0,
        permit_id: 1,
        rev_before: 0,
        rev_after: 1,
        delivery_confirmed: false,
        updated_tick: 10,
    };
    let e2 = ReceiptEntry {
        key: k2,
        updated_tick: 20,
        ..e1
    };
    let e3 = ReceiptEntry {
        key: k3,
        updated_tick: 30,
        ..e1
    };
    assert_eq!(table.record(e1), Ok(()));
    assert_eq!(table.record(e2), Ok(()));
    assert!(matches!(
        table.check_idempotency(&k1, &intent_a),
        IdempotencyCheck::Replay(_)
    ));
    assert_eq!(
        table.check_idempotency(&k1, &intent_b),
        IdempotencyCheck::Conflict
    );
    // Unconfirmed receipts MUST NEVER be evicted when table is full.
    assert!(!table.can_record(&k3));
    assert_eq!(table.record(e3), Err(KernelErrorCode::QuotaExceeded));
    // Once k1 delivery is confirmed, k3 evicts k1 while preserving unconfirmed k2.
    assert_eq!(table.confirm_delivery(&k1), Ok(()));
    assert!(table.can_record(&k3));
    assert_eq!(table.record(e3), Ok(()));
    assert!(table.lookup(&k2).is_some());
    assert!(table.lookup(&k3).is_some());
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_crc32c_update)]
fn kani_iommu_thunderclap_subpage_acs_and_pending_flush() {
    use os_abi::constants::{ABI_IOMMU_MAP_MAGIC, ABI_VERSION, KERN_PAGE_PERM_READ};
    use os_abi::dma_nvme::IommuMapDesc;
    use os_tcb::objects::IommuDomain;

    struct IommuArch {
        fail_inv: bool,
    }
    impl ArchPort for IommuArch {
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
        fn ipi_send(&mut self, _: u16) {}
        fn fill_random(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Ok(())
        }
        fn zeroize_secret(&mut self, _: &mut [u8]) {}
        fn monotonic_ticks(&mut self) -> u64 {
            1
        }
        fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    let mut dom: IommuDomain<IommuArch, 2> =
        IommuDomain::new(IommuDomainId(1), 1, IommuArch { fail_inv: true });
    let subpage_offset: u64 = kani::any();
    kani::assume(subpage_offset > 0 && subpage_offset < 4096);
    let mut bad = IommuMapDesc {
        magic: ABI_IOMMU_MAP_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        domain_cap_id: 1,
        domain_cap_generation: 1,
        frame_cap_id: 2,
        frame_cap_generation: 1,
        iova: 0x1000 + subpage_offset,
        len: 4096,
        pcie_bdf: 1,
        reserved0: 0,
        perms: KERN_PAGE_PERM_READ,
        reserved1: [0; 3],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    bad = IommuMapDesc::from_le_bytes(&bad.to_le_bytes());
    assert_eq!(dom.map(&bad), Err(KernelErrorCode::InvalidField));

    let mut good = IommuMapDesc {
        iova: 0x2000,
        ..bad
    };
    good = IommuMapDesc::from_le_bytes(&good.to_le_bytes());
    assert_eq!(dom.map_with_acs_group(&good, 7), Ok(()));
    let other_group: u16 = kani::any();
    kani::assume(other_group != 0 && other_group != 7);
    assert_eq!(
        dom.map_with_acs_group(&good, other_group),
        Err(KernelErrorCode::PermissionDenied)
    );
    let _ = dom.quarantine_report();
    assert_eq!(dom.pending_flush_mappings(), 1);
    assert_eq!(
        dom.map_with_acs_group(&good, 7),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_vspace_smp_shootdown_quorum_blocks_reuse() {
    let mut vs: os_tcb::objects::VSpace<KaniArch, 2> =
        os_tcb::objects::VSpace::new(VSpaceId(1), KaniArch);
    let ro = PagePerms(os_abi::constants::KERN_PAGE_PERM_READ);
    assert_eq!(vs.set_active_cpu_mask(0b111), Ok(()));
    assert_eq!(vs.map_page(0x2000, FrameId(1), 12, ro, 1, 1), Ok(()));
    assert_eq!(vs.unmap_page(0x2000), Ok(4096));
    assert_eq!(vs.pending_flush_mappings(), 1);
    // Reuse MUST be rejected until BOTH remote CPUs 1 and 2 ack.
    assert!(vs.map_page(0x2000, FrameId(2), 12, ro, 2, 1).is_err());
    assert_eq!(vs.ack_tlb_flush(0x2000, 1), Ok(false));
    assert!(vs.map_page(0x2000, FrameId(2), 12, ro, 2, 1).is_err());
    assert_eq!(vs.ack_tlb_flush(0x2000, 2), Ok(true));
    assert_eq!(vs.pending_flush_mappings(), 0);
    assert_eq!(vs.map_page(0x2000, FrameId(2), 12, ro, 2, 1), Ok(()));
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_intrusive_cdt_acyclic_and_complete_revocation() {
    use os_tcb::cspace::Cdt;

    // 1. Intrusive CDT rejects self-loops, duplicate parents, and ancestor cycles.
    let mut cdt: Cdt<4> = Cdt::new();
    assert_eq!(
        cdt.add_child(1, 1, 1, 1),
        Err(KernelErrorCode::InvalidCdtParent)
    );
    assert_eq!(cdt.add_child(1, 1, 2, 1), Ok(()));
    assert_eq!(cdt.add_child(2, 1, 3, 1), Ok(()));
    // Adding 3 -> 1 would create cycle 1 -> 2 -> 3 -> 1; must fail closed.
    assert_eq!(
        cdt.add_child(3, 1, 1, 1),
        Err(KernelErrorCode::InvalidCdtParent)
    );
    assert_eq!(
        cdt.add_child(4, 1, 2, 1),
        Err(KernelErrorCode::InvalidCdtParent)
    );

    // 2. CapSpace revocation leaves zero live descendants.
    let mut cs: CapSpace<4, 4> = CapSpace::new();
    let Some(allowed) = rights_mask_allowed_for_kind(KERN_OBJ_UNTYPED) else {
        return;
    };
    let root_entry = CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_UNTYPED,
        owner_domain_id: 1,
        rights: allowed,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 1,
        object_ref: 1,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    };
    let Ok(r) = cs.install_root(root_entry) else {
        return;
    };
    let Ok(c1) = cs.mint(r.cap_id, r.generation, allowed, 2) else {
        return;
    };
    let Ok(c2) = cs.mint(c1.cap_id, c1.generation, allowed, 3) else {
        return;
    };
    assert_eq!(cs.live_count(), 3);
    assert_eq!(cs.revoke(r.cap_id, r.generation, 2), Ok(3));
    assert_eq!(cs.live_count(), 0);
    assert!(cs.lookup(c1.cap_id, c1.generation).is_none());
    assert!(cs.lookup(c2.cap_id, c2.generation).is_none());
}

#[kani::proof]
#[kani::unwind(26)]
// ALLOW_REASON: Sound deterministic CRC32C stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
// ALLOW_REASON: Sound deterministic CRC32C update stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_update, stub_crc32c_update)]
// ALLOW_REASON: Sound deterministic CRC32C step stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_step_u32, crate::stub_crc32c_step_u32)]
fn kani_boot_handoff_page0_clip_and_elf_wx() {
    use os_abi::boot::MemoryMapEntry;
    use os_abi::boot_handoff::{
        BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc, normalize_memory_map,
        validate_elf_wx_segments,
    };
    use os_abi::constants::KERN_MEM_TYPE_USABLE;

    let raw_len: u64 = kani::any();
    kani::assume(raw_len >= 0x2000 && raw_len <= 0x10_0000 && raw_len.is_multiple_of(4096));
    let mut e0 = MemoryMapEntry {
        base_phys: 0,
        len_bytes: raw_len,
        mem_type: KERN_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    e0 = MemoryMapEntry::from_le_bytes(&e0.to_le_bytes());
    let mut out = [e0; 2];
    if let Ok(n) = normalize_memory_map(&[e0], &mut out) {
        assert_eq!(n, 1);
        assert!(out[0].base_phys >= BOOT_NULL_PAGE_BYTES);
        assert_eq!(out[0].len_bytes, raw_len - BOOT_NULL_PAGE_BYTES);
    }

    // W+X ELF segment MUST always be rejected with PermissionDenied.
    let wx = [ElfSegmentDesc {
        vaddr: 0xFFFF_8000_0010_0000,
        mem_len: 4096,
        file_len: 4096,
        flags: ELF_PF_R | ELF_PF_W | ELF_PF_X,
    }];
    assert_eq!(
        validate_elf_wx_segments(&wx, 4096),
        Err(KernelErrorCode::PermissionDenied)
    );
    let ro = [ElfSegmentDesc {
        vaddr: 0xFFFF_8000_0010_0000,
        mem_len: 4096,
        file_len: 4096,
        flags: ELF_PF_R | ELF_PF_X,
    }];
    assert_eq!(
        validate_elf_wx_segments(&ro, 0),
        Err(KernelErrorCode::InvalidField)
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_budget_conserved_delegation_no_oversubscription() {
    let max_b: u64 = kani::any();
    kani::assume(max_b <= 1_000_000);
    let c1: u64 = kani::any();
    let c2: u64 = kani::any();
    let spend1: u64 = kani::any();
    kani::assume(c1 <= 1_000_000 && c2 <= 1_000_000 && spend1 <= c1);
    let mut parent = BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        epoch: 0,
        max_targets: 10,
        max_bytes: max_b,
        max_deletes: 4,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        delegated_targets: 0,
        delegated_bytes: 0,
        delegated_deletes: 0,
        revoked: false,
        reclaimed: false,
    };
    if let Ok(mut child1) = parent.derive_child(2, 1, 2, c1, 1) {
        assert!(parent.is_conserved());
        let child2 = parent.derive_child(3, 1, 2, c2, 1);
        if c1.saturating_add(c2) > max_b {
            assert_eq!(child2, Err(KernelErrorCode::BudgetExhausted));
        }
        let _ = child1.charge(1, spend1, 0, 0);
        assert_eq!(parent.reclaim_child(&mut child1), Ok(()));
        assert!(parent.is_conserved());
        assert_eq!(parent.consumed_bytes, spend1);
        assert_eq!(
            parent.reclaim_child(&mut child1),
            Err(KernelErrorCode::BudgetContextRevoked)
        );
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_scheduling_context_donation_depth_bound() {
    use os_tcb::objects::{MAX_IPC_DONATION_DEPTH, SchedulingContext};
    let budget: u64 = kani::any();
    let period: u64 = kani::any();
    kani::assume(budget >= 1 && budget <= 1000 && period >= budget && period <= 10_000);
    let Ok(mut sc) = SchedulingContext::new(1, 1, budget, period, 100, 1) else {
        return;
    };
    let mut depth = 0u8;
    while depth < MAX_IPC_DONATION_DEPTH {
        assert_eq!(sc.donate_to_server(), Ok(depth + 1));
        depth += 1;
    }
    assert_eq!(sc.donate_to_server(), Err(KernelErrorCode::QuotaExceeded));
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_caller_grant_quota_and_zero_leak() {
    use os_tcb::objects::CallerGrantRegion;
    let mut region: CallerGrantRegion<4> = CallerGrantRegion::new(2);
    let pages1: u32 = kani::any();
    kani::assume(pages1 >= 1 && pages1 <= 4096);
    assert!(region.allow(7, 1, 1, 0x1000, pages1, false).is_ok());
    assert!(region.pages_used_by(7) <= 2);
    let freed = region.revoke_domain(7);
    assert_eq!(freed, 1);
    assert_eq!(region.active_count(), 0);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_cnode_soa_bitset_zero_aba() {
    use os_tcb::cspace::{CNode, HotCapSlot};

    assert_eq!(core::mem::size_of::<HotCapSlot>(), 32);
    assert_eq!(core::mem::align_of::<HotCapSlot>(), 32);
    let mut cn: CNode<4> = CNode::new();
    let Some(allowed) = rights_mask_allowed_for_kind(KERN_OBJ_ENDPOINT) else {
        return;
    };
    let entry = CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_ENDPOINT,
        owner_domain_id: 1,
        rights: allowed,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 1,
        object_ref: 0x1000,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    };
    let Ok(a) = cn.allocate(entry) else {
        return;
    };
    assert!(cn.lookup_hot(a.cap_id, a.generation).is_some());
    assert!(cn.retire_slot(a.cap_id, 1).is_ok());
    // Stale generation lookup fails closed immediately.
    assert!(cn.lookup_hot(a.cap_id, a.generation).is_none());
    let Ok(b) = cn.allocate(entry) else {
        return;
    };
    assert!(b.generation > a.generation);
    assert!(cn.lookup_hot(a.cap_id, a.generation).is_none());
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_update_const, stub_crc32c_update)]
#[kani::stub(os_abi::codec::crc32c_const, stub_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
fn kani_local_spsc_bounds_and_commit() {
    use os_abi::shm_ring::{LocalSpscConsumer, LocalSpscProducer, ShmRingHeader};

    let ring = ShmRingHeader::new(4, 64, 512);
    let Ok(mut prod) = LocalSpscProducer::<4>::new(&ring) else {
        return;
    };
    let Ok(mut cons) = LocalSpscConsumer::<4>::new(&ring) else {
        return;
    };
    let count: usize = kani::any();
    kani::assume(count >= 1 && count <= 4);
    let Some((s0, granted)) = prod.try_reserve_batch(count) else {
        return;
    };
    assert_eq!(s0, 0);
    assert_eq!(granted, count);
    prod.commit();
    let Some((c0, c_granted)) = cons.try_reserve_batch(count) else {
        return;
    };
    assert_eq!(c0, 0);
    assert_eq!(c_granted, count);
    cons.commit();
    assert_eq!(cons.try_reserve(), None);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_per_cpu_runqueue_bitset64_monotonicity() {
    use os_tcb::sched::PerCpuRunQueue;

    let mut rq: PerCpuRunQueue<8> = PerCpuRunQueue::new(0);
    let p1: u8 = kani::any();
    let p2: u8 = kani::any();
    kani::assume(p1 <= 63 && p2 <= 63 && p1 < p2);
    assert!(rq.enqueue(1, p1, 1, 0).is_ok());
    assert!(rq.enqueue(2, p2, 1, 1).is_ok());
    // Strict priority monotonicity: higher priority `p2` is ALWAYS picked before `p1`.
    assert_eq!(rq.pick_next(), Some((2, p2)));
    assert_eq!(rq.pick_next(), Some((1, p1)));
    assert_eq!(rq.pick_next(), None);
    assert_eq!(rq.ready_mask(), 0);
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_crc32c_update)]
fn kani_driver_authority_acs_exclusivity() {
    use os_abi::constants::{
        KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_MAP, KERN_CAP_RIGHT_READ,
        KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE, KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER,
        KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING,
    };
    use os_abi::driver_grant::DriverGrantBundle;
    use os_tcb::objects::DriverAuthorityTable;

    let mut cs: CapSpace<12, 12> = CapSpace::new();
    let mut mk = |owner: u32, kind: u16, rights: u32| -> Option<CapEntry> {
        cs.install_root(CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind,
            owner_domain_id: owner,
            rights,
            flags: KERN_CAP_FLAG_LIVE,
            badge: 1,
            object_ref: 0x1000,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 1,
            uri_sha256_prefix: 0,
        })
        .ok()
    };
    let (Some(b1), Some(i1), Some(m1), Some(s1), Some(n1)) = (
        mk(
            10,
            KERN_OBJ_DEVICE,
            KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        ),
        mk(10, KERN_OBJ_IRQ_HANDLER, KERN_CAP_RIGHT_INVOKE),
        mk(
            10,
            KERN_OBJ_IOMMU_DOMAIN,
            KERN_CAP_RIGHT_MAP | KERN_CAP_RIGHT_CONFIGURE,
        ),
        mk(10, KERN_OBJ_SHM_RING, KERN_CAP_RIGHT_READ),
        mk(10, KERN_OBJ_NOTIFICATION, KERN_CAP_RIGHT_READ),
    ) else {
        return;
    };
    let (Some(b2), Some(i2), Some(m2), Some(s2), Some(n2)) = (
        mk(
            20,
            KERN_OBJ_DEVICE,
            KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        ),
        mk(20, KERN_OBJ_IRQ_HANDLER, KERN_CAP_RIGHT_INVOKE),
        mk(
            20,
            KERN_OBJ_IOMMU_DOMAIN,
            KERN_CAP_RIGHT_MAP | KERN_CAP_RIGHT_CONFIGURE,
        ),
        mk(20, KERN_OBJ_SHM_RING, KERN_CAP_RIGHT_READ),
        mk(20, KERN_OBJ_NOTIFICATION, KERN_CAP_RIGHT_READ),
    ) else {
        return;
    };
    let shared_acs: u16 = kani::any();
    kani::assume(shared_acs >= 1);
    let mut d1 = DriverGrantBundle {
        magic: os_abi::ABI_DRIVER_GRANT_MAGIC,
        abi_version: os_abi::ABI_VERSION,
        pcie_bdf: 0x0100,
        driver_domain_id: 10,
        driver_generation: 1,
        acs_group_id: shared_acs,
        irq_line: 32,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        irq_signal_bit: 0,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFE00_0000,
        mmio_bar_len: 0x1000,
        iommu_domain_id: 1,
        dma_budget_bytes: 4096,
        bar_cap_slot: b1.cap_id,
        bar_cap_gen: b1.generation,
        irq_cap_slot: i1.cap_id,
        irq_cap_gen: i1.generation,
        iommu_cap_slot: m1.cap_id,
        iommu_cap_gen: m1.generation,
        shm_cap_slot: s1.cap_id,
        notif_cap_slot: n1.cap_id,
        reserved1: 0,
        bundle_crc32c: 0,
    };
    d1.bundle_crc32c = stub_crc32c_abi(&d1.to_le_bytes_unsealed());
    let mut d2 = DriverGrantBundle {
        pcie_bdf: 0x0200,
        driver_domain_id: 20,
        irq_line: 33,
        mmio_bar_phys: 0xFE01_0000,
        iommu_domain_id: 2,
        bar_cap_slot: b2.cap_id,
        bar_cap_gen: b2.generation,
        irq_cap_slot: i2.cap_id,
        irq_cap_gen: i2.generation,
        iommu_cap_slot: m2.cap_id,
        iommu_cap_gen: m2.generation,
        shm_cap_slot: s2.cap_id,
        notif_cap_slot: n2.cap_id,
        bundle_crc32c: 0,
        ..d1
    };
    d2.bundle_crc32c = stub_crc32c_abi(&d2.to_le_bytes_unsealed());
    let mut tbl: DriverAuthorityTable<4> = DriverAuthorityTable::new();
    assert!(tbl.register_driver(&d1, 0, &cs, &[]).is_ok());
    // Distinct driver domain sharing the same PCIe ACS group MUST fail closed.
    assert_eq!(
        tbl.register_driver(&d2, 0, &cs, &[]),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_preauth_epoch_killswitch_and_fixedbuf_bounds() {
    use os_abi::batch_ipc::{
        FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE, FixedBufDesc,
    };
    use os_abi::constants::{KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_FRAME};
    use os_tcb::objects::FixedBufTable;
    use os_tcb::preauth::{PreAuthHandle, PreAuthLaneTable};

    // 1. PreAuthLaneTable global_seal_epoch kill-switch advances monotonically & stale handles fail closed.
    let mut lanes: PreAuthLaneTable<4> = PreAuthLaneTable::new();
    let e0 = lanes.seal_epoch();
    let e1 = lanes.invalidate_all_lanes();
    assert!(e1 == e0.wrapping_add(1));
    let sym_lane: u16 = kani::any();
    let sym_gen: u32 = kani::any();
    let stale = PreAuthHandle {
        lane_id: sym_lane,
        generation: sym_gen,
        seal_epoch: e0,
    };
    assert_eq!(
        lanes.refill_lane_quota(stale, 1, 64),
        Err(KernelErrorCode::InvalidGeneration)
    );

    // 2. FixedBufTable O(1) slice resolver enforces owner, write rights, and overflow-safe bounds.
    let mut cs: CapSpace<4, 4> = CapSpace::new();
    let Ok(cap) = cs.install_root(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_FRAME,
        owner_domain_id: 7,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 1,
        object_ref: 0x10_0000,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        return;
    };
    let mut fbs: FixedBufTable<4> = FixedBufTable::new();
    let desc = FixedBufDesc {
        base_vaddr: 0x1000_0000,
        len_bytes: 8192,
        owner_domain_id: 7,
        cap_slot: cap.cap_id,
        cap_gen: cap.generation,
        flags: FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_PINNED,
        page_shift: 12,
        active: 1,
    };
    let Ok(slot) = fbs.register(&desc, &cs) else {
        return;
    };
    let off: u32 = kani::any();
    let len: u32 = kani::any();
    let want_write: bool = kani::any();
    let caller_dom: u32 = kani::any();
    match fbs.resolve_slice_fast(slot, caller_dom, off, len, want_write) {
        Ok(va) => {
            assert!(caller_dom == 7);
            assert!(!want_write);
            assert!(u64::from(off) + u64::from(len) <= 8192);
            assert!(va == 0x1000_0000 + u64::from(off));
        }
        Err(_) => {
            assert!(
                caller_dom != 7
                    || want_write
                    || u64::from(off)
                        .checked_add(u64::from(len))
                        .is_none_or(|end| end > 8192)
            );
        }
    }
    let _ = FIXED_BUF_FLAG_WRITE;
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_mm_commit_strict_zero_overcommit() {
    use os_abi::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
    use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};

    let total_phys: u64 = kani::any();
    kani::assume(total_phys >= 1 && total_phys <= 32);
    let max_priv: u64 = kani::any();
    kani::assume(max_priv >= 1 && max_priv <= 32);
    let req_priv: u64 = kani::any();
    kani::assume(req_priv >= 1 && req_priv <= 32);
    let req_cow: u64 = kani::any();
    kani::assume(req_cow >= 1 && req_cow <= 32);

    let Ok(mut ctrl) =
        MemoryCommitController::<2, 4, 2>::new(total_phys, CommitPolicy::StrictNoOvercommit)
    else {
        return;
    };
    if ctrl.register_domain(1, max_priv, 8, 8).is_err() {
        return;
    }
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    let Ok(v1) = ctrl.reserve_vma(1, 0x10_0000, 32, MemoryClass::Private, rw) else {
        return;
    };
    let Ok(v2) = ctrl.reserve_vma(1, 0x40_0000, 32, MemoryClass::PrivateCow, rw) else {
        return;
    };
    // Phase 1 Reserve MUST consume 0 physical pages.
    assert!(ctrl.snapshot_accounting().total_committed_pages() == 0);
    let _ = ctrl.commit_pages(v1, req_priv);
    let s1 = ctrl.snapshot_accounting();
    assert!(s1.is_conserved());
    assert!(s1.total_committed_pages() <= total_phys);
    let _ = ctrl.cow_break_page(v2, req_cow);
    let s2 = ctrl.snapshot_accounting();
    assert!(s2.is_conserved());
    assert!(s2.total_committed_pages() <= total_phys);
    assert!(ctrl.release_domain_all(1).is_ok());
    let s3 = ctrl.snapshot_accounting();
    assert!(s3.is_conserved());
    assert!(s3.free_physical_pages == total_phys);
    assert!(s3.total_committed_pages() == 0);
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_eevdf_pick_bounds_and_monotonic_min_vruntime() {
    use os_tcb::sched::EevdfRunQueue;

    let nice_a: u8 = kani::any();
    let nice_b: u8 = kani::any();
    let slice_a: u32 = kani::any();
    let slice_b: u32 = kani::any();
    let exec_ticks: u64 = kani::any();
    kani::assume(nice_a < 40 && nice_b < 40);
    kani::assume(slice_a >= 1 && slice_a <= 200);
    kani::assume(slice_b >= 1 && slice_b <= 200);
    kani::assume(exec_ticks >= 1 && exec_ticks <= 200);

    let mut rq: EevdfRunQueue<4> = EevdfRunQueue::new();
    assert!(rq.enqueue(0, nice_a, slice_a, Some(0)).is_ok());
    assert!(rq.enqueue(1, nice_b, slice_b, Some(0)).is_ok());
    let min0 = rq.min_vruntime();
    let Some((t0, _)) = rq.pick_next() else {
        return;
    };
    assert!(t0 < 4);
    let min1 = rq.min_vruntime();
    assert!(min1 >= min0);
    if let Ok(next_vr) = rq.charge_execution(t0, exec_ticks) {
        let nice = if t0 == 0 { nice_a } else { nice_b };
        let slice = if t0 == 0 { slice_a } else { slice_b };
        assert!(rq.enqueue(t0, nice, slice, Some(next_vr)).is_ok());
        assert!(rq.min_vruntime() >= min1);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_const_fsm_terminal_absorption_and_transitions() {
    use os_abi::state_machine::{APPROVAL_FSM, PROCESS_FSM, THREAD_FSM};

    let from_t: u8 = kani::any();
    let to_t: u8 = kani::any();
    kani::assume(from_t < 9 && to_t < 9);
    if THREAD_FSM.is_terminal(from_t) {
        assert!(!THREAD_FSM.can_transition(from_t, to_t));
    }

    let from_p: u8 = kani::any();
    let to_p: u8 = kani::any();
    kani::assume(from_p < 6 && to_p < 6);
    if PROCESS_FSM.is_terminal(from_p) {
        assert!(!PROCESS_FSM.can_transition(from_p, to_p));
    }

    let from_a: u8 = kani::any();
    let to_a: u8 = kani::any();
    kani::assume(from_a < 6 && to_a < 6);
    if APPROVAL_FSM.is_terminal(from_a) {
        assert!(!APPROVAL_FSM.can_transition(from_a, to_a));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_gen_slot_pool_zero_aba_retirement() {
    use os_abi::bitset_pool::GenSlotPool64;

    let mut pool: GenSlotPool64<4> = GenSlotPool64::new();
    assert!(pool.set_generation_for_audit(0, u32::MAX).is_ok());
    let Ok(h0) = pool.alloc() else {
        return;
    };
    assert_eq!(h0.slot, 0);
    assert_eq!(h0.generation, u32::MAX);
    assert!(pool.free(h0).is_ok());
    // Permanently retired slot 0 can never be resolved or re-allocated.
    assert!(pool.resolve(h0).is_err());
    assert!((pool.retired_mask() & 1) != 0);
    if let Ok(h1) = pool.alloc() {
        assert_ne!(h1.slot, 0);
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_hybrid_smp_placement_respects_affinity_and_p_core_isolation() {
    use os_abi::thread_abi::TaskPlacementClass;
    use os_abi::topology::{
        CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc, FULL_CORE_CAPACITY_1024,
    };
    use os_tcb::sched::TopologySmpScheduler;

    let mut topo: CoreTopologyTable<4> = CoreTopologyTable::new();
    let _ = topo.register_core(CpuCoreDesc {
        logical_id: 0,
        flags: CPU_CORE_FLAG_ONLINE,
        hw_cpu_id: 0,
        core_class: CpuCoreClass::Performance as u8,
        smt_rank: 0,
        llc_cluster_id: 0,
        numa_node_id: 0,
        capacity_1024: FULL_CORE_CAPACITY_1024,
        efficiency_1024: 700,
    });
    let _ = topo.register_core(CpuCoreDesc {
        logical_id: 1,
        flags: CPU_CORE_FLAG_ONLINE,
        hw_cpu_id: 1,
        core_class: CpuCoreClass::Efficiency as u8,
        smt_rank: 0,
        llc_cluster_id: 0,
        numa_node_id: 0,
        capacity_1024: 576,
        efficiency_1024: 920,
    });
    let _ = topo.register_core(CpuCoreDesc {
        logical_id: 2,
        flags: CPU_CORE_FLAG_ONLINE,
        hw_cpu_id: 2,
        core_class: CpuCoreClass::LowPowerEfficiency as u8,
        smt_rank: 0,
        llc_cluster_id: 1,
        numa_node_id: 0,
        capacity_1024: 384,
        efficiency_1024: FULL_CORE_CAPACITY_1024,
    });
    let coord = TopologySmpScheduler::new(topo);

    let affinity: u64 = kani::any();
    let pref: u16 = kani::any();
    let cls_raw: u8 = kani::any();
    kani::assume(affinity <= 0b111 && pref < 4 && cls_raw < 4);
    let Some(cls) = TaskPlacementClass::from_u8(cls_raw) else {
        return;
    };
    let picked = coord.select_target_cpu_hybrid(pref, affinity, cls);
    if affinity == 0 {
        assert!(picked.is_none());
    } else if let Some(cpu) = picked {
        assert!(((affinity >> cpu) & 1) != 0);
        if cls == TaskPlacementClass::BackgroundMaintenance && (affinity & 0b110) != 0 {
            assert_ne!(cpu, 0); // BackgroundMaintenance NEVER disturbs P-core 0 when E/LP-E permitted!
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_eevdf_capacity_scaling_monotonic_zero_div() {
    use os_tcb::sched::{NICE_ZERO_IDX, scale_vruntime_delta_cap};

    // 1. Symbolic capacity monotonicity across extreme & mid nice levels (0, 10, 20, 30, 39)
    //    for all `0 <= cap_lo <= cap_hi <= 1024` and representative tick horizons.
    let cap_lo: u16 = kani::any();
    let cap_hi: u16 = kani::any();
    kani::assume(cap_lo <= cap_hi && cap_hi <= 1024);
    for nice in [0u8, 10, NICE_ZERO_IDX, 30, 39] {
        let dv_lo = scale_vruntime_delta_cap(1_000_000, nice, cap_lo);
        let dv_hi = scale_vruntime_delta_cap(1_000_000, nice, cap_hi);
        assert!(dv_lo >= 1);
        assert!(dv_hi >= dv_lo);
    }

    // 2. Symbolic 16-bit ticks + extreme u64 saturation boundary ticks monotonicity & clamp safety.
    let sym_ticks_16: u16 = kani::any();
    let sym_ticks = u64::from(sym_ticks_16);
    let dv_lpe = scale_vruntime_delta_cap(sym_ticks, 39, 256);
    let dv_e = scale_vruntime_delta_cap(sym_ticks, 39, 512);
    let dv_p = scale_vruntime_delta_cap(sym_ticks, 39, 1024);
    assert!(dv_lpe >= 1);
    assert!(dv_e >= dv_lpe);
    assert!(dv_p >= dv_e);
    assert_eq!(
        scale_vruntime_delta_cap(sym_ticks, 255, 0),
        scale_vruntime_delta_cap(sym_ticks, 39, 1)
    );
    assert_eq!(scale_vruntime_delta_cap(sym_ticks, 39, u16::MAX), dv_p);
    for edge in [u64::MAX / 100, u64::MAX / 68, u64::MAX] {
        let e_lpe = scale_vruntime_delta_cap(edge, 39, 256);
        let e_e = scale_vruntime_delta_cap(edge, 39, 512);
        let e_p = scale_vruntime_delta_cap(edge, 39, 1024);
        assert!(e_lpe >= 1 && e_e >= e_lpe && e_p >= e_e);
    }
}

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_const, stub_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update_const, stub_crc32c_update)]
fn kani_teardown_cascade_quarantines_drivers_and_accel() {
    use os_abi::accel_grant::AccelQueueGrant;
    use os_abi::arch_port::ArchStub;
    use os_abi::constants::{
        ABI_ACCEL_GRANT_MAGIC, ABI_DRIVER_GRANT_MAGIC, ABI_VERSION, KERN_CAP_FLAG_LIVE,
        KERN_OBJ_DEVICE, KERN_OBJ_FRAME, KERN_OBJ_IOMMU_DOMAIN, KERN_OBJ_IRQ_HANDLER,
        KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING,
    };
    use os_abi::driver_grant::DriverGrantBundle;
    use os_tcb::cspace::{CapEntry, CapSpace};
    use os_tcb::mm::{CommitPolicy, MemoryCommitController};
    use os_tcb::objects::{AccelAuthorityTable, DriverAuthorityTable, FixedBufTable};
    use os_tcb::preauth::PreAuthLaneTable;
    use os_tcb::sched::{
        DomainHwTeardownCtx, ProcSpawnSpec, ProcessArena, ThreadArena, teardown_domain_cascade,
    };

    let dom: u32 = kani::any();
    kani::assume(dom >= 1 && dom <= 16);

    let mut cspace = CapSpace::<8, 0>::new();
    let mk = |id: u32, kind: u16, obj: u64| CapEntry {
        cap_id: id,
        generation: 1,
        kind,
        owner_domain_id: dom,
        rights: os_abi::cap_obj::rights_mask_allowed_for_kind(kind).unwrap_or(0),
        flags: KERN_CAP_FLAG_LIVE,
        badge: u64::from(id),
        object_ref: obj,
        parent_cap_id: 0,
        parent_generation: 0,
        revocation_epoch: 0,
        uri_sha256_prefix: 0,
    };
    assert!(
        cspace
            .install_root(mk(1, KERN_OBJ_DEVICE, 0xFEB0_0000))
            .is_ok()
    );
    assert!(cspace.install_root(mk(2, KERN_OBJ_IRQ_HANDLER, 32)).is_ok());
    assert!(cspace.install_root(mk(3, KERN_OBJ_IOMMU_DOMAIN, 1)).is_ok());
    assert!(
        cspace
            .install_root(mk(4, KERN_OBJ_SHM_RING, 0x10_0000))
            .is_ok()
    );
    assert!(cspace.install_root(mk(5, KERN_OBJ_NOTIFICATION, 1)).is_ok());
    assert!(
        cspace
            .install_root(mk(6, KERN_OBJ_DEVICE, 0xFEC0_0000))
            .is_ok()
    );
    assert!(
        cspace
            .install_root(mk(7, KERN_OBJ_FRAME, 0x20_0000))
            .is_ok()
    );

    let mut drivers = DriverAuthorityTable::<1>::new();
    let mut accel = AccelAuthorityTable::<1>::new();
    let mut arch = ArchStub;

    let dgrant = DriverGrantBundle {
        magic: ABI_DRIVER_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0010,
        driver_domain_id: dom,
        driver_generation: 1,
        acs_group_id: 1,
        irq_line: 32,
        bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
        irq_signal_bit: 1,
        grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFEB0_0000,
        mmio_bar_len: 4096,
        iommu_domain_id: 1,
        dma_budget_bytes: 8192,
        bar_cap_slot: 1,
        bar_cap_gen: 1,
        irq_cap_slot: 2,
        irq_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        shm_cap_slot: 4,
        notif_cap_slot: 5,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed();
    assert!(drivers.register_driver(&dgrant, 0, &cspace, &[]).is_ok());

    let agrant = AccelQueueGrant {
        magic: ABI_ACCEL_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0020,
        owner_domain_id: dom,
        queue_generation: 1,
        pasid: 3,
        accel_domain_id: 1,
        doorbell_bar_phys: 0xFEC0_0000,
        fence_page_phys: 0x20_0000,
        cmd_ring_iova: 0x1000_0000,
        cmd_ring_len: 4096,
        vram_dma_budget_bytes: 8192,
        doorbell_cap_slot: 6,
        doorbell_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        fence_cap_slot: 7,
        fence_cap_gen: 1,
        reserved0: 0,
        grant_crc32c: 0,
    }
    .new_sealed();
    assert!(accel.register_accel_queue(&agrant, &cspace, &[]).is_ok());

    let mut procs = ProcessArena::<1>::new();
    let mut threads = ThreadArena::<1>::new();
    let mut preauth = PreAuthLaneTable::<1>::new();
    let mut fbufs = FixedBufTable::<1>::new();
    let Ok(mut mem) = MemoryCommitController::<1, 1, 1>::new(16, CommitPolicy::StrictNoOvercommit)
    else {
        return;
    };
    let Ok(ph) = procs.spawn(&ProcSpawnSpec {
        vspace_id: 1,
        page_table_root_phys: 0x10_0000,
        domain_id: dom,
        asid: 1,
        active_sc_idx: 0,
        home_cpu: 0,
        prio: 4,
        parent: None,
        cspace_root_cap: 1,
        ipc_buffer_vaddr: 0,
        affinity_mask: 1,
    }) else {
        return;
    };
    let mut hw = DomainHwTeardownCtx {
        drivers: &mut drivers,
        accel: &mut accel,
        passthrough: None::<&mut os_tcb::objects::DriverPassthroughTable<2>>,
        cspace: &mut cspace,
        arch: &mut arch,
    };
    let rep = teardown_domain_cascade(
        &mut procs,
        &mut threads,
        &mut preauth,
        &mut fbufs,
        &mut mem,
        Some(&mut hw),
        ph,
        1,
        -9,
    );
    assert!(rep.is_ok());
    assert_eq!(drivers.live_count(), 0);
    assert_eq!(accel.live_count(), 0);
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
// ALLOW_REASON: O(1) deterministic CRC32C word-slice stub matches `stub_crc32c_abi` for structural BDF/seal invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
fn kani_device_inventory_bdf_uniqueness_and_seal() {
    use os_abi::constants::BUS_KIND_PCIE_ECAM;
    use os_abi::device_abi::DeviceDesc;
    use os_abi::error::KernelErrorCode;
    use os_tcb::objects::DeviceInventoryTable;

    let bdf: u32 = kani::any();
    kani::assume(bdf <= 0xFFFF);
    let mut inv = DeviceInventoryTable::<4>::new();
    let d1 = DeviceDesc {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: bdf,
        ..DeviceDesc::default()
    }
    .seal();
    assert!(inv.register_boot_device(d1).is_ok());
    let dup = DeviceDesc {
        device_uid: 2,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: bdf,
        ..DeviceDesc::default()
    }
    .seal();
    assert_eq!(
        inv.register_boot_device(dup),
        Err(KernelErrorCode::ProviderConflict)
    );
    inv.seal_boot_inventory();
    let d3 = DeviceDesc {
        device_uid: 3,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: bdf ^ 1,
        ..DeviceDesc::default()
    }
    .seal();
    assert_eq!(
        inv.register_boot_device(d3),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[kani::proof]
#[kani::unwind(12)]
// ALLOW_REASON: Sound deterministic CRC32C stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
// ALLOW_REASON: Sound deterministic CRC32C words14 stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(
    os_abi::codec::crc32c_words14_seeded,
    crate::stub_crc32c_words14_seeded
)]
fn kani_passthrough_grant_admission_and_owner_revoke() {
    use os_abi::device_abi::DriverClassId;
    use os_abi::driver_ports::DeviceAdmissionVerdict;
    use os_abi::error::KernelErrorCode;
    use os_abi::passthrough_abi::PassthroughMode;
    use os_tcb::cspace::CapSpace;
    use os_tcb::mm::{CommitPolicy, MemoryCommitController};
    use os_tcb::objects::{
        AccelAuthorityTable, DriverAuthorityTable, DriverPassthroughTable, FixedBufTable,
    };
    use os_tcb::preauth::PreAuthLaneTable;
    use os_tcb::sched::{
        DomainHwTeardownCtx, ProcSpawnSpec, ProcessArena, ThreadArena, teardown_domain_cascade,
    };

    let admitted: u8 = kani::any();
    let v_epoch: u64 = kani::any();
    let active_epoch: u64 = kani::any();
    kani::assume(
        admitted <= 1 && v_epoch >= 1 && v_epoch <= 4 && active_epoch >= 1 && active_epoch <= 4,
    );

    let verdict = DeviceAdmissionVerdict {
        admitted,
        policy_epoch: v_epoch,
        device_uid: 90,
        approved_dma_mb: 8,
        audit_seq: 1,
        ..DeviceAdmissionVerdict::empty()
    }
    .seal();
    let mut pt = DriverPassthroughTable::<2>::new();
    let res = pt.bind_mediated_passthrough(
        90,
        7,
        DriverClassId::FIRMWARE_PLATFORM,
        &verdict,
        active_epoch,
        PassthroughMode::KernelMediated,
        0,
    );
    if admitted == 0 {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
        assert_eq!(pt.live_count(), 0);
        return;
    }
    if v_epoch < active_epoch {
        assert_eq!(res, Err(KernelErrorCode::InvalidGeneration));
        assert_eq!(pt.live_count(), 0);
        return;
    }
    assert!(res.is_ok());
    assert_eq!(pt.live_count(), 1);

    let mut procs = ProcessArena::<2>::new();
    let mut threads = ThreadArena::<2>::new();
    let mut preauth = PreAuthLaneTable::<2>::new();
    let mut fbufs = FixedBufTable::<2>::new();
    let Ok(mut mem) = MemoryCommitController::<2, 2, 2>::new(16, CommitPolicy::StrictNoOvercommit)
    else {
        return;
    };
    let mut drivers = DriverAuthorityTable::<2>::new();
    let mut accel = AccelAuthorityTable::<2>::new();
    let mut cspace = CapSpace::<2, 2>::new();
    let mut arch = KaniArch;
    let Ok(ph) = procs.spawn(&ProcSpawnSpec {
        vspace_id: 7,
        page_table_root_phys: 0x10_0000,
        domain_id: 7,
        asid: 1,
        active_sc_idx: 0,
        home_cpu: 0,
        prio: 4,
        parent: None,
        cspace_root_cap: 1,
        ipc_buffer_vaddr: 0,
        affinity_mask: 1,
    }) else {
        return;
    };
    let mut hw = DomainHwTeardownCtx {
        drivers: &mut drivers,
        accel: &mut accel,
        passthrough: Some(&mut pt),
        cspace: &mut cspace,
        arch: &mut arch,
    };
    let rep = teardown_domain_cascade(
        &mut procs,
        &mut threads,
        &mut preauth,
        &mut fbufs,
        &mut mem,
        Some(&mut hw),
        ph,
        1,
        -9,
    );
    assert!(matches!(rep, Ok(r) if r.passthrough_revoked == 1));
    assert_eq!(pt.live_count(), 0);
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_abi)]
// ALLOW_REASON: O(1) deterministic CRC32C word-slice stub matches `stub_crc32c_abi` for structural firmware-seal invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
fn kani_firmware_inventory_boot_seal_immutable() {
    use os_abi::constants::{ACPI_SIG_TPM2, SVC_FW_NODE_TPM2_TIS};
    use os_abi::error::KernelErrorCode;
    use os_abi::firmware_abi::FirmwareNodeDesc;
    use os_tcb::objects::FirmwareInventoryTable;

    let uid1: u32 = kani::any();
    let uid2: u32 = kani::any();
    kani::assume(uid1 >= 1 && uid1 <= 16 && uid2 >= 1 && uid2 <= 16 && uid1 != uid2);

    let mut fw = FirmwareInventoryTable::<4>::new();
    let n1 = FirmwareNodeDesc {
        node_uid: uid1,
        node_kind: SVC_FW_NODE_TPM2_TIS,
        acpi_sig: *ACPI_SIG_TPM2,
        ..FirmwareNodeDesc::empty()
    }
    .seal();
    assert!(fw.register_boot_node(n1).is_ok());
    let ep_before = fw.firmware_epoch();
    fw.seal_boot_firmware();
    assert!(fw.is_boot_sealed());

    let n2 = FirmwareNodeDesc {
        node_uid: uid2,
        node_kind: SVC_FW_NODE_TPM2_TIS,
        acpi_sig: *ACPI_SIG_TPM2,
        ..FirmwareNodeDesc::empty()
    }
    .seal();
    assert_eq!(
        fw.register_boot_node(n2),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(fw.firmware_epoch(), ep_before);
    assert_eq!(fw.live_count(), 1);
}
