//! Shard 2 Kani symbolic proofs: host `maint-governance-core` gates & URI boundary proofs.

use maint_governance_core::{
    AccessTier, ApprovalFlags, BlastRadiusBudget, PolicyEffect, check_dry_run_plan_gate,
    check_mutation_approval_gate, check_precondition_etag_hash_matches, uri_within_prefix,
};

#[kani::proof]
#[kani::unwind(16)]
fn kani_kernel_approval_and_dry_run_gate_partition() {
    let tier_bits: u8 = kani::any();
    kani::assume(tier_bits <= 3);
    let tier = match tier_bits {
        0 => AccessTier::ReadOnly,
        1 => AccessTier::ReversibleLocal,
        2 => AccessTier::ElevatedSystem,
        _ => AccessTier::ElevatedBatch,
    };
    let req = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let session = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let execute = check_mutation_approval_gate(tier, req, session);
    let plan_only = check_dry_run_plan_gate(tier, req, session);
    if matches!(tier, AccessTier::ReadOnly) {
        assert!(execute);
        assert!(!plan_only);
    } else {
        assert!(!(execute && plan_only));
        assert!(plan_only == (req.dry_run || session.dry_run));
        assert!(execute == (!req.dry_run && req.approve && !session.dry_run && session.approve));
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_uri_prefix_containment_boundary() {
    let p_len: usize = kani::any();
    let c_len: usize = kani::any();
    kani::assume(p_len <= 6);
    kani::assume(c_len <= 8);

    let mut p_buf = [b'a'; 6];
    let mut c_buf = [b'a'; 8];
    let mut i = 0usize;
    while i < p_len {
        let b: u8 = kani::any();
        kani::assume(b == b'a' || b == b'b' || b == b'/' || b == b'-');
        p_buf[i] = b;
        i += 1;
    }
    let mut j = 0usize;
    while j < c_len {
        let b: u8 = kani::any();
        kani::assume(b == b'a' || b == b'b' || b == b'/' || b == b'-');
        c_buf[j] = b;
        j += 1;
    }
    let Ok(prefix) = core::str::from_utf8(&p_buf[..p_len]) else {
        return;
    };
    let Ok(candidate) = core::str::from_utf8(&c_buf[..c_len]) else {
        return;
    };

    let matched = uri_within_prefix(prefix, candidate);
    if p_len == 0 || c_len == 0 || c_len < p_len {
        assert!(!matched);
    }
    if matched {
        let pb = prefix.as_bytes();
        let cb = candidate.as_bytes();
        assert!(cb.len() >= pb.len());
        let mut k = 0usize;
        while k < pb.len() {
            assert!(cb[k] == pb[k]);
            k += 1;
        }
        assert!(cb.len() == pb.len() || pb[pb.len() - 1] == b'/' || cb[pb.len()] == b'/');
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_blast_radius_budget_subsumption_preorder() {
    let a = BlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let b = BlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let c = BlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    // Reflexivity
    assert!(a.is_subsumed_by(&a));
    // Transitivity
    if a.is_subsumed_by(&b) && b.is_subsumed_by(&c) {
        assert!(a.is_subsumed_by(&c));
    }
    // Monotonicity with allows_detailed
    let targets: usize = kani::any();
    let bytes: u64 = kani::any();
    let deletes: usize = kani::any();
    let subprocs: u32 = kani::any();
    if a.is_subsumed_by(&b) && a.allows_detailed(targets, bytes, deletes, subprocs) {
        assert!(b.allows_detailed(targets, bytes, deletes, subprocs));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_kleene_forbid_overrides_and_etag_hash_laws() {
    let to_effect = |b: u8| match b {
        0 => PolicyEffect::Allow,
        1 => PolicyEffect::Deny,
        _ => PolicyEffect::Indeterminate,
    };
    let a_b: u8 = kani::any();
    let b_b: u8 = kani::any();
    let c_b: u8 = kani::any();
    kani::assume(a_b <= 2 && b_b <= 2 && c_b <= 2);
    let a = to_effect(a_b);
    let b = to_effect(b_b);
    let c = to_effect(c_b);

    // Commutativity, associativity, and Deny-absorbs-all law.
    assert!(a.combine_forbid_overrides(b) == b.combine_forbid_overrides(a));
    assert!(
        a.combine_forbid_overrides(b).combine_forbid_overrides(c)
            == a.combine_forbid_overrides(b.combine_forbid_overrides(c))
    );
    assert!(a.combine_forbid_overrides(PolicyEffect::Deny) == PolicyEffect::Deny);
    assert!(
        a.combine_forbid_overrides(b).is_explicit_allow()
            == (a == PolicyEffect::Allow && b == PolicyEffect::Allow)
    );

    // CAS ETag hash law: non-zero expected hash requires exact match.
    let expected: u64 = kani::any();
    let actual: u64 = kani::any();
    let ok = check_precondition_etag_hash_matches(expected, actual);
    assert!(ok == (expected == 0 || expected == actual));
}
