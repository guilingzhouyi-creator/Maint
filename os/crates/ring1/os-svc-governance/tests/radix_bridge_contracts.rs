//! Wave W5 tests for whitelisted host `maint-primitives` / `maint-governance-core` reuse
//! behind `feature = "alloc-bridge"` (`KleenePrefixPolicy`, `BinaryFuse8`, `FlatMerkleTree`).

#![cfg(feature = "alloc-bridge")]

use maint_governance_core::{GovernancePresetId, SecurityGovernanceProfileV4};
use maint_primitives::KleeneVerdict;
use os_svc_governance::{AuditInclusionSlab, CompiledUriPrefixPolicy, RevocationPrefilter};

#[test]
fn w5_governance_kleene_radix_revocation_fuse_and_flat_merkle_contracts() {
    // 1. Kleene Forbid-Overrides-Permit + compile_and_lower to Ring 0 StaticPolicyDescV2.
    let mut profile =
        SecurityGovernanceProfileV4::from_preset(GovernancePresetId::MicrokernelMinimal);
    profile
        .allowed_mutation_uri_prefixes
        .push("kern.vfs://work".to_owned());
    profile
        .protected_uri_prefixes
        .push("kern.vfs://work/secrets".to_owned());

    let compiled = CompiledUriPrefixPolicy::compile_and_lower(&profile, 2).ok();
    assert!(compiled.is_some());
    if let Some((radix, desc)) = compiled {
        assert_eq!(desc.validate(), Ok(()));
        assert_eq!(
            radix.evaluate("kern.vfs://work/build/out"),
            KleeneVerdict::Allow
        );
        assert_eq!(
            radix.evaluate("kern.vfs://work/secrets/key"),
            KleeneVerdict::Deny
        );
        assert!(radix.is_protected("kern.vfs://work/secrets/key"));
        assert_eq!(
            radix.evaluate("kern.vfs://other/x"),
            KleeneVerdict::Unmatched
        );
    }

    // 2. BinaryFuse8 revocation/denylist prefilter (zero false negatives).
    let revoked: Vec<u64> = (10u64..=200).step_by(3).collect();
    let pref = RevocationPrefilter::build(&revoked).ok();
    assert!(pref.is_some());
    if let Some(p) = pref {
        for &id in &revoked {
            assert!(p.may_be_revoked(id));
        }
        let mut fp = 0usize;
        for probe in 50_000u64..51_000 {
            if p.may_be_revoked(probe) {
                fp += 1;
            }
        }
        assert!(fp < 20, "unexpectedly high revocation FP count: {fp}");
    }

    // 3. FlatMerkleTree RFC 6962 inclusion proof + tamper rejection.
    let entries: [&[u8]; 5] = [b"audit-1", b"audit-2", b"audit-3", b"audit-4", b"audit-5"];
    let slab = AuditInclusionSlab::from_raw_entries(&entries);
    assert_eq!(slab.leaf_count(), 5);
    assert_ne!(slab.root(), [0u8; 32]);
    for (idx, entry) in entries.iter().enumerate() {
        let proof = slab.prove(idx);
        assert!(proof.is_some());
        if let Some(pr) = proof {
            assert!(AuditInclusionSlab::verify(entry, &pr));
            assert!(!AuditInclusionSlab::verify(b"tampered", &pr));
        }
    }
    assert!(slab.prove(5).is_none());
}
