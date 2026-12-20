//! Integration contracts proving `os-svc-governance` bridges `maint-governance-core` and
//! `maint-data-core` losslessly into Ring 0 `os-tcb` without contaminating host crates.

use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
use maint_governance_core::merkle::Hash32;
use maint_governance_core::{
    AccessTier, GovernancePresetId, PolicyChangeVerdict, SecurityGovernanceProfileV4,
};
use os_abi::audit::MacAuditEntry;
use os_abi::error::KernelErrorCode;
use os_svc_governance::{
    AuditCommitOutcome, DurableAuditSinkPort, Ring1AuditMerkleBridge, apply_zns_hint_to_meta,
    compile_profile_to_ring0, object_meta_to_zns_hint, verify_anti_downgrade_dual,
    verify_meta_hint_consistency,
};
use os_tcb::governance::{PolicyDelta, PolicyState, SeqMacAuditRing, check_anti_downgrade};

#[test]
fn all_four_governance_presets_lower_and_load_into_ring0_policy_state() {
    for preset in GovernancePresetId::ALL {
        let profile = SecurityGovernanceProfileV4::from_preset(preset);
        let lowered = compile_profile_to_ring0(&profile, 1);
        assert!(lowered.is_ok(), "preset {preset:?} failed: {lowered:?}");
        if let Ok((compiled, desc)) = lowered {
            assert_eq!(compiled.policy_epoch, 1);
            let ring0_state = PolicyState::from_desc(desc, 1);
            assert!(ring0_state.is_ok(), "Ring 0 rejected preset {preset:?}");
        }
    }
}

#[test]
fn differential_anti_downgrade_equivalence_ring1_vs_ring0() {
    let base = SecurityGovernanceProfileV4::from_preset(GovernancePresetId::MicrokernelMinimal);
    let Ok((active_r1, base_desc)) = compile_profile_to_ring0(&base, 1) else {
        std::process::exit(101);
    };
    let Ok(active_r0) = PolicyState::from_desc(base_desc, 1) else {
        std::process::exit(101);
    };

    // 1. Equal policy -> Equal in both Ring 1 and Ring 0.
    let eq_r1 = verify_anti_downgrade_dual(&active_r1, &base);
    assert!(matches!(eq_r1, Ok((PolicyChangeVerdict::Equal, _))));
    if let Ok((_, eq_desc)) = eq_r1 {
        assert_eq!(
            check_anti_downgrade(&active_r0, &eq_desc),
            Ok(PolicyDelta::Equal)
        );
    }

    // 2. Tightened policy (shorter TTL + extra protected prefix) -> Tightened in both.
    let mut tight = base.clone();
    tight.default_permit_ttl_secs = 15;
    tight
        .protected_uri_prefixes
        .push("kern.vfs://secrets".to_owned());
    let tight_r1 = verify_anti_downgrade_dual(&active_r1, &tight);
    assert!(matches!(tight_r1, Ok((PolicyChangeVerdict::Tightened, _))));
    if let Ok((_, tight_desc)) = tight_r1 {
        assert_eq!(
            check_anti_downgrade(&active_r0, &tight_desc),
            Ok(PolicyDelta::Tightened)
        );
    }

    // 3. Downgrade attacks (longer TTL, raised tier, dropped protected prefix) -> rejected by BOTH!
    let mut bad_ttl = base.clone();
    bad_ttl.default_permit_ttl_secs = 60;
    assert!(verify_anti_downgrade_dual(&active_r1, &bad_ttl).is_err());
    if let Ok((_, bad_desc)) = compile_profile_to_ring0(&bad_ttl, 2) {
        assert_eq!(
            check_anti_downgrade(&active_r0, &bad_desc),
            Err(KernelErrorCode::PolicyDowngradeDenied)
        );
    }

    let mut bad_tier = base;
    bad_tier.principal_ceilings[0].max_tier = AccessTier::ElevatedSystem;
    assert!(verify_anti_downgrade_dual(&active_r1, &bad_tier).is_err());
    if let Ok((_, bad_desc)) = compile_profile_to_ring0(&bad_tier, 2) {
        assert_eq!(
            check_anti_downgrade(&active_r0, &bad_desc),
            Err(KernelErrorCode::PolicyDowngradeDenied)
        );
    }
}

#[test]
fn object_meta_to_zns_hint_bridge_roundtrip_and_tamper_rejection() {
    let mut meta = ObjectMetaV1 {
        blake3_oid: [0xAB; 32],
        owner_principal_hash: 0xDEAD_BEEF,
        schema_id: 42,
        byte_len: 8192,
        created_epoch_secs: 1000,
        ttl_epoch_secs: 2000,
        gen_epoch: 3,
        placement: ZnsPlacementHint {
            placement_handle: ObjectMetaV1::recommended_placement_handle(
                ReplicaTier::R2Dual,
                ObjectMutability::ImmutableCas,
                true,
            ),
            replica_tier: ReplicaTier::R2Dual,
            mutability: ObjectMutability::ImmutableCas,
        },
    };
    let Ok(mut hint) = object_meta_to_zns_hint(&meta, 7) else {
        std::process::exit(101);
    };
    assert_eq!(verify_meta_hint_consistency(&meta, &hint), Ok(()));
    assert_eq!(apply_zns_hint_to_meta(&mut meta, &hint), Ok(7));
    hint.zone_hint = 9;
    assert_eq!(hint.validate(), Err(KernelErrorCode::InvalidCrc));
}

#[derive(Default)]
struct MockDurableSink {
    fail_next: bool,
    commits: usize,
    last_root: Hash32,
}

impl DurableAuditSinkPort for MockDurableSink {
    fn commit_durable_batch(
        &mut self,
        _boot_generation: u64,
        _stream_id: u32,
        _batch_id: u64,
        _entries: &[MacAuditEntry],
        merkle_root: &Hash32,
    ) -> Result<(), KernelErrorCode> {
        if self.fail_next {
            self.fail_next = false;
            return Err(KernelErrorCode::Suspended);
        }
        self.commits += 1;
        self.last_root = *merkle_root;
        Ok(())
    }
}

#[test]
fn ring1_audit_merkle_bridge_durable_before_ack_and_idempotent_replay() {
    let mut ring: SeqMacAuditRing<8> = SeqMacAuditRing::new_configured([0x99; 32], 77, 2, 2);
    for i in 0..4u32 {
        assert!(
            ring.append(1, 0x0501 + i, 1, 0, 1, [i as u8; 16], [3; 16])
                .is_ok()
        );
    }
    let mut batch = [MacAuditEntry::default(); 4];
    let Some(lease) = ring.borrow_batch(&mut batch) else {
        std::process::exit(101);
    };
    let mut bridge = Ring1AuditMerkleBridge::new(77, 2);
    let mut sink = MockDurableSink {
        fail_next: true,
        commits: 0,
        last_root: [0; 32],
    };

    // Crash during durable sink commit: bridge frontier MUST NOT advance and Ring 0 stays pinned.
    let err = bridge.ingest_and_commit_batch(
        lease.boot_generation,
        lease.stream_id,
        lease.batch_id,
        &batch[..lease.count],
        &mut sink,
        |entries| ring.verify_batch_lease(&lease, entries),
    );
    assert_eq!(err, Err(KernelErrorCode::Suspended));
    assert_eq!(bridge.tree_size(), 0);
    assert_eq!(ring.unsealed_len(), 4);

    // Retry succeeds durably, seals 4 RFC 6962 leaves, and issues ACK receipt.
    let ok = bridge.ingest_and_commit_batch(
        lease.boot_generation,
        lease.stream_id,
        lease.batch_id,
        &batch[..lease.count],
        &mut sink,
        |entries| ring.verify_batch_lease(&lease, entries),
    );
    assert!(matches!(ok, Ok(AuditCommitOutcome::Committed(_))));
    assert_eq!(bridge.tree_size(), 4);
    assert_eq!(sink.commits, 1);

    // Duplicate delivery (before Ring 0 saw ACK) returns DuplicateAck without double-inserting leaves.
    let dup = bridge.ingest_and_commit_batch(
        lease.boot_generation,
        lease.stream_id,
        lease.batch_id,
        &batch[..lease.count],
        &mut sink,
        |entries| ring.verify_batch_lease(&lease, entries),
    );
    assert!(matches!(dup, Ok(AuditCommitOutcome::DuplicateAck(_))));
    assert_eq!(bridge.tree_size(), 4);
    assert_eq!(sink.commits, 1);

    // Only now Ring 0 releases the 4 audit slots.
    assert_eq!(ring.ack_batch_checked(&lease), Ok(4));
    assert_eq!(ring.unsealed_len(), 0);
}
