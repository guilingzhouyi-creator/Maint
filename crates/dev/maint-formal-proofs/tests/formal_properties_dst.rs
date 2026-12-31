//! Migrated deterministic property & DST suites from `formal_proofs.rs` across primitives, core, data, and governance.

use maint_core::ClockPort;
use maint_core::config::Policy;
use maint_core::config::prefix_trie::PathPrefixTrie;
use maint_core::lifecycle::{
    CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, DagNodeInput, DependencyDag,
    DependencyKind, DependencySpec, ManagedUnitKind,
};
use maint_core::pool::ConfigSnapshotCache;
use maint_core::redaction::redact_text_cow;
use maint_core::utc_time::{UtcTimestamp, parse_rfc3339};
use maint_core::{AccessTier, ExecutionContext, ExposurePolicy};
use maint_data::atomic_json::AtomicJsonStore;
use maint_data::framing::{decode_framed_records_recovering, encode_framed_record};
use maint_data::lkg_ring::SnapshotRingStore;
use maint_governance::{
    BlastRadiusBudget, GovernanceKernel, GovernanceRequest, IdempotencyLedger, IdempotencyLookup,
    OcapAuthorizationMeta, PrincipalContext, PrincipalKind, canonical_args_sha256,
    compute_governance_merkle_head, governance_decisions_path, verify_governance_ledger_chain,
};
use maint_primitives::bounds::OptF32;
use maint_primitives::radix_rules::CidrPrefix;
use maint_primitives::stats::{DdSketch, EwmaTracker};
use maint_testkit::{FaultInjectFs, FaultSchedule, VirtualClock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_alnum(&mut self, len: usize) -> String {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = self.gen_range(ALPHA.len());
            s.push(char::from(ALPHA[idx]));
        }
        s
    }
}

fn prop_cases() -> usize {
    std::env::var("MAINT_PROP_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .map_or(256, |n| n.clamp(32, 4096))
}

#[test]
fn prop_ddsketch_quantile_monotonic_and_merge_count_conservation() {
    let mut rng = SplitMix64::new(0x3130_0001);
    for _ in 0..32 {
        let mut a = DdSketch::new(0.02);
        let mut b = DdSketch::new(0.02);
        for _ in 0..24 {
            let va = ((rng.next_u64() % 10_000) as f64) * 0.1;
            let vb = ((rng.next_u64() % 10_000) as f64) * 0.1;
            a.add(va);
            b.add(vb);
        }
        let expected_count = a.count() + b.count();
        assert!(a.merge(&b).is_ok());
        assert_eq!(a.count(), expected_count);
        let q10 = a.quantile(0.10).unwrap_or(0.0);
        let q50 = a.quantile(0.50).unwrap_or(0.0);
        let q95 = a.quantile(0.95).unwrap_or(0.0);
        let q99 = a.quantile(0.99).unwrap_or(0.0);
        assert!(q10 <= q50 && q50 <= q95 && q95 <= q99);
    }
}

#[test]
fn prop_ewma_tracker_non_negative_variance_and_finite_guard() {
    let mut rng = SplitMix64::new(0x3130_0002);
    let mut tracker = EwmaTracker::new(0.25);
    assert!(tracker.observe(f64::NAN).is_none());
    assert!(tracker.observe(f64::INFINITY).is_none());
    for _ in 0..64 {
        let sample = ((rng.next_u64() % 5000) as f64) - 2500.0;
        let st = tracker.observe(sample);
        assert!(st.is_some());
        if let Some(s) = st {
            assert!(s.mean.is_finite());
            assert!(s.std_dev.is_finite() && s.std_dev >= 0.0);
            assert!(s.z_score.is_finite());
        }
    }
}

#[test]
fn prop_cidr_invalid_prefix_lengths_never_panic_and_opt_f32_nan_safe() {
    for plen in [33u8, 64, 129, 255] {
        let bad4 = CidrPrefix::V4 {
            net: 0x0A00_0001,
            prefix_len: plen,
        };
        assert!(!bad4.contains(&bad4));
        let bad6 = CidrPrefix::V6 {
            net: 1,
            prefix_len: plen.max(129),
        };
        assert!(!bad6.contains(&bad6));
    }
    assert!(OptF32::from_f32(f32::NAN).is_none());
    assert_eq!(OptF32::from_f32(-0.0).get_f32(), Some(-0.0));
}

#[test]
fn prop_prefix_trie_monotonic_and_zero_bypass() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0001);
    let bases = [
        "C:\\Windows".to_owned(),
        "C:\\Program Files".to_owned(),
        "C:\\Maintenance".to_owned(),
    ];
    let trie = PathPrefixTrie::compile(&bases);
    let cases = prop_cases();
    for _ in 0..cases {
        let root = &bases[rng.gen_range(bases.len())];
        let depth = 1 + rng.gen_range(4);
        let mut p = if rng.gen_range(2) == 0 {
            format!("\\\\?\\{root}")
        } else {
            root.clone()
        };
        if rng.gen_range(2) == 0 {
            p = p.to_ascii_lowercase();
        } else if rng.gen_range(2) == 0 {
            p = p.to_ascii_uppercase();
        }
        let sep = if rng.gen_range(2) == 0 { "\\" } else { "/" };
        for _ in 0..depth {
            p.push_str(sep);
            let seg_len = 1 + rng.gen_range(10);
            p.push_str(&rng.gen_alnum(seg_len));
        }
        assert!(
            trie.contains_or_is_descendant(Path::new(&p)),
            "protected descendant bypassed PathPrefixTrie: `{p}`"
        );
        let sibling = format!("{root}_extra\\{}", rng.gen_alnum(6));
        assert!(
            !trie.contains_or_is_descendant(Path::new(&sibling)),
            "sibling directory falsely matched PathPrefixTrie: `{sibling}`"
        );
    }
}

#[test]
fn prop_redact_text_idempotent_and_zero_secret_leak() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0002);
    let cases = prop_cases();
    for _ in 0..cases {
        let tok_len = 28 + rng.gen_range(24);
        let tok = rng.gen_alnum(tok_len);
        let kind = rng.gen_range(3);
        let sample = match kind {
            0 => format!("Authorization: Bearer {tok} status=200"),
            1 => format!("token=sk-{tok} env=prod"),
            _ => format!("ghp_{tok} done"),
        };
        let once = redact_text_cow(&sample).into_owned();
        let twice = redact_text_cow(&once).into_owned();
        assert_eq!(once, twice, "redact_text_cow must be idempotent");
        assert!(
            !once.contains(&tok),
            "raw secret leaked after redaction (kind={kind}, input_len={}, output_len={})",
            sample.len(),
            once.len()
        );
    }
}

#[test]
fn prop_config_snapshot_cache_monotonic_generation() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0003);
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let cfg_file = td.path().join("sample.json");
    assert!(std::fs::write(&cfg_file, "{}\n").is_ok());

    let cache: ConfigSnapshotCache<u64> = ConfigSnapshotCache::new(8);
    let mut last_gen = 0u64;
    let cases = prop_cases();
    for step in 0..cases {
        let op = rng.gen_range(3);
        if op == 0 {
            cache.invalidate(&cfg_file);
        } else {
            let res =
                cache.get_or_load_with(&cfg_file, &[cfg_file.as_path()], false, || Ok(step as u64));
            assert!(res.is_ok());
            if let Ok(snap) = res {
                assert!(snap.generation >= last_gen);
                last_gen = snap.generation;
            }
        }
    }
}

#[test]
fn prop_circuit_breaker_and_dag_invariants() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0004);
    let policy = CircuitBreakerPolicyCfg {
        enabled: true,
        failure_threshold: 3,
        cooldown_base_sec: 10,
        cooldown_max_sec: 80,
        backoff_factor: 2,
        half_open_success_threshold: 2,
        success_reset_sec: 60,
        jitter_pct: 0,
    };
    let mut cb = CircuitBreaker::default();
    let mut now = 1_000u64;
    let cases = prop_cases();
    for _ in 0..cases {
        now = now.saturating_add(1 + (rng.gen_range(25) as u64));
        let allow = cb.allow_attempt(&policy, now);
        if !allow {
            assert_eq!(cb.state, CircuitStateKind::Open);
            continue;
        }
        if rng.gen_range(2) == 0 {
            let _ = cb.record_failure(&policy, now, rng.next_u64());
            assert!(cb.consecutive_failures >= 1);
        } else {
            let _ = cb.record_success(&policy, now);
            assert_eq!(cb.consecutive_failures, 0);
        }
    }

    for n in 2..=8usize {
        let mut nodes = Vec::with_capacity(n);
        for i in 0..n {
            let next = (i + 1) % n;
            nodes.push(DagNodeInput {
                id: format!("unit-{i}"),
                kind: ManagedUnitKind::Companion,
                owner: "test".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy {
                        id: format!("unit-{next}"),
                    },
                    required: true,
                    startup_only: false,
                }],
            });
        }
        assert!(DependencyDag::build(&nodes).is_err());
    }
}

#[test]
fn prop_utc_time_civil_calendar_bijection() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0005);
    const MAX_SECS: u64 = 4_102_444_799;
    let cases = prop_cases();
    for _ in 0..cases {
        let secs = (rng.next_u64() % MAX_SECS) as i64;
        let ts = UtcTimestamp::from_secs(secs);
        let iso = ts.to_iso_z();
        let parsed = parse_rfc3339(&iso);
        assert_eq!(parsed.map(UtcTimestamp::timestamp), Some(secs));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SimConfigDoc {
    rev: u32,
    tag: String,
}

#[test]
fn dst_lkg_ring_and_atomic_json_200_seeds() {
    let ring = SnapshotRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "policy", 3);
    let atomic = AtomicJsonStore::<SimConfigDoc>::new(PathBuf::from("/sim/state/doc.json"));

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 6;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    for seed in 1..=MAX_SEEDS {
        let fs = FaultInjectFs::new(FaultSchedule {
            seed,
            torn_write_pct: 35,
            bitflip_pct: 0,
            io_denied_pct: 20,
        });
        let mut initialized_lkg = false;
        let mut initialized_atomic = false;

        for rev in 1..=12_u32 {
            let doc = SimConfigDoc {
                rev,
                tag: format!("seed-{seed}-rev-{rev}"),
            };
            if ring.commit_with_fs(&fs, &doc).is_ok() {
                initialized_lkg = true;
            }
            if initialized_lkg {
                let loaded = ring.load_latest_valid_with_fs(&fs);
                assert!(loaded.is_some());
                if let Some(v) = loaded {
                    assert!(v.rev >= 1 && v.rev <= rev);
                }
            }
            if atomic.save_with_fs(&fs, &doc).is_ok() {
                initialized_atomic = true;
            }
            if initialized_atomic {
                let loaded = atomic.load_optional_with_fs(&fs);
                assert!(loaded.is_some());
                if let Some(v) = loaded {
                    assert!(v.rev >= 1 && v.rev <= rev);
                }
            }
        }
    }
}

#[test]
fn dst_lkg_ring_recovers_previous_generation_under_primary_bitflip() {
    let ring = SnapshotRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "network", 3);
    let fs = FaultInjectFs::new(FaultSchedule::clean(7));
    assert!(
        ring.commit_with_fs(
            &fs,
            &SimConfigDoc {
                rev: 1,
                tag: "v1".to_owned()
            }
        )
        .is_ok()
    );
    assert!(
        ring.commit_with_fs(
            &fs,
            &SimConfigDoc {
                rev: 2,
                tag: "v2".to_owned()
            }
        )
        .is_ok()
    );
    assert!(
        fs.write_raw(&ring.latest_path(), b"{corrupted-by-bitflip")
            .is_ok()
    );
    assert_eq!(ring.load_latest_valid_with_fs(&fs).map(|d| d.rev), Some(1));
}

#[test]
fn fuzz_seed_regression_smoke() {
    let valid = encode_framed_record(1, br#"{"ok":true}"#).unwrap_or_default();
    let seeds: &[&[u8]] = &[
        b"",
        b"MFR",
        b"MFR1\x00\x00\x01\x00\xff\xff\xff\xff",
        b"BAD!\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        &valid,
    ];
    for seed in seeds {
        let rec = decode_framed_records_recovering(seed);
        assert_eq!(
            rec.valid_prefix_bytes + rec.truncated_tail_bytes,
            seed.len()
        );
    }
}

fn authorize_test_standalone(
    policy: &Policy,
    out_dir: Option<&std::path::Path>,
    req: &GovernanceRequest<'_>,
) -> maint_core::error::Result<maint_governance::GovernancePermit> {
    let ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: req.required_tier,
            dry_run: req.dry_run,
            approve: req.approve,
            ..Default::default()
        },
        None,
    );
    let ledger = out_dir.map(governance_decisions_path);
    GovernanceKernel::authorize_with_runtime(
        &ctx,
        policy,
        ledger.as_deref(),
        req,
        &OcapAuthorizationMeta::default(),
        &policy.governance_runtime,
    )
}

#[test]
fn prop_governance_never_mints_permit_when_dry_run_or_unapproved() {
    let policy = Policy::default();
    let mut rng = SplitMix64::new(0x3000_0001);
    let tiers = [AccessTier::ReversibleLocal, AccessTier::ElevatedSystem];
    for i in 0..120 {
        let tier = tiers[(rng.next_u64() as usize) % tiers.len()];
        let (dry_run, approve) = match i % 3 {
            0 => (true, false),
            1 => (true, true),
            _ => (false, false),
        };
        let expect_ok = dry_run;
        let req = GovernanceRequest {
            op_id: "prop-op",
            action_name: "prop.mutate",
            required_tier: tier,
            dry_run,
            approve,
            target_paths: &[],
            requires_safelist: false,
            requires_delete_tree_guard: false,
        };
        assert_eq!(
            authorize_test_standalone(&policy, None, &req).is_ok(),
            expect_ok,
            "dry-run mints plan-only; unapproved T1/T2 fails closed"
        );
    }
}

#[test]
fn prop_governance_rejects_protected_paths_and_variants() {
    let policy = Policy {
        protected_prefixes: vec![
            r"C:\Windows".to_owned(),
            r"C:\Program Files".to_owned(),
            r"D:\ProtectedArchive".to_owned(),
        ],
        ..Default::default()
    };
    let hostile = [
        r"C:\Windows\System32\cmd.exe",
        r"c:/windows/system32/drivers",
        r"\\?\C:\Windows\Temp",
        r"C:\Program Files\Common Files",
        r"D:\ProtectedArchive\archive.zip",
        r"d:/protectedarchive/sub/file.bin",
        r"C:\",
    ];
    for raw in hostile {
        let targets = [PathBuf::from(raw)];
        let req = GovernanceRequest {
            op_id: "prop-prot",
            action_name: "clean.delete",
            required_tier: AccessTier::ElevatedSystem,
            dry_run: false,
            approve: true,
            target_paths: &targets,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        assert!(authorize_test_standalone(&policy, None, &req).is_err());
    }
}

#[test]
fn governance_ledger_hash_chain_verifies_and_detects_tampering() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let safe_target = [td.path().join("quarantine").join("plan-20261201T000000Z-1")];
    let allow_req = GovernanceRequest {
        op_id: "op-allow-1",
        action_name: "plan.purge",
        required_tier: AccessTier::ElevatedSystem,
        dry_run: false,
        approve: true,
        target_paths: &safe_target,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    assert!(authorize_test_standalone(&policy, Some(td.path()), &allow_req).is_ok());

    let deny_req = GovernanceRequest {
        op_id: "op-deny-2",
        action_name: "plan.purge",
        required_tier: AccessTier::ElevatedSystem,
        dry_run: false,
        approve: false,
        target_paths: &safe_target,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    assert!(authorize_test_standalone(&policy, Some(td.path()), &deny_req).is_err());

    let audit = verify_governance_ledger_chain(td.path());
    assert!(audit.ok);
    assert_eq!(audit.total_records, 2);

    let ledger_p = governance_decisions_path(td.path());
    let raw = std::fs::read_to_string(&ledger_p).unwrap_or_default();
    assert!(std::fs::write(&ledger_p, raw.replacen("\"DENY\"", "\"ALLOW\"", 1)).is_ok());
    let bad_audit = verify_governance_ledger_chain(td.path());
    assert!(!bad_audit.ok && bad_audit.tampered_hashes >= 1);
}

#[test]
fn linear_governance_permit_consume_once_enforces_action_and_merkle_checkpoint() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let req = GovernanceRequest {
        op_id: "op-linear-1",
        action_name: "clean",
        required_tier: AccessTier::ReversibleLocal,
        dry_run: false,
        approve: true,
        target_paths: &[],
        requires_safelist: true,
        requires_delete_tree_guard: false,
    };
    let first = authorize_test_standalone(&policy, Some(td.path()), &req);
    assert!(first.is_ok(), "expected permit");
    if let Ok(permit) = first {
        assert!(permit.consume_once("plan.apply").is_err());
    }
    if let Ok(permit) = authorize_test_standalone(&policy, Some(td.path()), &req) {
        assert!(permit.consume_once("clean").is_ok());
    }
    let head = compute_governance_merkle_head(td.path());
    assert_eq!(head.tree_size, 2);
    assert_eq!(head.root_hex.len(), 64);
}

#[test]
fn dst_permit_expiry_virtual_clock_and_tampered_ledger_fail_closed() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let req = GovernanceRequest {
        op_id: "op-dst-ttl-1",
        action_name: "clean",
        required_tier: AccessTier::ReversibleLocal,
        dry_run: false,
        approve: true,
        target_paths: &[],
        requires_safelist: true,
        requires_delete_tree_guard: false,
    };
    if let Ok(p) = authorize_test_standalone(&policy, Some(td.path()), &req) {
        let clk = VirtualClock::new(p.expires_at_epoch_sec());
        assert!(!p.is_expired_at(clk.now_utc().timestamp()));
        clk.advance_secs(1);
        assert!(p.is_expired_at(clk.now_utc().timestamp()));
        let _ = p.consume_once("clean");
    }
    let ledger_p = governance_decisions_path(td.path());
    let orig = std::fs::read(&ledger_p).unwrap_or_default();
    for probe_idx in [2usize, orig.len() / 2, orig.len().saturating_sub(3)] {
        let mut mutated = orig.clone();
        mutated[probe_idx] ^= 0x01;
        assert!(std::fs::write(&ledger_p, &mutated).is_ok());
        assert!(!verify_governance_ledger_chain(td.path()).ok);
    }
}

#[test]
fn ocap_attenuation_toctou_cas_idempotency_and_fail_closed_ledger() {
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let ctx = ExecutionContext::enter(
        None,
        None,
        None,
        ExposurePolicy {
            tier: AccessTier::ElevatedSystem,
            dry_run: false,
            approve: true,
            ..Default::default()
        },
        None,
    );
    let t1 = PathBuf::from(r"R:\sandbox\a");
    let t2 = PathBuf::from(r"R:\sandbox\b");
    let t_out = PathBuf::from(r"R:\sandbox\outside");
    let targets = [t1.clone(), t2];
    let args_hash = canonical_args_sha256("clean.apply", r#"{"targets":["a","b"]}"#);
    let req = GovernanceRequest {
        op_id: "op-ocap-1",
        action_name: "clean.apply",
        required_tier: AccessTier::ElevatedSystem,
        dry_run: false,
        approve: true,
        target_paths: &targets,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    let bad_cas = OcapAuthorizationMeta {
        principal: PrincipalContext {
            principal_id: "agent-main".to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            ..Default::default()
        },
        budget: BlastRadiusBudget::bounded(4, 1024 * 1024, 4),
        args_sha256: Some(&args_hash),
        precondition_etag: Some("etag-v1"),
        actual_etag: Some("etag-v2"),
        ..Default::default()
    };
    assert!(
        GovernanceKernel::authorize_with_runtime(
            &ctx,
            &policy,
            None,
            &req,
            &bad_cas,
            &policy.governance_runtime,
        )
        .is_err()
    );

    let over_budget = OcapAuthorizationMeta {
        budget: BlastRadiusBudget::bounded(1, 1024, 1),
        ..bad_cas.clone()
    };
    assert!(
        GovernanceKernel::authorize_with_runtime(
            &ctx,
            &policy,
            None,
            &req,
            &over_budget,
            &policy.governance_runtime,
        )
        .is_err()
    );

    let good_meta = OcapAuthorizationMeta {
        precondition_etag: Some("etag-v1"),
        actual_etag: Some("etag-v1"),
        idempotency_key: Some("idem-1"),
        ..bad_cas
    };
    if let Ok(p) = GovernanceKernel::authorize_with_runtime(
        &ctx,
        &policy,
        None,
        &req,
        &good_meta,
        &policy.governance_runtime,
    ) {
        assert!(
            p.attenuate(
                std::slice::from_ref(&t1),
                BlastRadiusBudget::bounded(8, 1024 * 1024, 4),
                30,
                "subagent-1",
            )
            .is_err()
        );
    }
    if let Ok(p) = GovernanceKernel::authorize_with_runtime(
        &ctx,
        &policy,
        None,
        &req,
        &good_meta,
        &policy.governance_runtime,
    ) {
        assert!(
            p.attenuate(
                std::slice::from_ref(&t_out),
                BlastRadiusBudget::bounded(1, 1024, 1),
                30,
                "subagent-1",
            )
            .is_err()
        );
    }
    if let Ok(p) = GovernanceKernel::authorize_with_runtime(
        &ctx,
        &policy,
        None,
        &req,
        &good_meta,
        &policy.governance_runtime,
    ) && let Ok(c) = p.attenuate(
        std::slice::from_ref(&t1),
        BlastRadiusBudget::bounded(1, 512 * 1024, 1),
        30,
        "subagent-1",
    ) {
        assert_eq!(c.principal().delegation_depth, 1);
        assert_eq!(c.principal().delegated_from.as_deref(), Some("agent-main"));
        if let Ok(r) = c.consume_for_execution("clean.apply", Some(&args_hash), Some(&t1)) {
            let kr = r.to_kernel_receipt("agent-main", 1_796_800_000);
            let mut idem = IdempotencyLedger::with_capacity(32);
            assert_eq!(idem.lookup("idem-1", &args_hash), IdempotencyLookup::Fresh);
            assert!(
                idem.record("idem-1".to_owned(), args_hash.clone(), kr.clone())
                    .is_ok()
            );
            assert_eq!(
                idem.lookup("idem-1", &args_hash),
                IdempotencyLookup::Replay(kr)
            );
            assert!(matches!(
                idem.lookup("idem-1", "different-hash"),
                IdempotencyLookup::Conflict { .. }
            ));
        }
    }
    if let Ok(td) = tempfile::tempdir() {
        let dir_as_file = td.path().join("cannot_write_dir_as_ledger");
        assert!(std::fs::create_dir_all(&dir_as_file).is_ok());
        assert!(
            GovernanceKernel::authorize_with_runtime(
                &ctx,
                &policy,
                Some(&dir_as_file),
                &req,
                &good_meta,
                &policy.governance_runtime,
            )
            .is_err()
        );
    }
}

#[test]
fn formal_kernel_wire_and_dedup_bounds_smoke() {
    use maint_governance_core::{AccessTier, ApprovalFlags, check_mutation_approval_gate};
    use maint_remediate::dedup::{EdgeCacheRecord, build_edge_bucket_bounds};

    assert!(!check_mutation_approval_gate(
        AccessTier::ReversibleLocal,
        ApprovalFlags {
            dry_run: true,
            approve: true
        },
        ApprovalFlags {
            dry_run: false,
            approve: true
        },
    ));

    let rec = EdgeCacheRecord {
        path_hash128: [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: 16,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    };
    let bounds = build_edge_bucket_bounds(&[rec]);
    assert_eq!(bounds[0], 0);
    assert_eq!(bounds[7], 0);
    assert_eq!(bounds[8], 1);
    assert_eq!(bounds[256], 1);
}
#[test]
fn miri_spsc_ring_cursor_wraparound_and_limited_writer_invariants() {
    use maint_primitives::ring_cursor::SpscCursorModel;
    use maint_protocol::LimitedStringWriter;

    let mut cursor = SpscCursorModel::<8>::from_raw(usize::MAX - 3, usize::MAX - 3);
    let mut seq = Vec::new();
    for i in 0..8usize {
        assert_eq!(
            cursor.try_push_slot(),
            Some((usize::MAX - 3).wrapping_add(i) & 7)
        );
        seq.push(i);
    }
    assert_eq!(cursor.try_push_slot(), None);
    for i in seq {
        assert_eq!(
            cursor.try_pop_slot(),
            Some((usize::MAX - 3).wrapping_add(i) & 7)
        );
    }
    assert!(cursor.is_empty());

    for max_b in 0..=16usize {
        let mut w = LimitedStringWriter::new(max_b);
        let sample = "RustOS🦀中文ASCII";
        let fit = w.push_str_bounded(sample);
        assert!(w.as_str().len() <= max_b);
        assert!(std::str::from_utf8(w.as_str().as_bytes()).is_ok());
        assert_eq!(fit, sample.len() <= max_b);
        assert!(sample.starts_with(w.as_str()));
    }
}

#[test]
fn dst_rolling_store_compact_and_crash_recovery_200_seeds() {
    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    for seed in 0..MAX_SEEDS {
        let mut rng = SplitMix64::new(0xD570_0001 ^ seed.wrapping_mul(0x9E37_79B9));
        let max_prev = 1 + rng.gen_range(12);
        let line_count = rng.gen_range(32);
        let mut buf = Vec::new();
        if rng.gen_range(3) == 0 {
            buf.extend_from_slice(b"\xEF\xBB\xBF");
        }
        for i in 0..line_count {
            let row = format!("{{\"seq\":{i},\"tag\":\"{}\"}}", rng.gen_alnum(6));
            buf.extend_from_slice(row.as_bytes());
            if i + 1 < line_count || rng.gen_range(2) == 0 {
                buf.push(b'\n');
            }
        }
        let (tail, kept) = maint_core::store::compact_tail_slice(&buf, max_prev);
        let expected_kept = line_count.min(max_prev);
        assert_eq!(kept, expected_kept, "seed={seed}");
        assert!(tail.len() <= buf.len(), "seed={seed}");
        if expected_kept > 0 {
            let text = std::str::from_utf8(tail).unwrap_or("");
            let last_expected = format!("\"seq\":{}", line_count - 1);
            assert!(text.contains(&last_expected), "seed={seed} lost latest row");
            assert_eq!(text.lines().count(), expected_kept, "seed={seed}");
        }
    }
}

#[test]
fn dst_mded06_bitflip_and_truncation_200_seeds() {
    use maint_remediate::dedup::{EdgeCacheRecord, parse_mded06_edge_cache, save_edge_cache};

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    let Ok(td) = tempfile::tempdir() else { return };
    let recs: Vec<EdgeCacheRecord> = (0u8..8)
        .map(|i| EdgeCacheRecord {
            path_hash128: [i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, i],
            len: u64::from(i) * 4096 + 128,
            mtime_ft: 1000 + i64::from(i),
            edge_blake3: [i.wrapping_add(0x11); 32],
        })
        .collect();
    let live_keys: maint_core::FastHashSet<[u8; 16]> =
        recs.iter().map(|r| r.path_hash128).collect();
    save_edge_cache(Some(td.path()), Vec::new(), recs.clone(), &live_keys);
    let cache_path = td
        .path()
        .join(maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN);
    let Ok(valid_bytes) = std::fs::read(&cache_path) else {
        return;
    };
    let clean = parse_mded06_edge_cache(&valid_bytes);
    assert_eq!(clean.len(), recs.len());

    for seed in 0..MAX_SEEDS {
        let mut rng = SplitMix64::new(0xD570_0002 ^ seed.wrapping_mul(0xBF58_476D));
        let mut mutated = valid_bytes.clone();
        if rng.gen_range(2) == 0 {
            // Single-bit flip anywhere in header, payload, or CRC32C trailer.
            let byte_idx = rng.gen_range(mutated.len());
            let bit = 1u8 << (rng.gen_range(8) as u8);
            mutated[byte_idx] ^= bit;
        } else {
            // Power-loss truncation at arbitrary byte offset.
            let cut = rng.gen_range(mutated.len());
            mutated.truncate(cut);
        }
        let recovered = parse_mded06_edge_cache(&mutated);
        assert!(
            recovered.is_empty(),
            "seed={seed}: corrupted/truncated MDED06 MUST fail closed to empty index"
        );
    }
}

#[test]
fn dst_kernel_router_cap_ns_idempotency_200_seeds() {
    use maint_governance_core::{
        AccessTier, ApprovalFlags, BlastRadiusBudget, GovernancePolicyCompiler, GovernancePresetId,
        IdempotencyLedger, IdempotencyLookup, KernelGovernancePdp, KernelRequest,
        MemoryGovernanceLedger, OcapRequestMeta, PrincipalContext, PrincipalKind, StaticClock,
    };

    let profile = maint_governance_core::SecurityGovernanceProfile::from_preset(
        GovernancePresetId::StrictNonInteractive,
    );
    let Ok(compiled) = GovernancePolicyCompiler::compile(&profile, 1) else {
        return;
    };
    let clock = StaticClock(1_000);

    for seed in 0..200u64 {
        let mut ledger = MemoryGovernanceLedger::with_capacity(64);
        let uri_string = format!("kern.vfs://workspace/f{seed}.log");
        let target_uris = [uri_string.clone()];
        let domain_id = (seed % 4) as u32;
        let req = KernelRequest {
            decision_id: "dst-decision",
            op_id: "dst-op",
            trace_id: "dst-trace",
            action_name: "vfs.clean",
            required_tier: AccessTier::ReversibleLocal,
            session_max_tier: AccessTier::ReversibleLocal,
            req_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            target_uris: &target_uris,
            destructive: false,
            requires_safelist: true,
        };
        let meta = OcapRequestMeta {
            principal: PrincipalContext {
                principal_id: "agent-dst".to_owned(),
                kind: PrincipalKind::AiAgentMcp,
                ..Default::default()
            },
            budget: BlastRadiusBudget::bounded(4, 4096, 2),
            domain_id,
            manifest_id: 42,
            ..Default::default()
        };
        if let Ok(permit) =
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta)
            && let Ok(receipt) = permit.consume_for_execution_checked(
                "vfs.clean",
                None,
                Some(uri_string.as_str()),
                &clock,
                None,
                1,
                domain_id,
            )
        {
            let mut idem = IdempotencyLedger::with_quotas(16, 4);
            let key = format!("op-{seed}");
            let first = idem.record_for_session("s1", key.clone(), "sha-fixed".to_owned(), receipt);
            assert!(first.is_ok());
            assert!(matches!(
                idem.lookup(&key, "sha-fixed"),
                IdempotencyLookup::Replay(_)
            ));
            assert!(matches!(
                idem.lookup(&key, "other-hash"),
                IdempotencyLookup::Conflict { .. }
            ));
        }
        assert!(ledger.verify_chain());
    }
}

#[test]
fn series3_extreme_perf_and_ring0_formal_invariants_suite() {
    use maint_governance_core::{
        AccessTier, ApprovalFlags, BlastRadiusBudget, FixedRingNumericLedger,
        GovernancePolicyCompiler, GovernancePresetId, KernelGovernancePdp, NumericKernelRequest,
        NumericOcapMeta, PrincipalKind, StaticClock,
    };

    let profile = maint_governance_core::SecurityGovernanceProfile::from_preset(
        GovernancePresetId::StrictNonInteractive,
    );
    let Ok(compiled) = GovernancePolicyCompiler::compile(&profile, 1) else {
        return;
    };
    let clock = StaticClock(2_000);
    let mut numeric_ledger = FixedRingNumericLedger::<8>::new();
    numeric_ledger.set_fail_writes(false);
    let args = [7u8; 32];
    let req = NumericKernelRequest {
        seq: 1,
        domain_id: 3,
        op_code: 11,
        required_tier: AccessTier::ReversibleLocal,
        session_max_tier: AccessTier::ReversibleLocal,
        req_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        session_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        target_uri: Some("kern.vfs://workspace/a.log"),
        target_uri_hash: 77,
        target_count: 1,
        destructive: false,
        requires_safelist: true,
    };
    let meta = NumericOcapMeta {
        principal_id_hash: 1,
        principal_kind: PrincipalKind::AiAgentMcp,
        budget: BlastRadiusBudget::bounded(4, 4096, 2),
        args_sha256: args,
        precondition_etag_hash: 0,
        actual_etag_hash: 0,
        estimated_bytes: 0,
        estimated_deletes: 0,
        requested_subprocesses: 0,
        deny_agent_subprocesses: true,
        allow_empty_targets: false,
        cap_binding: None,
        permit_ttl_secs: None,
        policy_epoch: 1,
        manifest_id: 55,
    };
    if let Ok(permit) =
        KernelGovernancePdp::authorize_numeric(&compiled, &mut numeric_ledger, &clock, &req, &meta)
    {
        assert_eq!(
            permit.consume_checked(11, &args, 77, 3, 1, 56, &clock, None),
            Err(maint_governance_core::GovernanceErrorCode::PermitManifestMismatch)
        );
    }
    if let Ok(permit) =
        KernelGovernancePdp::authorize_numeric(&compiled, &mut numeric_ledger, &clock, &req, &meta)
    {
        assert!(
            permit
                .consume_checked(11, &args, 77, 3, 1, 55, &clock, None)
                .is_ok()
        );
    }
    assert!(numeric_ledger.total_count() >= 2);
}

#[test]
fn host_governance_pep_compiled_profile_anti_downgrade_and_ledger_compaction_dst() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let out_dir = tmp.path();
    let runtime_cfg = maint_core::config::GovernanceRuntimeCfg {
        ledger_max_rows: 64,
        ..Default::default()
    };

    // 1. Materialize StrictNonInteractive at epoch 1 and verify anti-downgrade + rollback tamper guard.
    let v0 = maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &runtime_cfg);
    assert!(v0.ok);
    let strict = maint_governance::SecurityGovernanceProfile::from_preset(
        maint_governance::GovernancePresetId::StrictNonInteractive,
    );
    let Ok(applied) = maint_governance::GovernanceProfileStore::apply_with_cfg(
        out_dir,
        &strict,
        Some(&v0.precondition_etag),
        false,
        true,
        &runtime_cfg,
    ) else {
        return;
    };
    assert!(applied.ok && applied.mutated && applied.epoch_after == 1);

    // 2. Verify live PDP enforces materialized CompiledGovernancePolicy:
    //    - blocks protected logical URI `maint://home/config/policy.json`
    //    - blocks agent subprocess spawn when `requested_subprocesses > 0`
    //    - clamps permit TTL to profile's `default_permit_ttl_secs`
    //    - `verify_target_item` rejects dry-run permits
    //    - `consume_for_execution_bound` rejects stale `policy_epoch`
    let safe_root = out_dir.join("work");
    let prot_root = out_dir.join("protected");
    let _ = std::fs::create_dir_all(&safe_root);
    let _ = std::fs::create_dir_all(&prot_root);
    let pol = maint_core::config::Policy {
        protected_prefixes: vec![prot_root.display().to_string()],
        governance_runtime: runtime_cfg.clone(),
        ..Default::default()
    };
    let ledger_path = maint_governance::governance_decisions_path(out_dir);
    let ctx = ExecutionContext::enter(
        Some("trace-wave1"),
        Some("op-wave1"),
        None,
        ExposurePolicy {
            tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            ..Default::default()
        },
        None,
    );
    let prot_uris = vec!["maint://home/config/policy.json".to_owned()];
    let prot_req = GovernanceRequest {
        op_id: "op-prot",
        action_name: "config.write",
        required_tier: AccessTier::ReversibleLocal,
        dry_run: false,
        approve: true,
        target_paths: std::slice::from_ref(&safe_root),
        requires_safelist: true,
        requires_delete_tree_guard: false,
    };
    let prot_meta = maint_governance::OcapAuthorizationMeta {
        principal: maint_governance::PrincipalContext {
            principal_id: "agent-1".to_owned(),
            kind: maint_governance::PrincipalKind::AiAgentMcp,
            ..Default::default()
        },
        target_uris: &prot_uris,
        ..Default::default()
    };
    assert!(
        GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &prot_req,
            &prot_meta,
            &runtime_cfg,
        )
        .is_err(),
        "materialized CompiledGovernancePolicy must deny protected_uri_prefixes"
    );

    let subproc_meta = maint_governance::OcapAuthorizationMeta {
        principal: maint_governance::PrincipalContext {
            principal_id: "agent-1".to_owned(),
            kind: maint_governance::PrincipalKind::AiAgentMcp,
            ..Default::default()
        },
        requested_subprocesses: 1,
        ..Default::default()
    };
    assert!(
        GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &prot_req,
            &subproc_meta,
            &runtime_cfg,
        )
        .is_err(),
        "AiAgentMcp subprocess request must be denied by kernel PDP"
    );

    // Dry-run permit must fail verify_target_item
    let dry_req = GovernanceRequest {
        dry_run: true,
        ..prot_req.clone()
    };
    if let Ok(dry_permit) = GovernanceKernel::authorize_with_runtime(
        &ctx,
        &pol,
        Some(&ledger_path),
        &dry_req,
        &maint_governance::OcapAuthorizationMeta::default(),
        &runtime_cfg,
    ) {
        assert!(
            dry_permit
                .verify_target_item("config.write", &safe_root)
                .is_err()
        );
        let _ = dry_permit.consume_for_dry_run("config.write");
    }

    // Live permit bound to epoch 1 must reject stale expected_policy_epoch = 99
    if let Ok(live_permit) = GovernanceKernel::authorize_with_runtime(
        &ctx,
        &pol,
        Some(&ledger_path),
        &prot_req,
        &maint_governance::OcapAuthorizationMeta::default(),
        &runtime_cfg,
    ) {
        assert_eq!(live_permit.policy_epoch(), 1);
        assert!(
            live_permit
                .consume_for_execution_bound("config.write", None, Some(&safe_root), 99, 0)
                .is_err()
        );
    }

    // 3. Verify custom ledger_max_rows compaction does NOT produce false broken_links
    for i in 0..85usize {
        let op = format!("op-compact-{i}");
        let req = GovernanceRequest {
            op_id: &op,
            action_name: "clean.step",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: std::slice::from_ref(&safe_root),
            requires_safelist: true,
            requires_delete_tree_guard: false,
        };
        if let Ok(p) = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req,
            &maint_governance::OcapAuthorizationMeta::default(),
            &runtime_cfg,
        ) {
            let _ = p.consume_once("clean.step");
        }
    }
    let audit_with_custom_cap =
        maint_governance::verify_chain_only_with_max_rows(out_dir, runtime_cfg.ledger_max_rows);
    assert!(
        audit_with_custom_cap.ok && audit_with_custom_cap.broken_links == 0,
        "compacted ledger with custom ledger_max_rows=64 must verify cleanly: {audit_with_custom_cap:?}"
    );

    // 4. Tamper with LKG gen1 snapshot and verify rollback rejects SHA-256 mismatch
    let mut tighter = strict;
    tighter.default_permit_ttl_secs = 30;
    if let Ok(applied2) = maint_governance::GovernanceProfileStore::apply_with_cfg(
        out_dir,
        &tighter,
        Some(&applied.precondition_etag),
        false,
        true,
        &runtime_cfg,
    ) {
        assert!(applied2.ok);
        let gen1_path = out_dir
            .join("state")
            .join("governance-profile-lkg")
            .join("governance-profile.gen1.json");
        if let Ok(raw) = std::fs::read_to_string(&gen1_path) {
            let tampered = raw.replace(
                "\"defaultPermitTtlSecs\": 60",
                "\"defaultPermitTtlSecs\": 999",
            );
            let _ = std::fs::write(&gen1_path, tampered);
            if let Ok(rb) = maint_governance::GovernanceProfileStore::rollback_with_guard(
                out_dir,
                Some(1),
                false,
                true,
                true,
                &runtime_cfg,
            ) {
                assert!(
                    !rb.ok,
                    "tampered LKG snapshot must fail rollback SHA-256 check"
                );
            }
        }
    }
}
