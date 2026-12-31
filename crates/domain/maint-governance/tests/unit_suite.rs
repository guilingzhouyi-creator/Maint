//! Migrated external unit/contract tests for `maint-governance` (zero `#[cfg(test)]` in `src/`).

mod analyzer {
    use maint_core::config::Policy;
    use maint_governance::analyzer::*;

    #[test]
    fn kleene_forbid_overrides_lattice_is_associative_and_fail_closed() {
        let all = [
            PolicyEffect::Allow,
            PolicyEffect::Deny,
            PolicyEffect::Indeterminate,
        ];
        for a in all {
            for b in all {
                assert_eq!(
                    a.combine_forbid_overrides(b),
                    b.combine_forbid_overrides(a),
                    "must be commutative"
                );
                if a == PolicyEffect::Deny || b == PolicyEffect::Deny {
                    assert_eq!(a.combine_forbid_overrides(b), PolicyEffect::Deny);
                }
                for c in all {
                    assert_eq!(
                        a.combine_forbid_overrides(b).combine_forbid_overrides(c),
                        a.combine_forbid_overrides(b.combine_forbid_overrides(c)),
                        "must be associative"
                    );
                }
            }
        }
        assert!(PolicyEffect::Allow.is_explicit_allow());
        assert!(!PolicyEffect::Deny.is_explicit_allow());
        assert!(!PolicyEffect::Indeterminate.is_explicit_allow());
    }

    #[test]
    fn static_analyzer_detects_shadowed_protected_and_duplicate_rules() {
        let mut pol = Policy {
            protected_prefixes: vec![r"C:\Windows".to_owned(), r"c:/windows".to_owned()],
            ..Default::default()
        };
        pol.thresholds.system_volume_free_healthy_gib = 10.0;
        pol.thresholds.system_volume_free_critical_gib = 20.0;
        let rep = analyze_policy_conflicts(&pol, &[]);
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_DUPLICATE_PROTECTED_PREFIX")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_THRESHOLD_INVERSION")
        );
    }
}

mod merkle {
    use maint_governance::merkle::*;

    #[test]
    fn rfc6962_merkle_inclusion_proof_verifies_for_all_tree_sizes_and_rejects_tampering() {
        for n in 1..=17_usize {
            let payloads: Vec<String> = (0..n).map(|i| format!("gov-decision-{i}")).collect();
            let leaves: Vec<Hash32> = payloads.iter().map(|s| hash_leaf(s.as_bytes())).collect();
            for (idx, payload) in payloads.iter().enumerate() {
                let proof = generate_inclusion_proof(&leaves, idx);
                assert!(proof.is_some());
                if let Some(p) = proof {
                    assert!(
                        verify_inclusion_proof(payload.as_bytes(), &p),
                        "valid proof failed for n={n} idx={idx}"
                    );
                    assert!(
                        !verify_inclusion_proof(b"tampered-decision", &p),
                        "tampered payload must fail verification"
                    );
                }
            }
        }
    }

    #[test]
    fn rfc6962_domain_separation_prevents_second_preimage_leaf_vs_node_collision() {
        let a = hash_leaf(b"left");
        let b = hash_leaf(b"right");
        let node = hash_node(&a, &b);
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&a);
        concat.extend_from_slice(&b);
        let fake_leaf = hash_leaf(&concat);
        assert_ne!(node, fake_leaf);
    }
}

mod permit_port_tests {
    use maint_core::governance_port::{GovernancePolicyDenial, GovernancePolicyPort};
    use maint_core::{AccessTier, ExecutionContext, ExposurePolicy};
    use maint_governance::permit::*;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static LEDGER_HASH_LOCK: Mutex<()> = Mutex::new(());

    struct CustomMockPolicy {
        protected: String,
    }

    impl GovernancePolicyPort for CustomMockPolicy {
        fn policy_fingerprint(&self) -> String {
            "custom-policy-sha256".to_owned()
        }

        fn require_mutation_safelist(&self) -> std::result::Result<(), GovernancePolicyDenial> {
            Ok(())
        }

        fn check_safe_to_delete_tree(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            self.check_unprotected(path)
        }

        fn check_unprotected(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            let s = path.to_string_lossy();
            if s.starts_with(&self.protected) {
                Err(GovernancePolicyDenial::ProtectedPath {
                    path: s.into_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn authorize_with_runtime_works_without_host_policy_and_enforces_consume_once() {
        let _guard = LEDGER_HASH_LOCK.lock().ok();
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
        };
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let safe_target = vec![PathBuf::from("/tmp/scratch")];
        let req = GovernanceRequest {
            op_id: "op-port-1",
            action_name: "custom.action",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: &safe_target,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let ocap_meta = maint_governance::OcapAuthorizationMeta::default();
        let permit = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &ocap_meta,
            &runtime_cfg,
        );
        assert!(permit.is_ok());
        if let Ok(p) = permit {
            assert_eq!(p.policy_sha256(), "custom-policy-sha256");
            assert!(p.consume_once("custom.action").is_ok());
        }

        let blocked_target = vec![PathBuf::from("/protected/secret")];
        let blocked_req = GovernanceRequest {
            target_paths: &blocked_target,
            ..req
        };
        assert!(
            GovernanceKernel::authorize_with_runtime(
                &ctx,
                &pol,
                None,
                &blocked_req,
                &ocap_meta,
                &runtime_cfg,
            )
            .is_err()
        );
    }

    #[test]
    fn dry_run_permit_is_rejected_on_execute_and_preserves_drop_counter() {
        let _guard = LEDGER_HASH_LOCK.lock().ok();
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
        };
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: AccessTier::ReversibleLocal,
                dry_run: true,
                approve: false,
                ..Default::default()
            },
            None,
        );
        let safe_target = vec![PathBuf::from("/tmp/scratch")];
        let req = GovernanceRequest {
            op_id: "op-dry-1",
            action_name: "clean.apply",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: true,
            approve: false,
            target_paths: &safe_target,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let ocap_meta = maint_governance::OcapAuthorizationMeta {
            policy_epoch: 5,
            domain_id: 11,
            manifest_id: 99,
            ..Default::default()
        };
        let permit = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &ocap_meta,
            &runtime_cfg,
        );
        assert!(permit.is_ok(), "dry-run plan permit should mint");
        let Ok(dry_permit) = permit else {
            return;
        };
        assert!(dry_permit.is_dry_run());
        assert_eq!(dry_permit.policy_epoch(), 5);
        assert_eq!(dry_permit.domain_id(), 11);
        assert_eq!(dry_permit.manifest_id(), 99);
        let exec_err = dry_permit.consume_for_execution("clean.apply", None, Some(&safe_target[0]));
        assert!(matches!(
            exec_err,
            Err(maint_core::MaintError::GovernanceDenied { code_num: 1033, .. })
        ));

        let drops_before = maint_governance::kernel_core::unconsumed_dropped_count();
        let res2 = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &ocap_meta,
            &runtime_cfg,
        );
        assert!(res2.is_ok(), "dry-run plan permit 2 should mint");
        let Ok(dry_permit_2) = res2 else {
            return;
        };
        assert!(dry_permit_2.consume_for_dry_run("clean.apply").is_ok());
        assert_eq!(
            maint_governance::kernel_core::unconsumed_dropped_count(),
            drops_before
        );

        let res3 = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &ocap_meta,
            &runtime_cfg,
        );
        assert!(res3.is_ok(), "dry-run plan permit 3 should mint");
        let Ok(leaked_permit) = res3 else {
            return;
        };
        drop(leaked_permit);
        assert!(maint_governance::kernel_core::unconsumed_dropped_count() > drops_before);
    }

    #[test]
    fn empty_target_scope_is_rejected_when_delete_tree_guard_required() {
        let _guard = LEDGER_HASH_LOCK.lock().ok();
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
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
        let req = GovernanceRequest {
            op_id: "op-empty-1",
            action_name: "plan.purge_quarantine",
            required_tier: AccessTier::ElevatedSystem,
            dry_run: false,
            approve: true,
            target_paths: &[],
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let res = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &maint_governance::OcapAuthorizationMeta::default(),
            &runtime_cfg,
        );
        assert!(matches!(
            res,
            Err(maint_core::MaintError::GovernanceDenied { code_num: 1019, .. })
        ));
    }

    #[test]
    fn governance_profile_store_inspect_plan_apply_cas_and_rollback() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let v0 = maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &runtime_cfg);
        assert!(v0.ok);
        assert_eq!(v0.policy_epoch, 0);
        assert!(!v0.materialized);

        let strict = maint_governance::SecurityGovernanceProfile::from_preset(
            maint_governance::GovernancePresetId::StrictNonInteractive,
        );
        // CAS mismatch rejected deterministically and reports recomputed current hash
        let bad_plan = maint_governance::GovernanceProfileStore::plan_apply_with_cfg(
            out_dir,
            &strict,
            Some("wrong-etag"),
            &runtime_cfg,
        );
        assert!(!bad_plan.ok);
        assert_eq!(
            bad_plan.error_code,
            maint_governance::GovernanceErrorCode::PreconditionMismatch
        );
        assert!(bad_plan.message.contains(&v0.policy_sha256));

        // Apply strict profile atomically (epoch 1)
        let Ok(applied1) = maint_governance::GovernanceProfileStore::apply_with_cfg(
            out_dir,
            &strict,
            Some(&v0.precondition_etag),
            false,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(applied1.ok);
        assert!(applied1.mutated);
        assert_eq!(applied1.epoch_after, 1);

        // Non-elevated apply rejects loosening/downgrade once materialized
        let mut loosened = strict.clone();
        loosened.default_permit_ttl_secs = 300;
        let downgrade_res = maint_governance::GovernanceProfileStore::apply_with_cfg(
            out_dir,
            &loosened,
            Some(&applied1.precondition_etag),
            false,
            true,
            &runtime_cfg,
        );
        assert!(matches!(
            downgrade_res,
            Ok(ref r)
                if !r.ok
                    && r.error_code
                        == maint_governance::GovernanceErrorCode::PolicyDowngradeDenied
        ));

        // Monotonic tightening succeeds without elevated unlock (epoch 2)
        let mut tightened = strict;
        tightened.default_permit_ttl_secs = 30;
        let Ok(applied_tight) = maint_governance::GovernanceProfileStore::apply_with_cfg(
            out_dir,
            &tightened,
            Some(&applied1.precondition_etag),
            false,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(applied_tight.ok);
        assert_eq!(applied_tight.epoch_after, 2);

        // Non-elevated rollback to looser generation 1 is denied; elevated rollback succeeds
        let denied_rb = maint_governance::GovernanceProfileStore::rollback_with_cfg(
            out_dir,
            Some(1),
            false,
            true,
            &runtime_cfg,
        );
        assert!(matches!(
            denied_rb,
            Ok(ref r)
                if !r.ok
                    && r.error_code
                        == maint_governance::GovernanceErrorCode::PolicyDowngradeDenied
        ));

        // Elevated preset switch to MicrokernelMinimal (epoch 3)
        let micro = maint_governance::SecurityGovernanceProfile::from_preset(
            maint_governance::GovernancePresetId::MicrokernelMinimal,
        );
        let Ok(applied2) = maint_governance::GovernanceProfileStore::apply_with_guard(
            out_dir,
            &micro,
            Some(&applied_tight.precondition_etag),
            false,
            true,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(applied2.ok);
        assert_eq!(applied2.epoch_after, 3);

        // Elevated rollback to last-known-good generation 2 restores StrictNonInteractive (epoch 4)
        let Ok(rolled) = maint_governance::GovernanceProfileStore::rollback_with_guard(
            out_dir,
            Some(2),
            false,
            true,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(rolled.ok);
        assert!(rolled.mutated);
        assert_eq!(rolled.epoch_after, 4);
        assert_eq!(rolled.policy_sha256_after, applied1.policy_sha256_after);
    }

    #[test]
    fn invalid_default_preset_is_rejected_fail_closed() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        for bad_name in ["unknown_preset", "strict-noninteractive"] {
            let bad_cfg = maint_core::config::GovernanceRuntimeCfg {
                default_preset: bad_name.to_owned(),
                ..Default::default()
            };
            assert!(
                maint_governance::GovernanceProfileStore::load_compiled_with_cfg(out_dir, &bad_cfg)
                    .is_err(),
                "load_compiled_with_cfg must reject `{bad_name}`"
            );
            let inspected =
                maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &bad_cfg);
            assert!(!inspected.ok);
            assert_eq!(
                inspected.error_code,
                maint_governance::GovernanceErrorCode::InvalidPolicy
            );
            let strict = maint_governance::SecurityGovernanceProfile::from_preset(
                maint_governance::GovernancePresetId::StrictNonInteractive,
            );
            let planned = maint_governance::GovernanceProfileStore::plan_apply_with_cfg(
                out_dir, &strict, None, &bad_cfg,
            );
            assert!(!planned.ok);
            assert_eq!(
                planned.error_code,
                maint_governance::GovernanceErrorCode::InvalidPolicy
            );
            assert!(
                maint_governance::GovernanceProfileStore::apply_with_cfg(
                    out_dir, &strict, None, false, true, &bad_cfg,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn hybrid_ledger_streaming_audit_and_lossless_governance_denied_work() {
        let _guard = LEDGER_HASH_LOCK.lock().ok();
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        let mut pol = maint_core::config::Policy {
            protected_prefixes: vec![out_dir.join("protected").display().to_string()],
            ..Default::default()
        };
        pol.governance_runtime.ledger_flush_mode =
            maint_core::config::GovernanceLedgerFlushMode::HybridTiered;
        pol.governance_runtime.ledger_max_buffered_receipts = 4;
        pol.governance_runtime.ledger_flush_interval_ms = 5_000;
        let ledger_path = maint_governance::governance_decisions_path(out_dir);

        let ctx = maint_core::ExecutionContext::enter(
            Some("tr-hybrid-1"),
            None,
            None,
            maint_core::ExposurePolicy {
                tier: AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let target = out_dir.join("work.tmp");
        let req_allow = maint_governance::GovernanceRequest {
            op_id: "op-hyb-1",
            action_name: "clean.apply",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: std::slice::from_ref(&target),
            requires_safelist: true,
            requires_delete_tree_guard: false,
        };
        let Ok(p1) = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &maint_governance::OcapAuthorizationMeta::default(),
            &pol.governance_runtime,
        ) else {
            return;
        };
        assert!(p1.verify_target_item("clean.apply", &target).is_ok());
        assert!(p1.consume_once("clean.apply").is_ok());

        // Second reversible allow stays coalesced until explicit flush or verify_chain_with_merkle.
        let Ok(p2) = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &maint_governance::OcapAuthorizationMeta::default(),
            &pol.governance_runtime,
        ) else {
            return;
        };
        assert!(p2.consume_once("clean.apply").is_ok());

        // Denial (e.g., budget exceeded) preserves lossless GovernanceDenied variant and flushes immediately.
        let over_budget_meta = maint_governance::OcapAuthorizationMeta {
            budget: maint_governance::BlastRadiusBudget::bounded(0, 0, 0),
            ..Default::default()
        };
        let deny_err = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &over_budget_meta,
            &pol.governance_runtime,
        );
        assert!(matches!(
            deny_err,
            Err(maint_core::MaintError::GovernanceDenied {
                code_num: 1005,
                exit_code: 30,
                ..
            })
        ));

        let chain_only = maint_governance::verify_chain_only(out_dir);
        assert!(chain_only.ok);
        assert_eq!(chain_only.total_records, 3);

        let summary = maint_governance::verify_chain_with_merkle(out_dir);
        assert!(summary.chain.ok);
        assert_eq!(summary.chain.total_records, 3);
        assert_eq!(summary.chain.allow_count, 2);
        assert_eq!(summary.chain.deny_count, 1);
        assert_eq!(summary.merkle_head.tree_size, 3);

        // Verify GovernanceProfileStore honours configured last-known-good generations.
        let mut custom_cfg = pol.governance_runtime;
        custom_cfg.profile_lkg_generations = 3;
        custom_cfg.default_preset = "strict_noninteractive".to_owned();
        let v0 = maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &custom_cfg);
        assert_eq!(v0.profile.profile_id, "strict_noninteractive");
    }

    #[test]
    fn buffered_t1_hashes_once_on_flush_and_receipt_hash_covers_principal_id() {
        let _guard = LEDGER_HASH_LOCK.lock().ok();
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        let mut pol = maint_core::config::Policy {
            protected_prefixes: vec![out_dir.join("protected").display().to_string()],
            ..Default::default()
        };
        pol.governance_runtime.ledger_flush_mode =
            maint_core::config::GovernanceLedgerFlushMode::HybridTiered;
        pol.governance_runtime.ledger_max_buffered_receipts = 8;
        pol.governance_runtime.ledger_flush_interval_ms = 5_000;
        let ledger_path = maint_governance::governance_decisions_path(out_dir);

        let ctx = maint_core::ExecutionContext::enter(
            Some("tr-single-hash"),
            None,
            None,
            maint_core::ExposurePolicy {
                tier: AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let target = out_dir.join("item.tmp");
        let req = maint_governance::GovernanceRequest {
            op_id: "op-hash-once",
            action_name: "clean.apply",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: std::slice::from_ref(&target),
            requires_safelist: true,
            requires_delete_tree_guard: false,
        };
        let meta = maint_governance::OcapAuthorizationMeta {
            principal: PrincipalContext {
                principal_id: "agent-alpha".to_owned(),
                kind: PrincipalKind::AiAgentMcp,
                ..Default::default()
            },
            ..Default::default()
        };

        let before = maint_governance::receipt_hash_computations_total();
        for _ in 0..3 {
            let res = maint_governance::GovernanceKernel::authorize_with_runtime(
                &ctx,
                &pol,
                Some(&ledger_path),
                &req,
                &meta,
                &pol.governance_runtime,
            );
            assert!(res.is_ok(), "buffered T1 authorize should succeed: {res:?}");
            let Ok(permit) = res else {
                return;
            };
            assert!(permit.consume_once("clean.apply").is_ok());
        }
        assert_eq!(
            maint_governance::receipt_hash_computations_total() - before,
            0,
            "buffered T1 enqueue must not compute provisional hashes"
        );
        let flush_res = maint_governance::flush_governance_ledger_for(out_dir);
        assert!(flush_res.is_ok(), "flush should succeed");
        let Ok(flushed) = flush_res else {
            return;
        };
        assert_eq!(flushed, 3);
        assert_eq!(
            maint_governance::receipt_hash_computations_total() - before,
            3,
            "flush_batch_unlocked must hash each buffered receipt exactly once"
        );

        let audit = maint_governance::verify_chain_only(out_dir);
        assert!(audit.ok);
        assert_eq!(audit.total_records, 3);

        // Tampering principalId on disk MUST invalidate the receipt hash chain.
        let raw = std::fs::read_to_string(&ledger_path).unwrap_or_default();
        let tampered = raw.replacen("agent-alpha", "agent-spoof", 1);
        assert_ne!(raw, tampered);
        assert!(std::fs::write(&ledger_path, tampered).is_ok());
        let tampered_audit = maint_governance::verify_chain_only(out_dir);
        assert!(!tampered_audit.ok);
        assert_eq!(tampered_audit.tampered_hashes, 1);
    }
}
