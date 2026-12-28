//! External unit & security regression tests for `maint-governance-core` (zero `#[cfg(test)]` in `src/`).

extern crate alloc;

mod merkle {
    use alloc::format;
    use maint_governance_core::merkle::*;

    #[test]
    fn no_std_rfc6962_merkle_inclusion_proof_verifies_and_rejects_tampering() {
        for n in 1..=17usize {
            let payloads: Vec<String> = (0..n).map(|i| format!("kern-receipt-{i}")).collect();
            let leaves: Vec<Hash32> = payloads.iter().map(|s| hash_leaf(s.as_bytes())).collect();
            let mut inc = IncrementalMerkleAcc::new();
            for &l in &leaves {
                inc.push_leaf_hash(l);
            }
            assert_eq!(inc.root(), merkle_root_from_leaves(&leaves));
            for (idx, payload) in payloads.iter().enumerate() {
                let proof = generate_inclusion_proof(&leaves, idx);
                assert!(proof.is_some());
                if let Some(mut p) = proof {
                    assert!(verify_inclusion_proof(payload.as_bytes(), &p));
                    assert!(!verify_inclusion_proof(b"tampered", &p));
                    // BUG-6 regression: forging leaf_index MUST fail RFC 6962 bit-path verification.
                    if n > 1 {
                        p.leaf_index = (idx + 1) % n;
                        assert!(
                            !verify_inclusion_proof(payload.as_bytes(), &p),
                            "forged leaf_index {} -> {} in tree_size={n} must be rejected",
                            idx,
                            p.leaf_index
                        );
                    }
                }
            }
        }
    }
}

mod pdp_and_profile {
    use maint_governance_core::*;

    struct MockCapChecker {
        live: bool,
    }

    impl CapRevocationCheckPort for MockCapChecker {
        fn verify_cap_live(&self, _cap_id: u64, _generation: u32, _min_rights: u32) -> bool {
            self.live
        }
    }

    #[test]
    fn pdp_enforces_4d_budget_subprocess_denial_empty_scope_clock_skew_and_cap_revocation() {
        let profile =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        let compiled_res = GovernancePolicyCompiler::compile(&profile, 1);
        assert!(compiled_res.is_ok(), "preset must compile");
        let Ok(compiled) = compiled_res else {
            return;
        };
        let mut ledger = MemoryGovernanceLedger::with_capacity(4);
        let clock = StaticClock(1_000);
        let target_uris = vec!["kern.vfs://workspace/tmp.log".to_owned()];

        // 1. BUG-5: Zero-PTY denies AiAgentMcp subprocess request deterministically.
        let req = KernelRequest {
            decision_id: "d-1",
            op_id: "op-1",
            trace_id: "tr-1",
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
            destructive: true,
            requires_safelist: true,
        };
        let mut meta = OcapRequestMeta {
            principal: PrincipalContext {
                principal_id: "agent-a".to_owned(),
                kind: PrincipalKind::AiAgentMcp,
                ..Default::default()
            },
            budget: BlastRadiusBudget::bounded(8, 1024, 2),
            requested_subprocesses: 1,
            deny_agent_subprocesses: true,
            ..Default::default()
        };
        let err_res = KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::AgentSubprocessDenied)
        );

        // 2. BUG-5: max_deletes enforced in PDP.
        meta.requested_subprocesses = 0;
        meta.estimated_deletes = 3;
        let err_res = KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::BudgetExceeded)
        );

        // 3. BUG-5: destructive op with empty target_uris denied fail-closed.
        meta.estimated_deletes = 1;
        let empty_req = KernelRequest {
            target_uris: &[],
            ..req.clone()
        };
        let err_res =
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &empty_req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::EmptyTargetScope)
        );

        // 4. CapBinding revocation blocks consumption & backwards clock skew blocks consumption.
        meta.cap_binding = Some(CapBinding {
            cap_id: 7,
            generation: 1,
            revocation_epoch: 1,
            rights_mask: 1,
        });
        let permit_res =
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta);
        assert!(permit_res.is_ok(), "valid request must succeed");
        let Ok(permit) = permit_res else {
            return;
        };
        let revoked_checker = MockCapChecker { live: false };
        let revoke_res = permit.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace/tmp.log"),
            &clock,
            Some(&revoked_checker),
            1,
            0,
        );
        assert_eq!(
            revoke_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::PermitCapRevoked)
        );

        // Backwards clock skew rejection.
        let permit2_res =
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta);
        assert!(permit2_res.is_ok(), "valid request 2 must succeed");
        let Ok(permit2) = permit2_res else {
            return;
        };
        let skewed_clock = StaticClock(999);
        assert!(permit2.is_expired_at(999));
        let live_checker = MockCapChecker { live: true };
        assert!(
            permit2
                .consume_for_execution_checked(
                    "vfs.clean",
                    None,
                    Some("kern.vfs://workspace/tmp.log"),
                    &skewed_clock,
                    Some(&live_checker),
                    1,
                    0,
                )
                .is_err()
        );
        assert!(ledger.verify_chain());
        assert_eq!(ledger.total_appended(), 5);
        assert_eq!(ledger.snapshot().len(), 4);
    }

    #[test]
    fn receipt_hash_is_injective_against_pipe_delimiter_injection() {
        let r1 = KernelDecisionReceipt {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            decision_id: "d".to_owned(),
            epoch_secs: 10,
            op_id: "op".to_owned(),
            trace_id: "tr".to_owned(),
            principal_id: "p".to_owned(),
            policy_epoch: 1,
            domain_id: 2,
            manifest_id: 3,
            dry_run: false,
            action: "a|T1".to_owned(),
            tier: "ALLOW".to_owned(),
            outcome: "ok".to_owned(),
            reason: "r".to_owned(),
            policy_sha256: "f".to_owned(),
            target_count: 1,
            prev_hash: GENESIS_HASH.to_owned(),
            receipt_hash: String::new(),
        };
        let mut r2 = r1.clone();
        r2.action = "a".to_owned();
        r2.tier = "T1|ALLOW".to_owned();
        assert_ne!(
            compute_kernel_receipt_hash(&r1),
            compute_kernel_receipt_hash(&r2)
        );
        let mut r3 = r1.clone();
        r3.principal_id = "other-principal".to_owned();
        assert_ne!(
            compute_kernel_receipt_hash(&r1),
            compute_kernel_receipt_hash(&r3)
        );
        let mut r4 = r1.clone();
        r4.dry_run = true;
        assert_ne!(
            compute_kernel_receipt_hash(&r1),
            compute_kernel_receipt_hash(&r4)
        );
    }

    #[test]
    fn compiler_rejects_empty_protected_and_t2_without_elicitation() {
        let mut bad =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        bad.protected_uri_prefixes.clear();
        let errs_res = GovernancePolicyCompiler::compile(&bad, 2);
        assert!(errs_res.is_err(), "must reject empty safelist");
        let Err(errs) = errs_res else {
            return;
        };
        assert!(
            errs.iter()
                .any(|e| e.error_code == GovernanceErrorCode::SafelistMissing)
        );

        let mut bad2 = SecurityGovernanceProfile::from_preset(GovernancePresetId::AgentSandbox);
        bad2.principal_ceilings[0].max_tier = AccessTier::ElevatedSystem;
        bad2.principal_ceilings[0].require_elicitation_for_t2 = false;
        let errs2_res = GovernancePolicyCompiler::compile(&bad2, 2);
        assert!(errs2_res.is_err(), "must reject T2 without elicitation");
        let Err(errs2) = errs2_res else {
            return;
        };
        assert!(
            errs2
                .iter()
                .any(|e| e.error_code == GovernanceErrorCode::ElicitationRequired)
        );
    }
}

mod hardening_regressions {
    use maint_governance_core::*;

    fn expect_ok<T, E: core::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
        match r {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{what}: {e:?}");
                std::process::exit(101);
            }
        }
    }

    struct LiveChecker(bool);
    impl CapRevocationCheckPort for LiveChecker {
        fn verify_cap_live(&self, _cap_id: u64, _generation: u32, _min_rights: u32) -> bool {
            self.0
        }
    }

    fn strict_noninteractive_compiled() -> CompiledGovernancePolicy {
        let profile =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        expect_ok(
            GovernancePolicyCompiler::compile(&profile, 1),
            "preset compile",
        )
    }

    fn t1_req(targets: &[String]) -> KernelRequest<'_> {
        KernelRequest {
            decision_id: "d-1",
            op_id: "op-1",
            trace_id: "tr-1",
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
            target_uris: targets,
            destructive: false,
            requires_safelist: true,
        }
    }

    fn t1_meta(domain_id: u32) -> OcapRequestMeta<'static> {
        OcapRequestMeta {
            principal: PrincipalContext {
                principal_id: "agent-a".to_owned(),
                kind: PrincipalKind::AiAgentMcp,
                ..Default::default()
            },
            budget: BlastRadiusBudget::bounded(8, 1024, 2),
            domain_id,
            manifest_id: 42,
            ..Default::default()
        }
    }

    #[test]
    fn compile_rejects_subprocess_denial_off_and_missing_ceilings() {
        let mut profile =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        profile.deny_agent_subprocesses = false;
        let err = GovernancePolicyCompiler::compile(&profile, 2)
            .err()
            .unwrap_or_default();
        assert!(err.iter().any(|v| v.pointer == "/denyAgentSubprocesses"));

        let mut empty =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        empty.principal_ceilings.clear();
        let err = GovernancePolicyCompiler::compile(&empty, 2)
            .err()
            .unwrap_or_default();
        assert!(err.iter().any(|v| v.pointer == "/principalCeilings"));

        let mut no_agent =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::StrictNonInteractive);
        no_agent
            .principal_ceilings
            .retain(|r| r.kind != PrincipalKind::AiAgentMcp);
        let err = GovernancePolicyCompiler::compile(&no_agent, 2)
            .err()
            .unwrap_or_default();
        assert!(err.iter().any(|v| v.pointer == "/principalCeilings"));
    }

    #[test]
    fn anti_downgrade_partial_order() {
        let active = strict_noninteractive_compiled();
        assert_eq!(
            check_anti_downgrade(&active, &active.profile),
            Ok(PolicyChangeVerdict::Equal)
        );
        let mut tighter = active.profile.clone();
        tighter.default_permit_ttl_secs = 10;
        tighter.protected_uri_prefixes.push("kern.ns://".to_owned());
        assert_eq!(
            check_anti_downgrade(&active, &tighter),
            Ok(PolicyChangeVerdict::Tightened)
        );

        let mut ttl_relaxed = active.profile.clone();
        ttl_relaxed.default_permit_ttl_secs = 600;
        let e = check_anti_downgrade(&active, &ttl_relaxed)
            .err()
            .unwrap_or_default();
        assert!(
            e.iter()
                .any(|v| v.error_code == GovernanceErrorCode::PolicyDowngradeDenied)
        );

        let mut removed = active.profile.clone();
        removed
            .protected_uri_prefixes
            .retain(|p| p != "kern.vfs://system");
        let e = check_anti_downgrade(&active, &removed)
            .err()
            .unwrap_or_default();
        assert!(e.iter().any(|v| v.pointer == "/protectedUriPrefixes"));

        let mut widened = active.profile.clone();
        widened
            .allowed_mutation_uri_prefixes
            .push("kern.vfs://".to_owned());
        let e = check_anti_downgrade(&active, &widened)
            .err()
            .unwrap_or_default();
        assert!(e.iter().any(|v| v.pointer == "/allowedMutationUriPrefixes"));

        let mut raised_budget = active.profile.clone();
        if let Some(rule) = raised_budget
            .principal_ceilings
            .iter_mut()
            .find(|r| r.kind == PrincipalKind::AiAgentMcp)
        {
            rule.max_budget = BlastRadiusBudget::bounded(999, 1024 * 1024, 2);
        }
        let e = check_anti_downgrade(&active, &raised_budget)
            .err()
            .unwrap_or_default();
        assert!(
            e.iter()
                .any(|v| v.error_code == GovernanceErrorCode::PolicyDowngradeDenied)
        );
    }

    #[test]
    fn dry_run_mints_plan_only_permit_and_checked_consume_validates_bindings() {
        let compiled = strict_noninteractive_compiled();
        let mut ledger = MemoryGovernanceLedger::with_capacity(16);
        let clock = StaticClock(1_000);
        let targets = vec!["kern.vfs://workspace/tmp.log".to_owned()];
        let req = t1_req(&targets);
        let meta = t1_meta(7);

        let mut plan_req = req.clone();
        plan_req.req_flags = ApprovalFlags {
            dry_run: true,
            approve: false,
        };
        plan_req.session_flags = ApprovalFlags {
            dry_run: false,
            approve: false,
        };
        let plan = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &plan_req, &meta),
            "dry-run plan authorize",
        );
        assert!(plan.is_dry_run());
        assert_eq!(plan.policy_epoch(), 1);
        assert_eq!(plan.domain_id(), 7);
        assert_eq!(plan.manifest_id(), 42);
        let checker = LiveChecker(true);
        let plan_err = plan.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace/tmp.log"),
            &clock,
            Some(&checker),
            1,
            7,
        );
        assert_eq!(
            plan_err.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::DryRunNotExecutable)
        );

        let plan2 = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &plan_req, &meta),
            "dry-run plan authorize 2",
        );
        let drops_before = unconsumed_dropped_count();
        let dry_receipt = expect_ok(
            plan2.consume_for_dry_run("vfs.clean", &clock),
            "consume_for_dry_run",
        );
        assert_eq!(dry_receipt.action_name, "vfs.clean");
        assert_eq!(unconsumed_dropped_count(), drops_before);
        assert!(GovernancePresetId::parse("strict_noninteractive").is_some());
        assert!(GovernancePresetId::parse("strict-noninteractive").is_none());

        let p = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta),
            "execution permit authorize",
        );
        let stale = p.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace/tmp.log"),
            &clock,
            Some(&checker),
            9,
            7,
        );
        assert_eq!(
            stale.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::StalePolicyEpoch)
        );

        let plan2 = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &plan_req, &meta),
            "dry-run plan authorize 2",
        );
        let drops_before = unconsumed_dropped_count();
        let dry_receipt = expect_ok(
            plan2.consume_for_dry_run("vfs.clean", &clock),
            "consume_for_dry_run",
        );
        assert_eq!(dry_receipt.action_name, "vfs.clean");
        assert_eq!(unconsumed_dropped_count(), drops_before);
        assert!(GovernancePresetId::parse("strict_noninteractive").is_some());
        assert!(GovernancePresetId::parse("strict-noninteractive").is_none());

        let p = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta),
            "execution permit authorize 2",
        );
        let bad_prefix = p.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace-evil/x"),
            &clock,
            Some(&checker),
            1,
            7,
        );
        assert_eq!(
            bad_prefix.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::PermitTargetOutOfScope)
        );

        let mut bound_meta = meta.clone();
        bound_meta.cap_binding = Some(CapBinding {
            cap_id: 5,
            generation: 1,
            revocation_epoch: 1,
            rights_mask: 1,
        });
        let plan2 = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &plan_req, &meta),
            "dry-run plan authorize 2",
        );
        let drops_before = unconsumed_dropped_count();
        let dry_receipt = expect_ok(
            plan2.consume_for_dry_run("vfs.clean", &clock),
            "consume_for_dry_run",
        );
        assert_eq!(dry_receipt.action_name, "vfs.clean");
        assert_eq!(unconsumed_dropped_count(), drops_before);
        assert!(GovernancePresetId::parse("strict_noninteractive").is_some());
        assert!(GovernancePresetId::parse("strict-noninteractive").is_none());

        let p = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &bound_meta),
            "bound permit authorize",
        );
        let missing = p.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace/tmp.log"),
            &clock,
            None,
            1,
            7,
        );
        assert_eq!(
            missing.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::PermitCapCheckRequired)
        );
        let plan2 = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &plan_req, &meta),
            "dry-run plan authorize 2",
        );
        let drops_before = unconsumed_dropped_count();
        let dry_receipt = expect_ok(
            plan2.consume_for_dry_run("vfs.clean", &clock),
            "consume_for_dry_run",
        );
        assert_eq!(dry_receipt.action_name, "vfs.clean");
        assert_eq!(unconsumed_dropped_count(), drops_before);
        assert!(GovernancePresetId::parse("strict_noninteractive").is_some());
        assert!(GovernancePresetId::parse("strict-noninteractive").is_none());

        let p = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &bound_meta),
            "bound permit authorize 2",
        );
        let ok = p.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("kern.vfs://workspace/tmp.log"),
            &clock,
            Some(&checker),
            1,
            7,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn attenuate_uses_hierarchical_prefix_and_propagates_epoch() {
        let compiled = strict_noninteractive_compiled();
        let mut ledger = MemoryGovernanceLedger::with_capacity(16);
        let clock = StaticClock(1_000);
        let targets = vec!["kern.vfs://workspace".to_owned()];
        let req = t1_req(&targets);
        let meta = t1_meta(3);
        let permit = expect_ok(
            KernelGovernancePdp::authorize(&compiled, &mut ledger, &clock, &req, &meta),
            "permit authorize",
        );
        let child = expect_ok(
            permit.attenuate(
                &["kern.vfs://workspace/sub/a.log".to_owned()],
                BlastRadiusBudget::bounded(1, 16, 1),
                10,
                "sub-agent",
                &clock,
            ),
            "attenuate child",
        );
        assert_eq!(child.policy_epoch(), 1);
        assert_eq!(child.domain_id(), 3);
        assert_eq!(child.principal().delegation_depth, 1);
        assert!(uri_within_prefix(
            "kern.vfs://workspace",
            "kern.vfs://workspace/sub"
        ));
        assert!(!uri_within_prefix(
            "kern.vfs://workspace",
            "kern.vfs://workspace2/x"
        ));
    }

    #[test]
    fn fixed_ring_numeric_ledger_chain_is_deterministic_tamper_and_order_sensitive() {
        let base = NumericReceiptRecord {
            seq: 1,
            epoch_secs: 1_000,
            domain_id: 2,
            op_code: 3,
            error_code: GovernanceErrorCode::Ok,
            principal_id_hash: 4,
            target_uri_hash: 5,
            policy_epoch: 6,
        };
        let mut l1 = FixedRingNumericLedger::<4>::new();
        let mut l2 = FixedRingNumericLedger::<4>::new();
        let h1 = l1.append_numeric_receipt(base);
        let h2 = l2.append_numeric_receipt(base);
        assert_eq!(h1, h2);
        let mut tampered = base;
        tampered.target_uri_hash ^= 1;
        let mut l3 = FixedRingNumericLedger::<4>::new();
        assert_ne!(h1, l3.append_numeric_receipt(tampered));
        let mut ord_a = FixedRingNumericLedger::<4>::new();
        let mut ord_b = FixedRingNumericLedger::<4>::new();
        let _ = ord_a.append_numeric_receipt(base);
        let _ = ord_b.append_numeric_receipt(tampered);
        assert_ne!(
            ord_a.append_numeric_receipt(tampered),
            ord_b.append_numeric_receipt(base)
        );
        ord_a.set_fail_writes(true);
        assert_eq!(
            ord_a.append_numeric_receipt(base),
            Err(GovernanceErrorCode::LedgerFailClosed)
        );
    }

    #[test]
    fn numeric_pdp_validates_epoch_domain_manifest_and_quota() {
        let compiled = strict_noninteractive_compiled();
        let mut ledger = FixedRingNumericLedger::<8>::new();
        let clock = StaticClock(1_000);
        let uri = "kern.vfs://workspace/tmp.log";
        let req = NumericKernelRequest {
            seq: 1,
            domain_id: 9,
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
            target_uri: Some(uri),
            target_uri_hash: 77,
            target_count: 1,
            destructive: false,
            requires_safelist: true,
        };
        let args = [7u8; 32];
        let meta = NumericOcapMeta {
            principal_id_hash: 1,
            principal_kind: PrincipalKind::AiAgentMcp,
            budget: BlastRadiusBudget::bounded(8, 1024, 2),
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
            manifest_id: 42,
        };
        let permit = expect_ok(
            KernelGovernancePdp::authorize_numeric(&compiled, &mut ledger, &clock, &req, &meta),
            "numeric authorize",
        );
        assert_eq!(
            permit.consume_checked(11, &args, 77, 9, 1, 99, &clock, None),
            Err(GovernanceErrorCode::PermitManifestMismatch)
        );
        let permit = expect_ok(
            KernelGovernancePdp::authorize_numeric(&compiled, &mut ledger, &clock, &req, &meta),
            "numeric authorize 2",
        );
        assert_eq!(
            permit.consume_checked(11, &args, 77, 8, 1, 42, &clock, None),
            Err(GovernanceErrorCode::PermitDomainMismatch)
        );
        let permit = expect_ok(
            KernelGovernancePdp::authorize_numeric(&compiled, &mut ledger, &clock, &req, &meta),
            "numeric authorize 3",
        );
        let head = permit.consume_checked(11, &args, 77, 9, 1, 42, &clock, None);
        assert!(head.is_ok());
        assert!(ledger.total_count() >= 3);

        let mut idem = IdempotencyLedger::with_quotas(64, 1);
        let receipt = KernelConsumedReceipt {
            decision_id: "d".to_owned(),
            op_id: "o".to_owned(),
            action_name: "a".to_owned(),
            principal_id: "agent-a".to_owned(),
            consumed_epoch_secs: 1_000,
        };
        assert!(
            idem.record_for_session("s1", "k1".to_owned(), "h".to_owned(), receipt.clone())
                .is_ok()
        );
        assert_eq!(
            idem.record_for_session("s1", "k2".to_owned(), "h".to_owned(), receipt.clone()),
            Err(GovernanceErrorCode::QuotaExceeded)
        );
        assert!(
            idem.record_for_session("s2", "k3".to_owned(), "h".to_owned(), receipt.clone())
                .is_ok()
        );

        // Eviction releases old session slots without orphan quota retention, and
        // compiler accepts TTL up to MAX_KERNEL_PERMIT_TTL_SEC (3600) while rejecting 3601.
        let mut small_idem = IdempotencyLedger::with_quotas(16, 1);
        for i in 0..16 {
            assert!(
                small_idem
                    .record_for_session(
                        &format!("sess-{i}"),
                        format!("k-{i}"),
                        "ha".to_owned(),
                        receipt.clone(),
                    )
                    .is_ok()
            );
        }
        assert_eq!(small_idem.len(), 16);
        assert!(
            small_idem
                .record_for_session("sess-0", "k-16".to_owned(), "ha".to_owned(), receipt)
                .is_ok()
        );
        assert_eq!(small_idem.len(), 16);

        let mut max_ttl_profile =
            SecurityGovernanceProfile::from_preset(GovernancePresetId::AgentSandbox);
        max_ttl_profile.default_permit_ttl_secs =
            maint_primitives::limits::MAX_KERNEL_PERMIT_TTL_SEC;
        assert!(GovernancePolicyCompiler::compile(&max_ttl_profile, 1).is_ok());
        max_ttl_profile.default_permit_ttl_secs =
            maint_primitives::limits::MAX_KERNEL_PERMIT_TTL_SEC + 1;
        assert!(GovernancePolicyCompiler::compile(&max_ttl_profile, 1).is_err());
    }
}

#[test]
fn borrowed_replay_tracks_updates_quota_denial_and_fifo_eviction() {
    use maint_governance_core::{
        GovernanceErrorCode, IdempotencyLedger, IdempotencyLookup, IdempotencyLookupRef,
        KernelConsumedReceipt,
    };
    let receipt = KernelConsumedReceipt {
        decision_id: "decision".into(),
        op_id: "op".into(),
        action_name: "inspect".into(),
        principal_id: "principal".into(),
        consumed_epoch_secs: 1,
    };
    let capacity = maint_primitives::limits::IDEMPOTENCY_MIN_CAPACITY;
    let mut ledger = IdempotencyLedger::with_quotas(capacity, 1);
    assert_eq!(
        ledger.lookup_ref("key", "first"),
        IdempotencyLookupRef::Fresh
    );
    assert_eq!(
        ledger.record("key".into(), "first".into(), receipt.clone()),
        Ok(())
    );
    let owned = ledger.lookup("key", "first");
    assert_eq!(owned, IdempotencyLookup::Replay(receipt.clone()));
    let updated = KernelConsumedReceipt {
        consumed_epoch_secs: 2,
        ..receipt.clone()
    };
    assert_eq!(
        ledger.record("key".into(), "second".into(), updated.clone()),
        Ok(())
    );
    assert_eq!(
        ledger.record("extra".into(), "third".into(), receipt.clone()),
        Err(GovernanceErrorCode::QuotaExceeded)
    );
    assert_eq!(ledger.len(), 1);
    let conflict = ledger.lookup_ref("key", "first");
    assert_eq!(
        conflict,
        IdempotencyLookupRef::Conflict {
            key: "key",
            prior_args_sha256: "second"
        }
    );
    assert_eq!(ledger.lookup("key", "first"), conflict.into());
    assert_eq!(
        ledger.lookup_ref("key", "second"),
        IdempotencyLookupRef::Replay(&updated)
    );
    for n in 1..capacity {
        assert_eq!(
            ledger.record_for_session(
                &format!("other-{n}"),
                format!("k-{n}"),
                "h".into(),
                receipt.clone()
            ),
            Ok(())
        );
    }
    assert_eq!(
        ledger.record("new".into(), "third".into(), receipt.clone()),
        Ok(())
    );
    assert_eq!(
        ledger.lookup_ref("key", "second"),
        IdempotencyLookupRef::Fresh
    );
    assert_eq!(
        ledger.lookup_ref("new", "third"),
        IdempotencyLookupRef::Replay(&receipt)
    );
    assert_eq!(ledger.len(), capacity);
    assert_eq!(owned, IdempotencyLookup::Replay(receipt));
}

mod idempotency_ownership {
    use maint_governance_core::{
        GovernanceErrorCode, IdempotencyLedger, IdempotencyLookupRef, KernelConsumedReceipt,
        scoped_idempotency_key,
    };

    fn receipt(principal: &str, action: &str) -> KernelConsumedReceipt {
        KernelConsumedReceipt {
            principal_id: principal.into(),
            action_name: action.into(),
            decision_id: "original".into(),
            op_id: "op".into(),
            consumed_epoch_secs: 1,
        }
    }

    #[test]
    fn borrowed_writes_match_owned_on_replacement_denial_and_eviction() {
        let capacity = maint_primitives::limits::IDEMPOTENCY_MIN_CAPACITY;
        let mut owned = IdempotencyLedger::with_quotas(capacity, 1);
        let mut borrowed = owned.clone();
        let original = receipt("alice", "inspect");
        let changed = KernelConsumedReceipt {
            decision_id: "longer-decision".into(),
            op_id: "different-op".into(),
            consumed_epoch_secs: 42,
            ..original.clone()
        };
        let mut apply =
            |session: &str, key: &str, hash: &str, value: &KernelConsumedReceipt, expected| {
                assert_eq!(
                    owned.record_for_session(session, key.into(), hash.into(), value.clone()),
                    expected
                );
                assert_eq!(
                    borrowed.record_for_session_ref(session, key, hash, value),
                    expected
                );
                assert_eq!(owned.len(), borrowed.len());
                for probe in [key, "first", "second"] {
                    for digest in ["a", "longer-hash", hash] {
                        assert_eq!(
                            owned.lookup_ref(probe, digest),
                            borrowed.lookup_ref(probe, digest)
                        );
                    }
                }
            };
        apply("s", "first", "a", &original, Ok(()));
        apply("s", "first", "longer-hash", &changed, Ok(()));
        let denied = Err(GovernanceErrorCode::IdempotencyConflict);
        apply("other", "first", "a", &original, denied);
        apply("s", "first", "a", &receipt("bob", "inspect"), denied);
        apply("s", "first", "a", &receipt("alice", "edit"), denied);
        apply(
            "s",
            "second",
            "a",
            &original,
            Err(GovernanceErrorCode::QuotaExceeded),
        );
        apply("s", "first", "a", &original, Ok(()));
        for i in 1..capacity {
            apply(
                &format!("session-{i}"),
                &format!("key-{i}"),
                "a",
                &original,
                Ok(()),
            );
        }
        apply("s", "second", "a", &changed, Ok(()));
        assert_eq!(
            borrowed.lookup_ref("first", "a"),
            IdempotencyLookupRef::Fresh
        );
        assert_eq!(
            borrowed.lookup_ref("second", "a"),
            IdempotencyLookupRef::Replay(&changed)
        );
    }

    #[test]
    fn occupied_key_cannot_change_owner_or_action() {
        let original = receipt("alice", "inspect");
        for (session, principal, action) in [
            ("other", "alice", "inspect"),
            ("shared", "bob", "inspect"),
            ("shared", "alice", "change"),
        ] {
            let mut ledger = IdempotencyLedger::with_quotas(32, 1);
            assert_eq!(
                ledger.record_for_session("shared", "k".into(), "h".into(), original.clone()),
                Ok(())
            );
            for hash in ["h", "different"] {
                assert_eq!(
                    ledger.record_for_session(
                        session,
                        "k".into(),
                        hash.into(),
                        KernelConsumedReceipt {
                            decision_id: "replacement".into(),
                            ..receipt(principal, action)
                        }
                    ),
                    Err(GovernanceErrorCode::IdempotencyConflict),
                    "session={session}, principal={principal}, action={action}"
                );
                assert_eq!(
                    ledger.lookup_ref("k", "h"),
                    IdempotencyLookupRef::Replay(&original)
                );
                assert_eq!(ledger.len(), 1);
            }
            assert_eq!(
                ledger.record_for_session("shared", "next".into(), "h".into(), original.clone()),
                Err(GovernanceErrorCode::QuotaExceeded)
            );
            assert_eq!(
                ledger.record_for_session("other", "next".into(), "h".into(), original.clone()),
                Ok(())
            );
        }
    }

    #[test]
    fn implicit_principal_cannot_replace_another_sessions_receipt() {
        let mut ledger = IdempotencyLedger::with_quotas(32, 1);
        let original = receipt("alice", "inspect");
        assert_eq!(
            ledger.record("k".into(), "h".into(), original.clone()),
            Ok(())
        );
        let other = receipt("bob", "inspect");
        assert_eq!(
            ledger.record("k".into(), "h".into(), other.clone()),
            Err(GovernanceErrorCode::IdempotencyConflict)
        );
        assert_eq!(
            ledger.lookup_ref("k", "h"),
            IdempotencyLookupRef::Replay(&original)
        );
        assert_eq!(ledger.record("another".into(), "h".into(), other), Ok(()));
    }

    #[test]
    fn denied_update_preserves_fifo_and_eviction_releases_the_key() {
        let capacity = maint_primitives::limits::IDEMPOTENCY_MIN_CAPACITY;
        let mut ledger = IdempotencyLedger::with_quotas(capacity, 1);
        let original = receipt("alice", "inspect");
        for n in 0..capacity {
            assert_eq!(
                ledger.record_for_session(
                    &format!("s{n}"),
                    format!("k{n}"),
                    "h".into(),
                    original.clone()
                ),
                Ok(())
            );
        }
        assert_eq!(
            ledger.record_for_session("new", "k0".into(), "h".into(), original.clone()),
            Err(GovernanceErrorCode::IdempotencyConflict)
        );
        assert_eq!(ledger.len(), capacity);
        assert_eq!(
            ledger.lookup_ref("k0", "h"),
            IdempotencyLookupRef::Replay(&original)
        );
        assert_eq!(
            ledger.record_for_session("new", "fresh".into(), "h".into(), original.clone()),
            Ok(())
        );
        assert_eq!(ledger.lookup_ref("k0", "h"), IdempotencyLookupRef::Fresh);
        assert_eq!(
            ledger.lookup_ref("k1", "h"),
            IdempotencyLookupRef::Replay(&original)
        );
        let other = receipt("bob", "inspect");
        assert_eq!(
            ledger.record("k0".into(), "h".into(), other.clone()),
            Ok(())
        );
        assert_eq!(
            ledger.lookup_ref("k0", "h"),
            IdempotencyLookupRef::Replay(&other)
        );
    }

    #[test]
    fn record_ref_matches_record_and_enforces_owner_scope() {
        let mut ledger = IdempotencyLedger::with_quotas(32, 1);
        let original = receipt("alice", "inspect");
        assert_eq!(ledger.record_ref("k", "h", &original), Ok(()));
        assert_eq!(
            ledger.lookup_ref("k", "h"),
            IdempotencyLookupRef::Replay(&original)
        );
        let updated = KernelConsumedReceipt {
            decision_id: "updated".into(),
            consumed_epoch_secs: 9,
            ..original.clone()
        };
        assert_eq!(ledger.record_ref("k", "h2", &updated), Ok(()));
        assert_eq!(
            ledger.lookup_ref("k", "h2"),
            IdempotencyLookupRef::Replay(&updated)
        );
        assert_eq!(
            ledger.record_ref("k", "h2", &receipt("bob", "inspect")),
            Err(GovernanceErrorCode::IdempotencyConflict)
        );
        assert_eq!(
            ledger.record_ref("k2", "h", &original),
            Err(GovernanceErrorCode::QuotaExceeded)
        );
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn same_raw_key_in_different_scopes_is_independent() {
        let mut ledger = IdempotencyLedger::with_quotas(32, 1);
        for session in ["a", "b"] {
            let key = scoped_idempotency_key("alice", session, "inspect", "k");
            let entry = KernelConsumedReceipt {
                decision_id: session.into(),
                ..receipt("alice", "inspect")
            };
            assert_eq!(
                ledger.record_for_session(session, key, "h".into(), entry),
                Ok(())
            );
        }
        assert_eq!(ledger.len(), 2);
        for session in ["a", "b"] {
            let key = scoped_idempotency_key("alice", session, "inspect", "k");
            assert!(
                matches!(ledger.lookup_ref(&key, "h"), IdempotencyLookupRef::Replay(r) if r.decision_id == session)
            );
        }
    }
}
