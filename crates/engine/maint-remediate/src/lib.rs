//! Mutating host remediation executors, reversible quarantine plan engine, AutoGC,
//! BLAKE3/ReFS dedup, runtime memory/WSL governor, and AI session distillation pipelines (`maint-remediate`).

#![forbid(unsafe_code)]

#[cfg(all(windows, feature = "full-scanners"))]
pub mod autogc;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod clean;
#[cfg(feature = "full-scanners")]
pub mod cleanup_catalog;
#[cfg(all(not(windows), feature = "full-scanners"))]
pub use cleanup_catalog as clean;
#[cfg(feature = "dedup")]
pub mod dedup;
pub mod deferred_queue;
#[cfg(windows)]
pub mod governor;
pub mod log_retention;
#[cfg(all(
    windows,
    feature = "sqlite-sessions",
    feature = "dedup",
    feature = "full-scanners"
))]
pub mod plan_engine;
#[cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]
pub mod quarantine_placement;
pub mod reclaim_ledger;
#[cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]
pub mod sessions_pipeline;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod wsl_clean;

/// Register remediation catalog counts and `AuditScope::Full` session refresh hook into `maint-observe` (idempotent).
pub fn init_remediate_hooks() {
    #[cfg(all(windows, feature = "full-scanners"))]
    {
        maint_observe::facade::register_remediation_rule_counts(
            autogc::AUTOGC_RULES.len(),
            clean::CLEANUP_RULES.len(),
        );
    }
    #[cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]
    {
        maint_observe::audit::register_session_audit_refresher(
            |policy, main_dir, home, out_dir| {
                let _ = sessions_pipeline::run_unified_pipeline(
                    &sessions_pipeline::UnifiedPipelineOpts {
                        mode: "audit",
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(main_dir),
                        policy: Some(policy),
                        skip_gateway: false,
                        usage_csv_file: None,
                        full_ledger_sync: false,
                    },
                );
            },
        );
    }
}

/// Flush buffered governance ledger batches and release idle remediation caches (daemon idle hook).
pub fn shrink_idle_caches() -> usize {
    maint_governance::shrink_governance_caches()
}

/// Canonical runtime-aware remediation permit issuer routed through `GovernanceKernel::authorize_with_runtime`.
pub(crate) fn authorize_remediate_permit(
    exec_ctx: Option<&maint_core::ExecutionContext<'_>>,
    policy: &maint_core::config::Policy,
    out_dir: Option<&std::path::Path>,
    request: &maint_governance::GovernanceRequest<'_>,
) -> maint_core::error::Result<maint_governance::GovernancePermit> {
    let fallback_out = if out_dir.is_none() {
        let resolved = policy.resolved_output_dir();
        (!resolved.as_os_str().is_empty()).then_some(resolved)
    } else {
        None
    };
    let ledger_path = out_dir
        .or(fallback_out.as_deref())
        .map(maint_governance::governance_decisions_path);
    let ocap_meta = maint_governance::OcapAuthorizationMeta {
        principal: maint_governance::PrincipalContext {
            principal_id: "maint-remediate".to_owned(),
            kind: if exec_ctx.is_some() {
                maint_governance::PrincipalKind::AiAgentMcp
            } else {
                maint_governance::PrincipalKind::HumanCli
            },
            ..Default::default()
        },
        ..Default::default()
    };
    if let Some(ctx) = exec_ctx {
        maint_governance::GovernanceKernel::authorize_with_runtime(
            ctx,
            policy,
            ledger_path.as_deref(),
            request,
            &ocap_meta,
            &policy.governance_runtime,
        )
    } else {
        let entered = maint_core::ExecutionContext::enter(
            None,
            None,
            None,
            maint_core::ExposurePolicy {
                tier: request.required_tier,
                dry_run: request.dry_run,
                approve: request.approve,
                ..Default::default()
            },
            None,
        );
        maint_governance::GovernanceKernel::authorize_with_runtime(
            &entered,
            policy,
            ledger_path.as_deref(),
            request,
            &ocap_meta,
            &policy.governance_runtime,
        )
    }
}

/// Canonical runtime-aware remediation permit authorization and single-use consumption helper.
pub(crate) fn authorize_remediate_and_consume(
    exec_ctx: Option<&maint_core::ExecutionContext<'_>>,
    policy: &maint_core::config::Policy,
    out_dir: Option<&std::path::Path>,
    request: &maint_governance::GovernanceRequest<'_>,
) -> maint_core::error::Result<maint_governance::ConsumedPermitReceipt> {
    let permit = authorize_remediate_permit(exec_ctx, policy, out_dir, request)?;
    permit.consume_once(request.action_name)
}
