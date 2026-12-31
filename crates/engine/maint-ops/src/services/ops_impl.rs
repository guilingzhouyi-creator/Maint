use super::{ControlPlaneService, HostOpsRuntime, ObserveService, RemediateService};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{AccessTier, ExecutionContext};
use maint_governance::{GovernanceProfileStore, SecurityGovernanceProfile};
use maint_protocol::ServiceEnvelope;
use serde_json::Value;
use std::path::Path;

impl ObserveService for HostOpsRuntime {
    fn capabilities(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.capabilities")?;
        Ok(crate::agent_ops::build_capabilities_payload(
            main_dir, out_dir,
        ))
    }

    fn net_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.net_verify")?;
        maint_observe::facade::probe_net_verify(setup_dir, main_dir)
    }

    fn tz_probe(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
        out_dir: &Path,
        deep: bool,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.tz_probe")?;
        Ok(maint_observe::facade::probe_tz_status(
            setup_dir, main_dir, out_dir, deep,
        ))
    }

    fn docs_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.docs_verify")?;
        #[cfg(windows)]
        {
            let rep = maint_observe::audit::verify_docs_contract(setup_dir, Some(main_dir))?;
            Ok(maint_core::to_json_value(rep)?)
        }
        #[cfg(not(windows))]
        {
            let _ = (setup_dir, main_dir);
            Ok(serde_json::json!({
                "ok": true,
                "supported": false,
                "failedCount": 0,
                "platform": maint_core::platform_ports().identity.id,
                "reason": "production docs contract audit requires full-scanners adapter",
            }))
        }
    }

    fn daemon_status(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.daemon_status")?;
        Ok(crate::agent_ops::build_daemon_status_payload(
            main_dir, out_dir,
        ))
    }

    fn sample_live_memory_file_cache(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.memory_file_cache_live")?;
        maint_observe::facade::sample_live_memory_file_cache_value(main_dir, "live")
    }
}

impl RemediateService for HostOpsRuntime {
    fn apply_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("remediate.apply_plan")?;
        ctx.exposure
            .require_tier(AccessTier::ReversibleLocal, "remediate.apply_plan")?;
        #[cfg(windows)]
        {
            maint_remediate::plan_engine::apply_plan_file(
                plan_path,
                out_dir,
                ctx.exposure.dry_run,
                ctx.exposure.approve,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (plan_path, out_dir);
            Err(maint_core::MaintError::InvalidConfig(
                "apply_plan requires full-scanners platform adapter".to_owned(),
            ))
        }
    }

    fn rollback_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("remediate.rollback_plan")?;
        ctx.exposure
            .require_tier(AccessTier::ReversibleLocal, "remediate.rollback_plan")?;
        #[cfg(windows)]
        {
            maint_remediate::plan_engine::rollback_plan_file(
                plan_path,
                out_dir,
                ctx.exposure.dry_run,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (plan_path, out_dir);
            Err(maint_core::MaintError::InvalidConfig(
                "rollback_plan requires full-scanners platform adapter".to_owned(),
            ))
        }
    }

    fn run_dedup(
        &self,
        ctx: &mut ExecutionContext<'_>,
        pol: &Policy,
        opts: &maint_remediate::dedup::DedupOpts,
    ) -> Result<maint_remediate::dedup::DedupReport> {
        ctx.check_cancelled("remediate.dedup")?;
        if !opts.dry_run {
            ctx.exposure
                .require_tier(AccessTier::ReversibleLocal, "remediate.dedup")?;
            pol.require_mutation_safelist()?;
        }
        maint_remediate::dedup::run_dedup_with_sink(pol, opts, ctx.sink_mut())
    }
}

impl ControlPlaneService for HostOpsRuntime {
    fn daemon_reload(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("control.daemon.reload")?;
        ctx.exposure
            .require_tier(AccessTier::ReversibleLocal, "control.daemon.reload")?;
        crate::services::trigger_daemon_reload_and_verify(main_dir, out_dir)
    }

    fn config_domains(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("control.config.domains")?;
        crate::config::config_domains(main_dir, out_dir)
    }

    fn config_inventory(&self, ctx: &mut ExecutionContext<'_>, main_dir: &Path) -> Result<Value> {
        ctx.check_cancelled("control.config.inventory")?;
        crate::config::config_inventory(main_dir)
    }

    fn gov_presets(&self, exec_ctx: &mut ExecutionContext<'_>) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.presets")?;
        let data = maint_protocol::build_governance_presets_data(true);
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.presets.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            data,
        );
        Ok(maint_core::to_json_value(envelope)?)
    }

    fn gov_inspect(
        &self,
        exec_ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.inspect")?;
        let active_policy = maint_core::pool::global_policy_pool()
            .snapshot_for(main_dir)
            .map(|snapshot| snapshot.policy)
            .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
        let inspect_view =
            GovernanceProfileStore::inspect_with_cfg(out_dir, &active_policy.governance_runtime);
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.inspect.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            inspect_view,
        );
        Ok(maint_core::to_json_value(envelope)?)
    }

    fn gov_export_cedar(
        &self,
        exec_ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.export_cedar")?;
        let active_policy = maint_core::pool::global_policy_pool()
            .snapshot_for(main_dir)
            .map(|snapshot| snapshot.policy)
            .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
        let inspect_view =
            GovernanceProfileStore::inspect_with_cfg(out_dir, &active_policy.governance_runtime);
        let cedar_text = maint_governance::export_cedar_policy_text(&inspect_view.profile);
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CedarExportData {
            profile_id: String,
            policy_epoch: u64,
            etag: String,
            cedar_policy: String,
        }
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.cedar.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            CedarExportData {
                profile_id: inspect_view.profile.profile_id,
                policy_epoch: inspect_view.policy_epoch,
                etag: inspect_view.precondition_etag,
                cedar_policy: cedar_text,
            },
        );
        Ok(maint_core::to_json_value(envelope)?)
    }

    fn gov_plan_apply(
        &self,
        exec_ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
    ) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.plan_apply")?;
        let active_policy = maint_core::pool::global_policy_pool()
            .snapshot_for(main_dir)
            .map(|snapshot| snapshot.policy)
            .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
        let allow_downgrade = exec_ctx.exposure.tier >= AccessTier::ElevatedSystem;
        let outcome = GovernanceProfileStore::plan_apply_with_guard(
            out_dir,
            candidate,
            expected_etag,
            allow_downgrade,
            &active_policy.governance_runtime,
        );
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.plan_apply.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            outcome,
        );
        Ok(maint_core::to_json_value(envelope)?)
    }

    fn gov_apply(
        &self,
        exec_ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
    ) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.apply")?;
        let active_policy = maint_core::pool::global_policy_pool()
            .snapshot_for(main_dir)
            .map(|snapshot| snapshot.policy)
            .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
        if !exec_ctx.exposure.dry_run {
            exec_ctx
                .exposure
                .require_tier(AccessTier::ReversibleLocal, "control.governance.apply")?;
            let _receipt = authorize_ops_mutation_with_policy_req(
                &active_policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: Some(exec_ctx),
                    action_name: "control.governance.apply",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: exec_ctx.exposure.approve,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
        }
        let allow_downgrade = exec_ctx.exposure.tier >= AccessTier::ElevatedSystem;
        let outcome = GovernanceProfileStore::apply_with_guard(
            out_dir,
            candidate,
            expected_etag,
            exec_ctx.exposure.dry_run,
            exec_ctx.exposure.approve,
            allow_downgrade,
            &active_policy.governance_runtime,
        )?;
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.apply.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            outcome,
        );
        Ok(maint_core::to_json_value(envelope)?)
    }

    fn gov_rollback(
        &self,
        exec_ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        generation: Option<usize>,
    ) -> Result<Value> {
        exec_ctx.check_cancelled("control.governance.rollback")?;
        let active_policy = maint_core::pool::global_policy_pool()
            .snapshot_for(main_dir)
            .map(|snapshot| snapshot.policy)
            .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
        if !exec_ctx.exposure.dry_run {
            exec_ctx
                .exposure
                .require_tier(AccessTier::ReversibleLocal, "control.governance.rollback")?;
            let _receipt = authorize_ops_mutation_with_policy_req(
                &active_policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: Some(exec_ctx),
                    action_name: "control.governance.rollback",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: exec_ctx.exposure.approve,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
        }
        let allow_downgrade = exec_ctx.exposure.tier >= AccessTier::ElevatedSystem;
        let outcome = GovernanceProfileStore::rollback_with_guard(
            out_dir,
            generation,
            exec_ctx.exposure.dry_run,
            exec_ctx.exposure.approve,
            allow_downgrade,
            &active_policy.governance_runtime,
        )?;
        let envelope = ServiceEnvelope::ok(
            "maint.control.governance.rollback.v5",
            exec_ctx.op_id.clone(),
            exec_ctx.trace_id.clone(),
            outcome,
        );
        Ok(maint_core::to_json_value(envelope)?)
    }
}
