use super::super::parse_typed_args;
use super::*;
use maint_core::ExecutionContext;
#[cfg(windows)]
use maint_core::config::OutPaths;
use maint_core::config::expand_env_vars;
use maint_core::error::MaintError;
use maint_core::platform_dto::PlanTarget;
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct PlanArgs {
    target: Option<String>,
    categories: Option<Vec<String>>,
    reclaim_categories: Option<Vec<String>>,
    only_zones: Option<Vec<String>>,
    all_zones: Option<bool>,
    include_cold_seal: Option<bool>,
    dedup_root: Option<String>,
    dedup_min_kb: Option<u64>,
    mode: Option<String>,
    summary_only: Option<bool>,
    max_steps: Option<u64>,
}
impl FromJsonArgs for PlanArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            categories: a.opt_str_vec("categories")?,
            reclaim_categories: a.opt_str_vec("reclaimCategories")?,
            only_zones: a.opt_str_vec("onlyZones")?,
            all_zones: a.opt_bool("allZones")?,
            include_cold_seal: a.opt_bool("includeColdSeal")?,
            dedup_root: a.opt_str("dedupRoot")?,
            dedup_min_kb: a.opt_u64("dedupMinKb")?,
            mode: a.opt_str("mode")?,
            summary_only: a.opt_bool("summaryOnly")?,
            max_steps: a.opt_u64("maxSteps")?,
        })
    }
}

#[derive(Default)]
struct PlanPathActionArgs {
    plan_path: Option<String>,
    approve: Option<bool>,
    dry_run: Option<bool>,
}
impl FromJsonArgs for PlanPathActionArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            plan_path: a.opt_str("planPath")?,
            approve: a.opt_bool("approve")?,
            dry_run: a.opt_bool("dryRun")?,
        })
    }
}

pub(super) fn dispatch_remediate(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    match action {
        "plan" => {
            let a: PlanArgs = parse_typed_args(args)?;
            let tgt_raw = a.target.as_deref().unwrap_or("clean");
            let tgt = match tgt_raw {
                "clean" => PlanTarget::Clean,
                "storage_reclaim" => PlanTarget::Autogc,
                "dedup" => PlanTarget::Dedup,
                "sessions" => PlanTarget::Sessions,
                "all" => PlanTarget::All,
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_remediate(plan) target `{other}`"),
                    ));
                }
            };
            let cats = a.categories.unwrap_or_default();
            let reclaim_cats = a.reclaim_categories.unwrap_or_default();
            let only_zones = a.only_zones.unwrap_or_default();
            let all_zones = a.all_zones.unwrap_or(false);
            let dedup_root_buf = a
                .dedup_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| PathBuf::from(expand_env_vars(s)));
            let summary_only = a.summary_only.unwrap_or(ctx.summary_only_plans);
            let max_steps = a.max_steps.unwrap_or(25) as usize;
            let default_temp_days = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map_or(7, |s| {
                    s.policy.thresholds.resolved_temp_file_retention_days()
                });
            exec_ctx.check_cancelled("maint_remediate:plan")?;
            #[cfg(windows)]
            {
                let _ = exec_ctx.emit_progress(0, 2, "scanning remediation targets");
                let plan = maint_remediate::plan_engine::build_plan_from_scan_opts(
                    &maint_remediate::plan_engine::PlanBuildOpts {
                        main_dir,
                        out_dir,
                        target: tgt,
                        categories: &cats,
                        max_temp_days: default_temp_days,
                        include_cold_seal: a.include_cold_seal,
                        reclaim_categories: &reclaim_cats,
                        only_zones: &only_zones,
                        all_zones,
                        dedup_root: dedup_root_buf.as_deref(),
                        dedup_min_kb: a.dedup_min_kb,
                        dedup_mode: a.mode.as_deref(),
                    },
                )?;
                let _ = exec_ctx.emit_progress(2, 2, "remediation plan prepared");
                let saved = OutPaths::new(out_dir)
                    .plans_dir()
                    .join(format!("{}.json", plan.plan_id));
                let text = maint_core::to_pretty_json(&plan).map_err(|e| {
                    DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                })?;
                maint_core::sync::write_atomic_utf8(&saved, &format!("{text}\n"))?;
                let est_mb: f64 = plan.steps.iter().map(|s| s.estimated_mb).sum();
                if summary_only {
                    Ok(json!({
                        "ok": true,
                        "planPath": saved.display().to_string(),
                        "planId": plan.plan_id,
                        "expiresAtUtc": plan.expires_at_utc,
                        "stepCount": plan.steps.len(),
                        "estimatedMb": (est_mb * 100.0).round() / 100.0,
                        "previewSteps": plan.steps.iter().take(max_steps).collect::<Vec<_>>(),
                    }))
                } else {
                    Ok(json!({ "ok": true, "planPath": saved.display().to_string(), "plan": plan }))
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (
                    tgt,
                    cats,
                    reclaim_cats,
                    only_zones,
                    all_zones,
                    dedup_root_buf,
                    summary_only,
                    max_steps,
                    default_temp_days,
                    a.include_cold_seal,
                    a.dedup_min_kb,
                    a.mode,
                );
                Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                    MaintError::InvalidConfig(
                        "maint_remediate(plan) requires full-scanners platform adapter".to_owned(),
                    )
                    .into(),
                ))))
            }
        }
        "apply_plan" => {
            if !ctx.expose_mutations {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_remediate(apply_plan)` is disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            let a: PlanPathActionArgs = parse_typed_args(args)?;
            let plan_path = a
                .plan_path
                .as_deref()
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let approve = a.approve.unwrap_or(false);
            let dry_run = a.dry_run.unwrap_or(!approve || ctx.default_dry_run);
            #[cfg(windows)]
            {
                Ok(maint_remediate::plan_engine::apply_plan_file(
                    Path::new(plan_path),
                    out_dir,
                    dry_run,
                    approve,
                )?)
            }
            #[cfg(not(windows))]
            {
                let _ = (plan_path, dry_run, approve);
                Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                    MaintError::InvalidConfig(
                        "maint_remediate(apply_plan) requires full-scanners platform adapter"
                            .to_owned(),
                    )
                    .into(),
                ))))
            }
        }
        "rollback_plan" => {
            if !ctx.expose_mutations {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_remediate(rollback_plan)` is disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            let a: PlanPathActionArgs = parse_typed_args(args)?;
            let plan_path = a
                .plan_path
                .as_deref()
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let dry_run = a.dry_run.unwrap_or(ctx.default_dry_run);
            #[cfg(windows)]
            {
                Ok(maint_remediate::plan_engine::rollback_plan_file(
                    Path::new(plan_path),
                    out_dir,
                    dry_run,
                )?)
            }
            #[cfg(not(windows))]
            {
                let _ = (plan_path, dry_run);
                Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                    MaintError::InvalidConfig(
                        "maint_remediate(rollback_plan) requires full-scanners platform adapter"
                            .to_owned(),
                    )
                    .into(),
                ))))
            }
        }
        "purge_quarantine" => {
            if !ctx.expose_mutations {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_remediate(purge_quarantine)` is disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(!approve || ctx.default_dry_run);
            let eff_dry = dry_run || !approve;
            let ttl_days = args
                .get("olderThanDays")
                .and_then(Value::as_u64)
                .map(|v| (v.min(u64::from(u32::MAX)) as u32).max(1))
                .unwrap_or_else(|| {
                    maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)
                        .map_or(7, |s| {
                            s.policy.clean_behavior.resolved_quarantine_plan_ttl_days()
                        })
                });
            #[cfg(windows)]
            {
                let rep = maint_remediate::plan_engine::purge_expired_plan_quarantines_for_home(
                    main_dir, out_dir, ttl_days, eff_dry,
                )?;
                Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
            }
            #[cfg(not(windows))]
            {
                let _ = (ttl_days, eff_dry);
                Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                    MaintError::InvalidConfig(
                        "maint_remediate(purge_quarantine) requires full-scanners platform adapter"
                            .to_owned(),
                    )
                    .into(),
                ))))
            }
        }
        "storage_reclaim" | "clean" | "dedup" | "governor" | "distill" => {
            if !ctx.expose_mutations {
                return Err(DispatchErr::Protocol(
                    -32601,
                    format!(
                        "mutating `maint_remediate({action})` is disabled (expose_mutation_tools=false)"
                    ),
                ));
            }
            if ctx.workspace_role != maint_core::WorkspaceRoleScope::Full
                && let Some(p) = args.get("path").and_then(Value::as_str)
                && !ctx.workspace_role.allows_write_path(p)
            {
                return Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                    MaintError::InvalidConfig(format!(
                        "E_ROLE_SCOPE_FORBIDDEN: path `{p}` is read-only under workspace_role `{}`",
                        ctx.workspace_role.as_str()
                    ))
                    .into(),
                ))));
            }
            handlers_ops::handle_remediate_action(
                action,
                args,
                main_dir,
                out_dir,
                ctx.default_dry_run,
                exec_ctx,
            )
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_remediate action `{other}`"),
        )),
    }
}
