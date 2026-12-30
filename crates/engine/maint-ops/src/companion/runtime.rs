use super::control::{
    pause_companion_spec, remove_companion_spec, reset_companion_circuit, resume_companion_spec,
    upsert_companion_spec,
};
use super::logs::{LogCollector, expand_safe_app_log_glob, prune_app_logs_for_specs};
use super::{CompanionOp, CompanionReport, CompanionSyncRow, effective_companions, select_specs};
use super::{build_topology_report_value, lifecycle};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};

use super::adapter::{
    CompanionProbeContext, probe_companion_health_in, probe_companion_health_with_liveness_in,
};
use maint_core::AccessTier;
use maint_core::config::{CompanionSupervisorSpec, OutPaths, Policy};
use std::path::{Path, PathBuf};

#[inline(never)]
fn handle_status(
    specs: &[CompanionSupervisorSpec],
    out_dir: &Path,
    id: Option<&str>,
    no_liveness: bool,
    dry_run: bool,
) -> CompanionReport {
    let selected = select_specs(specs, id);
    let probe_ctx = CompanionProbeContext::capture_selected(selected.iter().copied());
    let items: Vec<_> = selected
        .into_iter()
        .map(|s| {
            let probe = if no_liveness {
                probe_companion_health_in(Some(&probe_ctx), s, Some(out_dir))
            } else {
                probe_companion_health_with_liveness_in(Some(&probe_ctx), s, Some(out_dir))
            };
            let outcome = if !s.enabled {
                "disabled"
            } else if !super::adapter::supported(&probe_ctx, s) {
                "probe_unavailable"
            } else if probe.paused {
                "paused"
            } else if probe.dependency_up && probe.all_companions_up && !probe.semantic_healthy {
                "liveness_unhealthy"
            } else if probe.dependency_up && probe.all_companions_up {
                "running"
            } else if probe.dependency_up {
                "dependency_up_companion_down"
            } else if probe.any_companion_up {
                "dependency_down_companion_up"
            } else {
                "idle"
            };
            CompanionSyncRow {
                id: s.id.clone(),
                outcome: outcome.to_owned(),
                exit_code: None,
                error: (outcome == "probe_unavailable")
                    .then(|| "required probe unavailable on this host".into()),
                probe,
            }
        })
        .collect();
    CompanionReport::base(
        items.iter().all(|row| row.error.is_none()),
        "status",
        dry_run,
        items,
    )
}

struct LogsReq<'a> {
    id: Option<&'a str>,
    lines: usize,
    include_app_logs: bool,
    cluster_errors: bool,
    prune_app_logs: bool,
    dry_run: bool,
    approve: bool,
}

#[inline(never)]
fn handle_logs(
    specs: &[CompanionSupervisorSpec],
    main_dir: &Path,
    out_dir: &Path,
    req: &LogsReq<'_>,
) -> CompanionReport {
    let log_cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.observability);
    let default_log_cfg;
    let log_cfg: &maint_core::config::LoggingPolicy = match log_cfg_snap.as_deref() {
        Some(p) => p,
        None => {
            default_log_cfg = maint_core::config::LoggingPolicy::default();
            &default_log_cfg
        }
    };
    let op_paths = OutPaths::new(out_dir);
    let selected = select_specs(specs, req.id);
    let prune_report = req.prune_app_logs.then(|| {
        prune_app_logs_for_specs(main_dir, out_dir, &selected, req.dry_run || !req.approve)
    });
    let mut logs = LogCollector::new(log_cfg, req.lines, req.cluster_errors);
    for spec in selected {
        let path = op_paths.companion_log_file(&spec.resolved_log_file_stem());
        if path.is_file() {
            logs.scan(&spec.id, path, "companion_stream", true);
        }
        if req.include_app_logs || req.cluster_errors {
            for pattern in &spec.app_log_globs {
                for path in expand_safe_app_log_glob(pattern) {
                    logs.scan(&spec.id, path, "app_log_glob", req.include_app_logs);
                }
            }
        }
    }
    let mut rep = CompanionReport::base(true, "logs", req.dry_run, Vec::new());
    if logs.limited {
        rep.warnings.push("log scan budget reached".into());
    }
    rep.log_tails = std::mem::take(&mut logs.tails);
    rep.error_clusters = logs.clusters();
    rep.prune_report = prune_report;
    rep
}

struct RegisterReq {
    spec_json: Option<String>,
    spec_file: Option<PathBuf>,
    user_scope: bool,
    optional: bool,
    owner: Option<String>,
    log_component: Option<String>,
    dry_run: bool,
}

#[inline(never)]
fn handle_register(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    req: RegisterReq,
) -> anyhow::Result<CompanionReport> {
    let raw = if let Some(inline) = req.spec_json {
        inline
    } else if let Some(fp) = req.spec_file {
        std::fs::read_to_string(&fp)?
    } else {
        return Err(maint_core::MaintError::InvalidConfig(
            "companion register requires --spec-json or --spec-file".to_owned(),
        )
        .into());
    };
    let mut spec: CompanionSupervisorSpec = maint_core::from_json_bytes(raw.as_bytes())?;
    if req.optional {
        spec.optional = true;
    }
    if let Some(o) = req.owner {
        spec.owner = o;
    }
    if let Some(lc) = req.log_component {
        spec.log_component = lc;
    }
    upsert_companion_spec(main_dir, out_dir, policy, spec, req.user_scope, req.dry_run)
}

pub fn execute_companion_report(
    action: CompanionOp,
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<CompanionReport> {
    // The application boundary owns approval even for direct, non-CLI callers.
    let dry_run = dry_run || !approve;
    if !dry_run
        && matches!(
            action,
            CompanionOp::Sync { .. }
                | CompanionOp::Stop { .. }
                | CompanionOp::Logs {
                    prune_app_logs: true,
                    ..
                }
        )
    {
        let _receipt = authorize_ops_mutation_with_policy_req(
            policy,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "companion.mutate",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }
    match action {
        CompanionOp::Status { id, no_liveness } => Ok(handle_status(
            &effective_companions(out_dir, policy),
            out_dir,
            id.as_deref(),
            no_liveness,
            dry_run,
        )),
        CompanionOp::Register {
            spec_json,
            spec_file,
            user_scope,
            optional,
            owner,
            log_component,
        } => handle_register(
            main_dir,
            out_dir,
            policy,
            RegisterReq {
                spec_json,
                spec_file,
                user_scope,
                optional,
                owner,
                log_component,
                dry_run: dry_run || !approve,
            },
        ),
        CompanionOp::Remove { id, user_scope } => remove_companion_spec(
            main_dir,
            out_dir,
            policy,
            &id,
            user_scope,
            dry_run || !approve,
        ),
        CompanionOp::Logs {
            id,
            lines,
            include_app_logs,
            cluster_errors,
            prune_app_logs,
        } => Ok(handle_logs(
            &effective_companions(out_dir, policy),
            main_dir,
            out_dir,
            &LogsReq {
                id: id.as_deref(),
                lines,
                include_app_logs,
                cluster_errors,
                prune_app_logs,
                dry_run,
                approve,
            },
        )),
        CompanionOp::Pause {
            id,
            ttl_sec,
            reason,
        } => pause_companion_spec(
            main_dir,
            out_dir,
            policy,
            &id,
            ttl_sec,
            reason
                .as_deref()
                .unwrap_or(maint_core::config::catalog::DEFAULT_PAUSE_REASON),
            dry_run || !approve,
        ),
        CompanionOp::Resume { id } => {
            resume_companion_spec(main_dir, out_dir, policy, &id, dry_run || !approve)
        }
        CompanionOp::Sync {
            id,
            wait_sec,
            stop_if_dep_down,
        } => lifecycle::execute(
            main_dir,
            out_dir,
            policy,
            id.as_deref(),
            lifecycle::Intent::Sync {
                wait_sec,
                stop_if_dep_down,
            },
            dry_run,
        ),
        CompanionOp::Stop { id } => lifecycle::execute(
            main_dir,
            out_dir,
            policy,
            id.as_deref(),
            lifecycle::Intent::Stop,
            dry_run,
        ),
        CompanionOp::Topology => {
            let topo = build_topology_report_value(main_dir, out_dir, policy)?;
            let mut rep = CompanionReport::base(true, "topology", true, Vec::new());
            rep.topology = Some(topo);
            Ok(rep)
        }
        CompanionOp::CircuitReset { id } => {
            reset_companion_circuit(main_dir, out_dir, policy, &id, dry_run || !approve)
        }
    }
}
