use super::control::{
    pause_companion_spec, remove_companion_spec, reset_companion_circuit, resume_companion_spec,
    upsert_companion_spec,
};
use super::logs::{
    collect_error_clusters, expand_safe_app_log_glob, prune_app_logs_for_specs, read_redacted_tail,
};
use super::sync::{SyncOneOpts, build_topology_report_value, resolve_spawn_ctx_for_spec, sync_one};
use super::{
    CompanionLogTailRow, CompanionOp, CompanionReport, CompanionSyncRow, effective_companions,
    select_specs,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use crate::net_stacks::{load_merged_network_stacks, resolve_policy_upstream_port};
use maint_core::AccessTier;
use maint_core::config::{CompanionSupervisorSpec, OutPaths, Policy};
use maint_win32::{
    CompanionProbeContext, exec_companion_command_with_env, probe_companion_health_in,
    probe_companion_health_with_liveness_in,
};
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
    let probe_ctx = CompanionProbeContext::capture_for(specs);
    let items = selected
        .into_iter()
        .map(|s| {
            let probe = if no_liveness {
                probe_companion_health_in(Some(&probe_ctx), s, Some(out_dir))
            } else {
                probe_companion_health_with_liveness_in(Some(&probe_ctx), s, Some(out_dir))
            };
            let outcome = if !s.enabled {
                "disabled"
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
                error: None,
                probe,
            }
        })
        .collect();
    CompanionReport::base(true, "status", dry_run, items)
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
    let mut tails = Vec::new();
    let mut scan_paths: Vec<PathBuf> = Vec::new();
    for s in &selected {
        let comp_log = op_paths.companion_log_file(&s.resolved_log_file_stem());
        if comp_log.is_file() {
            scan_paths.push(comp_log.clone());
            tails.push(CompanionLogTailRow {
                id: s.id.clone(),
                path: comp_log.display().to_string(),
                source: "companion_stream".to_owned(),
                lines: read_redacted_tail(&comp_log, req.lines, log_cfg.redact_user_paths),
            });
        }
        if req.include_app_logs || req.cluster_errors {
            for g in &s.app_log_globs {
                for fp in expand_safe_app_log_glob(g) {
                    scan_paths.push(fp.clone());
                    if req.include_app_logs {
                        tails.push(CompanionLogTailRow {
                            id: s.id.clone(),
                            path: fp.display().to_string(),
                            source: "app_log_glob".to_owned(),
                            lines: read_redacted_tail(&fp, req.lines, log_cfg.redact_user_paths),
                        });
                    }
                }
            }
        }
    }
    let error_clusters = if req.cluster_errors {
        collect_error_clusters(&scan_paths, log_cfg.redact_user_paths)
    } else {
        Vec::new()
    };
    let mut rep = CompanionReport::base(true, "logs", req.dry_run, Vec::new());
    rep.log_tails = tails;
    rep.error_clusters = error_clusters;
    rep.prune_report = prune_report;
    rep
}

#[inline(never)]
fn handle_sync(
    specs: &[CompanionSupervisorSpec],
    main_dir: &Path,
    out_dir: &Path,
    id: Option<&str>,
    wait_sec: u64,
    stop_if_dep_down: bool,
    dry_run: bool,
) -> CompanionReport {
    let (stacks, _, _) = load_merged_network_stacks(main_dir, out_dir);
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let upstream_port = resolve_policy_upstream_port(&net_cfg);
    let selected = select_specs(specs, id);
    let probe_ctx = CompanionProbeContext::capture_for(specs);
    let sync_opts = SyncOneOpts {
        ctx_probe: &probe_ctx,
        out_dir,
        wait_sec,
        stop_if_dep_down,
        dry_run,
        upstream_port,
        stacks: &stacks,
    };
    let items: Vec<CompanionSyncRow> = selected
        .into_iter()
        .map(|s| sync_one(s, &sync_opts))
        .collect();
    let ok = items.iter().all(|r| r.error.is_none());
    CompanionReport::base(ok, "sync", dry_run, items)
}

#[inline(never)]
fn handle_stop(
    specs: &[CompanionSupervisorSpec],
    main_dir: &Path,
    out_dir: &Path,
    id: Option<&str>,
    dry_run: bool,
) -> CompanionReport {
    let (stacks, _, _) = load_merged_network_stacks(main_dir, out_dir);
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let upstream_port = resolve_policy_upstream_port(&net_cfg);
    let selected = select_specs(specs, id);
    let probe_ctx = CompanionProbeContext::capture_for(specs);
    let items: Vec<CompanionSyncRow> = selected
        .into_iter()
        .map(|s| {
            let probe = probe_companion_health_in(Some(&probe_ctx), s, Some(out_dir));
            if s.stop_command.trim().is_empty() {
                return CompanionSyncRow {
                    id: s.id.clone(),
                    outcome: "no_stop_command".to_owned(),
                    exit_code: None,
                    error: None,
                    probe,
                };
            }
            if dry_run {
                return CompanionSyncRow {
                    id: s.id.clone(),
                    outcome: "would_stop".to_owned(),
                    exit_code: None,
                    error: None,
                    probe,
                };
            }
            let spawn_env = resolve_spawn_ctx_for_spec(s, upstream_port, &stacks, true);
            match exec_companion_command_with_env(
                &s.stop_command,
                &s.stop_arguments,
                &s.working_dir,
                &spawn_env,
            ) {
                Ok(code) => CompanionSyncRow {
                    id: s.id.clone(),
                    outcome: if code == 0 {
                        "stopped".to_owned()
                    } else {
                        "stop_failed".to_owned()
                    },
                    exit_code: Some(code),
                    error: (code != 0).then(|| format!("stop command exited with code {code}")),
                    probe: probe_companion_health_in(None, s, Some(out_dir)),
                },
                Err(e) => CompanionSyncRow {
                    id: s.id.clone(),
                    outcome: "stop_error".to_owned(),
                    exit_code: None,
                    error: Some(e.to_string()),
                    probe,
                },
            }
        })
        .collect();
    let ok = items.iter().all(|r| r.error.is_none());
    CompanionReport::base(ok, "stop", dry_run, items)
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
    let specs = effective_companions(out_dir, policy);
    if !matches!(action, CompanionOp::Status { .. }) && !dry_run && approve {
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
            &specs,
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
            &specs,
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
        } => Ok(handle_sync(
            &specs,
            main_dir,
            out_dir,
            id.as_deref(),
            wait_sec,
            stop_if_dep_down,
            dry_run,
        )),
        CompanionOp::Stop { id } => Ok(handle_stop(
            &specs,
            main_dir,
            out_dir,
            id.as_deref(),
            dry_run,
        )),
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
