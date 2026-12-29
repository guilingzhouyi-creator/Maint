use super::CompanionSyncRow;
use crate::net_stacks::load_merged_network_stacks;
use maint_core::config::{CompanionSupervisorSpec, OutPaths, Policy};
use maint_core::network_stacks::{NetworkStacksDoc, resolve_companion_network_env};
use maint_core::third_party::{load_third_party_extensions, merge_user_extensions_into_policy};
use maint_win32::{
    CompanionExecOpts, CompanionProbeContext, CompanionSpawnEnv, NamedMutex,
    check_readiness_ports_excluded, ensure_process_aliases,
    exec_companion_command_isolated_with_stderr, exec_companion_command_with_env,
    format_excluded_port_warnings, probe_companion_health_in, spawn_companion_detached,
    write_third_party_component_log_file_only,
};
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) fn resolve_spawn_ctx_for_spec(
    spec: &CompanionSupervisorSpec,
    upstream_port: u16,
    stacks: &NetworkStacksDoc,
    dry_run: bool,
) -> CompanionSpawnEnv {
    let Some(stack_id) = spec
        .network_stack_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return CompanionSpawnEnv::default();
    };
    let resolved = resolve_companion_network_env(stack_id, upstream_port, stacks);
    if !dry_run
        && let Some(ref net) = resolved
        && !net.process_aliases.is_empty()
    {
        let _ = ensure_process_aliases(&net.process_aliases, false);
    }
    CompanionSpawnEnv::from_resolved_network(resolved.as_ref())
}

pub(super) struct SyncOneOpts<'a> {
    pub ctx_probe: &'a CompanionProbeContext,
    pub out_dir: &'a Path,
    pub wait_sec: u64,
    pub stop_if_dep_down: bool,
    pub dry_run: bool,
    pub upstream_port: u16,
    pub stacks: &'a NetworkStacksDoc,
}

pub(super) fn sync_one(spec: &CompanionSupervisorSpec, opts: &SyncOneOpts<'_>) -> CompanionSyncRow {
    let lock_name = format!(
        "{}{}",
        maint_core::platform_ports()
            .profile
            .ipc_companion_sync_prefix(),
        spec.id
    );
    let _guard = NamedMutex::acquire(
        &lock_name,
        maint_core::config::catalog::DEFAULT_COMPANION_SYNC_MUTEX_WAIT_MS,
    )
    .ok()
    .flatten();

    let mut probe = probe_companion_health_in(Some(opts.ctx_probe), spec, Some(opts.out_dir));
    if !spec.enabled {
        return CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "disabled".to_owned(),
            exit_code: None,
            error: None,
            probe,
        };
    }

    if opts.wait_sec > 0 && !probe.dependency_up && !probe.paused {
        let deadline = Instant::now() + Duration::from_secs(opts.wait_sec);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1000));
            probe = probe_companion_health_in(None, spec, Some(opts.out_dir));
            if probe.dependency_up || probe.paused {
                break;
            }
        }
    }

    if probe.paused {
        return CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "paused".to_owned(),
            exit_code: None,
            error: None,
            probe,
        };
    }

    if probe.dependency_up {
        if probe.all_companions_up {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "already_running".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        if opts.dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_start".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        let spawn_env = resolve_spawn_ctx_for_spec(spec, opts.upstream_port, opts.stacks, false);
        if spec.resolved_spawn_mode() == "detached" {
            return match spawn_companion_detached(
                &CompanionExecOpts {
                    raw_cmd: &spec.start_command,
                    raw_args: &spec.start_arguments,
                    raw_work_dir: &spec.working_dir,
                    env_cfg: &spawn_env,
                    isolation: &spec.isolation,
                    stop_on_daemon_exit: spec.stop_on_daemon_exit,
                    job_name: None,
                    cancel_flag: None,
                },
                false,
            ) {
                Ok(_handle) => {
                    let wait_cap = spec.startup_grace_sec.min(15);
                    let deadline = Instant::now() + Duration::from_secs(wait_cap);
                    let mut after = probe_companion_health_in(None, spec, Some(opts.out_dir));
                    while !after.all_companions_up && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(500));
                        after = probe_companion_health_in(None, spec, Some(opts.out_dir));
                    }
                    CompanionSyncRow {
                        id: spec.id.clone(),
                        outcome: if after.all_companions_up {
                            "started".to_owned()
                        } else {
                            "started_unready".to_owned()
                        },
                        exit_code: Some(0),
                        error: (!after.all_companions_up).then(|| {
                            format!(
                                "detached companion spawned but readiness checks did not converge within {wait_cap}s"
                            )
                        }),
                        probe: after,
                    }
                }
                Err(e) => {
                    let mut msg = e.to_string();
                    let port_warns = format_excluded_port_warnings(
                        &check_readiness_ports_excluded(&spec.readiness_ports),
                    );
                    if !port_warns.is_empty() {
                        msg.push_str(&format!("; {}", port_warns.join("; ")));
                    }
                    CompanionSyncRow {
                        id: spec.id.clone(),
                        outcome: "start_error".to_owned(),
                        exit_code: None,
                        error: Some(msg),
                        probe,
                    }
                }
            };
        }
        return match exec_companion_command_isolated_with_stderr(&CompanionExecOpts {
            raw_cmd: &spec.start_command,
            raw_args: &spec.start_arguments,
            raw_work_dir: &spec.working_dir,
            env_cfg: &spawn_env,
            isolation: &spec.isolation,
            stop_on_daemon_exit: spec.stop_on_daemon_exit,
            job_name: None,
            cancel_flag: None,
        }) {
            Ok(out) => {
                let code = out.exit_code;
                let after = probe_companion_health_in(None, spec, Some(opts.out_dir));
                let err_msg = (code != 0).then(|| {
                    let mut msg = format!("start command exited with code {code}");
                    if let Some(ref tail) = out.stderr_tail {
                        let comp = spec.resolved_log_component();
                        let stem = spec.resolved_log_file_stem();
                        write_third_party_component_log_file_only(
                            opts.out_dir,
                            opts.out_dir,
                            &stem,
                            &comp,
                            "WARN",
                            &format!("companion={} op=start rc={code} stderr={tail}", spec.id),
                        );
                        msg.push_str(&format!("; stderr={tail}"));
                    }
                    let port_warns = format_excluded_port_warnings(
                        &check_readiness_ports_excluded(&spec.readiness_ports),
                    );
                    if !port_warns.is_empty() {
                        msg.push_str(&format!("; {}", port_warns.join("; ")));
                    }
                    msg
                });
                CompanionSyncRow {
                    id: spec.id.clone(),
                    outcome: if code == 0 {
                        "started".to_owned()
                    } else {
                        "start_failed".to_owned()
                    },
                    exit_code: Some(code),
                    error: err_msg,
                    probe: after,
                }
            }
            Err(e) => {
                let mut msg = e.to_string();
                let port_warns = format_excluded_port_warnings(&check_readiness_ports_excluded(
                    &spec.readiness_ports,
                ));
                if !port_warns.is_empty() {
                    msg.push_str(&format!("; {}", port_warns.join("; ")));
                }
                CompanionSyncRow {
                    id: spec.id.clone(),
                    outcome: "start_error".to_owned(),
                    exit_code: None,
                    error: Some(msg),
                    probe,
                }
            }
        };
    }

    if opts.stop_if_dep_down && probe.any_companion_up && !spec.stop_command.trim().is_empty() {
        if opts.dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_stop_dep_down".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        let spawn_env = resolve_spawn_ctx_for_spec(spec, opts.upstream_port, opts.stacks, true);
        return match exec_companion_command_with_env(
            &spec.stop_command,
            &spec.stop_arguments,
            &spec.working_dir,
            &spawn_env,
        ) {
            Ok(code) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: if code == 0 {
                    "stopped_dep_down".to_owned()
                } else {
                    "stop_failed".to_owned()
                },
                exit_code: Some(code),
                error: (code != 0).then(|| format!("stop command exited with code {code}")),
                probe: probe_companion_health_in(None, spec, Some(opts.out_dir)),
            },
            Err(e) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "stop_error".to_owned(),
                exit_code: None,
                error: Some(e.to_string()),
                probe,
            },
        };
    }

    CompanionSyncRow {
        id: spec.id.clone(),
        outcome: "dependency_absent".to_owned(),
        exit_code: None,
        error: None,
        probe,
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct TopologyReport<'a, D: serde::Serialize> {
    ok: bool,
    dag: &'a D,
    node_count: usize,
    edge_count: usize,
    topo_tiers: &'a [Vec<String>],
    merge_warnings: &'a [String],
    live_companions: &'a Value,
    live_tasks: &'a Value,
}

/// Build consolidated dependency DAG topology + live daemon companion/task slot state payload.
#[inline(never)]
pub fn build_topology_report_value(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> anyhow::Result<Value> {
    let mut merged_pol = policy.clone();
    let ext_doc = load_third_party_extensions(out_dir);
    let _ = merge_user_extensions_into_policy(&mut merged_pol, &ext_doc);
    let (stacks, _, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let dag = maint_core::third_party::build_extension_topology(&merged_pol, &stacks)?;
    let user_state_path = OutPaths::new(out_dir).daemon_user_state();
    let user_state: Value =
        maint_core::sync::read_json_no_bom(&user_state_path).unwrap_or(Value::Null);
    let empty_arr = Value::Array(Vec::new());
    let live_companions = user_state.get("companions").unwrap_or(&empty_arr);
    let live_tasks = user_state.get("monitoredTasks").unwrap_or(&empty_arr);
    Ok(maint_core::to_json_value(TopologyReport {
        ok: true,
        dag: &dag,
        node_count: dag.nodes.len(),
        edge_count: dag.edges.len(),
        topo_tiers: &dag.topo_tiers,
        merge_warnings: &merge_warnings,
        live_companions,
        live_tasks,
    })?)
}
