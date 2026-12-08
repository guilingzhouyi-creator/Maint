use crate::cli_args::CompanionCmd;
use crate::protocol::{print_value, CliOutputFormat};
use maint_core::config::CompanionSupervisorSpec;
use maint_win32::{exec_companion_command, probe_companion_health, CompanionLiveProbe, NamedMutex};
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompanionSyncRow {
    pub id: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub probe: CompanionLiveProbe,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompanionReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    pub items: Vec<CompanionSyncRow>,
}

fn select_specs<'a>(
    specs: &'a [CompanionSupervisorSpec],
    id_filter: Option<&str>,
) -> Vec<&'a CompanionSupervisorSpec> {
    match id_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => specs
            .iter()
            .filter(|s| s.id.eq_ignore_ascii_case(target))
            .collect(),
        None => specs.iter().collect(),
    }
}

fn sync_one(
    spec: &CompanionSupervisorSpec,
    wait_sec: u64,
    stop_if_dep_down: bool,
    dry_run: bool,
) -> CompanionSyncRow {
    let lock_name = format!(r"Local\MaintCompanionSync_{}", spec.id);
    let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();

    let mut probe = probe_companion_health(spec);
    if !spec.enabled {
        return CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "disabled".to_owned(),
            exit_code: None,
            error: None,
            probe,
        };
    }

    if wait_sec > 0 && !probe.dependency_up && !probe.paused {
        let deadline = Instant::now() + Duration::from_secs(wait_sec);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1000));
            probe = probe_companion_health(spec);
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
        if dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_start".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        return match exec_companion_command(
            &spec.start_command,
            &spec.start_arguments,
            &spec.working_dir,
        ) {
            Ok(code) => {
                let after = probe_companion_health(spec);
                CompanionSyncRow {
                    id: spec.id.clone(),
                    outcome: if code == 0 {
                        "started".to_owned()
                    } else {
                        "start_failed".to_owned()
                    },
                    exit_code: Some(code),
                    error: (code != 0).then(|| format!("start command exited with code {code}")),
                    probe: after,
                }
            }
            Err(e) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "start_error".to_owned(),
                exit_code: None,
                error: Some(e.to_string()),
                probe,
            },
        };
    }

    if stop_if_dep_down && probe.any_companion_up && !spec.stop_command.trim().is_empty() {
        if dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_stop_dep_down".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        return match exec_companion_command(
            &spec.stop_command,
            &spec.stop_arguments,
            &spec.working_dir,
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
                probe: probe_companion_health(spec),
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

pub(crate) fn execute_companion_report(
    action: CompanionCmd,
    policy: &maint_core::config::Policy,
    dry_run: bool,
) -> CompanionReport {
    match action {
        CompanionCmd::Status { id } => {
            let selected = select_specs(&policy.companion_supervisors, id.as_deref());
            let items = selected
                .into_iter()
                .map(|s| {
                    let probe = probe_companion_health(s);
                    let outcome = if !s.enabled {
                        "disabled"
                    } else if probe.paused {
                        "paused"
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
            CompanionReport {
                ok: true,
                action: "status".to_owned(),
                dry_run,
                items,
            }
        }
        CompanionCmd::Sync {
            id,
            wait_sec,
            stop_if_dep_down,
        } => {
            let selected = select_specs(&policy.companion_supervisors, id.as_deref());
            let items: Vec<CompanionSyncRow> = selected
                .into_iter()
                .map(|s| sync_one(s, wait_sec, stop_if_dep_down, dry_run))
                .collect();
            let ok = items.iter().all(|r| r.error.is_none());
            CompanionReport {
                ok,
                action: "sync".to_owned(),
                dry_run,
                items,
            }
        }
        CompanionCmd::Stop { id } => {
            let selected = select_specs(&policy.companion_supervisors, id.as_deref());
            let items: Vec<CompanionSyncRow> = selected
                .into_iter()
                .map(|s| {
                    let probe = probe_companion_health(s);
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
                    match exec_companion_command(&s.stop_command, &s.stop_arguments, &s.working_dir)
                    {
                        Ok(code) => CompanionSyncRow {
                            id: s.id.clone(),
                            outcome: if code == 0 {
                                "stopped".to_owned()
                            } else {
                                "stop_failed".to_owned()
                            },
                            exit_code: Some(code),
                            error: (code != 0)
                                .then(|| format!("stop command exited with code {code}")),
                            probe: probe_companion_health(s),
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
            CompanionReport {
                ok,
                action: "stop".to_owned(),
                dry_run,
                items,
            }
        }
    }
}

pub(crate) fn cmd_companion(
    action: CompanionCmd,
    main_dir: &std::path::Path,
    g_dry: bool,
    g_fmt: Option<CliOutputFormat>,
    g_agent: bool,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let report = execute_companion_report(action, &policy, g_dry);

    if !g_quiet {
        print_value(&report, g_fmt, g_agent)?;
    }
    Ok(if report.ok { 0 } else { 1 })
}
