use maint_core::config::Policy;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::win_tasks::{
    build_task_xml, delete_scheduled_task, query_all_tasks, register_task_xml, MaintTaskSpec,
    MaintTaskTrigger,
};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MaintTaskStatusRow {
    #[serde(rename = "taskPath")]
    pub task_path: String,
    pub tier: String,
    pub trigger: String,
    pub command: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    #[serde(rename = "highestRunLevel")]
    pub highest_run_level: Option<bool>,
    #[serde(rename = "adminRequired")]
    pub admin_required: bool,
    #[serde(rename = "canModify")]
    pub can_modify: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MaintTasksReport {
    pub ok: bool,
    pub action: String,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub tasks: Vec<MaintTaskStatusRow>,
    pub registered: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

/// Build standard windowless Scheduled Task catalog driven by `policy.tasks_catalog` with built-in SSOT defaults,
/// optionally appending `\Maint-WeeklyDigest` when `include_digest_task` or `policy.telemetry_digest.scheduled_weekly_digest` is true.
#[must_use]
pub(crate) fn build_task_specs_with_digest(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    include_digest_task: bool,
) -> Vec<MaintTaskSpec> {
    let mut specs = build_default_task_specs(main_dir, policy, include_elevated);
    let want_digest = include_digest_task || policy.telemetry_digest.scheduled_weekly_digest;
    if want_digest {
        let bin_dir = main_dir.join(maint_core::config::catalog::REL_BIN_DIR);
        let work_dir = main_dir.display().to_string();
        let task_path = policy
            .telemetry_digest
            .resolved_digest_task_name()
            .to_owned();
        if !specs
            .iter()
            .any(|s| s.task_path.eq_ignore_ascii_case(&task_path))
        {
            specs.push(MaintTaskSpec {
                task_path,
                command: bin_dir.join("maintd-user.exe").display().to_string(),
                arguments: "--bg-exec digest --push --quiet".to_owned(),
                working_dir: work_dir,
                description: "Maint weekly unified telemetry digest & push curve generator"
                    .to_owned(),
                highest_run_level: false,
                hidden: true,
                multiple_instances_ignore_new: true,
                trigger: MaintTaskTrigger::Weekly {
                    time_hms: "20:00:00".to_owned(),
                    day_elem: "Sunday",
                },
            });
        }
    }
    specs
}

/// Build standard windowless Scheduled Task catalog driven by `policy.tasks_catalog` with built-in SSOT defaults.
#[must_use]
pub(crate) fn build_default_task_specs(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
) -> Vec<MaintTaskSpec> {
    let bin_dir = main_dir.join(maint_core::config::catalog::REL_BIN_DIR);
    let work_dir = main_dir.display().to_string();
    let templates = if policy.tasks_catalog.specs.is_empty() {
        maint_core::config::TasksCatalogCfg::default().specs
    } else {
        policy.tasks_catalog.specs.clone()
    };

    let mut specs = Vec::new();
    for tpl in templates {
        if !tpl.enabled || (tpl.highest_run_level && !include_elevated) {
            continue;
        }
        let task_path = if tpl.id == "runtime_governor" {
            policy
                .daemon_schedule
                .resolved_user_daemon_task_name()
                .to_owned()
        } else if tpl.id == "proxy_supervisor" {
            policy
                .network_profile
                .resolved_supervisor_task_name()
                .to_owned()
        } else {
            tpl.task_path.trim().to_owned()
        };
        if task_path.is_empty() {
            continue;
        }
        let target_bin = if tpl.target_binary.trim().is_empty() {
            if tpl.highest_run_level {
                "maintd-sys.exe"
            } else {
                "maintd-user.exe"
            }
        } else {
            tpl.target_binary.trim()
        };
        let command = bin_dir.join(target_bin).display().to_string();
        let trigger = match tpl.trigger_kind.trim().to_ascii_lowercase().as_str() {
            "daily" => MaintTaskTrigger::Daily {
                time_hms: if tpl.time_hms.trim().is_empty() {
                    "04:00:00".to_owned()
                } else {
                    tpl.time_hms.clone()
                },
            },
            "weekly" => MaintTaskTrigger::Weekly {
                time_hms: if tpl.time_hms.trim().is_empty() {
                    "06:00:00".to_owned()
                } else {
                    tpl.time_hms.clone()
                },
                day_elem: match tpl.day_of_week.trim().to_ascii_lowercase().as_str() {
                    "monday" => "Monday",
                    "tuesday" => "Tuesday",
                    "wednesday" => "Wednesday",
                    "thursday" => "Thursday",
                    "friday" => "Friday",
                    "saturday" => "Saturday",
                    _ => "Sunday",
                },
            },
            _ => MaintTaskTrigger::Logon {
                delay_iso: tpl.delay_iso.clone(),
                include_network_profile_event: tpl.include_network_profile_event,
            },
        };
        specs.push(MaintTaskSpec {
            task_path,
            description: tpl.description,
            command,
            arguments: tpl.arguments,
            working_dir: work_dir.clone(),
            highest_run_level: tpl.highest_run_level,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger,
        });
    }
    specs
}

fn describe_trigger(t: &MaintTaskTrigger) -> &'static str {
    match t {
        MaintTaskTrigger::Logon {
            delay_iso: None,
            include_network_profile_event: false,
        } => "Logon",
        MaintTaskTrigger::Logon {
            delay_iso: Some(_), ..
        } => "Logon+Delay",
        MaintTaskTrigger::Logon {
            include_network_profile_event: true,
            ..
        } => "Logon+NetEvent",
        MaintTaskTrigger::Daily { .. } => "Daily 04:00",
        MaintTaskTrigger::Weekly { .. } => "Weekly Sun 06:00",
    }
}

pub(crate) fn run_tasks_status(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
) -> anyhow::Result<MaintTasksReport> {
    run_tasks_status_with_opts(main_dir, policy, include_elevated, false)
}

pub(crate) fn run_tasks_status_with_opts(
    main_dir: &Path,
    policy: &Policy,
    _include_elevated: bool,
    include_digest_task: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs = build_task_specs_with_digest(main_dir, policy, true, include_digest_task);
    let is_admin = is_current_process_admin();
    let live = query_all_tasks()?;
    let by_uri: HashMap<String, _> = live
        .into_iter()
        .map(|t| (t.uri.to_ascii_lowercase(), t))
        .collect();
    let rows = specs
        .into_iter()
        .map(|s| {
            let key = s.task_path.to_ascii_lowercase();
            let hit = by_uri.get(&key);
            MaintTaskStatusRow {
                task_path: s.task_path,
                tier: if s.highest_run_level {
                    "Highest".to_owned()
                } else {
                    "Limited".to_owned()
                },
                trigger: describe_trigger(&s.trigger).to_owned(),
                command: if s.arguments.is_empty() {
                    s.command
                } else {
                    format!("{} {}", s.command, s.arguments)
                },
                registered: hit.is_some(),
                enabled: hit.map(|h| h.enabled),
                highest_run_level: hit.map(|h| h.highest_run_level),
                admin_required: s.highest_run_level,
                can_modify: !s.highest_run_level || is_admin,
            }
        })
        .collect();
    Ok(MaintTasksReport {
        ok: true,
        action: "status".to_owned(),
        dry_run: false,
        tasks: rows,
        registered: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}

pub(crate) fn run_tasks_install_with_opts(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    include_digest_task: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs =
        build_task_specs_with_digest(main_dir, policy, include_elevated, include_digest_task);
    let is_admin = is_current_process_admin();
    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let mut rows = Vec::new();

    for spec in &specs {
        let cmd_str = if spec.arguments.is_empty() {
            spec.command.clone()
        } else {
            format!("{} {}", spec.command, spec.arguments)
        };
        if spec.highest_run_level && !is_admin && !dry_run {
            skipped.push(format!("{}(requires-admin)", spec.task_path));
        } else if dry_run {
            registered.push(format!("DRYRUN:{}", spec.task_path));
        } else {
            let xml = build_task_xml(spec);
            match register_task_xml(&spec.task_path, &xml) {
                Ok(()) => registered.push(spec.task_path.clone()),
                Err(e) => errors.push(format!("{}: {e}", spec.task_path)),
            }
        }
        rows.push(MaintTaskStatusRow {
            task_path: spec.task_path.clone(),
            tier: if spec.highest_run_level {
                "Highest".to_owned()
            } else {
                "Limited".to_owned()
            },
            trigger: describe_trigger(&spec.trigger).to_owned(),
            command: cmd_str,
            registered: !dry_run && errors.iter().all(|e| !e.starts_with(&spec.task_path)),
            enabled: (!dry_run).then_some(true),
            highest_run_level: (!dry_run).then_some(spec.highest_run_level),
            admin_required: spec.highest_run_level,
            can_modify: !spec.highest_run_level || is_admin,
        });
    }

    Ok(MaintTasksReport {
        ok: errors.is_empty(),
        action: "install".to_owned(),
        dry_run,
        tasks: rows,
        registered,
        skipped,
        errors,
    })
}

pub(crate) fn run_tasks_uninstall_with_opts(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    include_digest_task: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs =
        build_task_specs_with_digest(main_dir, policy, include_elevated, include_digest_task);
    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    for spec in &specs {
        if dry_run {
            registered.push(format!("DRYRUN_DELETE:{}", spec.task_path));
        } else {
            match delete_scheduled_task(&spec.task_path) {
                Ok(()) => registered.push(format!("deleted:{}", spec.task_path)),
                Err(e) => {
                    let s = e.to_string();
                    if s.contains("0x80070002") || s.contains("cannot find") {
                        skipped.push(format!("absent:{}", spec.task_path));
                    } else {
                        errors.push(format!("{}: {e}", spec.task_path));
                    }
                }
            }
        }
    }

    Ok(MaintTasksReport {
        ok: errors.is_empty(),
        action: "uninstall".to_owned(),
        dry_run,
        tasks: Vec::new(),
        registered,
        skipped,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_task_specs_use_windowless_daemons_not_console_maint() {
        let mut pol = Policy::default();
        let neutral_specs = build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, true);
        assert_eq!(neutral_specs.len(), 5);
        assert_eq!(
            neutral_specs.iter().filter(|s| s.highest_run_level).count(),
            1
        );

        pol.network_profile = maint_core::config::NetworkProfileCfg::preset_proxypair();
        let specs = build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, true);
        assert_eq!(specs.len(), 6);
        assert_eq!(specs.iter().filter(|s| s.highest_run_level).count(), 2);
        for s in &specs {
            assert!(s.hidden, "task {} should be hidden", s.task_path);
            let cmd_low = s.command.to_ascii_lowercase();
            assert!(
                cmd_low.ends_with("maintd-user.exe") || cmd_low.ends_with("maintd-sys.exe"),
                "task {} must invoke windowless daemon binary, got {}",
                s.task_path,
                s.command
            );
        }
    }
}
