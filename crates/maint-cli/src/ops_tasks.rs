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

/// Build standard windowless Scheduled Task catalog for any Windows host (`maintd-user` / `maintd-sys`).
#[must_use]
pub(crate) fn build_default_task_specs(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
) -> Vec<MaintTaskSpec> {
    let bin_dir = main_dir.join("bin");
    let user_exe = bin_dir.join("maintd-user.exe").display().to_string();
    let sys_exe = bin_dir.join("maintd-sys.exe").display().to_string();
    let work_dir = main_dir.display().to_string();

    let gov_task = if policy
        .daemon_schedule
        .user_daemon_task_name
        .trim()
        .is_empty()
    {
        r"\PC-Maintenance-RuntimeGovernor".to_owned()
    } else {
        policy
            .daemon_schedule
            .user_daemon_task_name
            .trim()
            .to_owned()
    };

    let mut specs = vec![
        MaintTaskSpec {
            task_path: gov_task,
            description: "Windowless Medium-IL RuntimeGovernor & TZ/Proxy Cascade daemon"
                .to_owned(),
            command: user_exe.clone(),
            arguments: String::new(),
            working_dir: work_dir.clone(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: None,
                include_network_profile_event: false,
            },
        },
        MaintTaskSpec {
            task_path: r"\PC-Maintenance-BootMemProbe".to_owned(),
            description: "Windowless cold-boot memory & startup spike probe (Logon+3m)".to_owned(),
            command: user_exe.clone(),
            arguments: "--bg-exec audit --scope Quick --no-wsl --quiet".to_owned(),
            working_dir: work_dir.clone(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: Some("PT3M".to_owned()),
                include_network_profile_event: false,
            },
        },
        MaintTaskSpec {
            task_path: r"\PC-Maintenance-RustWorkerGC".to_owned(),
            description: "Windowless daily low-risk LZX/orphan AutoGC worker".to_owned(),
            command: user_exe.clone(),
            arguments: "--bg-exec autogc --auto-compact-cold --skip-context-audit".to_owned(),
            working_dir: work_dir.clone(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Daily {
                time_hms: "04:00:00".to_owned(),
            },
        },
        MaintTaskSpec {
            task_path: r"\PC-Maintenance-JunkScan".to_owned(),
            description: "Windowless weekly full host health audit".to_owned(),
            command: user_exe,
            arguments: "--bg-exec audit --scope Full --quiet".to_owned(),
            working_dir: work_dir.clone(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Weekly {
                time_hms: "06:00:00".to_owned(),
                day_elem: "Sunday",
            },
        },
    ];

    if include_elevated {
        let sup_task = if policy
            .network_profile
            .supervisor_task_name
            .trim()
            .is_empty()
        {
            r"\ProxyBridge-Supervisor".to_owned()
        } else {
            policy
                .network_profile
                .supervisor_task_name
                .trim()
                .to_owned()
        };
        specs.push(MaintTaskSpec {
            task_path: r"\DNS-DoH-Guard".to_owned(),
            description: "Windowless High-IL DoH wakeup on logon and network change".to_owned(),
            command: sys_exe.clone(),
            arguments: "--bg-doh-nudge".to_owned(),
            working_dir: work_dir.clone(),
            highest_run_level: true,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: None,
                include_network_profile_event: true,
            },
        });
        specs.push(MaintTaskSpec {
            task_path: sup_task,
            description: "Windowless High-IL ProxyBridge/WinDivert & DoH supervisor daemon"
                .to_owned(),
            command: sys_exe,
            arguments: String::new(),
            working_dir: work_dir,
            highest_run_level: true,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: Some("PT20S".to_owned()),
                include_network_profile_event: false,
            },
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
    _include_elevated: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs = build_default_task_specs(main_dir, policy, true);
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

pub(crate) fn run_tasks_install(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs = build_default_task_specs(main_dir, policy, include_elevated);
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

pub(crate) fn run_tasks_uninstall(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let specs = build_default_task_specs(main_dir, policy, include_elevated);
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
        let pol = Policy::default();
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
