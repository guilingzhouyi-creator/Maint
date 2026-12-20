use super::query_ctrl::{connect_task_service, resolve_task_folder_and_leaf};
use super::xml_builder::{MaintTaskSpec, MaintTaskTrigger};
use crate::tasks_lite::{resolve_catalog_templates, split_task_path};
use maint_core::error::{MaintError, Result};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;

fn ensure_task_folder_and_leaf(
    svc: &ITaskService,
    task_path: &str,
) -> Result<(ITaskFolder, String)> {
    let (dir, leaf) = split_task_path(task_path);
    if let Ok((folder, l)) = resolve_task_folder_and_leaf(svc, task_path) {
        return Ok((folder, l));
    }
    let b_root = BSTR::from("\\");
    // SAFETY: root folder always exists on Task Scheduler service.
    let mut cur = unsafe { svc.GetFolder(&b_root) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::GetFolder(\\)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let empty = VARIANT::default();
    for seg in dir
        .trim_start_matches('\\')
        .split('\\')
        .filter(|s| !s.is_empty())
    {
        let b_seg = BSTR::from(seg);
        // SAFETY: step-by-step subfolder resolution/creation under root `\`.
        cur = match unsafe { cur.GetFolder(&b_seg) } {
            Ok(f) => f,
            Err(_) => {
                // SAFETY: `cur` is valid COM `ITaskFolder` creation handle for step-by-step subfolder path.
                unsafe { cur.CreateFolder(&b_seg, &empty) }.map_err(|e| MaintError::Win32 {
                    api: "ITaskFolder::CreateFolder",
                    code: e.code().0 as u32,
                    detail: format!("{dir}: {e}"),
                })?
            }
        };
    }
    Ok((cur, leaf.to_owned()))
}

/// Register or update a scheduled task natively from XML via COM (`ITaskFolder::RegisterTask`).
pub fn register_task_xml(task_path: &str, xml: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let (folder, leaf) = ensure_task_folder_and_leaf(&svc, task_path)?;
    let b_leaf = BSTR::from(leaf.as_str());
    let b_xml = BSTR::from(xml);
    let empty = VARIANT::default();
    // SAFETY: valid COM BSTRs and empty interactive logon variants.
    unsafe {
        folder.RegisterTask(
            &b_leaf,
            &b_xml,
            TASK_CREATE_OR_UPDATE.0,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "ITaskFolder::RegisterTask",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}

/// Convert a single `ScheduledTaskTemplateSpec` into a concrete Win32 `MaintTaskSpec`.
#[must_use]
pub fn template_to_task_spec(
    main_dir: &std::path::Path,
    tpl: &maint_core::config::ScheduledTaskTemplateSpec,
) -> Option<MaintTaskSpec> {
    use maint_core::config::catalog::{BIN_MAINT_EXE, BIN_MAINTD_SYS_EXE, BIN_MAINTD_USER_EXE};

    let task_path = tpl.task_path.trim().to_owned();
    if task_path.is_empty() {
        return None;
    }
    let bin_dir = maint_core::HomePaths::new(main_dir).bin_dir();
    let work_dir = main_dir.display().to_string();
    let raw_bin = tpl.target_binary.trim();
    let command = if raw_bin.is_empty() {
        let def_exe = if tpl.highest_run_level {
            BIN_MAINTD_SYS_EXE
        } else {
            BIN_MAINTD_USER_EXE
        };
        bin_dir.join(def_exe).display().to_string()
    } else {
        let expanded = maint_core::config::expand_env_vars(raw_bin);
        if expanded.contains('\\') || expanded.contains('/') || expanded.contains(':') {
            expanded
        } else if expanded.eq_ignore_ascii_case(BIN_MAINT_EXE)
            || expanded.eq_ignore_ascii_case(BIN_MAINTD_USER_EXE)
            || expanded.eq_ignore_ascii_case(BIN_MAINTD_SYS_EXE)
            || bin_dir.join(&expanded).is_file()
        {
            bin_dir.join(expanded).display().to_string()
        } else {
            expanded
        }
    };
    let resolved_args = if tpl.arguments.trim().is_empty() {
        String::new()
    } else {
        maint_core::config::expand_env_vars(tpl.arguments.trim())
    };
    let resolved_wd = if tpl.working_dir.trim().is_empty() {
        work_dir
    } else {
        maint_core::config::expand_env_vars(tpl.working_dir.trim())
    };
    let trigger = match tpl.trigger_kind.trim().to_ascii_lowercase().as_str() {
        "daily" => MaintTaskTrigger::Daily {
            time_hms: if tpl.time_hms.trim().is_empty() {
                "04:00:00".to_owned()
            } else {
                tpl.time_hms.clone()
            },
            repetition_interval_iso: tpl.repetition_interval_iso.clone(),
            repetition_duration_iso: tpl.repetition_duration_iso.clone(),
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
        "interval" => MaintTaskTrigger::Interval {
            start_time_hms: (!tpl.time_hms.trim().is_empty()).then(|| tpl.time_hms.clone()),
            interval_iso: tpl
                .repetition_interval_iso
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("PT15M")
                .to_owned(),
            duration_iso: tpl.repetition_duration_iso.clone(),
        },
        "boot" => MaintTaskTrigger::Boot {
            delay_iso: tpl.delay_iso.clone(),
        },
        "idle" => MaintTaskTrigger::Idle,
        _ => MaintTaskTrigger::Logon {
            delay_iso: tpl.delay_iso.clone(),
            include_network_profile_event: tpl.include_network_profile_event,
            event_subscription: tpl.event_subscription.clone(),
        },
    };
    Some(MaintTaskSpec {
        task_path,
        description: tpl.description.clone(),
        command,
        arguments: resolved_args,
        working_dir: resolved_wd,
        highest_run_level: tpl.highest_run_level,
        hidden: true,
        multiple_instances_ignore_new: true,
        execution_time_limit_iso: tpl
            .execution_time_limit_iso
            .clone()
            .or_else(|| Some("PT0S".to_owned())),
        restart_on_failure_count: tpl.restart_on_failure_count,
        restart_on_failure_interval_iso: tpl.restart_on_failure_interval_iso.clone(),
        start_when_available: tpl.start_when_available.unwrap_or(true),
        disallow_start_if_on_batteries: tpl.disallow_start_if_on_batteries.unwrap_or(false),
        priority: tpl.priority.unwrap_or(7).min(10),
        trigger,
    })
}

/// Build standard windowless Scheduled Task catalog driven by `policy.tasks_catalog` with built-in SSOT defaults.
#[must_use]
pub fn build_default_task_specs(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    include_elevated: bool,
) -> Vec<MaintTaskSpec> {
    resolve_catalog_templates(policy, net_profile)
        .into_iter()
        .filter(|tpl| tpl.enabled && (!tpl.highest_run_level || include_elevated))
        .filter_map(|tpl| template_to_task_spec(main_dir, &tpl))
        .collect()
}

/// Build standard windowless Scheduled Task catalog, optionally appending `\Maint-WeeklyDigest`
/// when `include_digest_task` or `telemetry_digest.scheduled_weekly_digest` is true.
#[must_use]
pub fn build_task_specs_with_digest(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    telemetry_digest: &maint_core::config::TelemetryDigestCfg,
    include_elevated: bool,
    include_digest_task: bool,
) -> Vec<MaintTaskSpec> {
    let mut specs = build_default_task_specs(main_dir, policy, net_profile, include_elevated);
    let want_digest = include_digest_task || telemetry_digest.scheduled_weekly_digest;
    if want_digest {
        let hp = maint_core::HomePaths::new(main_dir);
        let work_dir = main_dir.display().to_string();
        let task_path = telemetry_digest.resolved_digest_task_name().to_owned();
        if !specs
            .iter()
            .any(|s| s.task_path.eq_ignore_ascii_case(&task_path))
        {
            specs.push(MaintTaskSpec {
                task_path,
                command: hp.user_daemon_exe().display().to_string(),
                arguments: "--bg-exec digest --push --quiet".to_owned(),
                working_dir: work_dir,
                description: "Maint weekly unified telemetry digest & push curve generator"
                    .to_owned(),
                ..Default::default()
            });
            if let Some(last) = specs.last_mut() {
                last.trigger = MaintTaskTrigger::Weekly {
                    time_hms: "20:00:00".to_owned(),
                    day_elem: "Sunday",
                };
            }
        }
    }
    specs
}
