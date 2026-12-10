use maint_analytics::audit::{evaluate_catalog_tasks_health, SCHED_NON_FAILURE_CODES};
use maint_core::config::{
    CatalogOverridesDoc, ElevationTaskEntry, OutPaths, Policy, ScheduledTaskTemplateSpec,
    TasksCatalogCfg,
};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::error::MaintError;
use maint_core::third_party::{
    load_third_party_extensions, merge_user_extensions_into_policy, save_third_party_extensions,
    validate_third_party_safe_task, ThirdPartyExtensionsDoc,
};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::win_tasks::{
    build_task_xml, delete_scheduled_task, query_task, query_user_and_custom_tasks,
    register_task_xml, resolve_catalog_templates, run_scheduled_task, set_scheduled_task_enabled,
    stop_scheduled_task, template_to_task_spec, MaintTaskTrigger, ScheduledTaskInfo, TaskRunState,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskControlOp {
    Run,
    Stop,
    Enable,
    Disable,
}

impl TaskControlOp {
    #[must_use]
    pub fn as_action(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Stop => "stop",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MaintTaskStatusRow {
    pub id: String,
    #[serde(rename = "taskPath")]
    pub task_path: String,
    pub tier: String,
    pub trigger: String,
    pub command: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    #[serde(rename = "highestRunLevel")]
    pub highest_run_level: Option<bool>,
    pub state: Option<TaskRunState>,
    #[serde(rename = "lastRunTime", skip_serializing_if = "Option::is_none")]
    pub last_run_time: Option<String>,
    #[serde(rename = "nextRunTime", skip_serializing_if = "Option::is_none")]
    pub next_run_time: Option<String>,
    #[serde(rename = "lastTaskResult", skip_serializing_if = "Option::is_none")]
    pub last_task_result: Option<i32>,
    #[serde(rename = "missedRuns", skip_serializing_if = "Option::is_none")]
    pub missed_runs: Option<u32>,
    #[serde(rename = "healthMonitored")]
    pub health_monitored: bool,
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(rename = "adminRequired")]
    pub admin_required: bool,
    #[serde(rename = "canModify")]
    pub can_modify: bool,
    #[serde(default)]
    pub optional: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owner: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MaintTasksReport {
    pub ok: bool,
    pub action: String,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(rename = "policyLocalPath", skip_serializing_if = "Option::is_none")]
    pub policy_local_path: Option<String>,
    #[serde(rename = "hotReloadSignaled", skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
    pub tasks: Vec<MaintTaskStatusRow>,
    pub registered: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

#[cfg(test)]
use maint_win32::build_default_task_specs;
pub(crate) use maint_win32::build_task_specs_with_digest;

fn describe_trigger(t: &MaintTaskTrigger) -> String {
    match t {
        MaintTaskTrigger::Logon {
            delay_iso: None,
            include_network_profile_event: false,
        } => "Logon".to_owned(),
        MaintTaskTrigger::Logon {
            delay_iso: Some(d),
            include_network_profile_event: false,
        } => format!("Logon+{d}"),
        MaintTaskTrigger::Logon {
            delay_iso: None,
            include_network_profile_event: true,
        } => "Logon+NetEvent".to_owned(),
        MaintTaskTrigger::Logon {
            delay_iso: Some(d),
            include_network_profile_event: true,
        } => format!("Logon+{d}+NetEvent"),
        MaintTaskTrigger::Daily {
            time_hms,
            repetition_interval_iso: None,
            ..
        } => format!("Daily {time_hms}"),
        MaintTaskTrigger::Daily {
            time_hms,
            repetition_interval_iso: Some(iv),
            ..
        } => format!("Daily {time_hms} (every {iv})"),
        MaintTaskTrigger::Weekly { time_hms, day_elem } => {
            format!("Weekly {day_elem} {time_hms}")
        }
        MaintTaskTrigger::Interval {
            start_time_hms: Some(st),
            interval_iso,
            ..
        } => format!("Interval {interval_iso} @ {st}"),
        MaintTaskTrigger::Interval {
            start_time_hms: None,
            interval_iso,
            ..
        } => format!("Interval {interval_iso}"),
        MaintTaskTrigger::Boot { delay_iso: Some(d) } => format!("Boot+{d}"),
        MaintTaskTrigger::Boot { delay_iso: None } => "Boot".to_owned(),
        MaintTaskTrigger::Idle => "Idle".to_owned(),
    }
}

fn normalize_task_path(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        String::new()
    } else if t.starts_with('\\') {
        t.to_owned()
    } else {
        format!(r"\{t}")
    }
}

fn target_matches_template(tpl: &ScheduledTaskTemplateSpec, target: &str) -> bool {
    let t = target.trim();
    if t.is_empty() {
        return false;
    }
    let norm_t = normalize_task_path(t);
    tpl.id.trim().eq_ignore_ascii_case(t)
        || tpl.task_path.trim().eq_ignore_ascii_case(t)
        || tpl.task_path.trim().eq_ignore_ascii_case(&norm_t)
}

struct TaskRowCtx<'a> {
    tpl: Option<&'a ScheduledTaskTemplateSpec>,
    task_path: &'a str,
    trigger: String,
    command: String,
    highest_run_level_cfg: bool,
    hit: Option<&'a ScheduledTaskInfo>,
    health_issue: Option<String>,
    is_admin: bool,
}

fn row_from_live_and_template(ctx: TaskRowCtx<'_>) -> MaintTaskStatusRow {
    let eff_highest = ctx
        .hit
        .map(|h| h.highest_run_level)
        .unwrap_or(ctx.highest_run_level_cfg);
    MaintTaskStatusRow {
        id: ctx.tpl.map(|t| t.id.clone()).unwrap_or_default(),
        task_path: ctx.task_path.to_owned(),
        tier: if eff_highest {
            "Highest".to_owned()
        } else {
            "Limited".to_owned()
        },
        trigger: ctx.trigger,
        command: ctx.command,
        registered: ctx.hit.is_some(),
        enabled: ctx.hit.map(|h| h.enabled),
        highest_run_level: ctx.hit.map(|h| h.highest_run_level),
        state: ctx.hit.map(|h| h.state),
        last_run_time: ctx.hit.and_then(|h| h.last_run_time.clone()),
        next_run_time: ctx.hit.and_then(|h| h.next_run_time.clone()),
        last_task_result: ctx.hit.and_then(|h| h.last_task_result),
        missed_runs: ctx.hit.and_then(|h| h.missed_runs),
        health_monitored: ctx.tpl.is_some_and(|t| t.health_check.enabled),
        healthy: ctx.health_issue.is_none(),
        issue: ctx.health_issue,
        admin_required: eff_highest,
        can_modify: !eff_highest || ctx.is_admin,
        optional: ctx.tpl.is_some_and(|t| t.optional),
        owner: ctx
            .tpl
            .map(ScheduledTaskTemplateSpec::resolved_owner)
            .unwrap_or_default()
            .to_owned(),
    }
}

fn effective_policy_with_user_extensions(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
) -> (PathBuf, Policy, ThirdPartyExtensionsDoc) {
    let out_dir = resolve_out_dir_from_home(main_dir, out_dir_override);
    let doc = load_third_party_extensions(&out_dir);
    let mut eff = policy.clone();
    let _ = merge_user_extensions_into_policy(&mut eff, &doc);
    (out_dir, eff, doc)
}

fn signal_task_hot_reload(main_dir: &Path, policy: &Policy) -> Value {
    let (user_ok, sys_ok) = maint_win32::daemon_rt::signal_daemons_reload(policy);
    let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    json!({ "user": user_ok, "sys": sys_ok })
}

pub(crate) fn run_tasks_status_filtered(
    main_dir: &Path,
    policy: &Policy,
    _include_elevated: bool,
    include_digest_task: bool,
    target_filter: Option<&str>,
) -> anyhow::Result<MaintTasksReport> {
    let (_out_dir, eff_policy, _ext_doc) =
        effective_policy_with_user_extensions(main_dir, None, policy);
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(&eff_policy, &net_profile);
    let specs = build_task_specs_with_digest(
        main_dir,
        &eff_policy,
        &net_profile,
        &td_cfg,
        true,
        include_digest_task,
    );
    let is_admin = is_current_process_admin();
    let filter_opt = target_filter.map(str::trim).filter(|s| !s.is_empty());

    let live: Vec<ScheduledTaskInfo> = if let Some(target) = filter_opt {
        let resolved_path = templates
            .iter()
            .find(|t| target_matches_template(t, target))
            .map(|t| t.task_path.clone())
            .unwrap_or_else(|| normalize_task_path(target));
        query_task(&resolved_path)?.into_iter().collect()
    } else {
        let extra_ms: Vec<String> = templates
            .iter()
            .filter(|t| {
                t.task_path
                    .trim()
                    .get(..11)
                    .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft\"))
            })
            .map(|t| t.task_path.trim().to_owned())
            .collect();
        query_user_and_custom_tasks(&extra_ms)?
    };

    let health = evaluate_catalog_tasks_health(&templates, &live, chrono::Utc::now());
    let issue_by_uri: HashMap<String, String> = health
        .items
        .into_iter()
        .filter_map(|it| it.issue.map(|iss| (it.task_path.to_ascii_lowercase(), iss)))
        .collect();
    let by_uri: HashMap<String, ScheduledTaskInfo> = live
        .into_iter()
        .map(|t| (t.uri.to_ascii_lowercase(), t))
        .collect();

    let mut rows: Vec<MaintTaskStatusRow> = Vec::new();
    for s in specs {
        let tpl_opt = templates
            .iter()
            .find(|t| t.task_path.trim().eq_ignore_ascii_case(&s.task_path));
        if let Some(filter) = filter_opt {
            let norm_f = normalize_task_path(filter);
            let matched = tpl_opt.is_some_and(|t| target_matches_template(t, filter))
                || s.task_path.eq_ignore_ascii_case(filter)
                || s.task_path.eq_ignore_ascii_case(&norm_f);
            if !matched {
                continue;
            }
        }
        let key = s.task_path.to_ascii_lowercase();
        let hit = by_uri.get(&key);
        let cmd = if s.arguments.is_empty() {
            s.command
        } else {
            format!("{} {}", s.command, s.arguments)
        };
        let issue = issue_by_uri.get(&key).cloned();
        rows.push(row_from_live_and_template(TaskRowCtx {
            tpl: tpl_opt,
            task_path: &s.task_path,
            trigger: describe_trigger(&s.trigger),
            command: cmd,
            highest_run_level_cfg: s.highest_run_level,
            hit,
            health_issue: issue,
            is_admin,
        }));
    }

    if let Some(filter) = filter_opt {
        if rows.is_empty() {
            let norm_p = normalize_task_path(filter);
            if let Some(hit) = by_uri.get(&norm_p.to_ascii_lowercase()) {
                let cmd = match (hit.exec_command.as_deref(), hit.exec_arguments.as_deref()) {
                    (Some(c), Some(a)) if !a.trim().is_empty() => format!("{c} {a}"),
                    (Some(c), _) => c.to_owned(),
                    _ => String::new(),
                };
                let issue = hit
                    .last_task_result
                    .filter(|rc| !SCHED_NON_FAILURE_CODES.contains(rc))
                    .map(|rc| format!("last_task_result={rc} (0x{:08X})", rc as u32));
                rows.push(row_from_live_and_template(TaskRowCtx {
                    tpl: None,
                    task_path: &hit.uri,
                    trigger: "External".to_owned(),
                    command: cmd,
                    highest_run_level_cfg: hit.highest_run_level,
                    hit: Some(hit),
                    health_issue: issue,
                    is_admin,
                }));
            }
        }
    }

    Ok(MaintTasksReport {
        ok: true,
        action: "status".to_owned(),
        dry_run: false,
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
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
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(policy, &net_profile);
    let specs = build_task_specs_with_digest(
        main_dir,
        policy,
        &net_profile,
        &td_cfg,
        include_elevated,
        include_digest_task,
    );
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
        let tpl_opt = templates
            .iter()
            .find(|t| t.task_path.trim().eq_ignore_ascii_case(&spec.task_path));
        let ok_reg = !dry_run && errors.iter().all(|e| !e.starts_with(&spec.task_path));
        rows.push(MaintTaskStatusRow {
            id: tpl_opt.map(|t| t.id.clone()).unwrap_or_default(),
            task_path: spec.task_path.clone(),
            tier: if spec.highest_run_level {
                "Highest".to_owned()
            } else {
                "Limited".to_owned()
            },
            trigger: describe_trigger(&spec.trigger),
            command: cmd_str,
            registered: ok_reg,
            enabled: ok_reg.then_some(true),
            highest_run_level: ok_reg.then_some(spec.highest_run_level),
            state: ok_reg.then_some(TaskRunState::Ready),
            last_run_time: None,
            next_run_time: None,
            last_task_result: None,
            missed_runs: None,
            health_monitored: tpl_opt.is_some_and(|t| t.health_check.enabled),
            healthy: true,
            issue: None,
            admin_required: spec.highest_run_level,
            can_modify: !spec.highest_run_level || is_admin,
            optional: tpl_opt.is_some_and(|t| t.optional),
            owner: tpl_opt
                .map(ScheduledTaskTemplateSpec::resolved_owner)
                .unwrap_or_default()
                .to_owned(),
        });
    }

    Ok(MaintTasksReport {
        ok: errors.is_empty(),
        action: "install".to_owned(),
        dry_run,
        persisted: Some(!dry_run && errors.is_empty() && !registered.is_empty()),
        policy_local_path: None,
        hot_reload_signaled: None,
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
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let specs = build_task_specs_with_digest(
        main_dir,
        policy,
        &net_profile,
        &td_cfg,
        include_elevated,
        include_digest_task,
    );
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
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: Vec::new(),
        registered,
        skipped,
        errors,
    })
}

#[cfg(test)]
pub(crate) fn run_task_register(
    main_dir: &Path,
    policy: &Policy,
    spec: ScheduledTaskTemplateSpec,
    register_elevation: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    run_task_register_scoped(
        main_dir,
        None,
        policy,
        spec,
        register_elevation,
        false,
        dry_run,
    )
}

/// Register a single validated scheduled task template in Task Scheduler COM and either
/// Medium-IL `third-party-extensions.json` (`user_scope = true`) or `policy.local.json`.
pub(crate) fn run_task_register_scoped(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
    mut spec: ScheduledTaskTemplateSpec,
    register_elevation: bool,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    spec.task_path = normalize_task_path(&spec.task_path);
    spec.validate(false)?;
    if user_scope {
        if register_elevation {
            return Err(MaintError::InvalidConfig(
                "`--register-elevation` is forbidden with `--user-scope`".to_owned(),
            )
            .into());
        }
        validate_third_party_safe_task(&spec)?;
    }

    let out_dir = resolve_out_dir_from_home(main_dir, out_dir_override);
    let mut ext_doc = load_third_party_extensions(&out_dir);
    let mut next_custom = policy.tasks_catalog.custom_specs.clone();
    if user_scope {
        ext_doc.third_party_tasks.retain(|c| {
            !c.id.trim().eq_ignore_ascii_case(spec.id.trim())
                && !c
                    .task_path
                    .trim()
                    .eq_ignore_ascii_case(spec.task_path.trim())
        });
        ext_doc.third_party_tasks.push(spec.clone());
    } else {
        next_custom.retain(|c| {
            !c.id.trim().eq_ignore_ascii_case(spec.id.trim())
                && !c
                    .task_path
                    .trim()
                    .eq_ignore_ascii_case(spec.task_path.trim())
        });
        next_custom.push(spec.clone());
        TasksCatalogCfg {
            specs: policy.tasks_catalog.specs.clone(),
            custom_specs: next_custom.clone(),
        }
        .validate()?;
    }

    let is_admin = is_current_process_admin();
    if spec.highest_run_level && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to register highest-privilege task `{}` from non-admin session; re-run elevated or pass --dry-run",
            spec.task_path
        ))
        .into());
    }

    let win_spec = template_to_task_spec(main_dir, &spec).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "failed to resolve binary/paths for scheduled task `{}`",
            spec.task_path
        ))
    })?;
    let cmd_str = if win_spec.arguments.is_empty() {
        win_spec.command.clone()
    } else {
        format!("{} {}", win_spec.command, win_spec.arguments)
    };

    if dry_run {
        let mut skipped = Vec::new();
        if spec.highest_run_level && !is_admin {
            skipped.push(format!("{}(requires-admin)", win_spec.task_path));
        }
        let target_store = if user_scope {
            Some(
                OutPaths::new(&out_dir)
                    .third_party_extensions()
                    .display()
                    .to_string(),
            )
        } else {
            None
        };
        return Ok(MaintTasksReport {
            ok: true,
            action: "register".to_owned(),
            dry_run: true,
            persisted: Some(false),
            policy_local_path: target_store,
            hot_reload_signaled: Some(json!({ "user": false, "sys": false })),
            tasks: vec![row_from_live_and_template(TaskRowCtx {
                tpl: Some(&spec),
                task_path: &win_spec.task_path,
                trigger: describe_trigger(&win_spec.trigger),
                command: cmd_str,
                highest_run_level_cfg: win_spec.highest_run_level,
                hit: None,
                health_issue: None,
                is_admin,
            })],
            registered: vec![format!("DRYRUN:{}", win_spec.task_path)],
            skipped,
            errors: Vec::new(),
        });
    }

    let xml = build_task_xml(&win_spec);
    register_task_xml(&win_spec.task_path, &xml)?;
    if !spec.enabled {
        let _ = set_scheduled_task_enabled(&win_spec.task_path, false);
    }

    let local_p = if user_scope {
        save_third_party_extensions(&out_dir, &ext_doc)?;
        OutPaths::new(&out_dir).third_party_extensions()
    } else {
        let custom_val = serde_json::to_value(&next_custom)?;
        maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("/tasks_catalog/custom_specs", custom_val)],
        )?
    };

    if !user_scope && register_elevation && spec.highest_run_level {
        let mut cat_ov = CatalogOverridesDoc::load_from_main_dir(main_dir).unwrap_or_default();
        let mut elev_ov = cat_ov.elevation_registry.take().unwrap_or_default();
        let norm_name = win_spec.task_path.trim_start_matches('\\').to_owned();
        elev_ov.tiers.tier1_scheduled_highest.retain(|e| {
            !e.task_name
                .trim_start_matches('\\')
                .eq_ignore_ascii_case(&norm_name)
        });
        elev_ov
            .tiers
            .tier1_scheduled_highest
            .push(ElevationTaskEntry {
                order: Some(50),
                task_name: norm_name,
                trigger: describe_trigger(&win_spec.trigger),
                binary: cmd_str.clone(),
                script: String::new(),
                purpose: spec.description.clone(),
            });
        let val = serde_json::to_value(&elev_ov.tiers.tier1_scheduled_highest)?;
        let virt_base = maint_core::HomePaths::new(main_dir)
            .config_dir()
            .join("catalog-overrides.json");
        let _ = maint_core::pool::update_config_local_overlay(
            &virt_base,
            &[("/elevationRegistry/tiers/tier1_scheduled_highest", val)],
            false,
        );
    }

    let hot_reload = signal_task_hot_reload(main_dir, policy);
    let live = query_task(&win_spec.task_path).ok().flatten();

    Ok(MaintTasksReport {
        ok: true,
        action: "register".to_owned(),
        dry_run: false,
        persisted: Some(true),
        policy_local_path: Some(local_p.display().to_string()),
        hot_reload_signaled: Some(hot_reload),
        tasks: vec![row_from_live_and_template(TaskRowCtx {
            tpl: Some(&spec),
            task_path: &win_spec.task_path,
            trigger: describe_trigger(&win_spec.trigger),
            command: cmd_str,
            highest_run_level_cfg: win_spec.highest_run_level,
            hit: live.as_ref(),
            health_issue: None,
            is_admin,
        })],
        registered: vec![win_spec.task_path],
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}

/// Unregister a single scheduled task via COM and prune it from `third-party-extensions.json`
/// and/or `policy.local.json` (`user_scope = true` only touches `third-party-extensions.json`).
pub(crate) fn run_task_unregister_scoped(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
    target: &str,
    remove_config: bool,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let t = target.trim();
    if t.is_empty() {
        return Err(MaintError::InvalidConfig("missing task `target`".to_owned()).into());
    }
    let (out_dir, eff_policy, mut ext_doc) =
        effective_policy_with_user_extensions(main_dir, out_dir_override, policy);
    let net_profile = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(&eff_policy, &net_profile);
    let matched_tpl = templates.iter().find(|tpl| target_matches_template(tpl, t));
    let task_path = matched_tpl
        .map(|tpl| tpl.task_path.clone())
        .unwrap_or_else(|| normalize_task_path(t));
    if task_path.to_ascii_lowercase().starts_with(r"\microsoft\") {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to delete protected system task `{task_path}`"
        ))
        .into());
    }

    let is_admin = is_current_process_admin();
    let live = query_task(&task_path).ok().flatten();
    let requires_admin = live
        .as_ref()
        .map(|l| l.highest_run_level)
        .unwrap_or_else(|| matched_tpl.is_some_and(|tpl| tpl.highest_run_level));
    if requires_admin && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to unregister highest-privilege task `{task_path}` from non-admin session"
        ))
        .into());
    }

    if dry_run {
        return Ok(MaintTasksReport {
            ok: true,
            action: "unregister".to_owned(),
            dry_run: true,
            persisted: Some(false),
            policy_local_path: None,
            hot_reload_signaled: Some(json!({ "user": false, "sys": false })),
            tasks: Vec::new(),
            registered: vec![format!("DRYRUN_DELETE:{task_path}")],
            skipped: Vec::new(),
            errors: Vec::new(),
        });
    }

    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    match delete_scheduled_task(&task_path) {
        Ok(()) => registered.push(format!("deleted:{task_path}")),
        Err(e) => {
            let s = e.to_string();
            if s.contains("0x80070002") || s.contains("cannot find") {
                skipped.push(format!("absent:{task_path}"));
            } else {
                return Err(e.into());
            }
        }
    }

    let mut persisted = false;
    let mut policy_local_path = None;
    let mut hot_reload = None;
    if remove_config {
        let ext_before = ext_doc.third_party_tasks.len();
        ext_doc.third_party_tasks.retain(|c| {
            !target_matches_template(c, t) && !c.task_path.trim().eq_ignore_ascii_case(&task_path)
        });
        if ext_doc.third_party_tasks.len() != ext_before {
            save_third_party_extensions(&out_dir, &ext_doc)?;
            persisted = true;
            policy_local_path = Some(
                OutPaths::new(&out_dir)
                    .third_party_extensions()
                    .display()
                    .to_string(),
            );
            hot_reload = Some(signal_task_hot_reload(main_dir, policy));
        }

        if !user_scope {
            let mut next_custom = policy.tasks_catalog.custom_specs.clone();
            let before = next_custom.len();
            next_custom.retain(|c| {
                !target_matches_template(c, t)
                    && !c.task_path.trim().eq_ignore_ascii_case(&task_path)
            });
            if next_custom.len() != before {
                let local_p = maint_core::pool::update_policy_local_overlay(
                    main_dir,
                    &[(
                        "/tasks_catalog/custom_specs",
                        serde_json::to_value(&next_custom)?,
                    )],
                )?;
                persisted = true;
                policy_local_path = Some(local_p.display().to_string());
                hot_reload = Some(signal_task_hot_reload(main_dir, policy));
            }
        }
    }

    Ok(MaintTasksReport {
        ok: true,
        action: "unregister".to_owned(),
        dry_run: false,
        persisted: Some(persisted),
        policy_local_path,
        hot_reload_signaled: hot_reload,
        tasks: Vec::new(),
        registered,
        skipped,
        errors: Vec::new(),
    })
}

/// Control a single scheduled task via COM (`Run`, `Stop`, `Enable`, `Disable`).
pub(crate) fn run_task_control(
    main_dir: &Path,
    policy: &Policy,
    target: &str,
    op: TaskControlOp,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let t = target.trim();
    if t.is_empty() {
        return Err(MaintError::InvalidConfig("missing task `target`".to_owned()).into());
    }
    let (_out_dir, eff_policy, _ext_doc) =
        effective_policy_with_user_extensions(main_dir, None, policy);
    let net_profile = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(&eff_policy, &net_profile);
    let matched_tpl = templates.iter().find(|tpl| target_matches_template(tpl, t));
    let task_path = matched_tpl
        .map(|tpl| tpl.task_path.clone())
        .unwrap_or_else(|| normalize_task_path(t));
    if task_path.to_ascii_lowercase().starts_with(r"\microsoft\") {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to control protected system task `{task_path}`"
        ))
        .into());
    }

    let is_admin = is_current_process_admin();
    let live_before = query_task(&task_path)?.ok_or_else(|| {
        MaintError::InvalidConfig(format!("scheduled task `{task_path}` is not registered"))
    })?;
    let requires_admin =
        live_before.highest_run_level || matched_tpl.is_some_and(|tpl| tpl.highest_run_level);
    if requires_admin && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing `{}` on highest-privilege task `{task_path}` from non-admin session",
            op.as_action()
        ))
        .into());
    }

    let win_spec_opt = matched_tpl.and_then(|tpl| template_to_task_spec(main_dir, tpl));
    let trigger_str = win_spec_opt
        .as_ref()
        .map(|s| describe_trigger(&s.trigger))
        .unwrap_or_else(|| "Registered".to_owned());
    let cmd_str = win_spec_opt
        .as_ref()
        .map(|s| {
            if s.arguments.is_empty() {
                s.command.clone()
            } else {
                format!("{} {}", s.command, s.arguments)
            }
        })
        .unwrap_or_else(|| {
            match (
                live_before.exec_command.as_deref(),
                live_before.exec_arguments.as_deref(),
            ) {
                (Some(c), Some(a)) if !a.trim().is_empty() => format!("{c} {a}"),
                (Some(c), _) => c.to_owned(),
                _ => String::new(),
            }
        });

    if dry_run {
        return Ok(MaintTasksReport {
            ok: true,
            action: op.as_action().to_owned(),
            dry_run: true,
            persisted: None,
            policy_local_path: None,
            hot_reload_signaled: None,
            tasks: vec![row_from_live_and_template(TaskRowCtx {
                tpl: matched_tpl,
                task_path: &task_path,
                trigger: trigger_str,
                command: cmd_str,
                highest_run_level_cfg: requires_admin,
                hit: Some(&live_before),
                health_issue: None,
                is_admin,
            })],
            registered: vec![format!(
                "DRYRUN_{}:{task_path}",
                op.as_action().to_ascii_uppercase()
            )],
            skipped: Vec::new(),
            errors: Vec::new(),
        });
    }

    match op {
        TaskControlOp::Run => run_scheduled_task(&task_path)?,
        TaskControlOp::Stop => stop_scheduled_task(&task_path)?,
        TaskControlOp::Enable => set_scheduled_task_enabled(&task_path, true)?,
        TaskControlOp::Disable => set_scheduled_task_enabled(&task_path, false)?,
    }
    let live_after = query_task(&task_path).ok().flatten();

    Ok(MaintTasksReport {
        ok: true,
        action: op.as_action().to_owned(),
        dry_run: false,
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: vec![row_from_live_and_template(TaskRowCtx {
            tpl: matched_tpl,
            task_path: &task_path,
            trigger: trigger_str,
            command: cmd_str,
            highest_run_level_cfg: requires_admin,
            hit: live_after.as_ref().or(Some(&live_before)),
            health_issue: None,
            is_admin,
        })],
        registered: vec![format!("{}:{task_path}", op.as_action())],
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_task_specs_use_windowless_daemons_not_console_maint() {
        let pol = Policy::default();
        let neutral_np = maint_core::config::NetworkProfileCfg::default();
        let neutral_specs =
            build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, &neutral_np, true);
        assert_eq!(neutral_specs.len(), 5);
        assert_eq!(
            neutral_specs.iter().filter(|s| s.highest_run_level).count(),
            1
        );

        let proxy_np = maint_core::config::NetworkProfileCfg::preset_proxypair();
        let specs = build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, &proxy_np, true);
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

    #[test]
    fn describe_trigger_formats_actual_schedule_fields() {
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Daily {
                time_hms: "02:15:30".to_owned(),
                repetition_interval_iso: Some("PT30M".to_owned()),
                repetition_duration_iso: None,
            }),
            "Daily 02:15:30 (every PT30M)"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Weekly {
                time_hms: "18:00:00".to_owned(),
                day_elem: "Wednesday",
            }),
            "Weekly Wednesday 18:00:00"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Interval {
                start_time_hms: Some("00:05:00".to_owned()),
                interval_iso: "PT10M".to_owned(),
                duration_iso: None,
            }),
            "Interval PT10M @ 00:05:00"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Boot {
                delay_iso: Some("PT20S".to_owned())
            }),
            "Boot+PT20S"
        );
        assert_eq!(describe_trigger(&MaintTaskTrigger::Idle), "Idle");
    }

    #[test]
    fn run_task_register_dry_run_validates_and_rejects_bad_spec() {
        let pol = Policy::default();
        let spec = ScheduledTaskTemplateSpec {
            id: "probe_custom".to_owned(),
            task_path: r"\Maint-CustomProbe".to_owned(),
            description: "Probe".to_owned(),
            target_binary: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT15M".to_owned()),
            ..Default::default()
        };
        let rep_res = run_task_register(Path::new(r"C:\MaintHome"), &pol, spec, false, true);
        assert!(rep_res.is_ok());
        if let Ok(rep) = rep_res {
            assert!(rep.ok);
            assert!(rep.dry_run);
            assert_eq!(rep.tasks.len(), 1);
            assert_eq!(rep.tasks[0].trigger, "Interval PT15M @ 04:00:00");
        }

        let bad = ScheduledTaskTemplateSpec {
            id: "bad id".to_owned(),
            ..Default::default()
        };
        assert!(run_task_register(Path::new(r"C:\MaintHome"), &pol, bad, false, true).is_err());

        let opt_user = ScheduledTaskTemplateSpec {
            id: "ext_probe".to_owned(),
            task_path: r"\Ext-Probe".to_owned(),
            description: "Optional user probe".to_owned(),
            target_binary: r"C:\Tools\python.exe".to_owned(),
            arguments: r"probe.py".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT10M".to_owned()),
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            ..Default::default()
        };
        let user_rep = run_task_register_scoped(
            Path::new(r"C:\MaintHome"),
            None,
            &pol,
            opt_user,
            false,
            true,
            true,
        );
        assert!(user_rep.is_ok());
        if let Ok(rep) = user_rep {
            assert!(rep.tasks[0].optional);
            assert_eq!(rep.tasks[0].owner, "qq-agent-stack");
        }

        let unsafe_elev = ScheduledTaskTemplateSpec {
            id: "bad_elev".to_owned(),
            task_path: r"\Ext-Elev".to_owned(),
            target_binary: r"C:\Tools\python.exe".to_owned(),
            highest_run_level: true,
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT10M".to_owned()),
            ..Default::default()
        };
        assert!(run_task_register_scoped(
            Path::new(r"C:\MaintHome"),
            None,
            &pol,
            unsafe_elev,
            false,
            true,
            true,
        )
        .is_err());
    }
}
