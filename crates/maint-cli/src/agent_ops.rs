use crate::protocol::{build_cli_schema, print_value, CliOutputFormat};
use maint_analytics::audit::CONSTRAINT_SPECS;
use maint_analytics::autogc::AUTOGC_RULES;
use maint_analytics::clean::CLEANUP_RULES;
use maint_analytics::clean_catalog::{effective_recognition_zones, effective_registered_rules};
use maint_analytics::discovery::probe_capabilities;
use maint_analytics::sessions_pipeline::default_agent_adapters;
use maint_core::config::{catalog, Policy};
use maint_core::discovery::MaintHomeResolution;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::snapshot_process_names;
use maint_win32::sync::{NamedEvent, NamedMutex};
use serde_json::{json, Value};
use std::path::Path;

fn read_state_json(path: &Path) -> Value {
    maint_core::sync::read_json_no_bom(path).unwrap_or(Value::Null)
}

pub(crate) fn build_capabilities_payload_for_home(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
) -> Value {
    let main_dir = &home_res.main_dir;
    let mut cap = probe_capabilities(Some(main_dir), Some(out_dir));
    cap.home_source = home_res.source.to_owned();
    let policy_opt = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy);
    let adapter_count = policy_opt
        .as_deref()
        .map(|p| {
            if p.agent_adapters.is_empty() {
                default_agent_adapters().len()
            } else {
                p.agent_adapters.iter().filter(|a| a.enabled).count()
            }
        })
        .unwrap_or_else(|| default_agent_adapters().len());
    let effective_zones = policy_opt
        .as_deref()
        .map(effective_recognition_zones)
        .unwrap_or_else(|| maint_core::rules::builtin_recognition_zones(&Default::default()));
    let effective_rules = policy_opt
        .as_deref()
        .map(effective_registered_rules)
        .unwrap_or_else(maint_analytics::clean_catalog::builtin_registered_rules);
    let exe_str = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| {
            maint_core::HomePaths::new(main_dir)
                .maint_exe()
                .display()
                .to_string()
        });
    json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "admin": is_current_process_admin(),
        "maintHome": main_dir.display().to_string(),
        "homeSource": home_res.source,
        "initialized": home_res.initialized,
        "capabilities": cap,
        "catalogs": {
            "constraintCount": CONSTRAINT_SPECS.len(),
            "cleanupRuleCount": CLEANUP_RULES.len(),
            "autogcRuleCount": AUTOGC_RULES.len(),
            "activeAgentAdapters": adapter_count,
            "recognitionZoneCount": effective_zones.len(),
            "registeredRuleCount": effective_rules.len(),
        },
        "protocol": {
            "formats": ["json", "jsonl", "md", "human"],
            "exitCodes": [0, 1, 10, 20, 30],
            "mcpServeSupported": true,
            "mcpProfiles": ["core", "standard", "full"],
            "mcpResourcesSupported": true,
            "mcpPromptsSupported": true,
            "planRollbackSupported": true,
        },
        "mcpSnippet": {
            "command": exe_str,
            "args": ["--home", main_dir.display().to_string(), "mcp-serve"]
        }
    })
}

pub(crate) fn build_capabilities_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let exe_p = std::env::current_exe().ok();
    let mut home_res = maint_core::discovery::resolve_maint_home(Some(main_dir), exe_p.as_deref());
    home_res.out_dir = out_dir.to_path_buf();
    build_capabilities_payload_for_home(&home_res, out_dir)
}

pub(crate) fn cmd_capabilities(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_capabilities_payload_for_home(home_res, out_dir);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

pub(crate) fn cmd_schema(
    command: Option<&str>,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_cli_schema(command);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ResidentDaemonsSnapshot {
    pub sys_pids: Vec<u32>,
    pub user_pids: Vec<u32>,
    pub sys_mutex_alive: bool,
    pub user_mutex_alive: bool,
}

impl ResidentDaemonsSnapshot {
    pub fn any_alive(&self) -> bool {
        !self.sys_pids.is_empty()
            || !self.user_pids.is_empty()
            || self.sys_mutex_alive
            || self.user_mutex_alive
    }
}

pub(crate) fn canonical_daemon_bin_name(name_lower: &str) -> Option<&'static str> {
    let base = name_lower.trim();
    if base == "maintd-sys" || base == "maintd-sys.exe" || base.starts_with("maintd-sys.exe.") {
        Some("maintd-sys.exe")
    } else if base == "maintd-user"
        || base == "maintd-user.exe"
        || base.starts_with("maintd-user.exe.")
    {
        Some("maintd-user.exe")
    } else {
        None
    }
}

pub(crate) fn discover_resident_daemons(
    target_home: &Path,
    pol: &Policy,
) -> ResidentDaemonsSnapshot {
    let target_bin_dir = target_home.join(catalog::REL_BIN_DIR);
    let target_bin_norm =
        maint_core::config::normalize_win_path(&target_bin_dir).to_ascii_lowercase();
    let target_bin_prefix = format!("{target_bin_norm}\\");
    let sup_mutex = pol.network_profile.resolved_supervisor_mutex();
    let user_mutex = pol.network_profile.resolved_user_daemon_mutex();
    let mut snap = ResidentDaemonsSnapshot {
        sys_mutex_alive: NamedMutex::is_existing(sup_mutex),
        user_mutex_alive: NamedMutex::is_existing(user_mutex),
        ..Default::default()
    };
    for p in snapshot_process_names() {
        let Some(canon) = canonical_daemon_bin_name(&p.name_lower) else {
            continue;
        };
        let in_target_home = match maint_win32::query_pid_exe_path(p.pid) {
            Some(exe) if !exe.trim().is_empty() => {
                let exe_norm =
                    maint_core::config::normalize_win_path(Path::new(&exe)).to_ascii_lowercase();
                exe_norm.starts_with(&target_bin_prefix)
            }
            _ => target_bin_dir.join(canon).is_file(),
        };
        if !in_target_home {
            continue;
        }
        if canon == "maintd-sys.exe" {
            snap.sys_pids.push(p.pid);
        } else {
            snap.user_pids.push(p.pid);
        }
    }
    snap
}

pub(crate) fn build_daemon_status_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let sup_mutex = pol.network_profile.resolved_supervisor_mutex();
    let user_mutex = pol.network_profile.resolved_user_daemon_mutex();
    let sys_state = read_state_json(&out_dir.join(catalog::REL_DAEMON_SYS_STATE));
    let user_state = read_state_json(&out_dir.join(catalog::REL_DAEMON_USER_STATE));
    let daemons = discover_resident_daemons(main_dir, &pol);

    json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "sysDaemon": {
            "il": "High",
            "mutex": sup_mutex,
            "mutexAlive": daemons.sys_mutex_alive,
            "pids": daemons.sys_pids,
            "snapshot": sys_state,
        },
        "userDaemon": {
            "il": "Medium",
            "mutex": user_mutex,
            "mutexAlive": daemons.user_mutex_alive,
            "pids": daemons.user_pids,
            "snapshot": user_state,
        }
    })
}

pub(crate) fn cmd_daemon_status(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_daemon_status_payload(main_dir, out_dir);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

fn state_generation(state: &Value) -> Option<u64> {
    state.get("configGeneration").and_then(Value::as_u64)
}

pub(crate) fn cmd_daemon_reload(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let pol = maint_core::global_policy_pool()
        .force_reload(main_dir)?
        .policy;
    pol.validate()?;

    let sys_state_path = out_dir.join(catalog::REL_DAEMON_SYS_STATE);
    let user_state_path = out_dir.join(catalog::REL_DAEMON_USER_STATE);
    let sys_before = read_state_json(&sys_state_path);
    let user_before = read_state_json(&user_state_path);
    let sys_gen_before = state_generation(&sys_before);
    let user_gen_before = state_generation(&user_before);

    let user_ev = pol.hot_reload.resolved_user_reload_event();
    let sys_ev = pol.hot_reload.resolved_sys_reload_event();
    let user_signaled = NamedEvent::signal_existing(user_ev);
    let sys_signaled = NamedEvent::signal_existing(sys_ev);

    let mut sys_after = sys_before;
    let mut user_after = user_before;
    if user_signaled || sys_signaled {
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if user_signaled {
                user_after = read_state_json(&user_state_path);
            }
            if sys_signaled {
                sys_after = read_state_json(&sys_state_path);
            }
            let u_bumped = !user_signaled || state_generation(&user_after) != user_gen_before;
            let s_bumped = !sys_signaled || state_generation(&sys_after) != sys_gen_before;
            if u_bumped && s_bumped {
                break;
            }
        }
    }

    let val = json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "policyVersion": pol.version,
        "signal": {
            "userEvent": user_ev,
            "sysEvent": sys_ev,
            "userSignaled": user_signaled,
            "sysSignaled": sys_signaled,
        },
        "userDaemon": {
            "mutexAlive": NamedMutex::is_existing(pol.network_profile.resolved_user_daemon_mutex()),
            "generationBefore": user_gen_before,
            "generationAfter": state_generation(&user_after),
            "hotReloadLkg": user_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
        },
        "sysDaemon": {
            "mutexAlive": NamedMutex::is_existing(pol.network_profile.resolved_supervisor_mutex()),
            "generationBefore": sys_gen_before,
            "generationAfter": state_generation(&sys_after),
            "hotReloadLkg": sys_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
        }
    });
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

fn persist_autogc_paths_if_approved(
    main_dir: &Path,
    pol: &Policy,
    next_ag: &[maint_core::rules::AutoGcPathRuleSpec],
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<Value> {
    use maint_core::config::local_overlay_path;

    let mutated = !dry_run && approve;
    let base_p = main_dir.join(catalog::REL_POLICY_JSON);
    let local_p = if mutated {
        maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("registered_autogc_paths", serde_json::to_value(next_ag)?)],
        )?
    } else {
        local_overlay_path(&base_p).unwrap_or_else(|| main_dir.join(catalog::REL_POLICY_LOCAL_JSON))
    };
    if mutated {
        let _ = NamedEvent::signal_existing(pol.hot_reload.resolved_user_reload_event());
        let _ = NamedEvent::signal_existing(pol.hot_reload.resolved_sys_reload_event());
    }
    Ok(json!({
        "ok": true,
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_p.display().to_string(),
        "customAutogcRules": next_ag,
    }))
}

pub(crate) fn cmd_zones(
    action: crate::cli_args::ZonesCmd,
    main_dir: &Path,
    dry_run: bool,
    approve: bool,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    use crate::cli_args::ZonesCmd;
    use maint_analytics::clean_catalog::{
        build_host_path_env, effective_recognition_zones, effective_registered_rules,
    };
    use maint_analytics::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
    use maint_core::rules::{validate_zones_rules_and_autogc, AutoGcPathRuleSpec, RuleMatcherSpec};
    use maint_core::sync::read_json_no_bom;

    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let out: Value = match action {
        ZonesCmd::List => {
            let zones = effective_recognition_zones(&pol);
            let rules = effective_registered_rules(&pol);
            json!({
                "ok": true,
                "effectiveZoneCount": zones.len(),
                "effectiveRuleCount": rules.len(),
                "customZones": pol.registered_zones,
                "customRules": pol.registered_rules,
                "customAutogcRules": pol.registered_autogc_paths,
            })
        }
        ZonesCmd::Probe {
            path,
            mode,
            min_age_days,
        } => {
            let matcher = if min_age_days > 0 {
                RuleMatcherSpec::AgedEntries {
                    min_age_days,
                    exclude_regex: String::new(),
                    stale_swap_vhdx_hours: None,
                }
            } else {
                RuleMatcherSpec::DirSize
            };
            let prev = preview_mcp_probe(&pol, &mode, None, None, Some(&path), Some(&matcher))?;
            serde_json::to_value(prev)?
        }
        ZonesCmd::DiscoverAutogc { limit } => {
            let suggestions = discover_autogc_candidate_paths(&pol, limit);
            json!({
                "ok": true,
                "count": suggestions.len(),
                "suggestions": suggestions,
            })
        }
        ZonesCmd::RegisterAutogc { json_file } => {
            let spec: AutoGcPathRuleSpec = read_json_no_bom(&json_file)?;
            let mut next_ag = pol.registered_autogc_paths.clone();
            next_ag.retain(|r| !r.id.eq_ignore_ascii_case(&spec.id));
            next_ag.push(spec);
            let env = build_host_path_env(&pol);
            let mut sim = (*pol).clone();
            sim.registered_autogc_paths = next_ag.clone();
            sim.validate()?;
            validate_zones_rules_and_autogc(
                &sim.registered_zones,
                &sim.registered_rules,
                &sim.registered_autogc_paths,
                Some(&env),
                |p| sim.is_protected_path(p),
            )?;
            persist_autogc_paths_if_approved(main_dir, &pol, &next_ag, dry_run, approve)?
        }
        ZonesCmd::UnregisterAutogc { id } => {
            let mut next_ag = pol.registered_autogc_paths.clone();
            next_ag.retain(|r| !r.id.eq_ignore_ascii_case(&id));
            persist_autogc_paths_if_approved(main_dir, &pol, &next_ag, dry_run, approve)?
        }
    };
    print_value(&out, format, agent_summary)?;
    Ok(0)
}
