use crate::protocol::{build_cli_schema, effective_output_format, print_value, CliOutputFormat};
use maint_analytics::audit::CONSTRAINT_SPECS;
use maint_analytics::autogc::AUTOGC_RULES;
use maint_analytics::clean::CLEANUP_RULES;
use maint_analytics::clean_catalog::{effective_recognition_zones, effective_registered_rules};
use maint_analytics::discovery::{probe_capabilities, resolve_effective_adapters_for_home};
use maint_core::config::{catalog, Policy};
use maint_core::discovery::MaintHomeResolution;
use maint_win32::os_env::is_current_process_admin;
use serde_json::{json, Value};
use std::path::Path;

/// Read live Open Bus `(telemetryPushEndpoint, telemetryPipeName)` from `daemon-user-state.json`.
#[cfg(feature = "telemetry-digest")]
pub(crate) fn read_live_telemetry_binding(out_dir: &Path) -> (Option<String>, Option<String>) {
    let state_val: Option<Value> =
        maint_core::sync::read_json_no_bom(&maint_core::OutPaths::new(out_dir).daemon_user_state())
            .ok();
    let live_ep = state_val
        .as_ref()
        .and_then(|v| v.get("telemetryPushEndpoint"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let live_pipe = state_val
        .as_ref()
        .and_then(|v| v.get("telemetryPipeName"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (live_ep, live_pipe)
}

pub(crate) fn build_capabilities_payload_for_home(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
) -> Value {
    let main_dir = &home_res.main_dir;
    let mut cap = probe_capabilities(Some(main_dir), Some(out_dir));
    cap.home_source = home_res.source.to_owned();
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let policy_opt = cfg_snap.as_ref().map(|s| std::sync::Arc::clone(&s.policy));
    #[cfg(feature = "telemetry-digest")]
    let obs_opt = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability));
    let home_dir = std::env::var("USERPROFILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    let roam_dir = std::env::var("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
    let adapter_count = resolve_effective_adapters_for_home(
        policy_opt.as_deref(),
        &home_dir,
        &roam_dir,
        Some(main_dir),
    )
    .len();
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
    #[cfg(feature = "telemetry-digest")]
    let open_bus = {
        let default_obs = maint_core::config::LoggingPolicy::default();
        let td_cfg = obs_opt
            .as_deref()
            .map_or(&default_obs.telemetry_digest, |o| &o.telemetry_digest);
        let (live_ep, live_pipe) = read_live_telemetry_binding(out_dir);
        maint_analytics::telemetry_digest::build_open_bus_discovery_payload(
            main_dir,
            out_dir,
            td_cfg,
            live_ep.as_deref(),
            live_pipe.as_deref(),
        )
    };
    #[cfg(not(feature = "telemetry-digest"))]
    let open_bus = Value::Null;
    let disk_maint_exe = maint_core::HomePaths::new(main_dir).maint_exe();
    let disk_pe_ver = if disk_maint_exe.is_file() {
        maint_win32::read_pe_file_version(&disk_maint_exe)
    } else {
        None
    };
    let running_ver = env!("CARGO_PKG_VERSION");
    let running_drift = disk_pe_ver
        .as_deref()
        .filter(|dv| *dv != running_ver)
        .map(|dv| {
            json!({
                "runningVersion": running_ver,
                "diskPeVersion": dv,
                "restartRequired": true,
            })
        });
    json!({
        "ok": true,
        "version": running_ver,
        "runningBinaryDrift": running_drift,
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
        "openBus": open_bus,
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
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_schema(
    command: Option<&str>,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_cli_schema(command);
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

#[cfg(test)]
pub(crate) use maint_win32::canonical_daemon_bin_name;
pub(crate) use maint_win32::{
    build_daemon_status_payload, discover_resident_daemons, trigger_daemon_reload_and_verify,
};

pub(crate) fn cmd_daemon_status(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_daemon_status_payload(main_dir, out_dir);
    print_value(&val, effective_output_format(format, agent_summary))?;
    Ok(0)
}

pub(crate) fn cmd_daemon_reload(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = trigger_daemon_reload_and_verify(main_dir, out_dir)?;
    print_value(&val, effective_output_format(format, agent_summary))?;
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
        let _ = maint_win32::daemon_rt::signal_daemons_reload(pol);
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

    let pol = maint_core::config_plane::global_config_plane_pool()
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
    print_value(&out, effective_output_format(format, agent_summary))?;
    Ok(0)
}
