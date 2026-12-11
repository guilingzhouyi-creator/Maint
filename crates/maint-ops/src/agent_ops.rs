use maint_analytics::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules,
};
use maint_analytics::facade::{build_capabilities_payload as build_cap_facade, CapabilitiesInput};
use maint_analytics::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use maint_core::config::{catalog, local_overlay_path, Policy};
use maint_core::discovery::MaintHomeResolution;
use maint_core::rules::{validate_zones_rules_and_autogc, AutoGcPathRuleSpec, RuleMatcherSpec};
use maint_core::sync::read_json_no_bom;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[cfg(test)]
pub use maint_win32::canonical_daemon_bin_name;
pub use maint_win32::{
    build_daemon_status_payload, discover_resident_daemons, trigger_daemon_reload_and_verify,
};

/// Read live Open Bus `(telemetryPushEndpoint, telemetryPipeName)` from `daemon-user-state.json`.
#[must_use]
pub fn read_live_telemetry_binding(out_dir: &Path) -> (Option<String>, Option<String>) {
    maint_analytics::facade::read_live_telemetry_binding(out_dir)
}

#[must_use]
pub fn build_capabilities_payload_for_home(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
) -> Value {
    build_cap_facade(&CapabilitiesInput {
        main_dir: &home_res.main_dir,
        out_dir,
        home_source: home_res.source,
        initialized: home_res.initialized,
        include_open_bus: true,
        include_mcp_snippet: true,
    })
}

#[must_use]
pub fn resolve_setup_dir(
    cli_dir: Option<PathBuf>,
    net_cfg: Option<&maint_core::config::NetworkConfig>,
    main_dir: &Path,
) -> PathBuf {
    cli_dir.unwrap_or_else(|| {
        net_cfg.map_or_else(
            || {
                let root = PathBuf::from(maint_core::config::expand_env_vars(
                    maint_core::config::catalog::DEFAULT_NETWORK_ROOT,
                ));
                maint_core::ProxySetupPaths::new(&root).setup_dir()
            },
            |n| n.resolved_proxy_setup_dir_in(main_dir),
        )
    })
}

#[must_use]
pub fn build_capabilities_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let exe_p = std::env::current_exe().ok();
    let mut home_res = maint_core::discovery::resolve_maint_home(Some(main_dir), exe_p.as_deref());
    home_res.out_dir = out_dir.to_path_buf();
    build_capabilities_payload_for_home(&home_res, out_dir)
}

#[derive(Debug, Clone)]
pub enum ZonesOp {
    List,
    Probe {
        path: PathBuf,
        mode: String,
        min_age_days: u32,
    },
    DiscoverAutogc {
        limit: usize,
    },
    RegisterAutogc {
        json_file: PathBuf,
    },
    UnregisterAutogc {
        id: String,
    },
}

fn persist_autogc_paths_if_approved(
    main_dir: &Path,
    pol: &Policy,
    next_ag: &[AutoGcPathRuleSpec],
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<Value> {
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

pub fn execute_zones_op(
    action: ZonesOp,
    main_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<Value> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let out: Value = match action {
        ZonesOp::List => {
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
        ZonesOp::Probe {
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
            let path_str = path.to_string_lossy();
            let prev = preview_mcp_probe(&pol, &mode, None, None, Some(&path_str), Some(&matcher))?;
            serde_json::to_value(prev)?
        }
        ZonesOp::DiscoverAutogc { limit } => {
            let suggestions = discover_autogc_candidate_paths(&pol, limit);
            json!({
                "ok": true,
                "count": suggestions.len(),
                "suggestions": suggestions,
            })
        }
        ZonesOp::RegisterAutogc { json_file } => {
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
        ZonesOp::UnregisterAutogc { id } => {
            let mut next_ag = pol.registered_autogc_paths.clone();
            next_ag.retain(|r| !r.id.eq_ignore_ascii_case(&id));
            persist_autogc_paths_if_approved(main_dir, &pol, &next_ag, dry_run, approve)?
        }
    };
    Ok(out)
}
