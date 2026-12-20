use super::dto::ConfigSplitLocalReply;
use super::infra::{
    commit_high_il_file_ops, record_config_mutation_event, write_config_backup_in_out_dir,
};
use super::targets::{ConfigTargetKind, load_overlay_json};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::config::{local_overlay_path, merge_json_overlay};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::json_val::from_json_value;
use maint_core::pool::{
    apply_json_pointer_value, read_json_pointer_value, remove_json_pointer_value,
};
use maint_core::sync::read_json_no_bom;
use maint_core::{AccessTier, HomePaths, Policy, Result, to_json_value};
use maint_governance::{GovernancePresetId, SecurityGovernanceProfileV4};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

pub const HOST_LOCAL_POLICY_POINTERS: &[&str] = &[
    "/system_drive",
    "/dev_drive_root",
    "/output_dir",
    "/code_roots",
    "/extra_workspace_roots",
    "/workspace_aliases",
    "/archive_path",
    "/manual_path",
    "/agent_adapters",
    "/companion_supervisors",
    "/tasks_catalog",
    "/registered_zones",
    "/registered_rules",
    "/registered_autogc_paths",
    "/custom_measures",
    "/custom_project_markers",
    "/custom_ledger_category_rules",
    "/process_families",
    "/session_governance/gateway_interop",
    "/autogc/watched_data_drives",
    "/memory_bridge/projects_dir",
    "/memory_bridge/core_repos",
    "/memory_bridge/noise_keywords",
    "/inference_governance/pid_file",
    "/inference_governance/cache_db_path",
    "/context_governance/primary_workspace",
    "/context_governance/config_dir",
    "/context_governance/mcp_registry_dir",
    "/context_governance/monitored_plugins",
    "/context_governance/plugin_probes",
    "/context_governance/forbidden_plugins",
    "/wsl_governor/custom_shim_markers",
    "/wsl_governor/workspace_roots",
    "/system_tuning/defender_dev_exclusions",
    "/runtime_monitoring/eco_qos_target_names",
];

pub const HOST_LOCAL_NETWORK_POINTERS: &[&str] = &[
    "/profile/proxy_root",
    "/profile/upstream_process_names",
    "/profile/bridge_process_names",
    "/profile/wsl_proxy_script",
    "/profile/cascade_node_options",
    "/profile/cascade_curlrc_files",
    "/ports/roles",
    "/stacks/stacks",
    "/doh/rotation/sets",
];

pub const HOST_LOCAL_LOGGING_POINTERS: &[&str] = &[
    "/domainClassifierOverrides",
    "/customSecretPrefixes",
    "/telemetryDigest/push/trusted_hosts",
    "/telemetryDigest/push/webhooks",
    "/telemetryDigest/push/otlp_export_endpoints",
];

pub const HOST_LOCAL_GOVERNANCE_POINTERS: &[&str] = &[
    "/protectedUriPrefixes",
    "/allowedMutationUriPrefixes",
    "/namespaceBindings",
];

#[derive(Debug, Clone)]
pub struct FileHostLeakReport {
    pub target: ConfigTargetKind,
    pub path: PathBuf,
    pub pointers: Vec<String>,
}

pub fn extract_host_local_from_value(
    base_val: &Value,
    default_val: &Value,
    local_val: &mut Value,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut moved_keys = Vec::new();
    let mut skipped_already_overridden = Vec::new();
    for &ptr in HOST_LOCAL_POLICY_POINTERS {
        let Some(base_entry) = read_json_pointer_value(base_val, ptr).cloned() else {
            continue;
        };
        let default_entry = read_json_pointer_value(default_val, ptr)
            .cloned()
            .unwrap_or(Value::Null);
        if base_entry == default_entry {
            continue;
        }
        let local_has_override = read_json_pointer_value(local_val, ptr)
            .is_some_and(|v| v != &default_entry && !v.is_null());
        if local_has_override {
            skipped_already_overridden.push(ptr.to_owned());
        } else {
            apply_json_pointer_value(local_val, ptr, base_entry, false)?;
        }
        moved_keys.push(ptr.to_owned());
    }
    Ok((moved_keys, skipped_already_overridden))
}

pub fn strip_host_local_from_value(base_val: &mut Value, default_val: &Value) -> Result<()> {
    for &ptr in HOST_LOCAL_POLICY_POINTERS {
        let Some(base_entry) = read_json_pointer_value(base_val, ptr).cloned() else {
            continue;
        };
        let default_opt = read_json_pointer_value(default_val, ptr).cloned();
        let default_entry = default_opt.clone().unwrap_or(Value::Null);
        if base_entry == default_entry {
            continue;
        }
        if let Some(def_v) = default_opt {
            apply_json_pointer_value(base_val, ptr, def_v, false)?;
        } else {
            let _ = remove_json_pointer_value(base_val, ptr);
        }
    }
    Ok(())
}

fn find_leaks_against_default(
    base_val: &Value,
    default_val: &Value,
    pointers: &[&str],
) -> Vec<String> {
    let mut leaks = Vec::new();
    for &ptr in pointers {
        let Some(base_entry) = read_json_pointer_value(base_val, ptr) else {
            continue;
        };
        let default_entry = read_json_pointer_value(default_val, ptr).unwrap_or(&Value::Null);
        if base_entry != default_entry {
            leaks.push(ptr.to_owned());
        }
    }
    leaks
}

fn contains_host_literal(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            let low = s.trim().to_ascii_lowercase();
            let bytes = low.as_bytes();
            let has_win_drive = bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/');
            has_win_drive
                || low.contains("path://")
                || low.starts_with(r"\\")
                || low.contains("/users/")
                || low.contains("/home/")
                || low.contains("%userprofile%")
        }
        Value::Array(arr) => arr.iter().any(contains_host_literal),
        Value::Object(map) => map.values().any(contains_host_literal),
        _ => false,
    }
}

pub fn find_host_local_leaks_in_base(main_dir: &Path) -> Result<Vec<String>> {
    let base_p = HomePaths::new(main_dir).policy();
    if !base_p.is_file() {
        return Ok(Vec::new());
    }
    let default_val = maint_core::to_json_value(Policy::default())?;
    let base_val = read_json_no_bom::<Value>(&base_p)?;
    Ok(find_leaks_against_default(
        &base_val,
        &default_val,
        HOST_LOCAL_POLICY_POINTERS,
    ))
}

/// Inspect `policy.json`, `network.json`, `logging-policy.json`, and `governance-profile.json`
/// for host-specific settings that belong in `*.local.json` overlays.
pub fn find_all_host_local_leaks(main_dir: &Path) -> Result<Vec<FileHostLeakReport>> {
    let hp = HomePaths::new(main_dir);
    let mut reports = Vec::new();

    let pol_leaks = find_host_local_leaks_in_base(main_dir)?;
    if !pol_leaks.is_empty() {
        reports.push(FileHostLeakReport {
            target: ConfigTargetKind::Policy,
            path: hp.policy(),
            pointers: pol_leaks,
        });
    }

    let net_p = hp.network();
    if net_p.is_file() {
        let base_val = read_json_no_bom::<Value>(&net_p)?;
        let default_val = maint_core::to_json_value(maint_core::config::NetworkConfig::default())?;
        let leaks =
            find_leaks_against_default(&base_val, &default_val, HOST_LOCAL_NETWORK_POINTERS);
        if !leaks.is_empty() {
            reports.push(FileHostLeakReport {
                target: ConfigTargetKind::Network,
                path: net_p,
                pointers: leaks,
            });
        }
    }

    let log_p = hp.logging_policy();
    if log_p.is_file() {
        let base_val = read_json_no_bom::<Value>(&log_p)?;
        let default_val = maint_core::to_json_value(maint_core::config::LoggingPolicy::default())?;
        let leaks =
            find_leaks_against_default(&base_val, &default_val, HOST_LOCAL_LOGGING_POINTERS);
        if !leaks.is_empty() {
            reports.push(FileHostLeakReport {
                target: ConfigTargetKind::LoggingPolicy,
                path: log_p,
                pointers: leaks,
            });
        }
    }

    let gov_p = hp
        .config_dir()
        .join(super::targets::FILE_GOVERNANCE_PROFILE_JSON);
    if gov_p.is_file() {
        let base_val = read_json_no_bom::<Value>(&gov_p)?;
        let preset = base_val
            .get("profileId")
            .and_then(Value::as_str)
            .and_then(GovernancePresetId::parse)
            .unwrap_or(GovernancePresetId::AgentSandbox);
        let default_val =
            maint_core::to_json_value(SecurityGovernanceProfileV4::from_preset(preset))?;
        let mut leaks = Vec::new();
        for &ptr in HOST_LOCAL_GOVERNANCE_POINTERS {
            let Some(entry) = read_json_pointer_value(&base_val, ptr) else {
                continue;
            };
            let def_entry = read_json_pointer_value(&default_val, ptr).unwrap_or(&Value::Null);
            if entry != def_entry || contains_host_literal(entry) {
                leaks.push(ptr.to_owned());
            }
        }
        if !leaks.is_empty() {
            reports.push(FileHostLeakReport {
                target: ConfigTargetKind::GovernanceProfile,
                path: gov_p,
                pointers: leaks,
            });
        }
    }

    Ok(reports)
}

/// Split host-bound keys and nested host pointers out of `config\policy.json` into `config\policy.local.json`.
pub fn config_split_local(main_dir: &Path, dry_run: bool, approve: bool) -> Result<Value> {
    let hp = HomePaths::new(main_dir);
    let base_p = hp.policy();
    let local_p = local_overlay_path(&base_p).unwrap_or_else(|| hp.policy_local());

    let default_val = maint_core::to_json_value(Policy::default())?;
    let base_val = if base_p.is_file() {
        read_json_no_bom(&base_p)?
    } else {
        Value::Object(Map::new())
    };
    let local_val = load_overlay_json(&local_p)?;
    let mut next_base_val = base_val;
    let mut next_local_val = local_val.clone();

    let (moved_keys, skipped_already_overridden) =
        extract_host_local_from_value(&next_base_val, &default_val, &mut next_local_val)?;
    strip_host_local_from_value(&mut next_base_val, &default_val)?;

    let mut merged = next_base_val.clone();
    merge_json_overlay(&mut merged, next_local_val.clone());
    let validated_pol: Policy = from_json_value(merged)?;
    validated_pol.validate()?;

    let will_persist = !dry_run && approve;
    let base_changed = !moved_keys.is_empty();
    let local_changed = !moved_keys.is_empty() && next_local_val != local_val;
    let mut used_uac = false;

    if will_persist && base_changed {
        let out_dir = resolve_out_dir_from_home(main_dir, None);
        let _receipt = authorize_ops_mutation_with_policy_req(
            &validated_pol,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "config.split_local",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        let _ = write_config_backup_in_out_dir(&out_dir, &base_p);
        let _ = write_config_backup_in_out_dir(&out_dir, &local_p);
        let local_pretty = format!("{}\n", maint_core::to_pretty_json(&next_local_val)?);
        let base_pretty = format!("{}\n", maint_core::to_pretty_json(&next_base_val)?);
        let mut ops: Vec<(PathBuf, String)> = Vec::new();
        if local_changed || !local_p.is_file() {
            ops.push((local_p.clone(), local_pretty));
        }
        ops.push((base_p.clone(), base_pretty));
        used_uac = commit_high_il_file_ops(main_dir, "cfgsplit", &ops, &[], true)?;
        let _ = global_config_plane_pool().force_reload(main_dir);
        record_config_mutation_event(
            main_dir,
            &out_dir,
            ConfigTargetKind::Policy,
            None,
            "/",
            "config_split_local",
        );
    }

    Ok(to_json_value(ConfigSplitLocalReply {
        ok: true,
        dry_run: !will_persist,
        persisted: will_persist && base_changed,
        used_uac,
        requires_approve: !will_persist && base_changed,
        base_path: base_p.display().to_string(),
        local_path: local_p.display().to_string(),
        moved_keys,
        preserved_local_keys: skipped_already_overridden,
        base_changed,
        local_changed,
    })?)
}
