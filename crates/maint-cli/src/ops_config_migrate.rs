use crate::ops_config::{
    commit_high_il_file_ops, extract_host_local_from_value, strip_host_local_from_value,
};
use maint_core::config::catalog::{
    FILE_AGENT_CATALOG_JSON, FILE_AGENT_CATALOG_LOCAL_JSON, FILE_DNS_DOH_CONFIG_JSON,
    FILE_DNS_DOH_CONFIG_LOCAL_JSON, FILE_ELEVATION_REGISTRY_JSON,
    FILE_ELEVATION_REGISTRY_LOCAL_JSON, FILE_GOVERNANCE_MATRIX_JSON,
    FILE_GOVERNANCE_MATRIX_LOCAL_JSON, FILE_NETWORK_STACKS_JSON, FILE_NETWORK_STACKS_LOCAL_JSON,
    FILE_PORTS_JSON, FILE_PORTS_LOCAL_JSON,
};
use maint_core::config::governance_cfg::{ElevationRegistry, ElevationTaskEntry, GovernanceMatrix};
use maint_core::config::session_cfg::{default_agent_catalog_doc, AgentCatalogDoc};
use maint_core::config::{
    expand_env_vars, merge_json_overlay, AgentCatalogOverrideCfg, CatalogOverridesDoc,
    DnsDohConfig, ElevationRegistryOverrideCfg, GovernanceMatrixOverrideCfg, LoggingPolicy,
    NetworkConfig, NetworkProfileCfg, PortsConfig, TelemetryDigestCfg, CATALOG_OVERRIDES_SCHEMA,
};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::network_stacks::NetworkStacksDoc;
use maint_core::pool::global_logging_policy_cache;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{now_iso_utc, HomePaths, MaintError, OutPaths, Policy, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

pub(crate) const RETIRED_POLICY_ROOT_KEYS: &[&str] = &[
    "network_profile",
    "telemetry_digest",
    "network_ssot_path",
    "elevation_registry_path",
    "logging_policy_path",
    "governance_matrix_path",
];

pub(crate) const RETIRED_RUNTIME_MON_KEYS: &[&str] = &["trend_max_rows", "trend_min_interval_sec"];

const DEAD_LOGGING_SHADOW_KEYS: &[&str] =
    &["logDir", "reportDir", "incidentDir", "runtimeTrendMaxRows"];

pub(crate) const LEGACY_SUPERSEDED_CONFIG_FILES: &[&str] = &[
    FILE_PORTS_JSON,
    FILE_PORTS_LOCAL_JSON,
    FILE_DNS_DOH_CONFIG_JSON,
    FILE_DNS_DOH_CONFIG_LOCAL_JSON,
    FILE_NETWORK_STACKS_JSON,
    FILE_NETWORK_STACKS_LOCAL_JSON,
    FILE_AGENT_CATALOG_JSON,
    FILE_AGENT_CATALOG_LOCAL_JSON,
    FILE_GOVERNANCE_MATRIX_JSON,
    FILE_GOVERNANCE_MATRIX_LOCAL_JSON,
    FILE_ELEVATION_REGISTRY_JSON,
    FILE_ELEVATION_REGISTRY_LOCAL_JSON,
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MigrateReport {
    pub ok: bool,
    pub migration_needed: bool,
    pub dry_run: bool,
    pub persisted: bool,
    pub used_uac: bool,
    pub requires_approve: bool,
    pub backup_dir: Option<String>,
    pub backed_up_files: Vec<String>,
    pub written_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub retired_keys_stripped: Vec<String>,
    pub catalog_overrides_populated: bool,
    pub warnings: Vec<String>,
}

fn read_json_obj_or_empty(path: &Path) -> Value {
    if !path.is_file() {
        return json!({});
    }
    match read_json_no_bom::<Value>(path) {
        Ok(v) if v.is_object() => v,
        _ => json!({}),
    }
}

fn merge_base_and_local(base: &Path, local: &Path, default_val: Value) -> Value {
    let mut root = default_val;
    if base.is_file() {
        if let Ok(b) = read_json_no_bom::<Value>(base) {
            merge_json_overlay(&mut root, b);
        }
    }
    if local.is_file() {
        if let Ok(ov) = read_json_no_bom::<Value>(local) {
            merge_json_overlay(&mut root, ov);
        }
    }
    root
}

fn prune_identical_overlay(base: &Value, overlay: &mut Value) {
    let (Some(b_obj), Some(o_obj)) = (base.as_object(), overlay.as_object_mut()) else {
        return;
    };
    let keys: Vec<String> = o_obj.keys().cloned().collect();
    for k in keys {
        let Some(b_val) = b_obj.get(&k) else {
            continue;
        };
        let remove_whole = match o_obj.get_mut(&k) {
            Some(o_val) if o_val == b_val => true,
            Some(o_val) if o_val.is_object() && b_val.is_object() => {
                prune_identical_overlay(b_val, o_val);
                o_val.as_object().is_some_and(Map::is_empty)
            }
            _ => false,
        };
        if remove_whole {
            o_obj.remove(&k);
        }
    }
}

fn compute_overlay_delta(default_val: &Value, eff_val: &Value) -> Value {
    let (Some(d_obj), Some(e_obj)) = (default_val.as_object(), eff_val.as_object()) else {
        return if default_val == eff_val {
            json!({})
        } else {
            eff_val.clone()
        };
    };
    let mut delta = Map::new();
    for (k, ev) in e_obj {
        match d_obj.get(k) {
            Some(dv) if dv == ev => {}
            Some(dv) if dv.is_object() && ev.is_object() => {
                let child = compute_overlay_delta(dv, ev);
                if child.as_object().is_some_and(|m| !m.is_empty()) {
                    delta.insert(k.clone(), child);
                }
            }
            None | Some(_) => {
                delta.insert(k.clone(), ev.clone());
            }
        }
    }
    Value::Object(delta)
}

fn diff_task_entries(
    eff: &[ElevationTaskEntry],
    base: &[ElevationTaskEntry],
) -> Vec<ElevationTaskEntry> {
    let mut out = Vec::new();
    for item in eff {
        let key = item
            .task_name
            .trim()
            .trim_start_matches('\\')
            .to_ascii_lowercase();
        let matches_base = base.iter().any(|b| {
            let bkey = b
                .task_name
                .trim()
                .trim_start_matches('\\')
                .to_ascii_lowercase();
            bkey == key && serde_json::to_value(b).ok() == serde_json::to_value(item).ok()
        });
        if !matches_base {
            out.push(item.clone());
        }
    }
    out
}

fn synthesize_catalog_overrides(
    main_dir: &Path,
    proxy_enabled: bool,
    warnings: &mut Vec<String>,
) -> CatalogOverridesDoc {
    let hp = HomePaths::new(main_dir);
    let mut ov = CatalogOverridesDoc {
        schema: CATALOG_OVERRIDES_SCHEMA,
        updated: now_iso_utc(),
        ..Default::default()
    };

    // 1. Agent catalog sparse overrides
    if hp.agent_catalog().is_file() || hp.agent_catalog_local().is_file() {
        let base_doc = default_agent_catalog_doc();
        let eff_val = merge_base_and_local(
            &hp.agent_catalog(),
            &hp.agent_catalog_local(),
            serde_json::to_value(base_doc).unwrap_or_else(|_| json!({})),
        );
        if let Ok(eff_doc) = maint_core::config::parse_json_value::<AgentCatalogDoc>(&eff_val) {
            let mut cat_ov = AgentCatalogOverrideCfg::default();
            for ad in &eff_doc.adapters {
                let matches_base = base_doc.adapters.iter().any(|b| {
                    b.id.eq_ignore_ascii_case(&ad.id)
                        && serde_json::to_value(b).ok() == serde_json::to_value(ad).ok()
                });
                if !matches_base {
                    cat_ov.adapters.push(ad.clone());
                }
            }
            for gw in &eff_doc.gateways {
                let matches_base = base_doc.gateways.iter().any(|b| {
                    b.id.eq_ignore_ascii_case(&gw.id)
                        && serde_json::to_value(b).ok() == serde_json::to_value(gw).ok()
                });
                if !matches_base {
                    cat_ov.gateways.push(gw.clone());
                }
            }
            if eff_doc.default_noise_keywords != base_doc.default_noise_keywords {
                cat_ov.default_noise_keywords = eff_doc.default_noise_keywords;
            }
            if eff_doc.default_boilerplate_markers != base_doc.default_boilerplate_markers {
                cat_ov.default_boilerplate_markers = eff_doc.default_boilerplate_markers;
            }
            if eff_doc.default_artifact_prefixes != base_doc.default_artifact_prefixes {
                cat_ov.default_artifact_prefixes = eff_doc.default_artifact_prefixes;
            }
            if !cat_ov.adapters.is_empty()
                || !cat_ov.gateways.is_empty()
                || !cat_ov.default_noise_keywords.is_empty()
                || !cat_ov.default_boilerplate_markers.is_empty()
                || !cat_ov.default_artifact_prefixes.is_empty()
            {
                ov.agent_catalog = Some(cat_ov);
            }
        } else {
            warnings.push("failed to parse legacy agent-catalog files during migration".to_owned());
        }
    }

    // 2. Governance matrix sparse overrides
    if hp.governance_matrix().is_file() || hp.governance_matrix_local().is_file() {
        let base_mat = GovernanceMatrix::default_baseline();
        let eff_val = merge_base_and_local(
            &hp.governance_matrix(),
            &hp.governance_matrix_local(),
            serde_json::to_value(&base_mat).unwrap_or_else(|_| json!({})),
        );
        if let Ok(eff_mat) = maint_core::config::parse_json_value::<GovernanceMatrix>(&eff_val) {
            let mut changed = Vec::new();
            for c in &eff_mat.constraints {
                let matches_base = base_mat.constraints.iter().any(|b| {
                    b.id.eq_ignore_ascii_case(&c.id)
                        && serde_json::to_value(b).ok() == serde_json::to_value(c).ok()
                });
                if !matches_base {
                    changed.push(c.clone());
                }
            }
            if !changed.is_empty() {
                ov.governance_matrix = Some(GovernanceMatrixOverrideCfg {
                    constraints: changed,
                });
            }
        } else {
            warnings
                .push("failed to parse legacy governance-matrix files during migration".to_owned());
        }
    }

    // 3. Elevation registry sparse overrides
    if hp.elevation_registry().is_file() || hp.elevation_registry_local().is_file() {
        let base_reg = ElevationRegistry::default_for_capabilities(proxy_enabled, main_dir);
        let eff_val = merge_base_and_local(
            &hp.elevation_registry(),
            &hp.elevation_registry_local(),
            serde_json::to_value(&base_reg).unwrap_or_else(|_| json!({})),
        );
        if let Ok(eff_reg) = maint_core::config::parse_json_value::<ElevationRegistry>(&eff_val) {
            let mut elev_ov = ElevationRegistryOverrideCfg::default();
            elev_ov.tiers.tier0_user =
                diff_task_entries(&eff_reg.tiers.tier0_user, &base_reg.tiers.tier0_user);
            elev_ov.tiers.tier1_scheduled_limited = diff_task_entries(
                &eff_reg.tiers.tier1_scheduled_limited,
                &base_reg.tiers.tier1_scheduled_limited,
            );
            elev_ov.tiers.tier1_scheduled_highest = diff_task_entries(
                &eff_reg.tiers.tier1_scheduled_highest,
                &base_reg.tiers.tier1_scheduled_highest,
            );
            if eff_reg.tiers.tier2_batch_order != base_reg.tiers.tier2_batch_order {
                elev_ov.tiers.tier2_batch_order = eff_reg.tiers.tier2_batch_order;
            }
            if eff_reg.tiers.tier3_standalone_human_gate
                != base_reg.tiers.tier3_standalone_human_gate
            {
                elev_ov.tiers.tier3_standalone_human_gate =
                    eff_reg.tiers.tier3_standalone_human_gate;
            }
            if eff_reg.admin_scripts != base_reg.admin_scripts {
                elev_ov.admin_scripts = eff_reg.admin_scripts;
            }
            let has_elev = !elev_ov.admin_scripts.is_empty()
                || !elev_ov.tiers.tier0_user.is_empty()
                || !elev_ov.tiers.tier1_scheduled_limited.is_empty()
                || !elev_ov.tiers.tier1_scheduled_highest.is_empty()
                || !elev_ov.tiers.tier2_batch_order.is_empty()
                || !elev_ov.tiers.tier3_standalone_human_gate.is_empty();
            if has_elev {
                ov.elevation_registry = Some(elev_ov);
            }
        } else {
            warnings.push(
                "failed to parse legacy elevation-registry files during migration".to_owned(),
            );
        }
    }

    ov
}

fn collect_legacy_files_present(main_dir: &Path) -> Vec<PathBuf> {
    let cfg_dir = HomePaths::new(main_dir).config_dir();
    LEGACY_SUPERSEDED_CONFIG_FILES
        .iter()
        .map(|name| cfg_dir.join(name))
        .filter(|p| p.is_file())
        .collect()
}

pub(crate) fn detect_retired_policy_keys(main_dir: &Path) -> Vec<String> {
    let hp = HomePaths::new(main_dir);
    let mut found = Vec::new();
    for path in [hp.policy(), hp.policy_local()] {
        if !path.is_file() {
            continue;
        }
        let val = read_json_obj_or_empty(&path);
        for &k in RETIRED_POLICY_ROOT_KEYS {
            if val.get(k).is_some() && !found.iter().any(|x| x == k) {
                found.push(k.to_owned());
            }
        }
        if let Some(rm) = val.get("runtime_monitoring").and_then(Value::as_object) {
            for &rk in RETIRED_RUNTIME_MON_KEYS {
                let ptr = format!("runtime_monitoring.{rk}");
                if rm.contains_key(rk) && !found.iter().any(|x| x == &ptr) {
                    found.push(ptr);
                }
            }
        }
    }
    found
}

fn resolve_legacy_ports_base_path(main_dir: &Path, pol_eff: &Value) -> PathBuf {
    let hp = HomePaths::new(main_dir);
    let ssot_raw = pol_eff
        .get("network_ssot_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !ssot_raw.is_empty() {
        let exp = PathBuf::from(expand_env_vars(ssot_raw));
        let candidate = if exp.is_absolute() {
            exp
        } else {
            main_dir.join(exp)
        };
        if candidate.is_file() {
            return candidate;
        }
    }
    hp.ports_config()
}

pub(crate) struct PreparedV14Migration {
    pub migration_needed: bool,
    pub effective_policy: Policy,
    pub effective_network: NetworkConfig,
    pub writes: Vec<(PathBuf, String)>,
    pub removals: Vec<PathBuf>,
    pub retired_keys: Vec<String>,
    pub catalog_overrides_populated: bool,
    pub warnings: Vec<String>,
}

pub(crate) fn snapshot_pre_v14_configs(
    main_dir: &Path,
    out_dir: &Path,
) -> Result<(Option<String>, Vec<String>)> {
    let hp = HomePaths::new(main_dir);
    let op = OutPaths::new(out_dir);
    let stamp = maint_core::utc_compact_iso_stamp();
    let bak_dir = op
        .config_backups_dir()
        .join("pre-v1.4")
        .join(format!("mig-{stamp}"));
    std::fs::create_dir_all(&bak_dir).map_err(|e| MaintError::IoPath {
        path: bak_dir.clone(),
        source: e,
    })?;
    let mut backed_up_files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(hp.config_dir()) {
        for ent in rd.flatten() {
            let src = ent.path();
            if src.is_file() {
                if let Some(name) = src.file_name().and_then(|s| s.to_str()) {
                    if let Ok(raw) = std::fs::read_to_string(&src) {
                        let dst = bak_dir.join(name);
                        if write_atomic_utf8(&dst, &raw).is_ok() {
                            backed_up_files.push(name.to_owned());
                        }
                    }
                }
            }
        }
    }
    Ok((Some(bak_dir.display().to_string()), backed_up_files))
}

pub(crate) fn prepare_v14_migration(main_dir: &Path) -> Result<PreparedV14Migration> {
    let hp = HomePaths::new(main_dir);
    let legacy_files = collect_legacy_files_present(main_dir);
    let retired_keys = detect_retired_policy_keys(main_dir);
    let missing_network = !hp.network().is_file();
    let missing_logging = !hp.logging_policy().is_file();
    let migration_needed =
        !legacy_files.is_empty() || !retired_keys.is_empty() || missing_network || missing_logging;

    let mut warnings = Vec::new();
    let mut writes: Vec<(PathBuf, String)> = Vec::new();
    let removals: Vec<PathBuf> = legacy_files;

    let pol_base_raw = read_json_obj_or_empty(&hp.policy());
    let pol_local_raw = read_json_obj_or_empty(&hp.policy_local());
    let mut pol_eff_raw = pol_base_raw.clone();
    merge_json_overlay(&mut pol_eff_raw, pol_local_raw.clone());

    // 1. Synthesize clean policy.json + policy.local.json
    let pol_default_val = serde_json::to_value(Policy::default())?;
    let mut next_pol_base = pol_base_raw.clone();
    let mut next_pol_local = pol_local_raw.clone();
    for &rk in RETIRED_POLICY_ROOT_KEYS {
        if let Some(m) = next_pol_base.as_object_mut() {
            m.remove(rk);
        }
        if let Some(m) = next_pol_local.as_object_mut() {
            m.remove(rk);
        }
    }
    for val_mut in [&mut next_pol_base, &mut next_pol_local] {
        if let Some(rm) = val_mut
            .get_mut("runtime_monitoring")
            .and_then(Value::as_object_mut)
        {
            for &rk in RETIRED_RUNTIME_MON_KEYS {
                rm.remove(rk);
            }
        }
    }
    // Keep base policy.json clean of host-local leaks by moving any into policy.local.json.
    extract_host_local_from_value(&next_pol_base, &pol_default_val, &mut next_pol_local)?;
    strip_host_local_from_value(&mut next_pol_base, &pol_default_val)?;
    prune_identical_overlay(&pol_default_val, &mut next_pol_local);

    let mut merged_pol = pol_default_val.clone();
    merge_json_overlay(&mut merged_pol, next_pol_base.clone());
    merge_json_overlay(&mut merged_pol, next_pol_local.clone());
    let validated_pol: Policy = maint_core::config::parse_json_value(&merged_pol)?;
    validated_pol.validate()?;

    if hp.policy().is_file() && next_pol_base != pol_base_raw {
        let mut s = maint_core::to_pretty_json(&next_pol_base)?;
        s.push('\n');
        writes.push((hp.policy(), s));
    }
    if next_pol_local != pol_local_raw && !next_pol_local.as_object().is_some_and(Map::is_empty) {
        let mut s = maint_core::to_pretty_json(&next_pol_local)?;
        s.push('\n');
        writes.push((hp.policy_local(), s));
    }

    // 2. Synthesize network.json + network.local.json
    let existing_net_eff = if hp.network().is_file() || hp.network_local().is_file() {
        NetworkConfig::load_from_main_dir(main_dir).unwrap_or_default()
    } else {
        NetworkConfig::default()
    };
    let mut net_eff = existing_net_eff;

    let mut net_prof_val = serde_json::to_value(&net_eff.profile)?;
    if let Some(legacy_np) = pol_eff_raw.get("network_profile").cloned() {
        merge_json_overlay(&mut net_prof_val, legacy_np);
    }
    let migrated_user_rot_bytes = pol_eff_raw
        .pointer("/network_profile/user_log_rotate_bytes")
        .and_then(Value::as_u64);
    let migrated_user_keep_files = pol_eff_raw
        .pointer("/network_profile/user_log_keep_files")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());
    if let Some(m) = net_prof_val.as_object_mut() {
        m.remove("user_log_rotate_bytes");
        m.remove("user_log_keep_files");
    }
    net_eff.profile = maint_core::config::parse_json_value::<NetworkProfileCfg>(&net_prof_val)?;

    let legacy_ports_base = resolve_legacy_ports_base_path(main_dir, &pol_eff_raw);
    if legacy_ports_base.is_file() || hp.ports_config_local().is_file() {
        let p_val = merge_base_and_local(
            &legacy_ports_base,
            &hp.ports_config_local(),
            serde_json::to_value(&net_eff.ports)?,
        );
        net_eff.ports = maint_core::config::parse_json_value::<PortsConfig>(&p_val)?;
    }

    if hp.dns_doh_config().is_file() || hp.dns_doh_config_local().is_file() {
        let d_val = merge_base_and_local(
            &hp.dns_doh_config(),
            &hp.dns_doh_config_local(),
            serde_json::to_value(&net_eff.doh)?,
        );
        net_eff.doh = maint_core::config::parse_json_value::<DnsDohConfig>(&d_val)?;
    }

    if hp.network_stacks().is_file() || hp.network_stacks_local().is_file() {
        let s_val = merge_base_and_local(
            &hp.network_stacks(),
            &hp.network_stacks_local(),
            serde_json::to_value(&net_eff.stacks)?,
        );
        net_eff.stacks = maint_core::config::parse_json_value::<NetworkStacksDoc>(&s_val)?;
    }
    net_eff.validate()?;

    let mut net_base = NetworkConfig::default();
    if hp.network().is_file() {
        net_base = maint_core::config::parse_json_value(&read_json_obj_or_empty(&hp.network()))
            .unwrap_or_default();
    }
    if net_base.updated.trim().is_empty() {
        net_base.updated = now_iso_utc();
    }
    let net_base_val = serde_json::to_value(&net_base)?;
    if !hp.network().is_file() {
        let mut s = maint_core::to_pretty_json(&net_base)?;
        s.push('\n');
        writes.push((hp.network(), s));
    }
    let net_eff_val = serde_json::to_value(&net_eff)?;
    let mut net_local_val = compute_overlay_delta(&net_base_val, &net_eff_val);
    if let Some(m) = net_local_val.as_object_mut() {
        m.remove("updated");
        m.remove("schema");
    }
    if !net_local_val.as_object().is_some_and(Map::is_empty) {
        let existing_net_local = read_json_obj_or_empty(&hp.network_local());
        if net_local_val != existing_net_local || !hp.network_local().is_file() {
            let mut s = maint_core::to_pretty_json(&net_local_val)?;
            s.push('\n');
            writes.push((hp.network_local(), s));
        }
    }

    // 3. Synthesize logging-policy.json + logging-policy.local.json
    let lp_default = LoggingPolicy::default();
    let lp_default_val = serde_json::to_value(&lp_default)?;
    let mut lp_eff_val = merge_base_and_local(
        &hp.logging_policy(),
        &hp.logging_policy_local(),
        lp_default_val,
    );
    if let Some(m) = lp_eff_val.as_object_mut() {
        for &dk in DEAD_LOGGING_SHADOW_KEYS {
            m.remove(dk);
        }
        m.insert("schema".to_owned(), json!(5));
        if let Some(rb) = migrated_user_rot_bytes.filter(|&v| v > 0) {
            m.insert("daemonLogRotateBytes".to_owned(), json!(rb));
        }
        if let Some(kf) = migrated_user_keep_files.filter(|&v| v > 0) {
            m.insert("daemonLogKeepFiles".to_owned(), json!(kf));
        }
        if let Some(td_val) = pol_eff_raw.get("telemetry_digest") {
            if let Ok(td_cfg) = maint_core::config::parse_json_value::<TelemetryDigestCfg>(td_val) {
                let mut cur_td = m
                    .get("telemetryDigest")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                merge_json_overlay(&mut cur_td, serde_json::to_value(&td_cfg)?);
                m.insert("telemetryDigest".to_owned(), cur_td);
            }
        }
        if let Some(tmr) = pol_eff_raw
            .pointer("/runtime_monitoring/trend_max_rows")
            .and_then(Value::as_u64)
            .filter(|&v| v > 0)
        {
            m.insert("trendMaxRows".to_owned(), json!(tmr));
        }
        if let Some(tmi) = pol_eff_raw
            .pointer("/runtime_monitoring/trend_min_interval_sec")
            .and_then(Value::as_f64)
            .filter(|&v| v > 0.0)
        {
            m.insert("trendMinIntervalSec".to_owned(), json!(tmi));
        }
    }
    let validated_lp: LoggingPolicy = maint_core::config::parse_json_value(&lp_eff_val)?;
    validated_lp.validate()?;

    let mut next_lp_base = lp_default.clone();
    next_lp_base.updated = now_iso_utc();
    let lp_base_cmp = serde_json::to_value(&lp_default)?;
    let cur_lp_base = read_json_obj_or_empty(&hp.logging_policy());
    if !hp.logging_policy().is_file() || cur_lp_base != lp_base_cmp {
        let has_dead_or_old_schema = cur_lp_base
            .get("schema")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            < 5
            || DEAD_LOGGING_SHADOW_KEYS
                .iter()
                .any(|k| cur_lp_base.get(*k).is_some())
            || !hp.logging_policy().is_file();
        if has_dead_or_old_schema {
            let mut s = maint_core::to_pretty_json(&next_lp_base)?;
            s.push('\n');
            writes.push((hp.logging_policy(), s));
        }
    }
    let mut lp_local_val = compute_overlay_delta(&lp_base_cmp, &lp_eff_val);
    if let Some(m) = lp_local_val.as_object_mut() {
        m.remove("schema");
        m.remove("updated");
    }
    if !lp_local_val.as_object().is_some_and(Map::is_empty) {
        let cur_lp_local = read_json_obj_or_empty(&hp.logging_policy_local());
        if lp_local_val != cur_lp_local || !hp.logging_policy_local().is_file() {
            let mut s = maint_core::to_pretty_json(&lp_local_val)?;
            s.push('\n');
            writes.push((hp.logging_policy_local(), s));
        }
    }

    // 4. Synthesize sparse catalog-overrides.local.json
    let cat_ov = synthesize_catalog_overrides(main_dir, net_eff.profile.enabled, &mut warnings);
    let catalog_overrides_populated = !cat_ov.is_empty();
    if catalog_overrides_populated {
        let mut s = maint_core::to_pretty_json(&cat_ov)?;
        s.push('\n');
        writes.push((hp.catalog_overrides_local(), s));
    }

    Ok(PreparedV14Migration {
        migration_needed,
        effective_policy: validated_pol,
        effective_network: net_eff,
        writes,
        removals,
        retired_keys,
        catalog_overrides_populated,
        warnings,
    })
}

pub(crate) fn config_migrate(
    main_dir: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<MigrateReport> {
    let prep = prepare_v14_migration(main_dir)?;
    let will_persist = !dry_run && approve && prep.migration_needed;
    let mut backed_up_files = Vec::new();
    let mut backup_dir_str = None;
    let mut used_uac = false;

    if will_persist {
        let (bak_str, bak_files) = snapshot_pre_v14_configs(main_dir, out_dir)?;
        backup_dir_str = bak_str;
        backed_up_files = bak_files;
        used_uac = commit_high_il_file_ops(main_dir, "cfgmig", &prep.writes, &prep.removals, true)?;
        global_logging_policy_cache().invalidate(main_dir);
        let _ = global_config_plane_pool().force_reload(main_dir);
        let mig_op = new_op_id("cfgmig");
        let _ = maint_win32::os_env::write_maint_event(MaintEvent {
            out_dir: Some(out_dir),
            main_dir,
            component: "maint-config",
            event: "config_migrated",
            message: &format!(
                "v1.4 config consolidation: wrote={} removed={} usedUac={}",
                prep.writes.len(),
                prep.removals.len(),
                used_uac
            ),
            level: LogLevel::Info,
            op_id: &mig_op,
            data: None,
        });
    }

    Ok(MigrateReport {
        ok: true,
        migration_needed: prep.migration_needed,
        dry_run: !will_persist,
        persisted: will_persist,
        used_uac,
        requires_approve: prep.migration_needed && !will_persist,
        backup_dir: backup_dir_str,
        backed_up_files,
        written_files: prep
            .writes
            .iter()
            .map(|(p, _)| p.display().to_string())
            .collect(),
        removed_files: prep
            .removals
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        retired_keys_stripped: prep.retired_keys,
        catalog_overrides_populated: prep.catalog_overrides_populated,
        warnings: prep.warnings,
    })
}
