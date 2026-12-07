use maint_core::config::session_cfg::{
    default_agent_catalog_doc, load_agent_catalog_doc, AgentCatalogDoc,
};
use maint_core::config::{
    local_overlay_path, merge_json_overlay, DnsDohConfig, ElevationRegistry, GovernanceMatrix,
    LoggingPolicy, PortsConfig,
};
use maint_core::pool::{
    apply_json_pointer_value, global_agent_catalog_cache, global_doh_cache,
    global_elevation_registry_cache, global_governance_cache, global_logging_policy_cache,
    global_policy_pool, global_ports_cache, read_json_pointer_value, reset_config_local_overlay,
    update_config_local_overlay,
};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{is_shallow_system_root, sha256_hex_bytes, HomePaths, MaintError, Policy, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigTargetKind {
    Policy,
    LoggingPolicy,
    Ports,
    DnsDoh,
    AgentCatalog,
    GovernanceMatrix,
    ElevationRegistry,
}

impl ConfigTargetKind {
    pub const ALL: [Self; 7] = [
        Self::Policy,
        Self::LoggingPolicy,
        Self::Ports,
        Self::DnsDoh,
        Self::AgentCatalog,
        Self::GovernanceMatrix,
        Self::ElevationRegistry,
    ];

    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::LoggingPolicy => "logging_policy",
            Self::Ports => "ports",
            Self::DnsDoh => "dns_doh",
            Self::AgentCatalog => "agent_catalog",
            Self::GovernanceMatrix => "governance_matrix",
            Self::ElevationRegistry => "elevation_registry",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "policy" | "policy.json" => Ok(Self::Policy),
            "logging_policy" | "logging" | "logging-policy" | "logging-policy.json" => {
                Ok(Self::LoggingPolicy)
            }
            "ports" | "ports.json" => Ok(Self::Ports),
            "dns_doh" | "dns-doh" | "doh" | "dns-doh-config.json" => Ok(Self::DnsDoh),
            "agent_catalog" | "agent-catalog" | "agent-catalog.json" => Ok(Self::AgentCatalog),
            "governance_matrix" | "governance-matrix" | "governance-matrix.json" => {
                Ok(Self::GovernanceMatrix)
            }
            "elevation_registry" | "elevation-registry" | "elevation-registry.json" => {
                Ok(Self::ElevationRegistry)
            }
            other => Err(MaintError::InvalidConfig(format!(
                "unknown config target `{other}` (expected policy|logging_policy|ports|dns_doh|agent_catalog|governance_matrix|elevation_registry)"
            ))),
        }
    }
}

fn resolve_target_paths(main_dir: &Path, target: ConfigTargetKind) -> (PathBuf, PathBuf) {
    let hp = HomePaths::new(main_dir);
    let pol_opt = global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy);
    let base = match target {
        ConfigTargetKind::Policy => hp.policy(),
        ConfigTargetKind::LoggingPolicy => hp.logging_policy(),
        ConfigTargetKind::Ports => pol_opt.as_deref().map_or_else(
            || hp.ports_config(),
            |p| p.resolved_proxy_setup_dir_in(main_dir).join("ports.json"),
        ),
        ConfigTargetKind::DnsDoh => pol_opt.as_deref().map_or_else(
            || hp.dns_doh_config(),
            |p| {
                p.resolved_proxy_setup_dir_in(main_dir)
                    .join("dns-doh-config.json")
            },
        ),
        ConfigTargetKind::AgentCatalog => hp.agent_catalog(),
        ConfigTargetKind::GovernanceMatrix => hp.governance_matrix(),
        ConfigTargetKind::ElevationRegistry => hp.elevation_registry(),
    };
    let local = local_overlay_path(&base).unwrap_or_else(|| match target {
        ConfigTargetKind::Policy => hp.policy_local(),
        ConfigTargetKind::LoggingPolicy => hp.logging_policy_local(),
        ConfigTargetKind::Ports => hp.ports_config_local(),
        ConfigTargetKind::DnsDoh => hp.dns_doh_config_local(),
        ConfigTargetKind::AgentCatalog => hp.agent_catalog_local(),
        ConfigTargetKind::GovernanceMatrix => hp.governance_matrix_local(),
        ConfigTargetKind::ElevationRegistry => hp.elevation_registry_local(),
    });
    (base, local)
}

fn load_base_json(main_dir: &Path, target: ConfigTargetKind, base_path: &Path) -> Result<Value> {
    if base_path.is_file() {
        return read_json_no_bom(base_path);
    }
    let val = match target {
        ConfigTargetKind::Policy => serde_json::to_value(Policy::default())?,
        ConfigTargetKind::LoggingPolicy => serde_json::to_value(LoggingPolicy::default())?,
        ConfigTargetKind::Ports => serde_json::to_value(PortsConfig::default())?,
        ConfigTargetKind::DnsDoh => serde_json::to_value(DnsDohConfig::default())?,
        ConfigTargetKind::AgentCatalog => serde_json::to_value(default_agent_catalog_doc())?,
        ConfigTargetKind::GovernanceMatrix => {
            serde_json::to_value(GovernanceMatrix::default_baseline())?
        }
        ConfigTargetKind::ElevationRegistry => {
            serde_json::to_value(ElevationRegistry::default_for_capabilities(false, main_dir))?
        }
    };
    Ok(val)
}

fn load_overlay_json(local_path: &Path) -> Result<Value> {
    if local_path.is_file() {
        read_json_no_bom(local_path)
    } else {
        Ok(json!({}))
    }
}

fn validate_merged_target(
    main_dir: &Path,
    target: ConfigTargetKind,
    merged: &Value,
    prev_effective: &Value,
) -> Result<()> {
    match target {
        ConfigTargetKind::Policy => {
            let next: Policy = serde_json::from_value(merged.clone())?;
            next.validate()?;
            next.require_mutation_safelist()?;
            // Enforce immutable baseline prefixes (`C:\Windows`, `C:\Program Files`, etc.).
            if let Ok(prev) = serde_json::from_value::<Policy>(prev_effective.clone()) {
                let next_lower: BTreeSet<String> = next
                    .protected_prefixes
                    .iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .collect();
                for critical in &prev.protected_prefixes {
                    let norm = critical.trim().to_ascii_lowercase();
                    if (norm.contains("windows")
                        || norm.contains("program files")
                        || norm.contains("maintenance"))
                        && !next_lower.contains(&norm)
                    {
                        return Err(MaintError::ProtectedPath {
                            path: format!(
                                "protected_prefixes:{critical} (cannot remove via MCP/CLI config override)"
                            ),
                        });
                    }
                }
            }
            for root in &next.code_roots {
                if is_shallow_system_root(Path::new(root)) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("code_roots:{root} (unsafe shallow/system root)"),
                    });
                }
            }
        }
        ConfigTargetKind::LoggingPolicy => {
            let next: LoggingPolicy = serde_json::from_value(merged.clone())?;
            next.validate()?;
        }
        ConfigTargetKind::Ports => {
            let next: PortsConfig = serde_json::from_value(merged.clone())?;
            let mut seen_ports = BTreeSet::new();
            for (name, role) in &next.roles {
                if role.port > 0 && !seen_ports.insert(role.port) {
                    return Err(MaintError::InvalidConfig(format!(
                        "duplicate static port {} on role `{name}`",
                        role.port
                    )));
                }
            }
        }
        ConfigTargetKind::DnsDoh => {
            let next: DnsDohConfig = serde_json::from_value(merged.clone())?;
            for tmpl in [&next.template, &next.ipv6_template] {
                if !tmpl.trim().is_empty() && !tmpl.trim_start().starts_with("https://") {
                    return Err(MaintError::InvalidConfig(format!(
                        "dns_doh DoH template must start with `https://` (got `{tmpl}`)"
                    )));
                }
            }
            for ep in &next.rotation.sets {
                if !ep.template.trim().is_empty()
                    && !ep.template.trim_start().starts_with("https://")
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "dns_doh.rotation.sets `{}` template must start with `https://` (got `{}`)",
                        ep.server, ep.template
                    )));
                }
            }
        }
        ConfigTargetKind::AgentCatalog => {
            let next: AgentCatalogDoc = serde_json::from_value(merged.clone())?;
            for ad in &next.adapters {
                if ad.id.trim().is_empty() {
                    return Err(MaintError::InvalidConfig(
                        "agent_catalog.adapters[].id must not be empty".to_owned(),
                    ));
                }
                for rr in &ad.reclaim_rules {
                    if rr.id.trim().is_empty() {
                        return Err(MaintError::InvalidConfig(format!(
                            "agent_catalog.adapters[{}].reclaim_rules[].id must not be empty",
                            ad.id
                        )));
                    }
                }
            }
        }
        ConfigTargetKind::GovernanceMatrix => {
            let next: GovernanceMatrix = serde_json::from_value(merged.clone())?;
            if next.constraints.len() < 20 {
                return Err(MaintError::InvalidConfig(format!(
                    "governance_matrix must retain at least 20 baseline constraints (got {})",
                    next.constraints.len()
                )));
            }
        }
        ConfigTargetKind::ElevationRegistry => {
            let next: ElevationRegistry = serde_json::from_value(merged.clone())?;
            if let Ok(prev) = serde_json::from_value::<ElevationRegistry>(prev_effective.clone()) {
                let next_highest: BTreeSet<String> = next
                    .tiers
                    .tier1_scheduled_highest
                    .iter()
                    .map(|t| t.task_name.trim().to_ascii_lowercase())
                    .collect();
                for req in &prev.tiers.tier1_scheduled_highest {
                    let k = req.task_name.trim().to_ascii_lowercase();
                    if !k.is_empty() && !next_highest.contains(&k) {
                        return Err(MaintError::ProtectedPath {
                            path: format!(
                                "elevation_registry:{} (cannot remove existing highest-privilege task)",
                                req.task_name
                            ),
                        });
                    }
                }
            }
        }
    }
    let _ = main_dir;
    Ok(())
}

fn invalidate_target_cache(main_dir: &Path, target: ConfigTargetKind, base_path: &Path) {
    match target {
        ConfigTargetKind::Policy => {
            let _ = global_policy_pool().force_reload(main_dir);
        }
        ConfigTargetKind::LoggingPolicy => {
            global_logging_policy_cache().invalidate(main_dir);
        }
        ConfigTargetKind::Ports => {
            global_ports_cache().invalidate(base_path);
        }
        ConfigTargetKind::DnsDoh => {
            global_doh_cache().invalidate(base_path);
        }
        ConfigTargetKind::GovernanceMatrix => {
            global_governance_cache().invalidate(base_path);
        }
        ConfigTargetKind::AgentCatalog => {
            global_agent_catalog_cache().invalidate(main_dir);
        }
        ConfigTargetKind::ElevationRegistry => {
            global_elevation_registry_cache().invalidate(base_path);
        }
    }
}

const HOST_LOCAL_POLICY_KEYS: &[&str] = &[
    "dev_drive_root",
    "code_roots",
    "extra_workspace_roots",
    "workspace_aliases",
    "archive_path",
    "manual_path",
    "network_ssot_path",
];

/// Split host-bound keys out of `config\policy.json` into `config\policy.local.json` and optionally prune legacy `.bak` backups.
pub fn config_split_local(
    main_dir: &Path,
    clean_legacy_backups: bool,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let hp = HomePaths::new(main_dir);
    let cfg_dir = hp.config_dir();
    let base_p = hp.policy();
    let local_p = local_overlay_path(&base_p).unwrap_or_else(|| hp.policy_local());

    let default_val = serde_json::to_value(Policy::default())?;
    let empty_map = Map::new();
    let default_map = default_val.as_object().unwrap_or(&empty_map);

    let base_val = if base_p.is_file() {
        read_json_no_bom(&base_p)?
    } else {
        Value::Object(Map::new())
    };
    let local_val = if local_p.is_file() {
        read_json_no_bom(&local_p)?
    } else {
        Value::Object(Map::new())
    };
    let mut next_base_map = base_val.as_object().cloned().unwrap_or_default();
    let mut next_local_map = local_val.as_object().cloned().unwrap_or_default();

    let mut moved_keys: Vec<String> = Vec::new();
    let mut skipped_already_overridden: Vec<String> = Vec::new();
    for &key in HOST_LOCAL_POLICY_KEYS {
        let Some(base_entry) = next_base_map.get(key).cloned() else {
            continue;
        };
        let default_entry = default_map.get(key).cloned().unwrap_or(Value::Null);
        if base_entry == default_entry {
            continue;
        }
        let local_has_override = next_local_map
            .get(key)
            .is_some_and(|v| v != &default_entry && !v.is_null());
        if local_has_override {
            skipped_already_overridden.push(key.to_owned());
        } else {
            next_local_map.insert(key.to_owned(), base_entry);
        }
        if default_map.contains_key(key) {
            next_base_map.insert(key.to_owned(), default_entry);
        } else {
            next_base_map.remove(key);
        }
        moved_keys.push(key.to_owned());
    }

    let next_base_val = Value::Object(next_base_map);
    let next_local_val = Value::Object(next_local_map);
    let mut merged = next_base_val.clone();
    merge_json_overlay(&mut merged, next_local_val.clone());
    let validated_pol: Policy = serde_json::from_value(merged)?;
    validated_pol.validate()?;

    let mut legacy_backups_found: Vec<PathBuf> = Vec::new();
    if cfg_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&cfg_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_file() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        let low = name.to_ascii_lowercase();
                        if low.ends_with(".pre-migrate.bak") || low.ends_with(".bak") {
                            legacy_backups_found.push(p);
                        }
                    }
                }
            }
        }
    }
    legacy_backups_found.sort();

    let will_persist = !dry_run && approve;
    let base_changed = !moved_keys.is_empty();
    let local_changed = !moved_keys.is_empty() && next_local_val != local_val;
    let mut legacy_backups_removed: Vec<String> = Vec::new();
    let mut used_uac = false;

    if will_persist {
        let mut need_uac = false;
        let mut wrote_local_directly = false;
        let mut wrote_base_directly = false;
        if base_changed {
            let local_pretty = serde_json::to_string_pretty(&next_local_val)?;
            let base_pretty = serde_json::to_string_pretty(&next_base_val)?;
            // Persist local overlay before neutralizing base policy so effective host config never drops transiently.
            if local_changed || !local_p.is_file() {
                match write_atomic_utf8(&local_p, &format!("{local_pretty}\n")) {
                    Ok(()) => wrote_local_directly = true,
                    Err(MaintError::IoPath { ref source, .. })
                        if source.kind() == std::io::ErrorKind::PermissionDenied
                            && !maint_win32::is_current_process_admin() =>
                    {
                        need_uac = true;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !need_uac {
                match write_atomic_utf8(&base_p, &format!("{base_pretty}\n")) {
                    Ok(()) => wrote_base_directly = true,
                    Err(MaintError::IoPath { ref source, .. })
                        if source.kind() == std::io::ErrorKind::PermissionDenied
                            && !maint_win32::is_current_process_admin() =>
                    {
                        need_uac = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        let mut uac_remove_baks: Vec<PathBuf> = Vec::new();
        if clean_legacy_backups {
            for bak in &legacy_backups_found {
                if need_uac {
                    uac_remove_baks.push(bak.clone());
                    continue;
                }
                match std::fs::remove_file(bak) {
                    Ok(()) => legacy_backups_removed.push(bak.display().to_string()),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::PermissionDenied
                            && !maint_win32::is_current_process_admin() =>
                    {
                        need_uac = true;
                        uac_remove_baks.push(bak.clone());
                    }
                    Err(e) => {
                        return Err(MaintError::IoPath {
                            path: bak.clone(),
                            source: e,
                        });
                    }
                }
            }
        }

        if need_uac {
            let op_id = maint_core::logging::new_op_id("cfgsplit");
            let stage_dir = std::env::temp_dir().join(format!("maint_{op_id}"));
            std::fs::create_dir_all(&stage_dir).map_err(|source| MaintError::IoPath {
                path: stage_dir.clone(),
                source,
            })?;
            let mut sync_pairs: Vec<crate::uac_worker::SyncPair> = Vec::new();
            if base_changed {
                if (local_changed || !local_p.is_file()) && !wrote_local_directly {
                    let st_local = stage_dir.join("policy.local.json");
                    let local_pretty = serde_json::to_string_pretty(&next_local_val)?;
                    write_atomic_utf8(&st_local, &format!("{local_pretty}\n"))?;
                    sync_pairs.push(crate::uac_worker::SyncPair {
                        src: st_local.display().to_string(),
                        dst: local_p.display().to_string(),
                    });
                }
                if !wrote_base_directly {
                    let st_base = stage_dir.join("policy.json");
                    let base_pretty = serde_json::to_string_pretty(&next_base_val)?;
                    write_atomic_utf8(&st_base, &format!("{base_pretty}\n"))?;
                    sync_pairs.push(crate::uac_worker::SyncPair {
                        src: st_base.display().to_string(),
                        dst: base_p.display().to_string(),
                    });
                }
            }
            let plan_path = stage_dir.join("uac-plan.json");
            let plan = crate::uac_worker::UacPlan {
                schema: 2,
                op_id,
                main_dir: main_dir.display().to_string(),
                sync_pairs,
                remove_files: uac_remove_baks
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                notify_hot_reload: base_changed,
                ..Default::default()
            };
            write_atomic_utf8(&plan_path, &serde_json::to_string_pretty(&plan)?)?;
            let uac_res = crate::uac_worker::launch_uac_batch(&plan_path, 120);
            let _ = std::fs::remove_dir_all(&stage_dir);
            let done = uac_res?;
            if !done.ok {
                return Err(MaintError::ExternalCommand {
                    cmd: "uac-batch(config-split-local)".to_owned(),
                    exit_code: 1,
                    stderr: done.errors.join("; "),
                });
            }
            used_uac = true;
            for bak in &uac_remove_baks {
                if !bak.exists() {
                    legacy_backups_removed.push(bak.display().to_string());
                }
            }
        }

        if base_changed {
            let _ = global_policy_pool().force_reload(main_dir);
        }
    }

    Ok(json!({
        "ok": true,
        "dryRun": !will_persist,
        "persisted": will_persist && (base_changed || !legacy_backups_removed.is_empty()),
        "usedUac": used_uac,
        "requiresApprove": !will_persist && (base_changed || (clean_legacy_backups && !legacy_backups_found.is_empty())),
        "basePath": base_p.display().to_string(),
        "localPath": local_p.display().to_string(),
        "movedKeys": moved_keys,
        "preservedLocalKeys": skipped_already_overridden,
        "baseChanged": base_changed,
        "localChanged": local_changed,
        "cleanLegacyBackups": clean_legacy_backups,
        "legacyBackupsFound": legacy_backups_found.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "legacyBackupsRemoved": legacy_backups_removed,
    }))
}

fn compute_top_level_diff(before: &Value, after: &Value) -> Vec<Value> {
    let mut diffs = Vec::new();
    let empty = Map::new();
    let b_map = before.as_object().unwrap_or(&empty);
    let a_map = after.as_object().unwrap_or(&empty);
    let mut keys: BTreeSet<&String> = b_map.keys().collect();
    keys.extend(a_map.keys());
    for k in keys {
        let bv = b_map.get(k);
        let av = a_map.get(k);
        if bv != av {
            diffs.push(json!({
                "key": k,
                "changed": true,
                "hadBefore": bv.is_some(),
                "hasAfter": av.is_some(),
            }));
        }
    }
    diffs
}

pub(crate) fn config_inventory(main_dir: &Path) -> Result<Value> {
    let mut targets = Vec::with_capacity(ConfigTargetKind::ALL.len());
    for t in ConfigTargetKind::ALL {
        let (base_p, local_p) = resolve_target_paths(main_dir, t);
        let mut eff = load_base_json(main_dir, t, &base_p)?;
        let ov = load_overlay_json(&local_p)?;
        merge_json_overlay(&mut eff, ov);
        let eff_bytes = serde_json::to_vec(&eff).unwrap_or_default();
        let sections: Vec<String> = eff
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        targets.push(json!({
            "target": t.id(),
            "basePath": base_p.display().to_string(),
            "baseExists": base_p.is_file(),
            "localOverlayPath": local_p.display().to_string(),
            "localOverlayExists": local_p.is_file(),
            "sha256": sha256_hex_bytes(&eff_bytes),
            "sectionsCount": sections.len(),
            "topSections": sections,
            "hotReloadable": true,
        }));
    }
    Ok(json!({
        "ok": true,
        "mainDir": main_dir.display().to_string(),
        "targets": targets,
    }))
}

pub(crate) fn config_get(
    main_dir: &Path,
    target_raw: &str,
    pointer: Option<&str>,
    view: &str,
) -> Result<Value> {
    let target = ConfigTargetKind::parse(target_raw)?;
    let (base_p, local_p) = resolve_target_paths(main_dir, target);
    let root = match view.trim().to_ascii_lowercase().as_str() {
        "base" => load_base_json(main_dir, target, &base_p)?,
        "local_overlay" | "local" | "overlay" => load_overlay_json(&local_p)?,
        _ => {
            if target == ConfigTargetKind::AgentCatalog {
                serde_json::to_value(load_agent_catalog_doc(Some(main_dir))?)?
            } else {
                let mut eff = load_base_json(main_dir, target, &base_p)?;
                let ov = load_overlay_json(&local_p)?;
                merge_json_overlay(&mut eff, ov);
                eff
            }
        }
    };
    let ptr = pointer.map(str::trim).unwrap_or("");
    let val = if ptr.is_empty() {
        root
    } else {
        read_json_pointer_value(&root, ptr)
            .cloned()
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "JSON pointer `{ptr}` not found in target `{}`",
                    target.id()
                ))
            })?
    };
    Ok(json!({
        "ok": true,
        "target": target.id(),
        "view": view,
        "pointer": if ptr.is_empty() { "/" } else { ptr },
        "basePath": base_p.display().to_string(),
        "localOverlayPath": local_p.display().to_string(),
        "localOverlayExists": local_p.is_file(),
        "value": val,
    }))
}

pub(crate) fn config_patch_or_set(
    main_dir: &Path,
    target_raw: &str,
    pointer: Option<&str>,
    value: Value,
    merge_objects: bool,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let target = ConfigTargetKind::parse(target_raw)?;
    let (base_p, local_p) = resolve_target_paths(main_dir, target);
    let base_val = load_base_json(main_dir, target, &base_p)?;
    let mut prev_eff = base_val.clone();
    let prev_ov = load_overlay_json(&local_p)?;
    merge_json_overlay(&mut prev_eff, prev_ov.clone());

    let ptr = pointer.map(str::trim).unwrap_or("");
    let mut next_ov = prev_ov;
    apply_json_pointer_value(&mut next_ov, ptr, value.clone(), merge_objects)?;
    let mut next_eff = base_val;
    merge_json_overlay(&mut next_eff, next_ov);

    validate_merged_target(main_dir, target, &next_eff, &prev_eff)?;
    let diffs = compute_top_level_diff(&prev_eff, &next_eff);

    let mutated = !dry_run && approve;
    if mutated {
        if local_p.is_file() {
            let bak = local_p.with_extension("json.bak");
            if let Ok(raw) = std::fs::read_to_string(&local_p) {
                let _ = write_atomic_utf8(&bak, &raw);
            }
        }
        let norm_ptr = if ptr.is_empty() || ptr.starts_with('/') {
            ptr.to_owned()
        } else {
            format!("/{ptr}")
        };
        let _ = update_config_local_overlay(&base_p, &[(&norm_ptr, value)], merge_objects)?;
        invalidate_target_cache(main_dir, target, &base_p);
    }

    Ok(json!({
        "ok": true,
        "target": target.id(),
        "pointer": if ptr.is_empty() { "/" } else { ptr },
        "mergeObjects": merge_objects,
        "dryRun": !mutated,
        "persisted": mutated,
        "localOverlayPath": local_p.display().to_string(),
        "diffCount": diffs.len(),
        "diffs": diffs,
    }))
}

pub(crate) fn config_reset_overlay(
    main_dir: &Path,
    target_raw: &str,
    pointers: &[&str],
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let target = ConfigTargetKind::parse(target_raw)?;
    let (base_p, local_p) = resolve_target_paths(main_dir, target);
    let had_overlay = local_p.is_file();
    let mutated = !dry_run && approve;
    let changed = if mutated {
        let (_, ch) = reset_config_local_overlay(&base_p, pointers)?;
        if ch {
            invalidate_target_cache(main_dir, target, &base_p);
        }
        ch
    } else {
        had_overlay
    };
    Ok(json!({
        "ok": true,
        "action": "reset_overlay",
        "target": target.id(),
        "pointers": pointers,
        "dryRun": !mutated,
        "persisted": mutated && changed,
        "changed": changed,
        "localOverlayPath": local_p.display().to_string(),
    }))
}

pub(crate) fn config_schema_summary(main_dir: &Path, target_raw: Option<&str>) -> Result<Value> {
    let list: Vec<ConfigTargetKind> = match target_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => vec![ConfigTargetKind::parse(raw)?],
        None => ConfigTargetKind::ALL.to_vec(),
    };
    let mut entries = Vec::with_capacity(list.len());
    for t in list {
        let (base_p, local_p) = resolve_target_paths(main_dir, t);
        let base_val = load_base_json(main_dir, t, &base_p)?;
        let top_keys: Vec<Value> = base_val
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let kind = if v.is_object() {
                            "object"
                        } else if v.is_array() {
                            "array"
                        } else if v.is_boolean() {
                            "boolean"
                        } else if v.is_number() {
                            "number"
                        } else if v.is_string() {
                            "string"
                        } else {
                            "null"
                        };
                        json!({ "key": k, "type": kind })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let guards: Vec<&'static str> = match t {
            ConfigTargetKind::Policy => vec![
                "Policy::validate()",
                "require_mutation_safelist()",
                "immutable critical protected_prefixes (windows/program files/maintenance)",
                "reject shallow system code_roots",
            ],
            ConfigTargetKind::LoggingPolicy => vec!["LoggingPolicy::validate()"],
            ConfigTargetKind::Ports => vec!["unique non-zero static ports across roles"],
            ConfigTargetKind::DnsDoh => vec!["https:// prefix enforced on all DoH templates"],
            ConfigTargetKind::AgentCatalog => vec![
                "non-empty adapters[].id",
                "non-empty adapters[].reclaim_rules[].id",
            ],
            ConfigTargetKind::GovernanceMatrix => vec![">=20 baseline constraints preserved"],
            ConfigTargetKind::ElevationRegistry => {
                vec!["existing tier1_scheduled_highest tasks cannot be removed"]
            }
        };
        entries.push(json!({
            "target": t.id(),
            "basePath": base_p.display().to_string(),
            "localOverlayPath": local_p.display().to_string(),
            "topKeys": top_keys,
            "safetyGuards": guards,
        }));
    }
    Ok(json!({
        "ok": true,
        "targets": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::TempSandboxDir;

    #[test]
    fn config_patch_validates_https_probe_before_persisting() -> Result<()> {
        let sandbox = TempSandboxDir::create("maint_https_probe_config")?;
        let home = sandbox.path();
        let dir = home.join("config");
        std::fs::create_dir(&dir)?;
        let policy = Policy {
            protected_prefixes: vec![
                r"C:\Windows".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Maintenance".to_owned(),
            ],
            ..Policy::default()
        };
        std::fs::write(dir.join("policy.json"), serde_json::to_vec(&policy)?)?;
        let pointer = Some("/network_profile/https_probe");
        let overlay = dir.join("policy.local.json");
        let result = config_patch_or_set(
            home,
            "policy",
            pointer,
            json!({"enabled": true, "proxy": "192.0.2.1:8329"}),
            true,
            false,
            true,
        );
        match result {
            Err(MaintError::InvalidConfig(message))
                if message.contains("network_profile.https_probe.proxy") => {}
            Err(err) => return Err(err),
            Ok(_) => {
                return Err(MaintError::InvalidConfig(
                    "non-loopback probe proxy was accepted".to_owned(),
                ))
            }
        }
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "invalid probe patch wrote the overlay".to_owned(),
            ));
        }

        let valid = json!({
            "enabled": true,
            "proxy": "127.0.0.1:8329",
            "targets": [{"id": "media", "url": "https://media.example.org/check"}]
        });
        config_patch_or_set(home, "policy", pointer, valid.clone(), false, true, true)?;
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "probe patch dry run wrote the overlay".to_owned(),
            ));
        }
        config_patch_or_set(home, "policy", pointer, valid, true, false, true)?;
        if !Policy::load_from_main_dir(home)?
            .network_profile
            .https_probe
            .enabled
        {
            return Err(MaintError::InvalidConfig(
                "approved probe patch did not enable the probe".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn universal_config_inventory_patch_guard_and_reset_work() {
        let sb = TempSandboxDir::create("maint_ops_config").ok();
        let Some(sb) = sb else {
            return;
        };
        let home = sb.path();
        let cfg_dir = home.join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let pol = Policy {
            protected_prefixes: vec![
                r"C:\Windows".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Maintenance".to_owned(),
            ],
            ..Default::default()
        };
        assert!(std::fs::write(
            cfg_dir.join("policy.json"),
            serde_json::to_string_pretty(&pol).unwrap_or_default()
        )
        .is_ok());
        let inv = config_inventory(home);
        assert!(inv.is_ok());
        let inv_val = inv.unwrap_or(Value::Null);
        let count = inv_val
            .get("targets")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(count, 7);

        let patched = config_patch_or_set(
            home,
            "policy",
            Some("/telemetry_digest/default_window"),
            json!("rolling_14d"),
            true,
            false,
            true,
        );
        assert!(patched.is_ok());

        let got = config_get(
            home,
            "policy",
            Some("/telemetry_digest/default_window"),
            "effective",
        );
        assert!(got.is_ok());
        assert_eq!(
            got.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_14d"))
        );

        let guard_err = config_patch_or_set(
            home,
            "policy",
            Some("/protected_prefixes"),
            json!([]),
            false,
            false,
            true,
        );
        assert!(guard_err.is_err());

        let reset = config_reset_overlay(
            home,
            "policy",
            &["/telemetry_digest/default_window"],
            false,
            true,
        );
        assert!(reset.is_ok());
        let got_after = config_get(
            home,
            "policy",
            Some("/telemetry_digest/default_window"),
            "effective",
        );
        assert_eq!(
            got_after.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_7d"))
        );

        let schema = config_schema_summary(home, Some("dns_doh"));
        assert!(schema.is_ok());

        // Host keys placed in base policy.json should migrate cleanly into policy.local.json.
        let mut polluted = pol.clone();
        polluted.dev_drive_root = r"Z:\Dev".to_owned();
        polluted.code_roots = vec![r"Z:\Code".to_owned()];
        polluted.archive_path = r"Z:\Archive".to_owned();
        assert!(std::fs::write(
            cfg_dir.join("policy.json"),
            serde_json::to_string_pretty(&polluted).unwrap_or_default()
        )
        .is_ok());
        let bak_file = cfg_dir.join("policy.json.pre-migrate.bak");
        assert!(std::fs::write(&bak_file, "{}").is_ok());

        let dry_split = config_split_local(home, true, true, false);
        assert!(dry_split.is_ok());
        assert_eq!(
            dry_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(false)
        );
        assert!(bak_file.is_file());

        let app_split = config_split_local(home, true, false, true);
        assert!(app_split.is_ok());
        assert_eq!(
            app_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(!bak_file.is_file());

        let base_after = read_json_no_bom(&cfg_dir.join("policy.json")).unwrap_or(Value::Null);
        assert_eq!(
            base_after.get("dev_drive_root").and_then(Value::as_str),
            Some("")
        );
        let local_after =
            read_json_no_bom(&cfg_dir.join("policy.local.json")).unwrap_or(Value::Null);
        assert_eq!(
            local_after.get("dev_drive_root").and_then(Value::as_str),
            Some(r"Z:\Dev")
        );
    }
}
