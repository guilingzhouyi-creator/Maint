use super::dto::{ConfigMigrateReply, MigratedFileEntry};
use super::infra::{commit_high_il_file_ops, write_config_backup_in_out_dir};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::config::catalog::{
    FILE_DOCS_CONTRACT_DOT_JSON, FILE_DOCS_CONTRACT_JSON, FILE_LOGGING_POLICY_JSON,
    FILE_LOGGING_POLICY_LOCAL_JSON, FILE_NETWORK_JSON, FILE_NETWORK_LOCAL_JSON, FILE_POLICY_JSON,
    FILE_POLICY_LOCAL_JSON,
};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::read_json_no_bom;
use maint_core::{AccessTier, Result, to_json_value};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

const DEAD_LOGGING_LEGACY_KEYS: &[&str] =
    &["logDir", "reportDir", "incidentDir", "runtimeTrendMaxRows"];

fn rename_key_if_absent(obj: &mut Map<String, Value>, old_key: &str, new_key: &str) -> bool {
    let Some(val) = obj.remove(old_key) else {
        return false;
    };
    obj.entry(new_key.to_owned()).or_insert(val);
    true
}

fn map_legacy_action_tier(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "T0_READ_ONLY" => Some("read_only"),
        "T1_USER_AUTO_SAFE" => Some("reversible_local"),
        "T2_ELEVATED_SYSTEM" => Some("elevated_system"),
        "T3_ELEVATED_BATCH" => Some("elevated_batch"),
        _ => None,
    }
}

fn migrate_rule_action_tiers(
    obj: &mut Map<String, Value>,
    section: &str,
    changes: &mut Vec<String>,
) {
    let Some(arr) = obj.get_mut(section).and_then(Value::as_array_mut) else {
        return;
    };
    let mut updated = 0usize;
    for item in arr {
        let Some(rec) = item.as_object_mut() else {
            continue;
        };
        if let Some(old_tier) = rec.get("actionTier").and_then(Value::as_str)
            && let Some(new_tier) = map_legacy_action_tier(old_tier)
        {
            rec.insert("actionTier".to_owned(), Value::String(new_tier.to_owned()));
            updated += 1;
        }
    }
    if updated > 0 {
        changes.push(format!("{section}.actionTier:legacy->{updated}_updated"));
    }
}

fn migrate_governance_profile_value(val: &mut Value) -> Vec<String> {
    let mut changes = Vec::new();
    let Some(obj) = val.as_object_mut() else {
        return changes;
    };
    if obj.get("schemaVersion").and_then(Value::as_u64) == Some(4) {
        obj.insert("schemaVersion".to_owned(), Value::from(5u32));
        changes.push("schemaVersion:4->5".to_owned());
    }
    changes
}

fn migrate_policy_value(val: &mut Value, is_base: bool) -> Vec<String> {
    let mut changes = Vec::new();
    let Some(obj) = val.as_object_mut() else {
        return changes;
    };
    if is_base
        && obj
            .get("version")
            .and_then(Value::as_str)
            .is_some_and(|v| v.trim().starts_with("4."))
    {
        obj.insert("version".to_owned(), Value::String("5.0.0".to_owned()));
        changes.push("version:4.x->5.0.0".to_owned());
    }
    if let Some(th) = obj.get_mut("thresholds").and_then(Value::as_object_mut) {
        for (old_k, new_k) in [
            ("a1_days", "temp_file_retention_days"),
            ("m1_healthy_gb", "system_volume_free_healthy_gib"),
            ("m1_critical_gb", "system_volume_free_critical_gib"),
            ("r_healthy_gb", "workspace_volume_free_healthy_gib"),
            (
                "a1_triage_cleanable_trigger_mb",
                "triage_cleanable_trigger_mib",
            ),
        ] {
            if rename_key_if_absent(th, old_k, new_k) {
                changes.push(format!("thresholds.{old_k}->{new_k}"));
            }
        }
    }
    if let Some(dp) = obj
        .get_mut("deploy_pipeline")
        .and_then(Value::as_object_mut)
        && rename_key_if_absent(dp, "elevated_nvidia_paths", "elevated_gpu_cache_paths")
    {
        changes.push("deploy_pipeline.elevated_nvidia_paths->elevated_gpu_cache_paths".to_owned());
    }
    if let Some(mcp) = obj.get_mut("mcp").and_then(Value::as_object_mut) {
        rename_key_if_absent(mcp, "exposure_profile", "profile");
        if let Some(prof) = mcp
            .get("profile")
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_owned)
        {
            let mapped = match prof.as_str() {
                "minimal" => Some("core"),
                "all" => Some("full"),
                _ => None,
            };
            if let Some(next_prof) = mapped {
                mcp.insert("profile".to_owned(), Value::String(next_prof.to_owned()));
                changes.push(format!("mcp.profile:{prof}->{next_prof}"));
            }
        }
    }
    migrate_rule_action_tiers(obj, "registered_rules", &mut changes);
    migrate_rule_action_tiers(obj, "registered_autogc_paths", &mut changes);
    changes
}

fn migrate_logging_value(val: &mut Value) -> Vec<String> {
    let mut changes = Vec::new();
    let Some(obj) = val.as_object_mut() else {
        return changes;
    };
    for &dead in DEAD_LOGGING_LEGACY_KEYS {
        if obj.remove(dead).is_some() {
            changes.push(format!("removed:{dead}"));
        }
    }
    if let Some(td) = obj
        .get_mut("telemetryDigest")
        .and_then(Value::as_object_mut)
        && let Some(win) = td
            .get("default_window")
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_owned)
    {
        let mapped = match win.as_str() {
            "24h" => Some("rolling_24h"),
            "7d" => Some("rolling_7d"),
            "14d" => Some("rolling_14d"),
            "30d" => Some("rolling_30d"),
            _ => None,
        };
        if let Some(next_win) = mapped {
            td.insert(
                "default_window".to_owned(),
                Value::String(next_win.to_owned()),
            );
            changes.push(format!("telemetryDigest.default_window:{win}->{next_win}"));
        }
    }
    changes
}

fn migrate_network_value(val: &mut Value) -> Vec<String> {
    let mut changes = Vec::new();
    let Some(obj) = val.as_object_mut() else {
        return changes;
    };
    if let Some(prof) = obj.get_mut("profile").and_then(Value::as_object_mut)
        && rename_key_if_absent(prof, "lkg_generations", "last_known_good_generations")
    {
        changes.push("profile.lkg_generations->last_known_good_generations".to_owned());
    }
    changes
}

/// Standalone one-shot offline converter migrating a v4 config directory JSON file set
/// to canonical v5 filenames & keys with backup snapshots under `<out_dir>/backups/config`.
pub fn config_migrate_v4_to_v5(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    config_dir_override: Option<&Path>,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let out_dir = resolve_out_dir_from_home(main_dir, out_dir_override);
    let cfg_dir = config_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| maint_core::HomePaths::new(main_dir).config_dir());

    let mut writes: Vec<(PathBuf, String)> = Vec::new();
    let mut removals: Vec<PathBuf> = Vec::new();
    let mut migrated_files: Vec<MigratedFileEntry> = Vec::new();
    let mut backups: Vec<String> = Vec::new();
    let mutated = !dry_run && approve;

    type PolicyMigrator = fn(&mut Value, bool) -> Vec<String>;
    let candidates: [(&str, bool, PolicyMigrator); 2] = [
        (FILE_POLICY_JSON, true, migrate_policy_value),
        (FILE_POLICY_LOCAL_JSON, false, migrate_policy_value),
    ];
    for (name, is_base, migrator) in candidates {
        let p = cfg_dir.join(name);
        if p.is_file() {
            let mut val: Value = read_json_no_bom(&p)?;
            let changes = migrator(&mut val, is_base);
            if !changes.is_empty() {
                if mutated && let Some(b) = write_config_backup_in_out_dir(&out_dir, &p) {
                    backups.push(b.display().to_string());
                }
                let pretty = format!("{}\n", maint_core::to_pretty_json(&val)?);
                writes.push((p.clone(), pretty));
                migrated_files.push(MigratedFileEntry {
                    path: p.display().to_string(),
                    changes,
                });
            }
        }
    }

    for name in [FILE_LOGGING_POLICY_JSON, FILE_LOGGING_POLICY_LOCAL_JSON] {
        let p = cfg_dir.join(name);
        if p.is_file() {
            let mut val: Value = read_json_no_bom(&p)?;
            let changes = migrate_logging_value(&mut val);
            if !changes.is_empty() {
                if mutated && let Some(b) = write_config_backup_in_out_dir(&out_dir, &p) {
                    backups.push(b.display().to_string());
                }
                let pretty = format!("{}\n", maint_core::to_pretty_json(&val)?);
                writes.push((p.clone(), pretty));
                migrated_files.push(MigratedFileEntry {
                    path: p.display().to_string(),
                    changes,
                });
            }
        }
    }

    for name in [FILE_NETWORK_JSON, FILE_NETWORK_LOCAL_JSON] {
        let p = cfg_dir.join(name);
        if p.is_file() {
            let mut val: Value = read_json_no_bom(&p)?;
            let changes = migrate_network_value(&mut val);
            if !changes.is_empty() {
                if mutated && let Some(b) = write_config_backup_in_out_dir(&out_dir, &p) {
                    backups.push(b.display().to_string());
                }
                let pretty = format!("{}\n", maint_core::to_pretty_json(&val)?);
                writes.push((p.clone(), pretty));
                migrated_files.push(MigratedFileEntry {
                    path: p.display().to_string(),
                    changes,
                });
            }
        }
    }

    for name in [
        super::targets::FILE_GOVERNANCE_PROFILE_JSON,
        super::targets::FILE_GOVERNANCE_PROFILE_LOCAL_JSON,
    ] {
        let p = cfg_dir.join(name);
        if p.is_file() {
            let mut val: Value = read_json_no_bom(&p)?;
            let changes = migrate_governance_profile_value(&mut val);
            if !changes.is_empty() {
                if mutated && let Some(b) = write_config_backup_in_out_dir(&out_dir, &p) {
                    backups.push(b.display().to_string());
                }
                let pretty = format!("{}\n", maint_core::to_pretty_json(&val)?);
                writes.push((p.clone(), pretty));
                migrated_files.push(MigratedFileEntry {
                    path: p.display().to_string(),
                    changes,
                });
            }
        }
    }

    let legacy_docs = cfg_dir.join(FILE_DOCS_CONTRACT_DOT_JSON);
    let canon_docs = cfg_dir.join(FILE_DOCS_CONTRACT_JSON);
    if legacy_docs.is_file() && !canon_docs.is_file() {
        let val: Value = read_json_no_bom(&legacy_docs)?;
        if mutated && let Some(b) = write_config_backup_in_out_dir(&out_dir, &legacy_docs) {
            backups.push(b.display().to_string());
        }
        let pretty = format!("{}\n", maint_core::to_pretty_json(&val)?);
        writes.push((canon_docs.clone(), pretty));
        removals.push(legacy_docs);
        migrated_files.push(MigratedFileEntry {
            path: canon_docs.display().to_string(),
            changes: vec![format!(
                "rename:{FILE_DOCS_CONTRACT_DOT_JSON}->{FILE_DOCS_CONTRACT_JSON}"
            )],
        });
    }

    let has_changes = !writes.is_empty() || !removals.is_empty();
    let mut used_uac = false;
    if mutated && has_changes {
        let _receipt = authorize_ops_mutation_req(
            main_dir,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "config.migrate",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        used_uac = commit_high_il_file_ops(main_dir, "cfgmig5", &writes, &removals, true)?;
        let _ = global_config_plane_pool().force_reload(main_dir);
    }

    let migrated_count = migrated_files.len();
    Ok(to_json_value(ConfigMigrateReply {
        ok: true,
        action: "migrate_v4_to_v5",
        config_dir: cfg_dir.display().to_string(),
        dry_run: !mutated,
        persisted: mutated && has_changes,
        used_uac,
        migrated_count,
        migrated_files,
        backups,
    })?)
}
