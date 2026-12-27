use crate::config::{
    ConfigTargetKind, FILE_GOVERNANCE_PROFILE_JSON, FILE_GOVERNANCE_PROFILE_LOCAL_JSON,
    FILE_INTEGRATIONS_JSON, FILE_INTEGRATIONS_LOCAL_JSON, load_base_json, load_default_json,
    load_overlay_json, resolve_target_paths_with_out, validate_merged_target,
    write_config_backup_in_out_dir,
};
use maint_core::config::catalog::{
    FILE_CATALOG_OVERRIDES_LOCAL_JSON, FILE_DOCS_CONTRACT_JSON, FILE_LOGGING_POLICY_JSON,
    FILE_LOGGING_POLICY_LOCAL_JSON, FILE_NETWORK_JSON, FILE_NETWORK_LOCAL_JSON, FILE_POLICY_JSON,
    FILE_POLICY_LOCAL_JSON,
};
use maint_core::config::merge_json_overlay;
use maint_core::config_plane::global_config_plane_pool;
use maint_core::{HomePaths, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DoctorIssue {
    pub id: String,
    pub severity: &'static str,
    pub category: &'static str,
    pub path: String,
    pub detail: String,
    pub auto_fixable: bool,
    pub fixed: bool,
}

pub(super) struct PendingDoctorOps {
    pub writes: Vec<(PathBuf, String)>,
    pub removals: Vec<PathBuf>,
    pub invalidate_targets: Vec<(ConfigTargetKind, PathBuf)>,
}

pub(super) fn canonical_config_filenames() -> BTreeSet<&'static str> {
    BTreeSet::from([
        FILE_POLICY_JSON,
        FILE_POLICY_LOCAL_JSON,
        FILE_NETWORK_JSON,
        FILE_NETWORK_LOCAL_JSON,
        FILE_LOGGING_POLICY_JSON,
        FILE_LOGGING_POLICY_LOCAL_JSON,
        FILE_CATALOG_OVERRIDES_LOCAL_JSON,
        FILE_GOVERNANCE_PROFILE_JSON,
        FILE_GOVERNANCE_PROFILE_LOCAL_JSON,
        FILE_DOCS_CONTRACT_JSON,
        FILE_INTEGRATIONS_JSON,
        FILE_INTEGRATIONS_LOCAL_JSON,
    ])
}

fn prune_identical_overlay_nodes(base: &Value, overlay: &mut Value) -> usize {
    let (Some(b_obj), Some(o_obj)) = (base.as_object(), overlay.as_object_mut()) else {
        return 0;
    };
    let mut removed = 0usize;
    let keys: Vec<String> = o_obj.keys().cloned().collect();
    for k in keys {
        let Some(b_val) = b_obj.get(&k) else {
            continue;
        };
        let remove_whole = match o_obj.get_mut(&k) {
            Some(o_val) if o_val == b_val => true,
            Some(o_val) if o_val.is_object() && b_val.is_object() => {
                removed += prune_identical_overlay_nodes(b_val, o_val);
                o_val.as_object().is_some_and(Map::is_empty)
            }
            _ => false,
        };
        if remove_whole {
            o_obj.remove(&k);
            removed += 1;
        }
    }
    removed
}

pub(super) fn scan_config_dir_hygiene(
    dir: &Path,
    allowed: &BTreeSet<&str>,
    out_dir: &Path,
    mutated: bool,
    pending: &mut PendingDoctorOps,
    issues: &mut Vec<DoctorIssue>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".bak") || lower.ends_with(".old-sync") || lower.ends_with(".tmp-sync") {
            let mut scheduled = false;
            if mutated
                && (!lower.ends_with(".bak")
                    || write_config_backup_in_out_dir(out_dir, &p).is_some())
            {
                pending.removals.push(p.clone());
                scheduled = true;
            }
            issues.push(DoctorIssue {
                id: format!("stale-backup:{name}"),
                severity: "warn",
                category: "stale_bak_in_config_dir",
                path: p.display().to_string(),
                detail: format!(
                    "Backup/temp artifact `{name}` belongs under `<out_dir>\\backups\\config`, not `{}`.",
                    dir.display()
                ),
                auto_fixable: true,
                fixed: scheduled,
            });
            continue;
        }
        if !allowed.contains(lower.as_str()) {
            issues.push(DoctorIssue {
                id: format!("unmanaged-file:{name}"),
                severity: "info",
                category: "unmanaged_config_files",
                path: p.display().to_string(),
                detail: format!("Unregistered config file `{name}` in `{}`.", dir.display()),
                auto_fixable: false,
                fixed: false,
            });
        }
    }
}

pub(super) fn check_and_fix_redundant_overlays(
    main_dir: &Path,
    out_dir: &Path,
    mutated: bool,
    pending: &mut PendingDoctorOps,
    issues: &mut Vec<DoctorIssue>,
) -> Result<()> {
    for target in ConfigTargetKind::ALL {
        if !target.has_local_overlay() {
            continue;
        }
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, out_dir, target);
        if !local_p.is_file() {
            continue;
        }
        let base_val = load_base_json(main_dir, target, &base_p)?;
        let mut eff_base = load_default_json(main_dir, target)?;
        merge_json_overlay(&mut eff_base, base_val);
        let prev_ov =
            if let Some((_, staged)) = pending.writes.iter().rev().find(|(p, _)| p == &local_p) {
                maint_core::from_json_bytes::<Value>(staged.as_bytes())?
            } else {
                load_overlay_json(&local_p)?
            };
        let mut prev_eff = eff_base.clone();
        merge_json_overlay(&mut prev_eff, prev_ov.clone());

        let mut next_ov = prev_ov;
        let pruned = prune_identical_overlay_nodes(&eff_base, &mut next_ov);
        if pruned == 0 {
            continue;
        }
        let mut next_eff = eff_base;
        merge_json_overlay(&mut next_eff, next_ov.clone());
        let semantics_unchanged = prev_eff == next_eff
            && validate_merged_target(main_dir, target, &next_eff, &prev_eff).is_ok();

        let mut scheduled = false;
        if mutated && semantics_unchanged {
            let _ = write_config_backup_in_out_dir(out_dir, &local_p);
            pending.writes.retain(|(p, _)| p != &local_p);
            if next_ov.as_object().is_some_and(Map::is_empty) {
                pending.removals.push(local_p.clone());
            } else {
                let pretty = maint_core::to_pretty_json(&next_ov)?;
                pending
                    .writes
                    .push((local_p.clone(), format!("{pretty}\n")));
            }
            pending.invalidate_targets.push((target, base_p));
            scheduled = true;
        }
        issues.push(DoctorIssue {
            id: format!("redundant-overlay:{}", target.id()),
            severity: "info",
            category: "redundant_local_override",
            path: local_p.display().to_string(),
            detail: format!(
                "{} redundant overlay key(s) in `{}` match the base config value cleanly.",
                pruned,
                local_p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("local")
            ),
            auto_fixable: semantics_unchanged,
            fixed: scheduled,
        });
    }
    Ok(())
}

pub(super) fn check_network_config_convergence(main_dir: &Path, issues: &mut Vec<DoctorIssue>) {
    let net_cfg = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();

    if net_cfg.profile.enabled && net_cfg.has_doh_configured() {
        let dd = &net_cfg.profile.doh_defaults;
        if !dd.server.trim().is_empty()
            && !net_cfg.doh.server.trim().is_empty()
            && !dd
                .server
                .trim()
                .eq_ignore_ascii_case(net_cfg.doh.server.trim())
        {
            issues.push(DoctorIssue {
                id: "doh-defaults-mismatch".to_owned(),
                severity: "warn",
                category: "split_doh_ssot",
                path: HomePaths::new(main_dir).network().display().to_string(),
                detail: format!(
                    "`network.doh.server` (`{}`) differs from `network.profile.doh_defaults.server` (`{}`).",
                    net_cfg.doh.server, dd.server
                ),
                auto_fixable: false,
                fixed: false,
            });
        }
    }
}
