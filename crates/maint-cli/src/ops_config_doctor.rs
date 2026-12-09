use crate::ops_config::{
    commit_high_il_file_ops, config_split_local, find_host_local_leaks_in_base,
    invalidate_target_cache, load_base_json, load_default_json, load_overlay_json,
    resolve_target_paths_with_out, validate_merged_target, write_config_backup_in_out_dir,
    ConfigTargetKind,
};
use maint_core::config::catalog::FILE_DNS_DOH_CONFIG_JSON;
use maint_core::config::{merge_json_overlay, DnsDohConfig, LoggingPolicy};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{HomePaths, OutPaths, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DEAD_LOGGING_SHADOW_KEYS: &[&str] =
    &["logDir", "reportDir", "incidentDir", "runtimeTrendMaxRows"];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorIssue {
    id: String,
    severity: &'static str,
    category: &'static str,
    path: String,
    detail: String,
    auto_fixable: bool,
    fixed: bool,
}

fn canonical_config_filenames() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "policy.json",
        "policy.local.json",
        "logging-policy.json",
        "logging-policy.local.json",
        "ports.json",
        "ports.local.json",
        "dns-doh-config.json",
        "dns-doh-config.local.json",
        "network-stacks.json",
        "network-stacks.local.json",
        "agent-catalog.json",
        "agent-catalog.local.json",
        "governance-matrix.json",
        "governance-matrix.local.json",
        "elevation-registry.json",
        "elevation-registry.local.json",
        "docs-contract.json",
    ])
}

/// Recursively remove entries from `overlay` where `overlay[k] == base[k]`.
/// Returns number of removed leaf/subtree overrides.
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

struct PendingDoctorOps {
    writes: Vec<(PathBuf, String)>,
    removals: Vec<PathBuf>,
    invalidate_targets: Vec<(ConfigTargetKind, PathBuf)>,
}

fn scan_config_dir_hygiene(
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

fn check_and_fix_dead_logging_fields(
    main_dir: &Path,
    out_dir: &Path,
    mutated: bool,
    pending: &mut PendingDoctorOps,
    issues: &mut Vec<DoctorIssue>,
) -> Result<()> {
    let hp = HomePaths::new(main_dir);
    for path in [hp.logging_policy(), hp.logging_policy_local()] {
        if !path.is_file() {
            continue;
        }
        let mut val = match read_json_no_bom::<Value>(&path) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(obj) = val.as_object_mut() else {
            continue;
        };
        let found: Vec<String> = DEAD_LOGGING_SHADOW_KEYS
            .iter()
            .filter(|k| obj.contains_key(**k))
            .map(|k| (*k).to_owned())
            .collect();
        if found.is_empty() {
            continue;
        }
        let mut scheduled = false;
        if mutated {
            for k in &found {
                obj.remove(k);
            }
            let base = if path == hp.logging_policy() {
                val.clone()
            } else {
                let mut eff = if hp.logging_policy().is_file() {
                    read_json_no_bom(&hp.logging_policy()).unwrap_or_else(|_| json!({}))
                } else {
                    serde_json::to_value(LoggingPolicy::default())?
                };
                merge_json_overlay(&mut eff, val.clone());
                eff
            };
            if let Ok(lp) = serde_json::from_value::<LoggingPolicy>(base) {
                if lp.validate().is_ok() {
                    let _ = write_config_backup_in_out_dir(out_dir, &path);
                    let pretty = serde_json::to_string_pretty(&val)?;
                    pending.writes.push((path.clone(), format!("{pretty}\n")));
                    pending
                        .invalidate_targets
                        .push((ConfigTargetKind::LoggingPolicy, hp.logging_policy()));
                    scheduled = true;
                }
            }
        }
        issues.push(DoctorIssue {
            id: format!("dead-logging-fields:{}", path.file_name().and_then(|s| s.to_str()).unwrap_or("logging")),
            severity: "warn",
            category: "dead_shadow_fields",
            path: path.display().to_string(),
            detail: format!(
                "Deprecated shadow keys {:?} are superseded by OutPaths / Policy.runtime_monitoring.",
                found
            ),
            auto_fixable: true,
            fixed: scheduled,
        });
    }
    Ok(())
}

fn check_and_fix_redundant_overlays(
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
        let prev_ov = load_overlay_json(&local_p)?;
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
            if next_ov.as_object().is_some_and(Map::is_empty) {
                pending.removals.push(local_p.clone());
            } else {
                let pretty = serde_json::to_string_pretty(&next_ov)?;
                pending
                    .writes
                    .push((local_p.clone(), format!("{pretty}\n")));
            }
            pending.invalidate_targets.push((target, base_p.clone()));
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

fn check_network_config_convergence(main_dir: &Path, issues: &mut Vec<DoctorIssue>) {
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.policy).clone())
        .unwrap_or_default();
    let cfg_dir = HomePaths::new(main_dir).config_dir();
    let ports_p = pol.resolved_ports_config_path_in(main_dir);
    if !pol.network_ssot_path.trim().is_empty() && !ports_p.starts_with(&cfg_dir) {
        issues.push(DoctorIssue {
            id: "external-ports-ssot".to_owned(),
            severity: "warn",
            category: "split_network_ssot_path",
            path: ports_p.display().to_string(),
            detail: format!(
                "network_ssot_path resolves outside `{}` ({}); migrate to `config\\ports.json` for unified control-plane management.",
                cfg_dir.display(),
                ports_p.display()
            ),
            auto_fixable: false,
            fixed: false,
        });
    }

    let setup_dir = pol.resolved_proxy_setup_dir_in(main_dir);
    let legacy_doh = setup_dir
        .join(maint_core::config::catalog::DIR_ARCHIVE)
        .join(FILE_DNS_DOH_CONFIG_JSON);
    let canonical_doh = HomePaths::new(main_dir).dns_doh_config();
    if legacy_doh.is_file() {
        let detail = if !canonical_doh.is_file() {
            format!(
                "DoH config still sits at legacy path `{}`; canonical SSOT is `{}`.",
                legacy_doh.display(),
                canonical_doh.display()
            )
        } else {
            format!(
                "Duplicate legacy `{}` exists alongside canonical `{}`.",
                legacy_doh.display(),
                canonical_doh.display()
            )
        };
        issues.push(DoctorIssue {
            id: "legacy-archive-doh-config".to_owned(),
            severity: "warn",
            category: "split_doh_ssot",
            path: legacy_doh.display().to_string(),
            detail,
            auto_fixable: false,
            fixed: false,
        });
    }

    if canonical_doh.is_file() && pol.network_profile.enabled {
        if let Ok(dc) = DnsDohConfig::load(&canonical_doh) {
            let dd = &pol.network_profile.doh_defaults;
            if !dd.server.trim().is_empty()
                && !dc.server.trim().is_empty()
                && !dd.server.trim().eq_ignore_ascii_case(dc.server.trim())
            {
                issues.push(DoctorIssue {
                    id: "doh-defaults-mismatch".to_owned(),
                    severity: "warn",
                    category: "split_doh_ssot",
                    path: canonical_doh.display().to_string(),
                    detail: format!(
                        "`dns-doh-config.json` active server `{}` differs from `policy.network_profile.doh_defaults.server` (`{}`).",
                        dc.server, dd.server
                    ),
                    auto_fixable: false,
                    fixed: false,
                });
            }
        }
    }
}

/// Audit Maint configuration hygiene across all 9 targets and optional `--fix --approve` auto-remediation.
pub(crate) fn config_doctor(
    main_dir: &Path,
    out_dir: &Path,
    fix: bool,
    approve: bool,
) -> Result<Value> {
    let mutated = fix && approve;
    let mut issues: Vec<DoctorIssue> = Vec::new();
    let mut pending = PendingDoctorOps {
        writes: Vec::new(),
        removals: Vec::new(),
        invalidate_targets: Vec::new(),
    };
    let hp = HomePaths::new(main_dir);
    let op = OutPaths::new(out_dir);

    scan_config_dir_hygiene(
        &hp.config_dir(),
        &canonical_config_filenames(),
        out_dir,
        mutated,
        &mut pending,
        &mut issues,
    );
    scan_config_dir_hygiene(
        &op.config_dir(),
        &BTreeSet::from(["third-party-extensions.json"]),
        out_dir,
        mutated,
        &mut pending,
        &mut issues,
    );

    let leaks = find_host_local_leaks_in_base(main_dir)?;
    let mut split_used_uac = false;
    if !leaks.is_empty() {
        let mut fixed = false;
        if mutated {
            let rep = config_split_local(main_dir, false, true)?;
            fixed = rep
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            split_used_uac = rep.get("usedUac").and_then(Value::as_bool).unwrap_or(false);
        }
        issues.push(DoctorIssue {
            id: "base-policy-host-leaks".to_owned(),
            severity: "warn",
            category: "base_host_leak",
            path: hp.policy().display().to_string(),
            detail: format!(
                "Base policy.json holds host-local pointers {:?}; run `maint config split-local --approve`.",
                leaks
            ),
            auto_fixable: true,
            fixed,
        });
    }

    check_and_fix_dead_logging_fields(main_dir, out_dir, mutated, &mut pending, &mut issues)?;
    check_and_fix_redundant_overlays(main_dir, out_dir, mutated, &mut pending, &mut issues)?;
    check_network_config_convergence(main_dir, &mut issues);

    let root_service_log = main_dir.join("service.log");
    if root_service_log.is_file() {
        let mut scheduled = false;
        if mutated {
            let dest = op.logs_dir().join("service.log.migrated");
            if let Ok(raw) = std::fs::read_to_string(&root_service_log) {
                let _ = std::fs::create_dir_all(op.logs_dir());
                if write_atomic_utf8(&dest, &raw).is_ok() {
                    pending.removals.push(root_service_log.clone());
                    scheduled = true;
                }
            }
        }
        issues.push(DoctorIssue {
            id: "root-service-log".to_owned(),
            severity: "info",
            category: "root_clutter",
            path: root_service_log.display().to_string(),
            detail: format!(
                "Legacy `service.log` at home root should sit under `{}`.",
                op.logs_dir().display()
            ),
            auto_fixable: true,
            fixed: scheduled,
        });
    }

    let used_uac = if mutated {
        let uac =
            commit_high_il_file_ops(main_dir, "cfgdoc", &pending.writes, &pending.removals, true)?;
        for (target, base_p) in &pending.invalidate_targets {
            invalidate_target_cache(main_dir, *target, base_p);
        }
        uac || split_used_uac
    } else {
        false
    };

    let fixed_count = issues.iter().filter(|i| i.fixed).count();
    let remaining_count = issues.iter().filter(|i| !i.fixed).count();
    let auto_fixable_remaining = issues.iter().filter(|i| !i.fixed && i.auto_fixable).count();

    Ok(json!({
        "ok": remaining_count == 0,
        "fixRequested": fix,
        "dryRun": !mutated,
        "persisted": mutated && fixed_count > 0,
        "usedUac": used_uac,
        "issueCount": issues.len(),
        "fixedCount": fixed_count,
        "remainingCount": remaining_count,
        "autoFixableRemaining": auto_fixable_remaining,
        "configBackupsDir": op.config_backups_dir().display().to_string(),
        "issues": issues,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::{Policy, TempSandboxDir};

    #[test]
    fn doctor_detects_and_fixes_stale_bak_dead_fields_and_redundant_overlays() {
        let Ok(sb) = TempSandboxDir::create("maint_config_doctor") else {
            return;
        };
        let home = sb.path().join("home");
        let out = sb.path().join("out");
        let cfg = home.join("config");
        assert!(std::fs::create_dir_all(&cfg).is_ok());
        assert!(std::fs::create_dir_all(out.join("config")).is_ok());

        assert!(std::fs::write(
            cfg.join("policy.json"),
            serde_json::to_vec(&Policy::default()).unwrap_or_default()
        )
        .is_ok());
        assert!(std::fs::write(cfg.join("policy.local.json.bak"), "{}").is_ok());
        assert!(std::fs::write(
            cfg.join("logging-policy.json"),
            r#"{"schema":4,"logDir":"C:\\Old\\Logs","minLevel":"INFO"}"#,
        )
        .is_ok());
        assert!(std::fs::write(
            cfg.join("logging-policy.local.json"),
            r#"{"minLevel":"INFO","distill":{"adjacentDays":3}}"#,
        )
        .is_ok());
        assert!(std::fs::write(
            cfg.join("dns-doh-config.json"),
            serde_json::to_vec(&DnsDohConfig::default()).unwrap_or_default()
        )
        .is_ok());
        assert!(std::fs::write(home.join("service.log"), "old log\n").is_ok());

        let dry = config_doctor(&home, &out, true, false).unwrap_or(Value::Null);
        assert_eq!(dry.get("dryRun").and_then(Value::as_bool), Some(true));
        assert!(dry.get("issueCount").and_then(Value::as_u64).unwrap_or(0) >= 3);

        let fixed = config_doctor(&home, &out, true, true).unwrap_or(Value::Null);
        assert_eq!(fixed.get("persisted").and_then(Value::as_bool), Some(true));
        assert!(!cfg.join("policy.local.json.bak").exists());
        assert!(!home.join("service.log").exists());
        assert!(!cfg.join("logging-policy.local.json").exists());
        let lp_after =
            read_json_no_bom::<Value>(&cfg.join("logging-policy.json")).unwrap_or(Value::Null);
        assert!(lp_after.get("logDir").is_none());

        let clean = config_doctor(&home, &out, false, false).unwrap_or(Value::Null);
        assert_eq!(clean.get("ok").and_then(Value::as_bool), Some(true));
    }
}
