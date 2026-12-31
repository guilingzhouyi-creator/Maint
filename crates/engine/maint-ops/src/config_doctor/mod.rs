mod checks;

use self::checks::{
    DoctorIssue, PendingDoctorOps, canonical_config_filenames, check_and_fix_redundant_overlays,
    check_network_config_convergence, scan_config_dir_hygiene,
};
use crate::config::{
    ConfigTargetKind, commit_high_il_file_ops, config_split_local, find_all_host_local_leaks,
    invalidate_target_cache,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::config::catalog::FILE_THIRD_PARTY_EXTENSIONS_JSON;
use maint_core::config_plane::global_config_plane_pool;
use maint_core::sync::write_atomic_utf8;
use maint_core::{AccessTier, HomePaths, OutPaths, Result};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

/// Audit Maint configuration hygiene across all 8 canonical targets with optional `--fix --approve` remediation.
pub fn config_doctor(main_dir: &Path, out_dir: &Path, fix: bool, approve: bool) -> Result<Value> {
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
        &BTreeSet::from([FILE_THIRD_PARTY_EXTENSIONS_JSON]),
        out_dir,
        mutated,
        &mut pending,
        &mut issues,
    );

    let leak_reports = find_all_host_local_leaks(main_dir)?;
    let mut split_used_uac = false;
    for leak in leak_reports {
        if leak.target == ConfigTargetKind::Policy {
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
                path: leak.path.display().to_string(),
                detail: format!(
                    "Base policy.json holds host-local pointers {:?}; run `maint config split-local --approve`.",
                    leak.pointers
                ),
                auto_fixable: true,
                fixed,
            });
        } else {
            issues.push(DoctorIssue {
                id: format!("base-{}-host-leaks", leak.target.id()),
                severity: "warn",
                category: "base_host_leak",
                path: leak.path.display().to_string(),
                detail: format!(
                    "Base `{}` holds host-local pointers {:?}; move them into the `.local.json` overlay.",
                    leak.target.id(),
                    leak.pointers
                ),
                auto_fixable: false,
                fixed: false,
            });
        }
    }

    check_and_fix_redundant_overlays(main_dir, out_dir, mutated, &mut pending, &mut issues)?;
    check_network_config_convergence(main_dir, &mut issues);

    if let Ok(snap) = global_config_plane_pool().snapshot_for(main_dir) {
        let decl_rules: Vec<maint_core::config::DeclarativeConstraintRule> = snap
            .catalog_overrides
            .governance_matrix
            .as_ref()
            .map(|gm| gm.declarative_rules.clone())
            .unwrap_or_default();
        let conflict_rep = maint_governance::analyze_policy_conflicts(&snap.policy, &decl_rules);
        for f in conflict_rep.findings {
            issues.push(DoctorIssue {
                id: format!("policy-conflict:{}", f.code),
                severity: if f.severity == "ERROR" {
                    "error"
                } else {
                    "warn"
                },
                category: "governance_policy_conflict",
                path: f.pointer,
                detail: f.message,
                auto_fixable: false,
                fixed: false,
            });
        }
    }

    let root_service_log = main_dir.join(maint_core::config::catalog::FILE_SERVICE_LOG);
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
        if !pending.writes.is_empty() || !pending.removals.is_empty() {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "config.doctor_fix",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
        }
        let uac =
            commit_high_il_file_ops(main_dir, "cfgdoc", &pending.writes, &pending.removals, true)?;
        for (target, base_p) in &pending.invalidate_targets {
            invalidate_target_cache(main_dir, *target, base_p);
        }
        let _ = global_config_plane_pool().force_reload(main_dir);
        uac || split_used_uac
    } else {
        false
    };

    let fixed_count = issues.iter().filter(|i| i.fixed).count();
    let remaining_count = issues.iter().filter(|i| !i.fixed).count();
    let auto_fixable_remaining = issues.iter().filter(|i| !i.fixed && i.auto_fixable).count();

    let ledger_max_rows = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy.governance_runtime.resolved_ledger_max_rows())
        .unwrap_or(maint_core::config::catalog::MAX_GOVERNANCE_LEDGER_ROWS);
    let gov_summary =
        maint_governance::verify_chain_with_merkle_and_max_rows(out_dir, ledger_max_rows);
    let unconsumed_permits_dropped = maint_governance::unconsumed_dropped_count();
    Ok(json!({
        "ok": remaining_count == 0 && gov_summary.chain.ok,
        "fixRequested": fix,
        "dryRun": !mutated,
        "persisted": mutated && fixed_count > 0,
        "usedUac": used_uac,
        "issueCount": issues.len(),
        "fixedCount": fixed_count,
        "remainingCount": remaining_count,
        "autoFixableRemaining": auto_fixable_remaining,
        "configBackupsDir": op.config_backups_dir().display().to_string(),
        "governanceLedger": gov_summary,
        "unconsumedPermitsDropped": unconsumed_permits_dropped,
        "issues": issues,
    }))
}
