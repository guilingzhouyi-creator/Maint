use super::UnifiedReclaimExecItem;
use super::adapters::ReclaimCandidateItem;
use maint_core::config::catalog::{ACTION_KIND_QUARANTINE_CLEAN, RULE_SESSION_ORPHAN_WAL};
use maint_core::config::{OutPaths, Policy};
use maint_core::logging::{LogLevel, MaintEvent, write_maint_event};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct QuarantineOutcome {
    pub executed_count: usize,
    pub executed_mb: f64,
    pub executed_items: Vec<UnifiedReclaimExecItem>,
    pub receipt_path: Option<PathBuf>,
    pub skipped_by_reason: BTreeMap<String, usize>,
}

fn bump_skip(map: &mut BTreeMap<String, usize>, reason: &str) {
    *map.entry(reason.to_owned()).or_insert(0) += 1;
}

pub(super) fn format_skipped_summary(skipped: &BTreeMap<String, usize>) -> Option<String> {
    if skipped.is_empty() {
        return None;
    }
    let total: usize = skipped.values().sum();
    let parts: Vec<String> = skipped.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Some(format!(
        "skipped {total} reclaim candidate(s): {}",
        parts.join(", ")
    ))
}

fn purge_expired_session_quarantines(q_base: &Path, ttl_days: u32) {
    let keep_secs = u64::from(ttl_days.max(1)) * 86_400;
    let Ok(rd) = std::fs::read_dir(q_base) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.starts_with("session-clean-") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        let Ok(mt) = meta.modified() else { continue };
        if mt.elapsed().is_ok_and(|d| d.as_secs() >= keep_secs) {
            let _ = std::fs::remove_dir_all(ent.path());
        }
    }
}

pub(super) fn matches_session_filters(
    agent: &str,
    rule_id: &str,
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
) -> bool {
    if !target_agents.is_empty()
        && !target_agents
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case(agent))
    {
        return false;
    }
    if !include_rules.is_empty()
        && !include_rules.iter().any(|r| {
            rule_id
                .to_ascii_lowercase()
                .contains(&r.trim().to_ascii_lowercase())
        })
    {
        return false;
    }
    if exclude_rules.iter().any(|r| {
        rule_id
            .to_ascii_lowercase()
            .contains(&r.trim().to_ascii_lowercase())
    }) {
        return false;
    }
    true
}

/// Verify `src` is a regular, non-symlink SQLite `-wal`/`-shm` sidecar whose parent DB is confirmed absent.
#[must_use]
pub fn is_verified_orphan_wal_sidecar(src: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(src) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let suffix_len = if lower.ends_with(".db-wal")
        || lower.ends_with(".db-shm")
        || lower.ends_with(".sqlite-wal")
        || lower.ends_with(".sqlite-shm")
        || lower.ends_with(".sqlite3-wal")
        || lower.ends_with(".sqlite3-shm")
    {
        4
    } else {
        return false;
    };
    let parent_name = &name[..name.len() - suffix_len];
    let parent_db = src.with_file_name(parent_name);
    matches!(parent_db.try_exists(), Ok(false))
}

/// Narrow opt-in check allowing reversible quarantine of verified orphan SQLite WAL/SHM sidecars
/// inside `protected_prefixes` when `session_governance.protected_prefix_orphan_rules` includes
/// `session.orphan_wal`.
#[must_use]
pub fn allows_protected_orphan_wal_quarantine(policy: &Policy, rule_id: &str, src: &Path) -> bool {
    if rule_id != RULE_SESSION_ORPHAN_WAL {
        return false;
    }
    let opted_in = policy
        .session_governance
        .protected_prefix_orphan_rules
        .iter()
        .any(|r| r.trim() == RULE_SESSION_ORPHAN_WAL);
    if !opted_in {
        return false;
    }
    is_verified_orphan_wal_sidecar(src) && !maint_win32::is_file_locked(src)
}

pub(super) fn quarantine_selected_items(
    out_dir: &Path,
    main_dir: Option<&Path>,
    run_prefix: &str,
    policy: Option<&Policy>,
    selected: &[&ReclaimCandidateItem],
) -> QuarantineOutcome {
    let mut skipped_by_reason = BTreeMap::new();
    if selected.is_empty() {
        return QuarantineOutcome {
            executed_count: 0,
            executed_mb: 0.0,
            executed_items: Vec::new(),
            receipt_path: None,
            skipped_by_reason,
        };
    }
    let q_base = OutPaths::new(out_dir).quarantine_dir();
    if let Some(pol) = policy {
        purge_expired_session_quarantines(
            &q_base,
            pol.session_governance.reclaim_quarantine_ttl_days,
        );
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut exec_items = Vec::new();
    let run_id = format!("{run_prefix}{}", maint_core::utc_compact_iso_stamp());
    let q_root = q_base.join(&run_id);
    let mut receipt_items = Vec::new();
    for (idx, item) in selected.iter().enumerate() {
        let src = Path::new(&item.path);
        if !src.exists() {
            bump_skip(&mut skipped_by_reason, "missing_source");
            continue;
        }
        let mut opt_in_orphan_bypass = false;
        if let Some(pol) = policy
            && pol.ensure_safe_to_delete_tree(src).is_err()
        {
            if allows_protected_orphan_wal_quarantine(pol, &item.rule_id, src) {
                opt_in_orphan_bypass = true;
            } else {
                bump_skip(&mut skipped_by_reason, "protected_prefix");
                continue;
            }
        }
        if src.is_file() && maint_win32::is_file_locked(src) {
            bump_skip(&mut skipped_by_reason, "file_locked");
            continue;
        }
        let q_sub = q_root.join("items").join(format!("R{idx:03}"));
        if let Some(parent) = q_sub.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            bump_skip(&mut skipped_by_reason, "fs_error");
            continue;
        }
        let leaf_name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("item_{idx}"));
        let dst = q_sub.join(leaf_name);
        if std::fs::create_dir_all(&q_sub).is_err() {
            bump_skip(&mut skipped_by_reason, "fs_error");
            continue;
        }
        if maint_win32::move_cross_volume_safe(src, &dst, true).is_ok() {
            count += 1;
            bytes = bytes.saturating_add(item.bytes);
            exec_items.push(UnifiedReclaimExecItem {
                rule_id: item.rule_id.clone(),
                agent: item.agent.clone(),
                path: item.path.clone(),
                mb: round_n(item.bytes as f64 / 1_048_576.0, 2),
                action_kind: item.action_kind.clone(),
                archive_id: String::new(),
            });
            let mut r_item = serde_json::json!({
                "stepId": format!("R{idx:03}"),
                "itemKind": "quarantine",
                "originalPath": item.path,
                "quarantinedPath": dst.display().to_string(),
                "actionKind": ACTION_KIND_QUARANTINE_CLEAN,
            });
            if opt_in_orphan_bypass {
                if let Some(obj) = r_item.as_object_mut() {
                    obj.insert(
                        "orphanWalOptInBypass".to_owned(),
                        serde_json::Value::Bool(true),
                    );
                    obj.insert(
                        "ruleId".to_owned(),
                        serde_json::Value::String(item.rule_id.clone()),
                    );
                }
                if let Some(md) = main_dir {
                    let msg = format!(
                        "opt-in quarantine bypassed protected_prefixes for verified orphan sidecar: {}",
                        item.path
                    );
                    let _ = write_maint_event(MaintEvent {
                        out_dir: Some(out_dir),
                        main_dir: md,
                        component: "sessions_pipeline",
                        event: "orphan_wal_opt_in_quarantined",
                        message: &msg,
                        level: LogLevel::Info,
                        op_id: &run_id,
                        data: None,
                    });
                }
            }
            receipt_items.push(r_item);
        } else {
            bump_skip(&mut skipped_by_reason, "fs_error");
        }
    }
    let receipt_path = if !receipt_items.is_empty() {
        let mut receipt = serde_json::json!({
            "schemaVersion": 1,
            "planId": run_id,
            "appliedAtUtc": maint_core::now_iso_utc(),
            "items": receipt_items,
        });
        if let Some(md) = main_dir
            && let Some(obj) = receipt.as_object_mut()
        {
            obj.insert(
                "maintHome".to_owned(),
                serde_json::Value::String(md.display().to_string()),
            );
        }
        let rp = q_root.join(maint_core::config::catalog::FILE_ROLLBACK_JSON);
        if let Ok(raw) = maint_core::to_pretty_json(&receipt) {
            let _ = write_atomic_utf8(&rp, &raw);
        }
        Some(rp)
    } else {
        None
    };
    QuarantineOutcome {
        executed_count: count,
        executed_mb: round_n(bytes as f64 / 1_048_576.0, 2),
        executed_items: exec_items,
        receipt_path,
        skipped_by_reason,
    }
}

pub(super) fn quarantine_safe_reclaim_candidates(
    out_dir: &Path,
    main_dir: Option<&Path>,
    policy: Option<&Policy>,
    candidates: &[ReclaimCandidateItem],
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
) -> QuarantineOutcome {
    let mut filter_skips = BTreeMap::new();
    let mut selected: Vec<&ReclaimCandidateItem> = Vec::new();
    for item in candidates {
        if !matches_session_filters(
            &item.agent,
            &item.rule_id,
            target_agents,
            include_rules,
            exclude_rules,
        ) {
            continue;
        }
        if !item.safe_auto {
            bump_skip(&mut filter_skips, "safe_auto_false");
            continue;
        }
        if item.action_kind != ACTION_KIND_QUARANTINE_CLEAN {
            bump_skip(&mut filter_skips, "action_not_quarantine");
            continue;
        }
        if item.require_distilled && !item.distilled_verified {
            bump_skip(&mut filter_skips, "missing_distilled_backup");
            continue;
        }
        selected.push(item);
    }
    let mut out = quarantine_selected_items(out_dir, main_dir, "session-clean-", policy, &selected);
    for (k, v) in filter_skips {
        *out.skipped_by_reason.entry(k).or_insert(0) += v;
    }
    out
}
