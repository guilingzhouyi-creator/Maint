use super::adapters::ReclaimCandidateItem;
use super::UnifiedReclaimExecItem;
use maint_core::config::catalog::ACTION_KIND_QUARANTINE_CLEAN;
use maint_core::config::{OutPaths, Policy};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use std::path::{Path, PathBuf};

fn move_cross_volume_safe(src: &Path, dst: &Path) -> std::io::Result<()> {
    maint_win32::move_cross_volume_safe(src, dst, true)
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

pub(super) fn quarantine_selected_items(
    out_dir: &Path,
    main_dir: Option<&Path>,
    run_prefix: &str,
    policy: Option<&Policy>,
    selected: &[&ReclaimCandidateItem],
) -> (usize, f64, Vec<UnifiedReclaimExecItem>, Option<PathBuf>) {
    if selected.is_empty() {
        return (0, 0.0, Vec::new(), None);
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
            continue;
        }
        if let Some(pol) = policy {
            if pol.ensure_safe_to_delete_tree(src).is_err() {
                continue;
            }
        }
        if src.is_file() && maint_win32::is_file_locked(src) {
            continue;
        }
        let q_sub = q_root.join("items").join(format!("R{idx:03}"));
        if let Some(parent) = q_sub.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                continue;
            }
        }
        let leaf_name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("item_{idx}"));
        let dst = q_sub.join(leaf_name);
        if std::fs::create_dir_all(&q_sub).is_err() {
            continue;
        }
        if move_cross_volume_safe(src, &dst).is_ok() {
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
            receipt_items.push(serde_json::json!({
                "stepId": format!("R{idx:03}"),
                "itemKind": "quarantine",
                "originalPath": item.path,
                "quarantinedPath": dst.display().to_string(),
                "actionKind": ACTION_KIND_QUARANTINE_CLEAN,
            }));
        }
    }
    let receipt_path = if !receipt_items.is_empty() {
        let mut receipt = serde_json::json!({
            "schemaVersion": 1,
            "planId": run_id,
            "appliedAtUtc": maint_core::now_iso_utc(),
            "items": receipt_items,
        });
        if let Some(md) = main_dir {
            if let Some(obj) = receipt.as_object_mut() {
                obj.insert(
                    "maintHome".to_owned(),
                    serde_json::Value::String(md.display().to_string()),
                );
            }
        }
        let rp = q_root.join("rollback.json");
        if let Ok(raw) = serde_json::to_string_pretty(&receipt) {
            let _ = write_atomic_utf8(&rp, &raw);
        }
        Some(rp)
    } else {
        None
    };
    (
        count,
        round_n(bytes as f64 / 1_048_576.0, 2),
        exec_items,
        receipt_path,
    )
}

pub(super) fn quarantine_safe_reclaim_candidates(
    out_dir: &Path,
    main_dir: Option<&Path>,
    policy: Option<&Policy>,
    candidates: &[ReclaimCandidateItem],
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
) -> (usize, f64, Vec<UnifiedReclaimExecItem>, Option<PathBuf>) {
    let selected: Vec<&ReclaimCandidateItem> = candidates
        .iter()
        .filter(|item| {
            item.safe_auto
                && item.action_kind == ACTION_KIND_QUARANTINE_CLEAN
                && (!item.require_distilled || item.distilled_verified)
                && matches_session_filters(
                    &item.agent,
                    &item.rule_id,
                    target_agents,
                    include_rules,
                    exclude_rules,
                )
        })
        .collect();
    quarantine_selected_items(out_dir, main_dir, "session-clean-", policy, &selected)
}
