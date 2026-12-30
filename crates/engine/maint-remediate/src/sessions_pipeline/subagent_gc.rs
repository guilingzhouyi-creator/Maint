use super::UnifiedReclaimExecItem;
use super::adapters::ReclaimCandidateItem;
use super::quarantine::quarantine_selected_items;
use maint_core::FastHashSet;
use maint_core::config::catalog::{
    ACTION_KIND_SEAL_COLD_ARCHIVE, RULE_SESSION_BRAIN_SCRATCH, RULE_SESSION_LOGS_CHUNKS,
    RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD, RULE_SESSION_SYSGEN_SHARDS,
    RULE_SESSION_TRANSCRIPT_FULL,
};
use maint_core::config::{OutPaths, Policy, SubAgentGcCfg};
use maint_core::math::round_n;
use maint_sessions::archive::{SealColdSessionOpts, seal_cold_session};
use maint_sessions::catalog::{mark_sessions_reclaimed, open_sessions_catalog};
use std::path::{Path, PathBuf};

pub(crate) fn resolve_effective_subagent_gc_mode<'a>(
    sg: &'a SubAgentGcCfg,
    mode_override: Option<&'a str>,
) -> &'a str {
    match mode_override.map(str::trim).unwrap_or("") {
        "off" => "off",
        "trim_artifacts" | "trim" => "trim_artifacts",
        "quarantine_after_distill" | "quarantine" => "quarantine_after_distill",
        "seal_cold_vault" | "seal" => "seal_cold_vault",
        _ => sg.resolved_mode(),
    }
}

fn is_subagent_artifact_rule(item: &ReclaimCandidateItem) -> bool {
    item.rule_id == RULE_SESSION_SUBAGENT_ARTIFACTS
        || (item.is_subagent
            && matches!(
                item.rule_id.as_str(),
                RULE_SESSION_TRANSCRIPT_FULL
                    | RULE_SESSION_LOGS_CHUNKS
                    | RULE_SESSION_SYSGEN_SHARDS
                    | RULE_SESSION_BRAIN_SCRATCH
            ))
}

fn is_subagent_primary_rule(item: &ReclaimCandidateItem) -> bool {
    item.rule_id == RULE_SESSION_SUBAGENT_COLD || item.rule_id.ends_with(".subagent_cold")
}

#[doc(hidden)]
pub fn select_bounded_subagent_gc_candidates<'a>(
    cands: &'a [ReclaimCandidateItem],
    policy: &Policy,
    eff_mode: &str,
    min_age_override: Option<u32>,
    target_agents_override: &[String],
) -> Vec<&'a ReclaimCandidateItem> {
    if eff_mode == "off" {
        return Vec::new();
    }
    let sg = &policy.session_governance.subagent_gc;
    let floor_age = if eff_mode == "trim_artifacts" { 1 } else { 3 };
    let min_age = f64::from(
        min_age_override
            .map(|d| d.max(floor_age))
            .unwrap_or_else(|| sg.resolved_min_age_days()),
    );
    let max_items = sg.resolved_max_items_per_run();
    let max_mb = sg.resolved_max_mb_per_run();
    let eff_agents: &[String] = if !target_agents_override.is_empty() {
        target_agents_override
    } else {
        &sg.target_agents
    };
    let exc_roles: Vec<String> = sg
        .exclude_roles
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut picked = Vec::new();
    let mut seen_paths = FastHashSet::default();
    let mut acc_mb = 0.0_f64;
    for item in cands {
        let is_art = is_subagent_artifact_rule(item);
        let is_primary = is_subagent_primary_rule(item);
        let mode_match = match eff_mode {
            "trim_artifacts" => is_art,
            "quarantine_after_distill" | "seal_cold_vault" => is_art || is_primary,
            _ => false,
        };
        if !mode_match {
            continue;
        }
        if !item.rule_id.ends_with(".sqlite_prune")
            && item.path.to_ascii_lowercase().ends_with(".db")
        {
            continue;
        }
        if item.age_days < min_age {
            continue;
        }
        if sg.require_distilled_backup
            && (item.require_distilled || is_primary)
            && !item.distilled_verified
        {
            continue;
        }
        if sg.require_parent_inactive && item.parent_active {
            continue;
        }
        if sg.preserve_pinned && item.pinned {
            continue;
        }
        if sg.preserve_high_signal_above > 0 && item.signal_score >= sg.preserve_high_signal_above {
            continue;
        }
        if !eff_agents.is_empty()
            && !eff_agents
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&item.agent))
        {
            continue;
        }
        if !exc_roles.is_empty() {
            let role_lc = item.role_label.to_ascii_lowercase();
            if exc_roles.iter().any(|ex| role_lc.contains(ex)) {
                continue;
            }
        }
        let p = Path::new(&item.path);
        if !p.exists() || policy.ensure_safe_to_delete_tree(p).is_err() {
            continue;
        }
        if !seen_paths.insert(item.path.clone()) {
            continue;
        }
        if picked.len() >= max_items || (acc_mb + item.mb > max_mb && !picked.is_empty()) {
            break;
        }
        acc_mb += item.mb;
        picked.push(item);
    }
    picked
}

#[doc(hidden)]
pub fn execute_subagent_gc_items(
    out_dir: &Path,
    main_dir: Option<&Path>,
    policy: &Policy,
    eff_mode: &str,
    items: &[ReclaimCandidateItem],
) -> (
    usize,
    f64,
    Vec<UnifiedReclaimExecItem>,
    Option<PathBuf>,
    Vec<String>,
) {
    if eff_mode == "off" || items.is_empty() {
        return (0, 0.0, Vec::new(), None, Vec::new());
    }
    let mut warnings = Vec::new();
    let mut to_seal: Vec<&ReclaimCandidateItem> = Vec::new();
    let mut to_quarantine: Vec<&ReclaimCandidateItem> = Vec::new();
    for item in items {
        if eff_mode == "seal_cold_vault" && is_subagent_primary_rule(item) {
            to_seal.push(item);
        } else {
            to_quarantine.push(item);
        }
    }

    let out_q = quarantine_selected_items(
        out_dir,
        main_dir,
        "subagent-gc-",
        Some(policy),
        &to_quarantine,
    );
    let (q_cnt, q_mb, mut exec_items, receipt_path) = (
        out_q.executed_count,
        out_q.executed_mb,
        out_q.executed_items,
        out_q.receipt_path,
    );
    if let Some(msg) = super::quarantine::format_skipped_summary(&out_q.skipped_by_reason) {
        warnings.push(msg);
    }

    let exec_paths: FastHashSet<&str> = exec_items.iter().map(|e| e.path.as_str()).collect();
    let mut reclaimed_pairs: Vec<(String, String)> = Vec::new();
    for item in &to_quarantine {
        if is_subagent_primary_rule(item)
            && !item.session_id.is_empty()
            && exec_paths.contains(item.path.as_str())
        {
            reclaimed_pairs.push((item.agent.clone(), item.session_id.clone()));
        }
    }

    let mut s_cnt = 0usize;
    let mut s_bytes = 0u64;
    for (idx, item) in to_seal.iter().enumerate() {
        let p = Path::new(&item.path);
        let sid = if item.session_id.is_empty() {
            p.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("sub-{idx:03}"))
        } else {
            item.session_id.clone()
        };
        let srcs = [p.to_path_buf()];
        match seal_cold_session(
            &SealColdSessionOpts {
                out_dir,
                agent: &item.agent,
                session_id: &sid,
                sources: &srcs,
                cfg: &policy.session_governance.archive_vault,
                remove_originals: true,
                verify_after_seal: true,
            },
            |cp| policy.is_protected_path(cp),
        ) {
            Ok(receipt) if receipt.removed_originals => {
                let net_saved = receipt.raw_bytes.saturating_sub(receipt.packed_bytes);
                s_cnt += 1;
                s_bytes = s_bytes.saturating_add(net_saved);
                reclaimed_pairs.push((item.agent.clone(), sid));
                exec_items.push(UnifiedReclaimExecItem {
                    rule_id: item.rule_id.clone(),
                    agent: item.agent.clone(),
                    path: item.path.clone(),
                    mb: round_n(net_saved as f64 / 1_048_576.0, 2),
                    action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                    archive_id: receipt.archive_id,
                });
            }
            Ok(_) => {}
            Err(e) => warnings.push(format!("subagent seal {} failed: {e}", item.path)),
        }
    }

    if !reclaimed_pairs.is_empty()
        && let Ok(mut cat_con) =
            open_sessions_catalog(&OutPaths::new(out_dir).sessions_catalog_sqlite())
    {
        let status_label = if eff_mode == "seal_cold_vault" {
            "sealed"
        } else {
            "quarantined"
        };
        let _ = mark_sessions_reclaimed(&mut cat_con, &reclaimed_pairs, status_label);
    }

    let total_cnt = q_cnt + s_cnt;
    let total_mb = round_n(q_mb + (s_bytes as f64 / 1_048_576.0), 2);
    (total_cnt, total_mb, exec_items, receipt_path, warnings)
}

pub(crate) fn run_subagent_gc_for_autogc(
    out_dir: &Path,
    main_dir: Option<&Path>,
    policy: &Policy,
    candidates: &[ReclaimCandidateItem],
) -> (usize, f64, Vec<UnifiedReclaimExecItem>, Vec<String>) {
    let sg = &policy.session_governance.subagent_gc;
    let eff_mode = sg.resolved_mode();
    if !sg.enabled || !sg.sync_with_autogc || eff_mode == "off" {
        return (0, 0.0, Vec::new(), Vec::new());
    }
    let selected: Vec<ReclaimCandidateItem> =
        select_bounded_subagent_gc_candidates(candidates, policy, eff_mode, None, &[])
            .into_iter()
            .cloned()
            .collect();
    if selected.is_empty() {
        return (0, 0.0, Vec::new(), Vec::new());
    }
    let (cnt, mb, items, _rp, warnings) =
        execute_subagent_gc_items(out_dir, main_dir, policy, eff_mode, &selected);
    (cnt, mb, items, warnings)
}
