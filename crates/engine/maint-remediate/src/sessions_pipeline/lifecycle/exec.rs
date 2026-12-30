use super::{SessionLifecycleOpts, SessionLifecycleReport};
use crate::autogc::executors::{
    LzxCompactStats, compact_paths_lzx_detailed, session_reclaim_category_for,
};
use crate::reclaim_ledger::write_reclaim_event;
use crate::sessions_pipeline::UnifiedReclaimExecItem;
use crate::sessions_pipeline::adapters::ReclaimCandidateItem;
use crate::sessions_pipeline::quarantine::matches_session_filters;
use maint_core::config::catalog::ACTION_KIND_SEAL_COLD_ARCHIVE;
use maint_core::config::{OutPaths, Policy};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_observe::storage_reclaim::{
    ReclaimLedgerEvent, ReclaimLedgerItem, build_maint_storage_reclaim_report, volume_key,
};
use maint_sessions::archive::{SealColdSessionOpts, seal_cold_session};
use maint_sessions::usage_ledger::{checkpoint_sqlite_wal_file, usage_ledger_db_path};
use std::collections::BTreeMap;
use std::path::Path;

pub(super) fn skipped_lifecycle_report(
    dry_run: bool,
    status: &str,
    skipped_reason: String,
    mode: &str,
    preset: String,
    subagent_gc_mode: &str,
) -> SessionLifecycleReport {
    SessionLifecycleReport {
        ok: true,
        schema_version: crate::sessions_pipeline::DISTILL_SUMMARY_SCHEMA_V1.to_owned(),
        dry_run,
        persisted: false,
        skipped: true,
        skipped_reason: Some(skipped_reason),
        status: status.to_owned(),
        mode: mode.to_owned(),
        preset,
        agents_detected: 0,
        sessions_total: 0,
        distilled_total: 0,
        newly_distilled: 0,
        fts_backfilled_count: 0,
        fts_total_count: 0,
        reclaim_executed_count: 0,
        reclaim_executed_mb: 0.0,
        skipped_by_reason: BTreeMap::new(),
        l1_candidate_files: 0,
        l1_compressed_files: 0,
        l1_saved_mb: 0.0,
        l2_candidate_count: 0,
        l2_candidate_mb: 0.0,
        l2_reclaimed_count: 0,
        l2_reclaimed_mb: 0.0,
        l4_candidate_count: 0,
        l4_candidate_mb: 0.0,
        l4_sealed_count: 0,
        l4_saved_mb: 0.0,
        subagent_gc_mode: subagent_gc_mode.to_owned(),
        subagent_candidate_count: 0,
        subagent_candidate_mb: 0.0,
        subagent_reclaimed_count: 0,
        subagent_reclaimed_mb: 0.0,
        memory_bridge_synced: false,
        memory_bridge_status: "SKIPPED".to_owned(),
        rollback_receipt: None,
        preview_l2_items: Vec::new(),
        preview_l4_items: Vec::new(),
        preview_subagent_items: Vec::new(),
        executed_items: Vec::new(),
        warnings: Vec::new(),
    }
}

pub(super) struct DryRunReportInput<'a> {
    pub opts: &'a SessionLifecycleOpts<'a>,
    pub summary: &'a crate::sessions_pipeline::UnifiedCliSummary,
    pub eff_mode: &'a str,
    pub preset: String,
    pub eff_sg_mode: &'a str,
    pub want_l1: bool,
    pub l1_candidate_files: usize,
    pub want_bridge: bool,
    pub preview_l2: Vec<ReclaimCandidateItem>,
    pub preview_l4: Vec<ReclaimCandidateItem>,
    pub preview_subagent: Vec<ReclaimCandidateItem>,
    pub warnings: Vec<String>,
}

pub(super) fn build_dry_run_lifecycle_report(inp: DryRunReportInput<'_>) -> SessionLifecycleReport {
    let DryRunReportInput {
        opts,
        summary,
        eff_mode,
        preset,
        eff_sg_mode,
        want_l1,
        l1_candidate_files,
        want_bridge,
        preview_l2,
        preview_l4,
        preview_subagent,
        warnings,
    } = inp;
    let l2_mb = round_n(preview_l2.iter().map(|i| i.mb).sum::<f64>(), 2);
    let l4_mb = round_n(preview_l4.iter().map(|i| i.mb).sum::<f64>(), 2);
    let sub_mb = round_n(preview_subagent.iter().map(|i| i.mb).sum::<f64>(), 2);
    SessionLifecycleReport {
        ok: true,
        schema_version: crate::sessions_pipeline::DISTILL_SUMMARY_SCHEMA_V1.to_owned(),
        dry_run: true,
        persisted: false,
        skipped: false,
        skipped_reason: None,
        status: "DRY_RUN".to_owned(),
        mode: eff_mode.to_owned(),
        preset,
        agents_detected: summary.agents_detected,
        sessions_total: summary.sessions_total,
        distilled_total: summary.distilled_total,
        newly_distilled: summary.newly_distilled,
        fts_backfilled_count: summary.fts_backfilled_count,
        fts_total_count: summary.fts_total_count,
        reclaim_executed_count: 0,
        reclaim_executed_mb: 0.0,
        skipped_by_reason: summary.skipped_by_reason.clone(),
        l1_candidate_files: if want_l1 { l1_candidate_files } else { 0 },
        l1_compressed_files: 0,
        l1_saved_mb: if want_l1 {
            summary.lzx_est_saved_mb
        } else {
            0.0
        },
        l2_candidate_count: preview_l2.len(),
        l2_candidate_mb: l2_mb,
        l2_reclaimed_count: 0,
        l2_reclaimed_mb: 0.0,
        l4_candidate_count: preview_l4.len(),
        l4_candidate_mb: l4_mb,
        l4_sealed_count: 0,
        l4_saved_mb: 0.0,
        subagent_gc_mode: eff_sg_mode.to_owned(),
        subagent_candidate_count: preview_subagent.len(),
        subagent_candidate_mb: sub_mb,
        subagent_reclaimed_count: 0,
        subagent_reclaimed_mb: 0.0,
        memory_bridge_synced: false,
        memory_bridge_status: if want_bridge && opts.policy.memory_bridge_active() {
            "WOULD_SYNC".to_owned()
        } else {
            "SKIPPED".to_owned()
        },
        rollback_receipt: None,
        preview_l2_items: preview_l2,
        preview_l4_items: preview_l4,
        preview_subagent_items: preview_subagent,
        executed_items: Vec::new(),
        warnings,
    }
}

pub(super) fn filter_effective_lists<'a>(
    policy_agents: &'a [String],
    policy_inc: &'a [String],
    override_agents: &'a [String],
    override_inc: &'a [String],
) -> (&'a [String], &'a [String]) {
    let eff_agents = if !override_agents.is_empty() {
        override_agents
    } else {
        policy_agents
    };
    let eff_inc = if !override_inc.is_empty() {
        override_inc
    } else {
        policy_inc
    };
    (eff_agents, eff_inc)
}

#[doc(hidden)]
pub fn select_bounded_l4_seal_candidates<'a>(
    cands: &'a [ReclaimCandidateItem],
    policy: &Policy,
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
) -> Vec<&'a ReclaimCandidateItem> {
    let lc = &policy.session_governance.auto_lifecycle;
    let min_age = f64::from(lc.resolved_seal_min_age_days());
    let max_items = lc.resolved_seal_max_items_per_run();
    let max_mb = lc.resolved_seal_max_mb_per_run();
    let req_distill = lc.seal_require_distilled;
    let mut picked = Vec::new();
    let mut acc_mb = 0.0_f64;
    for item in cands {
        if item.action_kind != ACTION_KIND_SEAL_COLD_ARCHIVE {
            continue;
        }
        if item.age_days < min_age {
            continue;
        }
        if req_distill && !item.distilled_verified {
            continue;
        }
        if !matches_session_filters(
            &item.agent,
            &item.rule_id,
            target_agents,
            include_rules,
            exclude_rules,
        ) {
            continue;
        }
        let p = Path::new(&item.path);
        if !p.exists() || policy.ensure_unprotected(p).is_err() {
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

pub(super) fn compact_idle_analytics_dbs(
    policy: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: &Path,
    log_file: &Path,
) -> LzxCompactStats {
    let db_paths = [
        OutPaths::new(out_dir).sessions_catalog_sqlite(),
        usage_ledger_db_path(out_dir),
    ];
    let mut targets = Vec::new();
    for p in db_paths {
        if !p.is_file() {
            continue;
        }
        let _ = checkpoint_sqlite_wal_file(&p);
        targets.push(p.display().to_string());
    }
    if targets.is_empty() {
        return LzxCompactStats::default();
    }
    // Pass `None` for out_dir so `compact_paths_lzx_detailed` does not hold `sessions-catalog.sqlite` open.
    compact_paths_lzx_detailed(policy, main_dir, home, None, &targets, log_file)
}

pub(super) fn execute_l4_seals(
    opts: &SessionLifecycleOpts<'_>,
    outp: &OutPaths,
    preview_l4: &[ReclaimCandidateItem],
    executed_items: &mut Vec<UnifiedReclaimExecItem>,
    warnings: &mut Vec<String>,
) -> (usize, f64, Option<String>) {
    let mut l4_sealed_count = 0usize;
    let mut l4_saved_bytes = 0u64;
    let mut seal_rollback_entries = Vec::new();
    for (idx, item) in preview_l4.iter().enumerate() {
        let p = Path::new(&item.path);
        let sid = if item.session_id.is_empty() {
            p.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("cold-{idx:03}"))
        } else {
            item.session_id.clone()
        };
        let srcs = [p.to_path_buf()];
        match seal_cold_session(
            &SealColdSessionOpts {
                out_dir: opts.out_dir,
                agent: &item.agent,
                session_id: &sid,
                sources: &srcs,
                cfg: &opts.policy.session_governance.archive_vault,
                remove_originals: true,
                verify_after_seal: true,
            },
            |cp| opts.policy.is_protected_path(cp),
        ) {
            Ok(receipt) if receipt.removed_originals => {
                let net_saved = receipt.raw_bytes.saturating_sub(receipt.packed_bytes);
                l4_sealed_count += 1;
                l4_saved_bytes = l4_saved_bytes.saturating_add(net_saved);
                executed_items.push(UnifiedReclaimExecItem {
                    rule_id: item.rule_id.clone(),
                    agent: item.agent.clone(),
                    path: item.path.clone(),
                    mb: round_n(net_saved as f64 / 1_048_576.0, 2),
                    action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                    archive_id: receipt.archive_id.clone(),
                });
                seal_rollback_entries.push(serde_json::json!({
                    "stepId": format!("SEAL{idx:03}"),
                    "itemKind": "sealed_archive",
                    "originalPath": item.path,
                    "quarantinedPath": "",
                    "archiveId": receipt.archive_id,
                }));
            }
            Ok(_) => {}
            Err(e) => warnings.push(format!("seal {} failed: {e}", item.path)),
        }
    }
    let mut rollback_receipt_path = None;
    if !seal_rollback_entries.is_empty() {
        let seal_run_id = format!("session-seal-{}", maint_core::utc_compact_iso_stamp());
        let rp = outp
            .quarantine_dir()
            .join(&seal_run_id)
            .join(maint_core::config::catalog::FILE_ROLLBACK_JSON);
        let receipt_doc = serde_json::json!({
            "schemaVersion": 1,
            "planId": seal_run_id,
            "appliedAtUtc": maint_core::now_iso_utc(),
            "maintHome": opts.main_dir.display().to_string(),
            "items": seal_rollback_entries,
        });
        if let Ok(raw) = maint_core::to_pretty_json(&receipt_doc)
            && write_atomic_utf8(&rp, &raw).is_ok()
        {
            rollback_receipt_path = Some(rp.display().to_string());
        }
    }
    (
        l4_sealed_count,
        round_n(l4_saved_bytes as f64 / 1_048_576.0, 2),
        rollback_receipt_path,
    )
}

pub(super) fn record_lifecycle_gc_ledger(
    opts: &SessionLifecycleOpts<'_>,
    eff_mode: &str,
    log_file: &Path,
    l1_paths: &[String],
    l1_saved_mb: f64,
    executed_items: &[UnifiedReclaimExecItem],
    total_reclaimed_mb: f64,
) {
    let sys_drv = opts.policy.resolved_system_drive();
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut ledger_items = Vec::new();
    if l1_saved_mb > 0.0 {
        let drv = volume_key(l1_paths.first().map(String::as_str).unwrap_or(""), &sys_drv);
        *by_drive.entry(drv.clone()).or_insert(0.0) += l1_saved_mb;
        *by_cat.entry("AgentNtfsCompact".to_owned()).or_insert(0.0) += l1_saved_mb;
        ledger_items.push(ReclaimLedgerItem {
            id: "SL-L1".to_owned(),
            category: "AgentNtfsCompact".to_owned(),
            volume_id: drv,
            mib: l1_saved_mb,
            target: l1_paths.first().cloned().unwrap_or_default(),
        });
    }
    for (idx, it) in executed_items.iter().enumerate() {
        if it.mb <= 0.0 {
            continue;
        }
        let drv = volume_key(&it.path, &sys_drv);
        let cat = session_reclaim_category_for(&it.rule_id, &it.action_kind);
        *by_drive.entry(drv.clone()).or_insert(0.0) += it.mb;
        *by_cat.entry(cat.clone()).or_insert(0.0) += it.mb;
        ledger_items.push(ReclaimLedgerItem {
            id: format!("SL-{:02}", idx + 1),
            category: cat,
            volume_id: drv,
            mib: it.mb,
            target: it.path.clone(),
        });
    }
    let op_id = format!("distill-{}", maint_core::utc_compact_iso_stamp());
    let _ = write_reclaim_event(
        opts.out_dir,
        opts.main_dir,
        ReclaimLedgerEvent {
            schema: 2,
            event_id: format!("distill|{op_id}"),
            ts: maint_core::now_iso_utc(),
            day: maint_core::UtcTimestamp::now().to_ymd(),
            source: "distill".to_owned(),
            mode: eff_mode.to_owned(),
            op_id,
            log_ref: format!(
                r"logs\{}",
                log_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("session-lifecycle.log")
            ),
            realm: "DISK".to_owned(),
            disk_reclaimed_mib: total_reclaimed_mb,
            by_volume_mib: by_drive,
            by_category_mib: by_cat,
            items: ledger_items,
            ..Default::default()
        },
    );
    let _ = build_maint_storage_reclaim_report(opts.out_dir, opts.main_dir);
}
