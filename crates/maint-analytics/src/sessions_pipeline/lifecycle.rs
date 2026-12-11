use super::adapters::ReclaimCandidateItem;
use super::quarantine::matches_session_filters;
use super::subagent_gc::{
    execute_subagent_gc_items, resolve_effective_subagent_gc_mode,
    select_bounded_subagent_gc_candidates,
};
use super::{run_unified_pipeline_with_backfill, UnifiedPipelineOpts, UnifiedReclaimExecItem};
use crate::autogc::executors::{
    compact_paths_lzx_detailed, session_reclaim_category_for, LzxCompactStats,
};
use crate::gc::{
    build_maint_gc_trend_report, gc_drive_key, write_maint_gc_event, GcLedgerEvent, GcLedgerItem,
};
use crate::session_lifecycle::{
    evaluate_session_lifecycle_due, load_session_lifecycle_state, run_devmem_sync_bridge,
    save_session_lifecycle_state, SessionLifecycleState,
};
use maint_core::config::catalog::{
    ACTION_KIND_QUARANTINE_CLEAN, ACTION_KIND_SEAL_COLD_ARCHIVE, IPC_MUTEX_DISTILL,
};
use maint_core::config::{OutPaths, Policy};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::FastHashSet;
use maint_sessions::archive::seal_cold_session;
use maint_sessions::usage_ledger::usage_ledger_db_path;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

pub struct SessionLifecycleOpts<'a> {
    pub main_dir: &'a Path,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub policy: &'a Policy,
    pub dry_run: bool,
    pub approve: bool,
    pub lifecycle_auto: bool,
    pub force_interval: bool,
    pub skip_magpie: bool,
    pub full_ledger_sync: bool,
    pub skip_ledger_write: bool,
    pub mode_override: Option<&'a str>,
    pub target_agents: &'a [String],
    pub reclaim_categories: &'a [String],
    pub include_l1_compact: Option<bool>,
    pub include_l4_seal: Option<bool>,
    pub sync_devmem: Option<bool>,
    pub subagent_gc_mode_override: Option<&'a str>,
    pub subagent_min_age_override: Option<u32>,
    pub backfill_fts_limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifecycleReport {
    pub ok: bool,
    pub dry_run: bool,
    pub persisted: bool,
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    pub status: String,
    pub mode: String,
    pub preset: String,
    pub sessions_total: usize,
    pub distilled_total: usize,
    pub newly_distilled: usize,
    pub fts_backfilled_count: usize,
    pub fts_total_count: usize,
    pub l1_candidate_files: usize,
    pub l1_compressed_files: u64,
    pub l1_saved_mb: f64,
    pub l2_candidate_count: usize,
    pub l2_candidate_mb: f64,
    pub l2_reclaimed_count: usize,
    pub l2_reclaimed_mb: f64,
    pub l4_candidate_count: usize,
    pub l4_candidate_mb: f64,
    pub l4_sealed_count: usize,
    pub l4_saved_mb: f64,
    pub subagent_gc_mode: String,
    pub subagent_candidate_count: usize,
    pub subagent_candidate_mb: f64,
    pub subagent_reclaimed_count: usize,
    pub subagent_reclaimed_mb: f64,
    pub devmem_synced: bool,
    pub devmem_status: String,
    pub rollback_receipt: Option<String>,
    pub preview_l2_items: Vec<ReclaimCandidateItem>,
    pub preview_l4_items: Vec<ReclaimCandidateItem>,
    pub preview_subagent_items: Vec<ReclaimCandidateItem>,
    pub executed_items: Vec<UnifiedReclaimExecItem>,
    pub warnings: Vec<String>,
}

fn skipped_lifecycle_report(
    dry_run: bool,
    status: &str,
    skipped_reason: String,
    mode: &str,
    preset: String,
    subagent_gc_mode: &str,
) -> SessionLifecycleReport {
    SessionLifecycleReport {
        ok: true,
        dry_run,
        persisted: false,
        skipped: true,
        skipped_reason: Some(skipped_reason),
        status: status.to_owned(),
        mode: mode.to_owned(),
        preset,
        sessions_total: 0,
        distilled_total: 0,
        newly_distilled: 0,
        fts_backfilled_count: 0,
        fts_total_count: 0,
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
        devmem_synced: false,
        devmem_status: "SKIPPED".to_owned(),
        rollback_receipt: None,
        preview_l2_items: Vec::new(),
        preview_l4_items: Vec::new(),
        preview_subagent_items: Vec::new(),
        executed_items: Vec::new(),
        warnings: Vec::new(),
    }
}

fn filter_effective_lists<'a>(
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

pub(super) fn select_bounded_l4_seal_candidates<'a>(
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

fn compact_idle_maint_analytics_dbs(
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
        if let Ok(con) = rusqlite::Connection::open(&p) {
            let _ = con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        targets.push(p.display().to_string());
    }
    if targets.is_empty() {
        return LzxCompactStats::default();
    }
    // Pass `None` for out_dir so `compact_paths_lzx_detailed` does not hold `sessions-catalog.sqlite` open.
    compact_paths_lzx_detailed(policy, main_dir, home, None, &targets, log_file)
}

fn execute_l4_seals(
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
        match seal_cold_session(
            opts.out_dir,
            &item.agent,
            &sid,
            &[p.to_path_buf()],
            &opts.policy.session_governance.archive_vault,
            true,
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
            .join("rollback.json");
        let receipt_doc = serde_json::json!({
            "schemaVersion": 1,
            "planId": seal_run_id,
            "appliedAtUtc": maint_core::now_iso_utc(),
            "maintHome": opts.main_dir.display().to_string(),
            "items": seal_rollback_entries,
        });
        if let Ok(raw) = maint_core::to_pretty_json(&receipt_doc) {
            if write_atomic_utf8(&rp, &raw).is_ok() {
                rollback_receipt_path = Some(rp.display().to_string());
            }
        }
    }
    (
        l4_sealed_count,
        round_n(l4_saved_bytes as f64 / 1_048_576.0, 2),
        rollback_receipt_path,
    )
}

fn record_lifecycle_gc_ledger(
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
        let drv = gc_drive_key(l1_paths.first().map(String::as_str).unwrap_or(""), &sys_drv);
        *by_drive.entry(drv.clone()).or_insert(0.0) += l1_saved_mb;
        *by_cat.entry("AgentNtfsCompact".to_owned()).or_insert(0.0) += l1_saved_mb;
        ledger_items.push(GcLedgerItem {
            id: "SL-L1".to_owned(),
            cat: "AgentNtfsCompact".to_owned(),
            drive: drv,
            mb: l1_saved_mb,
            target: l1_paths.first().cloned().unwrap_or_default(),
        });
    }
    for (idx, it) in executed_items.iter().enumerate() {
        if it.mb <= 0.0 {
            continue;
        }
        let drv = gc_drive_key(&it.path, &sys_drv);
        let cat = session_reclaim_category_for(&it.rule_id, &it.action_kind);
        *by_drive.entry(drv.clone()).or_insert(0.0) += it.mb;
        *by_cat.entry(cat.clone()).or_insert(0.0) += it.mb;
        ledger_items.push(GcLedgerItem {
            id: format!("SL-{:02}", idx + 1),
            cat,
            drive: drv,
            mb: it.mb,
            target: it.path.clone(),
        });
    }
    let op_id = format!("distill-{}", maint_core::utc_compact_iso_stamp());
    let _ = write_maint_gc_event(
        opts.out_dir,
        opts.main_dir,
        GcLedgerEvent {
            schema: 1,
            event_id: format!("distill|{op_id}"),
            ts: maint_core::now_iso_utc(),
            day: chrono::Utc::now().format("%Y-%m-%d").to_string(),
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
            disk_reclaimed_mb: total_reclaimed_mb,
            by_drive_mb: by_drive,
            by_category_mb: by_cat,
            items: ledger_items,
            ..Default::default()
        },
    );
    let _ = build_maint_gc_trend_report(opts.out_dir, opts.main_dir, false);
}

/// Execute or preview the unified opt-in AI session lifecycle (L3 distill + L1 WOF + L2 quarantine + bounded L4 seal + optional devmem sync).
pub fn run_session_lifecycle_tick(
    opts: &SessionLifecycleOpts<'_>,
) -> Result<SessionLifecycleReport> {
    let lc = &opts.policy.session_governance.auto_lifecycle;
    let preset = opts
        .policy
        .session_governance
        .detected_lifecycle_preset()
        .to_owned();
    let eff_mode = opts
        .mode_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| lc.resolved_mode());
    let (eff_agents, eff_inc) = filter_effective_lists(
        &lc.target_agents,
        &lc.include_reclaim_rules,
        opts.target_agents,
        opts.reclaim_categories,
    );
    let eff_exc = &lc.exclude_reclaim_rules;

    let want_l1 = opts.include_l1_compact.unwrap_or(lc.auto_l1_wof_compact);
    let want_l2 = match eff_mode {
        "clean" | "clean_and_seal" => opts.include_l4_seal.map_or_else(
            || !opts.lifecycle_auto || lc.auto_l2_quarantine_clean || opts.mode_override.is_some(),
            |_| true,
        ),
        _ => opts.lifecycle_auto && lc.auto_l2_quarantine_clean,
    };
    let want_l4 = opts.include_l4_seal.unwrap_or(
        (lc.auto_l4_cold_seal || eff_mode == "clean_and_seal")
            && opts.policy.session_governance.archive_vault.enabled,
    );
    let want_devmem = opts.sync_devmem.unwrap_or(lc.auto_sync_devmem);

    let sg = &opts.policy.session_governance.subagent_gc;
    let eff_sg_mode = resolve_effective_subagent_gc_mode(sg, opts.subagent_gc_mode_override);
    let want_subagent_gc =
        eff_sg_mode != "off" && (sg.enabled || opts.subagent_gc_mode_override.is_some());
    let effective_dry_run = opts.dry_run || !opts.approve;
    if opts.lifecycle_auto
        && !lc.enabled
        && !sg.enabled
        && opts.mode_override.is_none()
        && opts.subagent_gc_mode_override.is_none()
        && !effective_dry_run
    {
        return Ok(skipped_lifecycle_report(
            effective_dry_run,
            "SKIPPED_DISABLED",
            "session_governance.auto_lifecycle.enabled is false (opt-in)".to_owned(),
            eff_mode,
            preset,
            eff_sg_mode,
        ));
    }

    let due_status = evaluate_session_lifecycle_due(opts.out_dir, opts.policy);
    if !effective_dry_run && opts.lifecycle_auto && !opts.force_interval && !due_status.due {
        return Ok(skipped_lifecycle_report(
            false,
            "SKIPPED_COOLDOWN",
            format!(
                "cooldown active ({:.2}h remaining until {:?})",
                due_status.hours_until_next_run, due_status.next_eligible_utc
            ),
            eff_mode,
            preset,
            eff_sg_mode,
        ));
    }

    let mtx = named_mutex_key(IPC_MUTEX_DISTILL);
    let sw = std::time::Instant::now();
    maint_win32::sync::with_named_mutex(&mtx, 15_000, || {
        let pipeline_mode = if effective_dry_run || eff_mode == "audit" {
            "audit"
        } else if want_l2 {
            "clean"
        } else {
            "distill"
        };
        let summary = run_unified_pipeline_with_backfill(
            &UnifiedPipelineOpts {
                mode: pipeline_mode,
                home: opts.home,
                out_dir: opts.out_dir,
                policy_cfg: &opts.policy.agent_storage_governance,
                main_dir: Some(opts.main_dir),
                policy: Some(opts.policy),
                skip_magpie: opts.skip_magpie,
                magpie_csv_file: None,
                full_ledger_sync: opts.full_ledger_sync,
            },
            eff_agents,
            eff_inc,
            eff_exc,
            opts.backfill_fts_limit,
        )?;

        let mut warnings = Vec::new();
        let l1_cap = lc.resolved_l1_compact_max_files_per_run();
        let l1_paths: Vec<String> = summary
            .lzx_pending_paths
            .iter()
            .take(l1_cap)
            .cloned()
            .collect();
        let preview_l2: Vec<ReclaimCandidateItem> = if want_l2 {
            summary
                .reclaim_candidates
                .iter()
                .filter(|item| {
                    item.safe_auto
                        && item.action_kind == ACTION_KIND_QUARANTINE_CLEAN
                        && (!item.require_distilled || item.distilled_verified)
                        && matches_session_filters(
                            &item.agent,
                            &item.rule_id,
                            eff_agents,
                            eff_inc,
                            eff_exc,
                        )
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let preview_l4: Vec<ReclaimCandidateItem> = if want_l4 {
            select_bounded_l4_seal_candidates(
                &summary.reclaim_candidates,
                opts.policy,
                eff_agents,
                eff_inc,
                eff_exc,
            )
            .into_iter()
            .cloned()
            .collect()
        } else {
            Vec::new()
        };
        let preview_subagent: Vec<ReclaimCandidateItem> = if want_subagent_gc {
            select_bounded_subagent_gc_candidates(
                &summary.reclaim_candidates,
                opts.policy,
                eff_sg_mode,
                opts.subagent_min_age_override,
                opts.target_agents,
            )
            .into_iter()
            .cloned()
            .collect()
        } else {
            Vec::new()
        };

        if effective_dry_run {
            let l2_mb = round_n(preview_l2.iter().map(|i| i.mb).sum::<f64>(), 2);
            let l4_mb = round_n(preview_l4.iter().map(|i| i.mb).sum::<f64>(), 2);
            let sub_mb = round_n(preview_subagent.iter().map(|i| i.mb).sum::<f64>(), 2);
            return Ok(SessionLifecycleReport {
                ok: true,
                dry_run: true,
                persisted: false,
                skipped: false,
                skipped_reason: None,
                status: "DRY_RUN".to_owned(),
                mode: eff_mode.to_owned(),
                preset,
                sessions_total: summary.sessions_total,
                distilled_total: summary.distilled_total,
                newly_distilled: summary.newly_distilled,
                fts_backfilled_count: summary.fts_backfilled_count,
                fts_total_count: summary.fts_total_count,
                l1_candidate_files: if want_l1 { l1_paths.len() } else { 0 },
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
                devmem_synced: false,
                devmem_status: if want_devmem && opts.policy.memory_bridge_active() {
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
            });
        }

        let mut executed_items = summary.reclaim_executed_items.clone();
        let outp = OutPaths::new(opts.out_dir);
        let log_file = outp.logs_dir().join(format!(
            "session-lifecycle-{}.log",
            maint_core::utc_compact_iso_stamp()
        ));
        let mut l1_stats = if want_l1 && !l1_paths.is_empty() {
            compact_paths_lzx_detailed(
                opts.policy,
                opts.main_dir,
                opts.home,
                Some(opts.out_dir),
                &l1_paths,
                &log_file,
            )
        } else {
            LzxCompactStats::default()
        };
        let l1_saved_mb = round_n(l1_stats.saved_bytes as f64 / 1_048_576.0, 2);

        let (l4_sealed_count, l4_saved_mb, mut rollback_receipt_path) =
            if want_l4 && !preview_l4.is_empty() {
                execute_l4_seals(opts, &outp, &preview_l4, &mut executed_items, &mut warnings)
            } else {
                (0, 0.0, None)
            };

        let (sub_reclaimed_count, sub_reclaimed_mb, sub_exec_items, sub_receipt, sub_warnings) =
            if want_subagent_gc && !preview_subagent.is_empty() {
                let already_done: FastHashSet<&str> =
                    executed_items.iter().map(|e| e.path.as_str()).collect();
                let remaining: Vec<ReclaimCandidateItem> = preview_subagent
                    .iter()
                    .filter(|it| !already_done.contains(it.path.as_str()))
                    .cloned()
                    .collect();
                execute_subagent_gc_items(
                    opts.out_dir,
                    Some(opts.main_dir),
                    opts.policy,
                    eff_sg_mode,
                    &remaining,
                )
            } else {
                (0, 0.0, Vec::new(), None, Vec::new())
            };
        executed_items.extend(sub_exec_items);
        warnings.extend(sub_warnings);
        if rollback_receipt_path.is_none() {
            rollback_receipt_path = sub_receipt.map(|p| p.display().to_string());
        }

        let mut db_compact_saved_mb = 0.0_f64;
        if sg.compact_maint_analytics_dbs {
            let db_stats = compact_idle_maint_analytics_dbs(
                opts.policy,
                opts.main_dir,
                opts.home,
                opts.out_dir,
                &log_file,
            );
            db_compact_saved_mb = round_n(db_stats.saved_bytes as f64 / 1_048_576.0, 2);
            l1_stats.compressed_files += db_stats.compressed_files;
        }
        let eff_l1_saved_mb = round_n(l1_saved_mb + db_compact_saved_mb, 2);

        let total_reclaimed_mb = round_n(
            eff_l1_saved_mb + summary.reclaim_executed_mb + l4_saved_mb + sub_reclaimed_mb,
            2,
        );
        if !opts.skip_ledger_write && total_reclaimed_mb >= 0.1 {
            record_lifecycle_gc_ledger(
                opts,
                eff_mode,
                &log_file,
                &l1_paths,
                l1_saved_mb,
                &executed_items,
                total_reclaimed_mb,
            );
        }

        let prev_state = load_session_lifecycle_state(opts.out_dir);
        let mut devmem_synced = false;
        let mut devmem_status = "SKIPPED".to_owned();
        let mut last_devmem_sync_utc = prev_state.last_devmem_sync_utc.clone();
        let mut last_devmem_ok = prev_state.last_devmem_ok;
        if want_devmem
            && opts.policy.memory_bridge_active()
            && (opts.force_interval || due_status.devmem_due || summary.newly_distilled > 0)
        {
            let max_ins = opts.policy.memory_bridge.max_insert_per_run.max(1);
            match run_devmem_sync_bridge(
                opts.main_dir,
                opts.out_dir,
                opts.policy,
                true,
                false,
                false,
                max_ins,
            ) {
                Ok(out) => {
                    devmem_status = out.status;
                    devmem_synced = out.ok && !out.skipped;
                    if devmem_synced {
                        last_devmem_sync_utc = Some(maint_core::now_iso_utc());
                    }
                    last_devmem_ok = Some(out.ok);
                    if !out.ok && !out.stderr.trim().is_empty() {
                        warnings.push(format!("devmem sync failed: {}", out.stderr.trim()));
                    }
                }
                Err(e) => {
                    devmem_status = "ERROR".to_owned();
                    last_devmem_ok = Some(false);
                    warnings.push(format!("devmem sync error: {e}"));
                }
            }
        }

        let iv_secs = (lc.resolved_interval_hours() * 3600.0).round() as i64;
        let next_eligible = (chrono::Utc::now() + chrono::Duration::seconds(iv_secs))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let next_state = SessionLifecycleState {
            schema: 1,
            last_run_utc: Some(maint_core::now_iso_utc()),
            last_mode: eff_mode.to_owned(),
            last_preset: preset.clone(),
            last_status: if warnings.is_empty() {
                "OK".to_owned()
            } else {
                "WARN".to_owned()
            },
            last_duration_ms: sw.elapsed().as_millis() as u64,
            last_distilled_new: summary.newly_distilled,
            last_distilled_total: summary.distilled_total,
            last_l1_compressed_files: l1_stats.compressed_files,
            last_l1_saved_mb: eff_l1_saved_mb,
            last_l2_reclaimed_count: summary.reclaim_executed_count,
            last_l2_reclaimed_mb: summary.reclaim_executed_mb,
            last_l4_sealed_count: l4_sealed_count,
            last_l4_saved_mb: l4_saved_mb,
            last_subagent_reclaimed_count: sub_reclaimed_count,
            last_subagent_reclaimed_mb: sub_reclaimed_mb,
            last_fts_backfilled: summary.fts_backfilled_count,
            last_devmem_sync_utc,
            last_devmem_ok,
            next_eligible_utc: Some(next_eligible),
            last_warnings: warnings.clone(),
        };
        let _ = save_session_lifecycle_state(opts.out_dir, &next_state);

        Ok(SessionLifecycleReport {
            ok: true,
            dry_run: false,
            persisted: true,
            skipped: false,
            skipped_reason: None,
            status: next_state.last_status,
            mode: eff_mode.to_owned(),
            preset,
            sessions_total: summary.sessions_total,
            distilled_total: summary.distilled_total,
            newly_distilled: summary.newly_distilled,
            fts_backfilled_count: summary.fts_backfilled_count,
            fts_total_count: summary.fts_total_count,
            l1_candidate_files: if want_l1 { l1_paths.len() } else { 0 },
            l1_compressed_files: l1_stats.compressed_files,
            l1_saved_mb: eff_l1_saved_mb,
            l2_candidate_count: summary.reclaim_candidates.len(),
            l2_candidate_mb: round_n(
                summary.reclaim_candidates.iter().map(|c| c.mb).sum::<f64>(),
                2,
            ),
            l2_reclaimed_count: summary.reclaim_executed_count,
            l2_reclaimed_mb: summary.reclaim_executed_mb,
            l4_candidate_count: preview_l4.len(),
            l4_candidate_mb: round_n(preview_l4.iter().map(|c| c.mb).sum::<f64>(), 2),
            l4_sealed_count,
            l4_saved_mb,
            subagent_gc_mode: eff_sg_mode.to_owned(),
            subagent_candidate_count: preview_subagent.len(),
            subagent_candidate_mb: round_n(preview_subagent.iter().map(|c| c.mb).sum::<f64>(), 2),
            subagent_reclaimed_count: sub_reclaimed_count,
            subagent_reclaimed_mb: sub_reclaimed_mb,
            devmem_synced,
            devmem_status,
            rollback_receipt: rollback_receipt_path,
            preview_l2_items: Vec::new(),
            preview_l4_items: Vec::new(),
            preview_subagent_items: Vec::new(),
            executed_items,
            warnings,
        })
    })
}
