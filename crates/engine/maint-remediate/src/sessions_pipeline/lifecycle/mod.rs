mod exec;
mod state_io;
mod types;

#[doc(hidden)]
pub use exec::select_bounded_l4_seal_candidates;
pub use state_io::{MemoryBridgeSyncOutcome, run_memory_bridge_sync};
pub use types::{SessionLifecycleOpts, SessionLifecycleReport};

use super::adapters::ReclaimCandidateItem;
use super::quarantine::matches_session_filters;
use super::subagent_gc::{
    execute_subagent_gc_items, resolve_effective_subagent_gc_mode,
    select_bounded_subagent_gc_candidates,
};
use super::{UnifiedPipelineOpts, run_unified_pipeline_with_backfill};
use crate::autogc::executors::{LzxCompactStats, compact_paths_lzx_detailed};
use exec::{
    DryRunReportInput, build_dry_run_lifecycle_report, compact_idle_analytics_dbs,
    execute_l4_seals, filter_effective_lists, record_lifecycle_gc_ledger, skipped_lifecycle_report,
};
use maint_core::FastHashSet;
use maint_core::config::OutPaths;
use maint_core::config::catalog::{ACTION_KIND_QUARANTINE_CLEAN, IPC_MUTEX_DISTILL};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::named_mutex_key;
use maint_observe::session_lifecycle::{
    SessionLifecycleState, evaluate_session_lifecycle_due, load_session_lifecycle_state,
};
use state_io::save_session_lifecycle_state;

/// Execute or preview the unified opt-in AI session lifecycle (L3 distill + L1 WOF + L2 quarantine + bounded L4 seal + optional memory bridge sync).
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
    let want_bridge = opts
        .sync_memory_bridge
        .unwrap_or(lc.auto_sync_memory_bridge);

    let sg = &opts.policy.session_governance.subagent_gc;
    let eff_sg_mode = resolve_effective_subagent_gc_mode(sg, opts.subagent_gc_mode_override);
    let want_subagent_gc =
        eff_sg_mode != "off" && (sg.enabled || opts.subagent_gc_mode_override.is_some());
    let effective_dry_run = opts.dry_run || !opts.approve || eff_mode == "audit";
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
    maint_core::with_named_lock(&mtx, 15_000, || {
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
                skip_gateway: opts.skip_gateway,
                usage_csv_file: None,
                full_ledger_sync: opts.full_ledger_sync,
            },
            eff_agents,
            eff_inc,
            eff_exc,
            opts.backfill_fts_limit,
        )?;

        let mut warnings = summary.warnings.clone();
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
            return Ok(build_dry_run_lifecycle_report(DryRunReportInput {
                opts,
                summary: &summary,
                eff_mode,
                preset,
                eff_sg_mode,
                want_l1,
                l1_candidate_files: l1_paths.len(),
                want_bridge,
                preview_l2,
                preview_l4,
                preview_subagent,
                warnings,
            }));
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
        if sg.compact_analytics_dbs {
            let db_stats = compact_idle_analytics_dbs(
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
        let mut memory_bridge_synced = false;
        let mut memory_bridge_status = "SKIPPED".to_owned();
        let mut last_memory_bridge_sync_utc = prev_state.last_memory_bridge_sync_utc.clone();
        let mut last_memory_bridge_ok = prev_state.last_memory_bridge_ok;
        if want_bridge
            && opts.policy.memory_bridge_active()
            && (opts.force_interval || due_status.memory_bridge_due || summary.newly_distilled > 0)
        {
            let max_ins = opts.policy.memory_bridge.max_insert_per_run.max(1);
            match run_memory_bridge_sync(
                opts.main_dir,
                opts.out_dir,
                opts.policy,
                true,
                false,
                false,
                max_ins,
            ) {
                Ok(out) => {
                    memory_bridge_status = out.status;
                    memory_bridge_synced = out.ok && !out.skipped;
                    if memory_bridge_synced {
                        last_memory_bridge_sync_utc = Some(maint_core::now_iso_utc());
                    }
                    last_memory_bridge_ok = Some(out.ok);
                    if !out.ok && !out.stderr.trim().is_empty() {
                        warnings.push(format!("memory_bridge sync failed: {}", out.stderr.trim()));
                    }
                }
                Err(e) => {
                    memory_bridge_status = "ERROR".to_owned();
                    last_memory_bridge_ok = Some(false);
                    warnings.push(format!("memory_bridge sync error: {e}"));
                }
            }
        }

        let iv_secs = (lc.resolved_interval_hours() * 3600.0).round() as i64;
        let next_eligible =
            (maint_core::UtcTimestamp::now() + maint_core::TimeDelta::seconds(iv_secs)).to_iso_z();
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
            last_memory_bridge_sync_utc,
            last_memory_bridge_ok,
            next_eligible_utc: Some(next_eligible),
            last_warnings: warnings.clone(),
        };
        let _ = save_session_lifecycle_state(opts.out_dir, &next_state);

        Ok(SessionLifecycleReport {
            ok: true,
            schema_version: super::DISTILL_SUMMARY_SCHEMA_V1.to_owned(),
            dry_run: false,
            persisted: true,
            skipped: false,
            skipped_reason: None,
            status: next_state.last_status,
            mode: eff_mode.to_owned(),
            preset,
            agents_detected: summary.agents_detected,
            sessions_total: summary.sessions_total,
            distilled_total: summary.distilled_total,
            newly_distilled: summary.newly_distilled,
            fts_backfilled_count: summary.fts_backfilled_count,
            fts_total_count: summary.fts_total_count,
            reclaim_executed_count: summary.reclaim_executed_count + sub_reclaimed_count,
            reclaim_executed_mb: round_n(summary.reclaim_executed_mb + sub_reclaimed_mb, 2),
            skipped_by_reason: summary.skipped_by_reason,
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
            memory_bridge_synced,
            memory_bridge_status,
            rollback_receipt: rollback_receipt_path,
            preview_l2_items: Vec::new(),
            preview_l4_items: Vec::new(),
            preview_subagent_items: Vec::new(),
            executed_items,
            warnings,
        })
    })
}
