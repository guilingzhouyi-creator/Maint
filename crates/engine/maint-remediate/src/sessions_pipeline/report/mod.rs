mod bridge;
mod markdown;

#[doc(hidden)]
pub use bridge::collect_gateway_memory_counts;

use super::UnifiedCliSummary;
use super::adapters::{GatewayRequestArchiveCands, ReclaimCandidateItem};
use bridge::{aggregate_top_workspaces, collect_memory_bridge_summary};
use maint_core::FastHashMap;
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::config::catalog::{
    RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD, SESSION_ROLE_ROOT,
    SESSION_ROLE_SUBAGENT,
};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_sessions::core::DISTILL_SCHEMA_VERSION;
use maint_sessions::protobuf_sessions::{AgentCandidates, AgentStats, SessionIndexRow, gb_f, mb_f};
use maint_sessions::usage_ledger::BuiltTokenAnalytics;
use markdown::{MarkdownReportData, write_sessions_markdown_report};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;

pub(in crate::sessions_pipeline) struct ReportBuildInput<'a> {
    pub mode: &'a str,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub sess_dir: &'a Path,
    pub policy: Option<&'a Policy>,
    pub now_ts: f64,
    pub ledger_path: &'a Path,
    pub ra_prune_days: f64,
    pub ra_cands: GatewayRequestArchiveCands,
    pub all_rows: &'a [SessionIndexRow],
    pub agent_stats: &'a [AgentStats],
    pub tok_res: &'a BuiltTokenAnalytics,
    pub reclaim_candidates: Vec<ReclaimCandidateItem>,
    pub reclaim_executed_count: usize,
    pub reclaim_executed_mb: f64,
    pub reclaim_executed_items: Vec<super::UnifiedReclaimExecItem>,
    pub skipped_by_reason: std::collections::BTreeMap<String, usize>,
    pub warnings: Vec<String>,
    pub fts_indexed_count: usize,
    pub fts_backfilled_count: usize,
    pub fts_total_count: usize,
    pub ir_exported_count: usize,
    pub cold_archive_count: usize,
    pub wof_probe_map: &'a FastHashMap<String, (maint_win32::WofBackingState, bool)>,
}

pub(in crate::sessions_pipeline) fn build_unified_reports_and_summary(
    inp: ReportBuildInput<'_>,
) -> Result<UnifiedCliSummary> {
    let _ = (inp.home, inp.out_dir);
    let tot_l: u64 = inp.agent_stats.iter().map(|s| s.logical_bytes).sum();
    let tot_p: u64 = inp.agent_stats.iter().map(|s| s.physical_bytes).sum();
    let tot_f: u64 = inp.agent_stats.iter().map(|s| s.files).sum();
    let tot_c: u64 = inp.agent_stats.iter().map(|s| s.compressed_files).sum();
    let tot_sess: usize = inp.agent_stats.iter().map(|s| s.sessions).sum();
    let tot_dist: usize = inp.agent_stats.iter().map(|s| s.distilled).sum();
    let tot_new: usize = inp.agent_stats.iter().map(|s| s.newly_distilled).sum();
    let tot_gob: usize = inp
        .agent_stats
        .iter()
        .map(|s| s.gateway_cache_matched)
        .sum();

    let primary_idx = inp.agent_stats.iter().position(|s| {
        let c = &s.candidates;
        !c.old_bin_files.is_empty()
            || !c.scratch_dirs.is_empty()
            || !c.brain_media_files.is_empty()
            || !c.tf_files.is_empty()
            || !c.logs_chunks_dirs.is_empty()
            || !c.shard_dirs.is_empty()
            || !c.brain_scratch_dirs.is_empty()
    });
    let default_cands = AgentCandidates::default();
    let primary_cands = primary_idx
        .and_then(|idx| inp.agent_stats.get(idx))
        .map_or(&default_cands, |s| &s.candidates);

    let mut other_compact_paths = Vec::new();
    let mut other_compact_logical = 0u64;
    let mut cache_dirs = Vec::new();
    let mut cache_bytes = 0u64;
    let mut roll_files = Vec::new();
    let mut roll_bytes = 0u64;
    for (idx, s) in inp.agent_stats.iter().enumerate() {
        let c = &s.candidates;
        if Some(idx) != primary_idx {
            other_compact_paths.extend(c.compact_paths.iter().cloned());
            other_compact_logical += c.compact_logical;
        }
        cache_dirs.extend(c.zcode_cache_dirs.iter().cloned());
        cache_bytes += c.zcode_cache_bytes;
        roll_files.extend(c.zcode_rollout_files.iter().cloned());
        roll_bytes += c.zcode_rollout_bytes;
    }

    let top_ws = aggregate_top_workspaces(inp.all_rows);
    let mem_bridge = collect_memory_bridge_summary(inp.policy);
    let (mp_mem_total, mp_mem_global, mp_mem_project) =
        collect_gateway_memory_counts(inp.home, inp.policy);
    let high_sig_total = inp
        .all_rows
        .iter()
        .filter(|r| r.role == SESSION_ROLE_ROOT && r.signal_score >= 70)
        .count();

    let gen_at = UtcTimestamp::from_timestamp(inp.now_ts as i64, 0)
        .unwrap_or_else(UtcTimestamp::now)
        .to_rfc3339();
    let agents_json: Vec<Value> = inp
        .agent_stats
        .iter()
        .map(|s| {
            json!({
                "agent": s.agent,
                "logicalMb": mb_f(s.logical_bytes),
                "physicalMb": mb_f(s.physical_bytes),
                "savedMb": mb_f(s.logical_bytes.saturating_sub(s.physical_bytes)),
                "sessions": s.sessions,
                "roots": s.roots,
                "subagents": s.subagents,
                "execMetaMb": mb_f(s.exec_meta_bytes),
                "distilled": s.distilled,
                "gatewayCacheMatched": s.gateway_cache_matched,
                "uncompressedColdMb": mb_f(s.candidates.compact_logical),
            })
        })
        .collect();

    let compact_logical_mb = mb_f(primary_cands.compact_logical);
    let other_compact_mb = mb_f(other_compact_logical);
    let est_ratio = maint_core::config::catalog::DEFAULT_LZX_EST_SAVINGS_RATIO;
    let other_est_save = round_n(other_compact_mb * est_ratio, 1);
    let agent_cache_tot_mb = mb_f(cache_bytes + roll_bytes);
    let primary_safe_bytes = primary_cands.old_bin_bytes
        + primary_cands.scratch_bytes
        + primary_cands.brain_scratch_bytes
        + primary_cands.orphan_wal_bytes
        + primary_cands.tf_bytes
        + primary_cands.logs_chunks_bytes
        + primary_cands.brain_media_bytes
        + primary_cands.shard_bytes;
    let safe_reclaim_mb = round_n(
        mb_f(primary_safe_bytes) + agent_cache_tot_mb + inp.ra_cands.prune_physical_mb,
        2,
    );
    let uncompressed_cold_mb = round_n(
        compact_logical_mb + other_compact_mb + inp.ra_cands.compact_target_logical_mb,
        2,
    );
    let lzx_est_saved_mb = round_n(
        compact_logical_mb * est_ratio + other_est_save + inp.ra_cands.compact_est_saved_mb,
        1,
    );
    let mut lzx_seen: HashSet<String> = HashSet::new();
    let mut lzx_pending_paths: Vec<String> = Vec::new();
    for path_str in primary_cands
        .compact_paths
        .iter()
        .chain(other_compact_paths.iter())
        .chain(inp.ra_cands.compact_paths.iter())
    {
        let (wof_state, has_active_sidecar) =
            inp.wof_probe_map.get(path_str).copied().unwrap_or_else(|| {
                let pp = Path::new(path_str);
                (
                    maint_win32::query_wof_backing_state(pp),
                    maint_win32::sqlite_has_active_sidecar(pp),
                )
            });
        if has_active_sidecar || !matches!(wof_state, maint_win32::WofBackingState::Uncompressed) {
            continue;
        }
        if lzx_seen.insert(path_str.clone()) {
            lzx_pending_paths.push(path_str.clone());
        }
    }

    let sub_rows: Vec<&SessionIndexRow> = inp
        .all_rows
        .iter()
        .filter(|r| r.role == SESSION_ROLE_SUBAGENT)
        .collect();
    let sub_dist = sub_rows
        .iter()
        .filter(|r| !r.distilled_path.is_empty())
        .count();
    let sub_cold = inp
        .reclaim_candidates
        .iter()
        .filter(|c| c.is_subagent && c.rule_id == RULE_SESSION_SUBAGENT_COLD)
        .count();
    let sub_trim = inp
        .reclaim_candidates
        .iter()
        .filter(|c| c.is_subagent && c.rule_id == RULE_SESSION_SUBAGENT_ARTIFACTS)
        .count();
    let sub_mb = round_n(sub_rows.iter().map(|r| r.physical_mb).sum::<f64>(), 2);
    let subagent_summary_json = json!({
        "total": sub_rows.len(),
        "distilled": sub_dist,
        "physicalMb": sub_mb,
        "coldStoreCandidates": sub_cold,
        "artifactTrimCandidates": sub_trim,
    });

    let unified = json!({
        "schemaVersion": DISTILL_SCHEMA_VERSION,
        "generatedAt": gen_at,
        "mode": inp.mode,
        "totals": {
            "logicalGb": gb_f(tot_l),
            "physicalGb": gb_f(tot_p),
            "savedByNtfsGb": gb_f(tot_l.saturating_sub(tot_p)),
            "files": tot_f,
            "compressedFiles": tot_c,
            "agentsDetected": inp.agent_stats.len(),
            "sessionsTotal": tot_sess,
            "distilledTotal": tot_dist,
            "newlyDistilled": tot_new,
            "highSignalRoots": high_sig_total,
            "gatewayCacheMatched": tot_gob,
            "safeReclaimMb": safe_reclaim_mb,
            "uncompressedColdMb": uncompressed_cold_mb,
            "lzxPendingCount": lzx_pending_paths.len(),
            "lzxEstSavedMb": lzx_est_saved_mb,
        },
        "lzxPendingPaths": lzx_pending_paths,
        "agents": agents_json,
        "candidates": {
            "sessionSubtrees": {
                "oldBin": {"count": primary_cands.old_bin_files.len(), "reclaimableMb": mb_f(primary_cands.old_bin_bytes), "files": primary_cands.old_bin_files},
                "scratchTargets": {"count": primary_cands.scratch_dirs.len(), "reclaimableMb": mb_f(primary_cands.scratch_bytes), "dirs": primary_cands.scratch_dirs},
                "brainScratch": {"count": primary_cands.brain_scratch_dirs.len(), "reclaimableMb": mb_f(primary_cands.brain_scratch_bytes)},
                "orphanWalSidecars": {"count": primary_cands.orphan_wal_files.len(), "reclaimableMb": mb_f(primary_cands.orphan_wal_bytes)},
                "subagentArtifactsGt7d": {"count": primary_cands.subagent_artifact_paths.len(), "reclaimableMb": mb_f(primary_cands.subagent_artifact_bytes)},
                "transcriptFullGt7d": {"count": primary_cands.tf_files.len(), "reclaimableMb": mb_f(primary_cands.tf_bytes), "files": primary_cands.tf_files},
                "logsChunksGt3d": {"count": primary_cands.logs_chunks_dirs.len(), "reclaimableMb": mb_f(primary_cands.logs_chunks_bytes), "dirs": primary_cands.logs_chunks_dirs},
                "brainMediaGt7d": {"count": primary_cands.brain_media_files.len(), "reclaimableMb": mb_f(primary_cands.brain_media_bytes), "files": primary_cands.brain_media_files},
                "sysgenShardsGt14d": {"count": primary_cands.shard_dirs.len(), "reclaimableMb": mb_f(primary_cands.shard_bytes), "dirs": primary_cands.shard_dirs},
                "ntfsCompactColdGt3d": {"count": primary_cands.compact_paths.len(), "targetLogicalMb": compact_logical_mb, "estSavedMb": round_n(compact_logical_mb * est_ratio, 1), "paths": primary_cands.compact_paths},
                "subagentOrArchivedGt7d": {"count": primary_cands.sub_arch_paths.len(), "physicalMb": mb_f(primary_cands.sub_arch_bytes), "paths": primary_cands.sub_arch_paths},
            },
            "otherAgentsNtfsCompactGt3d": {
                "count": other_compact_paths.len(),
                "targetLogicalMb": other_compact_mb,
                "estSavedMb": other_est_save,
                "paths": other_compact_paths,
            },
            "agentCacheAndRollout": {
                "cacheDirsCount": cache_dirs.len(),
                "cachePhysicalMb": mb_f(cache_bytes),
                "cacheDirs": cache_dirs,
                "rolloutFilesCount": roll_files.len(),
                "rolloutPhysicalMb": mb_f(roll_bytes),
                "rolloutFiles": roll_files,
                "totalReclaimableMb": agent_cache_tot_mb,
            },
            "gatewayRequestArchive": inp.ra_cands,
        },
        "tokenStats": {
            "ledgerPath": inp.ledger_path.display().to_string(),
            "tokenReportJson": inp.tok_res.json_path.display().to_string(),
            "tokenReportMd": inp.tok_res.md_path.display().to_string(),
            "insertedCalls": inp.tok_res.report.ingest.inserted_rows,
            "allTime": inp.tok_res.report.all_time,
            "last30d": inp.tok_res.report.last30d,
            "last24h": inp.tok_res.report.last24h,
            "byAgent": inp.tok_res.report.by_agent,
            "topModels": inp.tok_res.report.by_model.iter().take(8).collect::<Vec<_>>(),
        },
        "memoryBridge": {
            "activeTotal": mem_bridge.active_total,
            "vectorIndexedTotal": mem_bridge.vec_total,
            "unindexedTotal": mem_bridge.unindexed_total,
            "unindexedWarning": mem_bridge.unindexed_warning,
            "projectDbs": mem_bridge.dbs,
        },
        "gatewayMemory": {
            "entries": mp_mem_total,
            "globalCount": mp_mem_global,
            "projectCount": mp_mem_project,
        },
        "tiers": {
            "l1WofPendingCount": lzx_pending_paths.len(),
            "l1WofEstSavedMb": lzx_est_saved_mb,
            "l1AlreadySavedGb": gb_f(tot_l.saturating_sub(tot_p)),
            "l2SafeReclaimCount": inp.reclaim_candidates.len(),
            "l2SafeReclaimMb": safe_reclaim_mb,
            "l2ExecutedCount": inp.reclaim_executed_count,
            "l2ExecutedMb": inp.reclaim_executed_mb,
            "l3DistilledTotal": tot_dist,
            "l3FtsIndexedNew": inp.fts_indexed_count,
            "l3FtsBackfilled": inp.fts_backfilled_count,
            "l3FtsTotal": inp.fts_total_count,
            "l3FtsCoveragePct": if tot_dist > 0 {
                round_n((inp.fts_total_count as f64 / tot_dist as f64) * 100.0, 1)
            } else {
                0.0
            },
            "l4ColdSealedCount": inp.cold_archive_count,
            "irExportedCount": inp.ir_exported_count,
        },
        "subagentSummary": subagent_summary_json,
        "reclaimCandidates": inp.reclaim_candidates,
        "skippedByReason": inp.skipped_by_reason,
        "warnings": inp.warnings,
        "topWorkspaces": top_ws,
    });

    write_atomic_utf8(
        &inp.sess_dir
            .join(maint_core::config::catalog::FILE_SESSIONS_ANALYTICS_LATEST_JSON),
        &format!("{}\n", maint_core::to_pretty_json(&unified)?),
    )?;

    write_sessions_markdown_report(&MarkdownReportData {
        inp: &inp,
        gen_at: &gen_at,
        tot_l,
        tot_p,
        tot_f,
        tot_c,
        tot_sess,
        tot_dist,
        tot_new,
        high_sig_total,
        tot_gob,
        mem_bridge: &mem_bridge,
        mp_mem_total,
        mp_mem_project,
        mp_mem_global,
        primary_cands,
        primary_safe_bytes,
        other_compact_count: other_compact_paths.len(),
        other_compact_mb,
        other_est_save,
        agent_cache_tot_mb,
        top_ws: &top_ws,
    })?;

    let ta = &inp.tok_res.report.all_time;
    Ok(UnifiedCliSummary {
        ok: true,
        schema_version: super::DISTILL_SUMMARY_SCHEMA_V1.to_owned(),
        mode: inp.mode.to_owned(),
        agents_detected: inp.agent_stats.len(),
        sessions_total: tot_sess,
        distilled_total: tot_dist,
        newly_distilled: tot_new,
        high_signal_roots: high_sig_total,
        physical_gb: gb_f(tot_p),
        logical_gb: gb_f(tot_l),
        saved_by_ntfs_gb: gb_f(tot_l.saturating_sub(tot_p)),
        gateway_cache_matched: tot_gob,
        requests_total: ta.requests,
        in_tokens_all: ta.in_tokens,
        out_tokens_all: ta.out_tokens,
        cache_hit_pct_all: ta.cache_hit_pct,
        cost_usd_all: ta.cost_usd,
        other_compact_count: other_compact_paths.len(),
        other_compact_est_save_mb: other_est_save,
        agent_cache_reclaimable_mb: agent_cache_tot_mb,
        safe_reclaim_mb,
        uncompressed_cold_mb,
        lzx_est_saved_mb,
        lzx_pending_paths,
        reclaim_candidates: inp.reclaim_candidates,
        reclaim_executed_count: inp.reclaim_executed_count,
        reclaim_executed_mb: inp.reclaim_executed_mb,
        reclaim_executed_items: inp.reclaim_executed_items,
        fts_indexed_count: inp.fts_indexed_count,
        fts_backfilled_count: inp.fts_backfilled_count,
        fts_total_count: inp.fts_total_count,
        ir_exported_count: inp.ir_exported_count,
        skipped_by_reason: inp.skipped_by_reason,
        warnings: inp.warnings,
    })
}
