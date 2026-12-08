pub mod adapters;
pub mod report;

pub use adapters::{
    default_agent_adapters, resolve_effective_adapters, resolve_effective_adapters_for_home,
    MagpieRequestArchiveCands, ReclaimCandidateItem,
};

use adapters::{
    collect_by_adapter_specs, collect_reclaim_candidates, load_gateway_tracking,
    scan_agent_archive_dirs, AdapterCollectArgs,
};
use report::{build_unified_reports_and_summary, ReportBuildInput};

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
use crate::sessions_archive::seal_cold_session;
use crate::sessions_catalog::{
    backfill_missing_fts_from_distilled, export_normalized_ir_jsonl, fts_coverage_stats,
    list_cold_archives, load_parse_cache_lru, mark_sessions_reclaimed, open_sessions_catalog,
    save_parse_cache_diff_lru, upsert_digests_fts_batch, upsert_session_catalog_rows,
};
use crate::sessions_core::{
    read_distilled_gz, write_distilled_gz, ChildSubagentRollupItem, WorkspaceNormCfg,
};
use crate::usage_ledger::{
    build_token_analytics, compact_api_calls_before_days, get_session_token_map, ingest_magpie_csv,
    now_unix_secs, open_ledger, upsert_session_rollups, usage_ledger_db_path, IngestStats,
    SessionRollupInput,
};
use maint_core::config::catalog::{
    ACTION_KIND_QUARANTINE_CLEAN, ACTION_KIND_SEAL_COLD_ARCHIVE, RULE_SESSION_BRAIN_SCRATCH,
    RULE_SESSION_LOGS_CHUNKS, RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD,
    RULE_SESSION_SYSGEN_SHARDS, RULE_SESSION_TRANSCRIPT_FULL,
};
use maint_core::config::{AgentStorageGovCfg, OutPaths, Policy, SubAgentGcCfg};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::{FastHashMap, FastHashSet};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedReclaimExecItem {
    pub rule_id: String,
    pub agent: String,
    pub path: String,
    pub mb: f64,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive_id: String,
}

pub struct UnifiedPipelineOpts<'a> {
    pub mode: &'a str,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub policy_cfg: &'a AgentStorageGovCfg,
    pub main_dir: Option<&'a Path>,
    pub policy: Option<&'a Policy>,
    pub skip_magpie: bool,
    pub magpie_csv_file: Option<&'a Path>,
    pub full_ledger_sync: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnifiedCliSummary {
    pub ok: bool,
    pub mode: String,
    #[serde(rename = "agentsDetected")]
    pub agents_detected: usize,
    #[serde(rename = "sessionsTotal")]
    pub sessions_total: usize,
    #[serde(rename = "distilledTotal")]
    pub distilled_total: usize,
    #[serde(rename = "newlyDistilled")]
    pub newly_distilled: usize,
    #[serde(rename = "highSignalRoots")]
    pub high_signal_roots: usize,
    #[serde(rename = "physicalGb")]
    pub physical_gb: f64,
    #[serde(rename = "logicalGb")]
    pub logical_gb: f64,
    #[serde(rename = "savedByNtfsGb")]
    pub saved_by_ntfs_gb: f64,
    #[serde(rename = "magpieGobMatched")]
    pub magpie_gob_matched: usize,
    #[serde(rename = "requestsTotal")]
    pub requests_total: i64,
    #[serde(rename = "inTokensAll")]
    pub in_tokens_all: i64,
    #[serde(rename = "outTokensAll")]
    pub out_tokens_all: i64,
    #[serde(rename = "cacheHitPctAll")]
    pub cache_hit_pct_all: f64,
    #[serde(rename = "costUsdAll")]
    pub cost_usd_all: f64,
    #[serde(rename = "otherCompactCount")]
    pub other_compact_count: usize,
    #[serde(rename = "otherCompactEstSaveMb")]
    pub other_compact_est_save_mb: f64,
    #[serde(rename = "zcodeReclaimableMb")]
    pub zcode_reclaimable_mb: f64,
    #[serde(rename = "safeReclaimMb")]
    pub safe_reclaim_mb: f64,
    #[serde(rename = "uncompressedColdMb")]
    pub uncompressed_cold_mb: f64,
    #[serde(rename = "lzxEstSavedMb")]
    pub lzx_est_saved_mb: f64,
    #[serde(rename = "lzxPendingPaths")]
    pub lzx_pending_paths: Vec<String>,
    #[serde(rename = "reclaimCandidates")]
    pub reclaim_candidates: Vec<ReclaimCandidateItem>,
    #[serde(rename = "reclaimExecutedCount")]
    pub reclaim_executed_count: usize,
    #[serde(rename = "reclaimExecutedMb")]
    pub reclaim_executed_mb: f64,
    #[serde(
        rename = "reclaimExecutedItems",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reclaim_executed_items: Vec<UnifiedReclaimExecItem>,
    #[serde(rename = "ftsIndexedCount")]
    pub fts_indexed_count: usize,
    #[serde(rename = "ftsBackfilledCount", default)]
    pub fts_backfilled_count: usize,
    #[serde(rename = "ftsTotalCount", default)]
    pub fts_total_count: usize,
    #[serde(rename = "irExportedCount")]
    pub ir_exported_count: usize,
}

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

fn matches_session_filters(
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

fn quarantine_selected_items(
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

fn quarantine_safe_reclaim_candidates(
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

/// Unified multi-agent session governance, V3 distillation, SQLite token ledger & report generator.
pub fn run_unified_pipeline(opts: &UnifiedPipelineOpts<'_>) -> Result<UnifiedCliSummary> {
    run_unified_pipeline_with_backfill(opts, &[], &[], &[], None)
}

pub(crate) fn run_unified_pipeline_filtered(
    opts: &UnifiedPipelineOpts<'_>,
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
) -> Result<UnifiedCliSummary> {
    run_unified_pipeline_with_backfill(opts, target_agents, include_rules, exclude_rules, None)
}

fn apply_parent_subagent_rollups(
    cat_con: &mut rusqlite::Connection,
    rows: &[crate::sessions_antigravity::SessionIndexRow],
) -> usize {
    let mut row_by_key: BTreeMap<(&str, &str), &crate::sessions_antigravity::SessionIndexRow> =
        BTreeMap::new();
    let mut by_parent: BTreeMap<
        (String, String),
        Vec<&crate::sessions_antigravity::SessionIndexRow>,
    > = BTreeMap::new();
    for r in rows {
        row_by_key.insert((r.agent.as_str(), r.id.as_str()), r);
        if r.role == "subagent" && !r.parent_id.trim().is_empty() {
            by_parent
                .entry((r.agent.clone(), r.parent_id.clone()))
                .or_default()
                .push(r);
        }
    }
    let mut updated = Vec::new();
    for ((agent, parent_id), mut children) in by_parent {
        let Some(parent_row) = row_by_key.get(&(agent.as_str(), parent_id.as_str())) else {
            continue;
        };
        if parent_row.distilled_path.trim().is_empty() {
            continue;
        }
        let parent_gz = Path::new(&parent_row.distilled_path);
        if !parent_gz.is_file() {
            continue;
        }
        let Ok(mut parent_digest) = read_distilled_gz(parent_gz) else {
            continue;
        };
        children.sort_by(|a, b| {
            b.signal_score
                .cmp(&a.signal_score)
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut rollups = Vec::new();
        for ch in children.into_iter().take(12) {
            let child_gz = (!ch.distilled_path.trim().is_empty())
                .then(|| Path::new(&ch.distilled_path))
                .filter(|p| p.is_file());
            let (role_label, conclusions, file_paths) = if let Some(gzp) = child_gz {
                if let Ok(cd) = read_distilled_gz(gzp) {
                    let rl = cd
                        .subagent_meta
                        .as_ref()
                        .map(|m| {
                            if !m.role_label.is_empty() {
                                m.role_label.clone()
                            } else {
                                m.type_name.clone()
                            }
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| ch.role.clone());
                    (
                        rl,
                        cd.conclusions.into_iter().take(3).collect(),
                        cd.file_paths.into_iter().take(4).collect(),
                    )
                } else {
                    (ch.role.clone(), Vec::new(), Vec::new())
                }
            } else {
                let fallback = ch
                    .subagent_meta
                    .as_ref()
                    .map(|m| {
                        if !m.role_label.is_empty() {
                            m.role_label.clone()
                        } else {
                            m.type_name.clone()
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ch.role.clone());
                let conc = if !ch.title.trim().is_empty() {
                    vec![ch.title.chars().take(120).collect()]
                } else {
                    Vec::new()
                };
                (fallback, conc, Vec::new())
            };
            rollups.push(ChildSubagentRollupItem {
                session_id: ch.id.clone(),
                role_label,
                signal_score: ch.signal_score,
                conclusions,
                file_paths,
            });
        }
        if parent_digest.subagent_rollups != rollups {
            parent_digest.subagent_rollups = rollups;
            if write_distilled_gz(&parent_digest, parent_gz).is_ok() {
                updated.push(parent_digest);
            }
        }
    }
    if updated.is_empty() {
        0
    } else {
        let count = updated.len();
        let _ = upsert_digests_fts_batch(cat_con, &updated);
        count
    }
}

pub(crate) fn run_unified_pipeline_with_backfill(
    opts: &UnifiedPipelineOpts<'_>,
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
    backfill_limit_override: Option<usize>,
) -> Result<UnifiedCliSummary> {
    let now_ts = now_unix_secs();
    let cfg = opts.policy_cfg;
    let hot_days = if cfg.hot_window_days > 0 {
        cfg.hot_window_days as i64
    } else {
        3
    };
    let comp_days = if cfg.ntfs_compress_after_days > 0 {
        cfg.ntfs_compress_after_days as i64
    } else {
        3
    };
    let ra_comp_days = if cfg.magpie_request_archive_compact_days > 0 {
        cfg.magpie_request_archive_compact_days as f64
    } else {
        3.0
    };
    let ra_prune_days = if cfg.magpie_request_archive_prune_days > 0 {
        cfg.magpie_request_archive_prune_days as f64
    } else {
        14.0
    };
    let active_conv = std::env::var("MAINT_ACTIVE_CONVERSATION_ID")
        .or_else(|_| std::env::var("ANTIGRAVITY_CONVERSATION_ID"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| opts.home.join("AppData").join("Roaming"));

    let adapters =
        resolve_effective_adapters_for_home(opts.policy, opts.home, &roam_app, opts.main_dir)
            .into_iter()
            .filter(|ad| {
                target_agents.is_empty()
                    || target_agents
                        .iter()
                        .any(|f| f.trim().eq_ignore_ascii_case(&ad.id))
            })
            .collect::<Vec<_>>();
    let active_gw = opts
        .policy
        .and_then(|p| p.session_governance.active_gateway());
    let has_magpie_adapter = adapters
        .iter()
        .any(|a| a.id.eq_ignore_ascii_case("magpie") && a.enabled)
        || active_gw.is_some();
    let (mp_distill_ids, gob_stems) =
        load_gateway_tracking(&adapters, opts.home, &roam_app, opts.policy);
    let outp = maint_core::OutPaths::new(opts.out_dir);
    let sess_dir = outp.analytics_sessions_dir();
    let distilled_root = outp.sessions_distilled_dir();
    std::fs::create_dir_all(&sess_dir)?;

    let ledger_path = usage_ledger_db_path(opts.out_dir);
    let ledger_con = open_ledger(&ledger_path)?;
    let mut cat_con = open_sessions_catalog(opts.out_dir)?;
    let mut ingest_stats = IngestStats {
        total_csv_rows: 0,
        inserted_rows: 0,
        window: Some("none".to_owned()),
    };
    let mut csv_text = String::new();
    let mut sync_win = "none".to_owned();
    if let Some(csv_f) = opts.magpie_csv_file {
        if csv_f.is_file() {
            csv_text = std::fs::read_to_string(csv_f).unwrap_or_default();
            sync_win = "file".to_owned();
        }
    } else if !opts.skip_magpie && has_magpie_adapter {
        let gw_exe = active_gw
            .map(|g| g.executable.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(maint_core::config::catalog::EXE_MAGPIE);
        let gw_args: &[String] = active_gw.map_or(&[], |g| g.usage_csv_args.as_slice());
        let (ct, w) = crate::usage_ledger::ingest::pull_magpie_usage_incremental_with_args(
            &ledger_con,
            gw_exe,
            gw_args,
            opts.full_ledger_sync,
        );
        csv_text = ct;
        sync_win = w;
    }
    if !csv_text.is_empty() {
        ingest_stats = ingest_magpie_csv(&ledger_con, &csv_text)?;
        ingest_stats.window = Some(sync_win);
    }
    let ledger_sess_map = get_session_token_map(&ledger_con)?;

    let parse_cache_cap = opts
        .policy
        .map_or(16_384, |p| p.session_governance.parse_cache_max_entries);
    let mut db_cache: HashMap<String, Value> =
        load_parse_cache_lru(&cat_con, parse_cache_cap).unwrap_or_default();
    let db_cache_baseline = db_cache.clone();

    let ws_norm = if let (Some(pol), Some(md)) = (opts.policy, opts.main_dir) {
        WorkspaceNormCfg::from_policy(pol, md, opts.out_dir)
    } else {
        WorkspaceNormCfg::default()
    };

    let cfg_noise: &[String] = opts
        .policy
        .map(|p| {
            if !p.session_governance.noise_keywords.is_empty() {
                p.session_governance.noise_keywords.as_slice()
            } else {
                p.dev_memory_sync.noise_keywords.as_slice()
            }
        })
        .unwrap_or(&[]);

    let mut collect_args = AdapterCollectArgs {
        home: opts.home,
        roam_app: &roam_app,
        mode: opts.mode,
        hot_days,
        comp_days,
        policy_cfg: cfg,
        noise_keywords: cfg_noise,
        gob_stems: &gob_stems,
        mp_distill_ids: &mp_distill_ids,
        distilled_root: &distilled_root,
        db_cache: &mut db_cache,
        active_conv: &active_conv,
        ledger_sess_map: &ledger_sess_map,
        workspace_norm: &ws_norm,
    };
    let (all_rows, agent_stats) = collect_by_adapter_specs(&adapters, &mut collect_args);

    let _ = save_parse_cache_diff_lru(
        &mut cat_con,
        Some(&db_cache_baseline),
        &db_cache,
        parse_cache_cap,
    );
    let idx_path = OutPaths::new(opts.out_dir).sessions_index();
    let _ = maint_core::RollingStore::new(&idx_path, 4000).write_capped(&all_rows)?;

    let ra_cands = scan_agent_archive_dirs(
        &adapters,
        opts.home,
        &roam_app,
        ra_comp_days,
        ra_prune_days,
        now_ts,
    );

    // Deduplicated single-pass parallel Win32 WOF + SQLite sidecar probe across both catalog metadata & L1 pending paths.
    let check_wof_meta = opts.mode != "audit-only";
    let mut probe_seen = FastHashSet::default();
    let mut probe_paths: Vec<String> = Vec::new();
    for st in &agent_stats {
        if check_wof_meta {
            for spath in st.source_paths.values() {
                if probe_seen.insert(spath.clone()) {
                    probe_paths.push(spath.clone());
                }
            }
        }
        for cp in &st.candidates.compact_paths {
            if probe_seen.insert(cp.clone()) {
                probe_paths.push(cp.clone());
            }
        }
    }
    for cp in &ra_cands.compact_paths {
        if probe_seen.insert(cp.clone()) {
            probe_paths.push(cp.clone());
        }
    }
    let wof_probe_map: FastHashMap<String, (maint_win32::WofBackingState, bool)> = probe_paths
        .into_par_iter()
        .map(|p| {
            let pp = Path::new(&p);
            let wof = maint_win32::query_wof_backing_state(pp);
            let active_sc = maint_win32::sqlite_has_active_sidecar(pp);
            (p, (wof, active_sc))
        })
        .collect();

    let mut extra_cat_meta: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut all_new_digests = Vec::new();
    for st in &agent_stats {
        for (sid, spath) in &st.source_paths {
            let algo_label = if check_wof_meta {
                match wof_probe_map.get(spath).map(|(w, _)| *w) {
                    Some(maint_win32::WofBackingState::WofBacked(alg)) => alg.as_str().to_owned(),
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            extra_cat_meta.insert((st.agent.clone(), sid.clone()), (spath.clone(), algo_label));
        }
        all_new_digests.extend(st.new_digests.iter().cloned());
    }
    let fts_indexed_count = upsert_digests_fts_batch(&mut cat_con, &all_new_digests).unwrap_or(0);
    let _ = upsert_session_catalog_rows(&mut cat_con, &all_rows, &extra_cat_meta);
    let _rollup_updated = apply_parent_subagent_rollups(&mut cat_con, &all_rows);
    let bf_limit =
        backfill_limit_override.unwrap_or(if opts.mode == "audit-only" { 0 } else { 256 });
    let fts_backfilled_count = if bf_limit > 0 {
        backfill_missing_fts_from_distilled(&mut cat_con, bf_limit).unwrap_or(0)
    } else {
        0
    };
    let (fts_total_count, _) = fts_coverage_stats(&cat_con).unwrap_or((fts_indexed_count, 0));

    let mut ir_exported_count = 0usize;
    if active_gw.is_none_or(|g| g.export_ir_enabled) {
        ir_exported_count =
            export_normalized_ir_jsonl(&cat_con, &OutPaths::new(opts.out_dir).sessions_ir_jsonl())
                .unwrap_or(0);
    }
    let cold_archives = list_cold_archives(&cat_con, 200).unwrap_or_default();

    let rollup_inputs: Vec<SessionRollupInput> = all_rows
        .iter()
        .map(|r| SessionRollupInput {
            agent: r.agent.clone(),
            session: r.id.clone(),
            workspace: r.workspace.clone(),
            title: r.title.clone(),
            role: r.role.clone(),
            last_ts: r.last_modified_ts,
            in_tokens: r.in_tokens,
            out_tokens: r.out_tokens,
            cache_tokens: r.cache_tokens,
            requests: if r.requests > 0 {
                r.requests
            } else {
                r.steps as i64
            },
        })
        .collect();
    upsert_session_rollups(&ledger_con, &rollup_inputs)?;
    let retain_days = opts
        .policy
        .map_or(0, |p| p.session_governance.ledger_retain_days);
    if opts.mode != "audit-only" && retain_days > 0 {
        let _ = compact_api_calls_before_days(&ledger_con, retain_days, Some(now_ts));
    }
    let tok_res = build_token_analytics(&ledger_con, opts.out_dir, ingest_stats, Some(now_ts))?;
    let reclaim_candidates = collect_reclaim_candidates(
        &adapters,
        opts.home,
        &roam_app,
        now_ts,
        &all_rows,
        &agent_stats,
        &ra_cands,
    );
    let (reclaim_executed_count, reclaim_executed_mb, reclaim_executed_items, _) =
        if opts.mode == "clean" {
            quarantine_safe_reclaim_candidates(
                opts.out_dir,
                opts.main_dir,
                opts.policy,
                &reclaim_candidates,
                target_agents,
                include_rules,
                exclude_rules,
            )
        } else {
            (0, 0.0, Vec::new(), None)
        };

    build_unified_reports_and_summary(ReportBuildInput {
        mode: opts.mode,
        home: opts.home,
        out_dir: opts.out_dir,
        sess_dir: &sess_dir,
        policy: opts.policy,
        now_ts,
        ledger_path: &ledger_path,
        ra_prune_days,
        ra_cands,
        all_rows: &all_rows,
        agent_stats: &agent_stats,
        tok_res: &tok_res,
        reclaim_candidates,
        reclaim_executed_count,
        reclaim_executed_mb,
        reclaim_executed_items,
        fts_indexed_count,
        fts_backfilled_count,
        fts_total_count,
        ir_exported_count,
        cold_archive_count: cold_archives.iter().filter(|a| a.state == "sealed").count(),
        wof_probe_map: &wof_probe_map,
    })
}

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

fn select_bounded_l4_seal_candidates<'a>(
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

pub(crate) fn select_bounded_subagent_gc_candidates<'a>(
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
        if item.agent == "opencode" && item.path.to_ascii_lowercase().ends_with("opencode.db") {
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

fn execute_subagent_gc_items(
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

    let (q_cnt, q_mb, mut exec_items, receipt_path) = quarantine_selected_items(
        out_dir,
        main_dir,
        "subagent-gc-",
        Some(policy),
        &to_quarantine,
    );

    let mut reclaimed_pairs: Vec<(String, String)> = Vec::new();
    for item in &to_quarantine {
        if is_subagent_primary_rule(item)
            && !item.session_id.is_empty()
            && exec_items.iter().any(|e| e.path == item.path)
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
        match seal_cold_session(
            out_dir,
            &item.agent,
            &sid,
            &[p.to_path_buf()],
            &policy.session_governance.archive_vault,
            true,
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

    if !reclaimed_pairs.is_empty() {
        if let Ok(mut cat_con) =
            open_sessions_catalog(&OutPaths::new(out_dir).sessions_catalog_sqlite())
        {
            let status_label = if eff_mode == "seal_cold_vault" {
                "sealed"
            } else {
                "quarantined"
            };
            let _ = mark_sessions_reclaimed(&mut cat_con, &reclaimed_pairs, status_label);
        }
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

fn compact_idle_maint_analytics_dbs(
    policy: &Policy,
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
    compact_paths_lzx_detailed(policy, home, None, &targets, log_file)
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
        return Ok(SessionLifecycleReport {
            ok: true,
            dry_run: effective_dry_run,
            persisted: false,
            skipped: true,
            skipped_reason: Some(
                "session_governance.auto_lifecycle.enabled is false (opt-in)".to_owned(),
            ),
            status: "SKIPPED_DISABLED".to_owned(),
            mode: eff_mode.to_owned(),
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
            subagent_gc_mode: eff_sg_mode.to_owned(),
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
        });
    }

    let due_status = evaluate_session_lifecycle_due(opts.out_dir, opts.policy);
    if !effective_dry_run && opts.lifecycle_auto && !opts.force_interval && !due_status.due {
        return Ok(SessionLifecycleReport {
            ok: true,
            dry_run: false,
            persisted: false,
            skipped: true,
            skipped_reason: Some(format!(
                "cooldown active ({:.2}h remaining until {:?})",
                due_status.hours_until_next_run, due_status.next_eligible_utc
            )),
            status: "SKIPPED_COOLDOWN".to_owned(),
            mode: eff_mode.to_owned(),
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
            subagent_gc_mode: eff_sg_mode.to_owned(),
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
        });
    }

    let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
    let sw = std::time::Instant::now();
    maint_win32::sync::with_named_mutex(&mtx, 15_000, || {
        let pipeline_mode = if effective_dry_run || eff_mode == "audit" || eff_mode == "audit-only"
        {
            "audit-only"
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
        let mut l1_stats = LzxCompactStats::default();
        if want_l1 && !l1_paths.is_empty() {
            l1_stats = compact_paths_lzx_detailed(
                opts.policy,
                opts.home,
                Some(opts.out_dir),
                &l1_paths,
                &log_file,
            );
        }
        let l1_saved_mb = round_n(l1_stats.saved_bytes as f64 / 1_048_576.0, 2);

        let mut l4_sealed_count = 0usize;
        let mut l4_saved_bytes = 0u64;
        let mut rollback_receipt_path: Option<String> = None;
        let mut seal_rollback_entries = Vec::new();
        if want_l4 && !preview_l4.is_empty() {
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
                if let Ok(raw) = serde_json::to_string_pretty(&receipt_doc) {
                    if write_atomic_utf8(&rp, &raw).is_ok() {
                        rollback_receipt_path = Some(rp.display().to_string());
                    }
                }
            }
        }
        let l4_saved_mb = round_n(l4_saved_bytes as f64 / 1_048_576.0, 2);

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
            let db_stats =
                compact_idle_maint_analytics_dbs(opts.policy, opts.home, opts.out_dir, &log_file);
            db_compact_saved_mb = round_n(db_stats.saved_bytes as f64 / 1_048_576.0, 2);
            l1_stats.compressed_files += db_stats.compressed_files;
        }
        let eff_l1_saved_mb = round_n(l1_saved_mb + db_compact_saved_mb, 2);

        let total_reclaimed_mb = round_n(
            eff_l1_saved_mb + summary.reclaim_executed_mb + l4_saved_mb + sub_reclaimed_mb,
            2,
        );
        if !opts.skip_ledger_write && total_reclaimed_mb >= 0.1 {
            let sys_drv = opts.policy.resolved_system_drive();
            let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
            let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
            let mut ledger_items = Vec::new();
            if l1_saved_mb > 0.0 {
                let drv =
                    gc_drive_key(l1_paths.first().map(String::as_str).unwrap_or(""), &sys_drv);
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

        let prev_state = load_session_lifecycle_state(opts.out_dir);
        let mut devmem_synced = false;
        let mut devmem_status = "SKIPPED".to_owned();
        let mut last_devmem_sync_utc = prev_state.last_devmem_sync_utc.clone();
        let mut last_devmem_ok = prev_state.last_devmem_ok;
        if want_devmem
            && opts.policy.memory_bridge_active()
            && (opts.force_interval || due_status.devmem_due || summary.newly_distilled > 0)
        {
            let max_ins = opts.policy.dev_memory_sync.max_insert_per_run.max(1);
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

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::{AgentAdapterSpec, SessionLifecyclePreset};
    use tempfile::tempdir;

    #[test]
    fn lifecycle_tick_respects_opt_in_default_and_fail_closed_l4_seal_guard() {
        let Ok(td) = tempdir() else { return };
        let main_dir = td.path().join("home_cfg");
        let user_home = td.path().join("user");
        let out_dir = td.path().join("out");
        assert!(std::fs::create_dir_all(main_dir.join("config")).is_ok());
        assert!(std::fs::create_dir_all(user_home.join(".codex").join(".tmp")).is_ok());
        assert!(std::fs::create_dir_all(&out_dir).is_ok());

        let def_pol = Policy::default();
        let skipped = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir: &main_dir,
            home: &user_home,
            out_dir: &out_dir,
            policy: &def_pol,
            dry_run: false,
            approve: true,
            lifecycle_auto: true,
            force_interval: false,
            skip_magpie: true,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: None,
            target_agents: &[],
            reclaim_categories: &[],
            include_l1_compact: None,
            include_l4_seal: None,
            sync_devmem: Some(false),
            subagent_gc_mode_override: None,
            subagent_min_age_override: None,
            backfill_fts_limit: None,
        })
        .ok();
        assert!(skipped
            .as_ref()
            .is_some_and(|r| r.skipped && r.status == "SKIPPED_DISABLED"));

        let mut pol = Policy::default();
        pol.session_governance = maint_core::config::SessionGovernanceCfg::preset(
            &pol.session_governance,
            SessionLifecyclePreset::FullLifecycleVault,
        );
        pol.agent_adapters = vec![AgentAdapterSpec {
            id: "codex".to_owned(),
            kind: "codex".to_owned(),
            store_paths: vec![user_home.join(".codex").display().to_string()],
            enabled: true,
            ..Default::default()
        }];
        let cands = vec![
            ReclaimCandidateItem {
                rule_id: "agy.subagent_archived".to_owned(),
                agent: "antigravity".to_owned(),
                title: "undistilled cold".to_owned(),
                path: user_home.join(".codex").display().to_string(),
                bytes: 4096,
                mb: 0.01,
                action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: "T2_USER_APPROVAL_GATED".to_owned(),
                safe_auto: false,
                session_id: "u1".to_owned(),
                age_days: 45.0,
                require_distilled: true,
                distilled_verified: false,
                is_subagent: true,
                role_label: String::new(),
                signal_score: 20,
                pinned: false,
                parent_active: false,
            },
            ReclaimCandidateItem {
                rule_id: "agy.subagent_archived".to_owned(),
                agent: "antigravity".to_owned(),
                title: "distilled cold".to_owned(),
                path: user_home.join(".codex").display().to_string(),
                bytes: 4096,
                mb: 0.01,
                action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: "T2_USER_APPROVAL_GATED".to_owned(),
                safe_auto: false,
                session_id: "u2".to_owned(),
                age_days: 45.0,
                require_distilled: true,
                distilled_verified: true,
                is_subagent: true,
                role_label: String::new(),
                signal_score: 20,
                pinned: false,
                parent_active: false,
            },
        ];
        let filtered = select_bounded_l4_seal_candidates(&cands, &pol, &[], &[], &[]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].session_id, "u2");

        let dry = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir: &main_dir,
            home: &user_home,
            out_dir: &out_dir,
            policy: &pol,
            dry_run: true,
            approve: false,
            lifecycle_auto: true,
            force_interval: false,
            skip_magpie: true,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: None,
            target_agents: &[],
            reclaim_categories: &[],
            include_l1_compact: None,
            include_l4_seal: None,
            sync_devmem: Some(false),
            subagent_gc_mode_override: None,
            subagent_min_age_override: None,
            backfill_fts_limit: None,
        })
        .ok();
        assert!(dry
            .as_ref()
            .is_some_and(|r| r.dry_run && r.status == "DRY_RUN"));
    }

    #[test]
    fn subagent_gc_respects_fail_closed_guards_and_quarantines_safely() {
        let Ok(td) = tempdir() else { return };
        let user_home = td.path().join("user");
        let out_dir = td.path().join("out");
        let root = user_home.join(".codex").join("sessions");
        assert!(std::fs::create_dir_all(&root).is_ok());
        assert!(std::fs::create_dir_all(&out_dir).is_ok());
        let mk = |name: &str| {
            let p = root.join(name);
            let _ = std::fs::write(&p, b"{}\n");
            p.display().to_string()
        };
        let p_undist = mk("undistilled.jsonl");
        let p_pinned = mk("pinned.jsonl");
        let p_highsig = mk("highsig.jsonl");
        let p_parent_hot = mk("parenthot.jsonl");
        let p_eligible = mk("eligible.jsonl");

        let pol = Policy {
            agent_adapters: vec![AgentAdapterSpec {
                id: "codex".to_owned(),
                kind: "codex".to_owned(),
                store_paths: vec![user_home.join(".codex").display().to_string()],
                enabled: true,
                ..Default::default()
            }],
            session_governance: maint_core::config::SessionGovernanceCfg {
                subagent_gc: SubAgentGcCfg {
                    enabled: true,
                    mode: "quarantine_after_distill".to_owned(),
                    min_age_days: 7,
                    require_distilled_backup: true,
                    require_parent_inactive: true,
                    preserve_pinned: true,
                    preserve_high_signal_above: 75,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let base = |id: &str, path: String| ReclaimCandidateItem {
            rule_id: "session.subagent_cold".to_owned(),
            agent: "codex".to_owned(),
            title: "subagent".to_owned(),
            path,
            bytes: 2048,
            mb: 0.01,
            action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
            tier: "T2_USER_APPROVAL_GATED".to_owned(),
            safe_auto: false,
            session_id: id.to_owned(),
            age_days: 14.0,
            require_distilled: true,
            distilled_verified: true,
            is_subagent: true,
            role_label: "reviewer".to_owned(),
            signal_score: 30,
            pinned: false,
            parent_active: false,
        };
        let mut c1 = base("s1", p_undist);
        c1.distilled_verified = false;
        let mut c2 = base("s2", p_pinned);
        c2.pinned = true;
        let mut c3 = base("s3", p_highsig);
        c3.signal_score = 80;
        let mut c4 = base("s4", p_parent_hot);
        c4.parent_active = true;
        let c5 = base("s5", p_eligible.clone());

        let cands = vec![c1, c2, c3, c4, c5];
        let picked = select_bounded_subagent_gc_candidates(
            &cands,
            &pol,
            "quarantine_after_distill",
            None,
            &[],
        );
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].session_id, "s5");

        let selected_owned: Vec<ReclaimCandidateItem> = picked.into_iter().cloned().collect();
        let (cnt, _mb, exec, rp, warn) = execute_subagent_gc_items(
            &out_dir,
            None,
            &pol,
            "quarantine_after_distill",
            &selected_owned,
        );
        assert!(warn.is_empty());
        assert_eq!(cnt, 1);
        assert_eq!(exec.len(), 1);
        assert!(rp.as_ref().is_some_and(|r| r.is_file()));
        assert!(!Path::new(&p_eligible).exists());
    }
}
