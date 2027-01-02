pub mod adapters;
mod backfill;
#[doc(hidden)]
pub mod lifecycle;
mod quarantine;
mod quarantine_purge;
pub use quarantine::{allows_protected_orphan_wal_quarantine, is_verified_orphan_wal_sidecar};
pub mod report;
#[doc(hidden)]
pub mod subagent_gc;

pub use adapters::{GatewayRequestArchiveCands, ReclaimCandidateItem};
pub use lifecycle::{SessionLifecycleOpts, SessionLifecycleReport, run_session_lifecycle_tick};
pub(crate) use subagent_gc::run_subagent_gc_for_autogc;

use adapters::{
    AdapterCollectArgs, collect_by_adapter_specs, collect_reclaim_candidates,
    load_gateway_tracking, scan_agent_archive_dirs,
};
use backfill::{build_session_rollup_inputs, probe_wof_and_sync_catalog};
use quarantine::{format_skipped_summary, quarantine_safe_reclaim_candidates};
use report::{ReportBuildInput, build_unified_reports_and_summary};

use maint_core::FastHashMap;
use maint_core::config::{AgentStorageGovCfg, OutPaths, Policy};
use maint_core::error::Result;
use maint_sessions::catalog::{
    DbCacheEntry, load_parse_cache_lru, open_sessions_catalog, save_parse_cache_diff_lru,
};
use maint_sessions::core::WorkspaceNormCfg;
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, compact_api_calls_before_days, get_session_token_map,
    ingest_usage_csv, now_unix_secs, open_ledger, pull_usage_incremental_with_args,
    upsert_session_rollups, usage_ledger_db_path,
};
use serde::Serialize;
use std::path::Path;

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
    pub skip_gateway: bool,
    pub usage_csv_file: Option<&'a Path>,
    pub full_ledger_sync: bool,
}

pub const DISTILL_SUMMARY_SCHEMA_V1: &str = "maint.distill.v1";

#[derive(Debug, Clone, Serialize)]
pub struct UnifiedCliSummary {
    pub ok: bool,
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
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
    #[serde(rename = "gatewayCacheMatched")]
    pub gateway_cache_matched: usize,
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
    #[serde(rename = "agentCacheReclaimableMb")]
    pub agent_cache_reclaimable_mb: f64,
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
    #[serde(rename = "skippedByReason", default)]
    pub skipped_by_reason: std::collections::BTreeMap<String, usize>,
    #[serde(default)]
    pub warnings: Vec<String>,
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

pub(crate) fn run_unified_pipeline_with_backfill(
    opts: &UnifiedPipelineOpts<'_>,
    target_agents: &[String],
    include_rules: &[String],
    exclude_rules: &[String],
    backfill_limit_override: Option<usize>,
) -> Result<UnifiedCliSummary> {
    if !opts.mode.eq_ignore_ascii_case("audit") {
        let pool_snap = if opts.policy.is_none() {
            opts.main_dir
                .and_then(|md| maint_core::global_policy_pool().snapshot_for(md).ok())
        } else {
            None
        };
        let pol = opts
            .policy
            .or(pool_snap.as_ref().map(|s| s.policy.as_ref()))
            .ok_or_else(|| {
                maint_core::MaintError::InvalidConfig(
                    "mutating sessions pipeline requires active Policy".to_owned(),
                )
            })?;
        let op_id = maint_core::new_op_id("sess");
        let target_paths = [opts.out_dir.to_path_buf()];
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            pol,
            Some(opts.out_dir),
            &maint_governance::GovernanceRequest {
                op_id: &op_id,
                action_name: "sessions.pipeline",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &target_paths,
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }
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
    let ra_comp_days = if cfg.gateway_request_archive_compact_days > 0 {
        cfg.gateway_request_archive_compact_days as f64
    } else {
        3.0
    };
    let ra_prune_days = if cfg.gateway_request_archive_prune_days > 0 {
        cfg.gateway_request_archive_prune_days as f64
    } else {
        14.0
    };
    let active_conv = std::env::var(maint_core::config::catalog::ENV_MAINT_ACTIVE_CONVERSATION_ID)
        .ok()
        // INTEROP_EXTERNAL: external IDE hosts may export active session id via user-configured `active_session_env_vars`.
        .or_else(|| {
            cfg.active_session_env_vars.iter().find_map(|k| {
                std::env::var(k.trim())
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
        })
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let roam_app = maint_core::host_user_dirs().config_dir;

    let adapters = maint_observe::discovery::resolve_effective_adapters_for_home(
        opts.policy,
        opts.home,
        &roam_app,
        opts.main_dir,
    )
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
    let has_gateway_adapter = adapters
        .iter()
        .any(|a| a.id.eq_ignore_ascii_case("gateway") && a.enabled)
        || active_gw.is_some();
    let (mp_distill_ids, gob_stems) =
        load_gateway_tracking(&adapters, opts.home, &roam_app, opts.policy);
    let outp = OutPaths::new(opts.out_dir);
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
    if let Some(csv_f) = opts.usage_csv_file {
        if csv_f.is_file() {
            csv_text = std::fs::read_to_string(csv_f).unwrap_or_default();
            sync_win = "file".to_owned();
        }
    } else if !opts.skip_gateway && has_gateway_adapter {
        let gw_exe = active_gw
            .map(|g| g.executable.as_str())
            .filter(|s| !s.trim().is_empty());
        if let Some(gw_exe) = gw_exe {
            let gw_args: &[String] = active_gw.map_or(&[], |g| g.usage_csv_args.as_slice());
            let (ct, w) = pull_usage_incremental_with_args(
                &ledger_con,
                gw_exe,
                gw_args,
                opts.full_ledger_sync,
            );
            csv_text = ct;
            sync_win = w;
        }
    }
    if !csv_text.is_empty() {
        ingest_stats = ingest_usage_csv(&ledger_con, &csv_text)?;
        ingest_stats.window = Some(sync_win);
    }
    let ledger_sess_map = get_session_token_map(&ledger_con)?;

    let parse_cache_cap = opts
        .policy
        .map_or(16_384, |p| p.session_governance.parse_cache_max_entries);
    let mut db_cache: FastHashMap<String, DbCacheEntry> =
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
                p.memory_bridge.noise_keywords.as_slice()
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
    let mut warnings: Vec<String> = Vec::new();
    if adapters.is_empty() {
        warnings.push(
            "no agent adapters configured (agentsDetected=0); configure catalog-overrides.local.json via examples/presets/ or `maint config set --target catalog_overrides --pointer /agentCatalog ...`"
                .to_owned(),
        );
    }
    let idx_path = OutPaths::new(opts.out_dir).sessions_index();
    let preserve_existing_idx = adapters.is_empty()
        && all_rows.is_empty()
        && std::fs::metadata(&idx_path).is_ok_and(|m| m.len() > 0);
    if preserve_existing_idx {
        warnings.push(format!(
            "preserved existing non-empty {} because agentsDetected=0",
            idx_path.display()
        ));
    } else {
        let _ = maint_core::RollingStore::new(&idx_path, 4000).write_capped(&all_rows)?;
    }

    let ra_cands = scan_agent_archive_dirs(
        &adapters,
        opts.home,
        &roam_app,
        ra_comp_days,
        ra_prune_days,
        now_ts,
    );

    let cat_sync = probe_wof_and_sync_catalog(
        &mut cat_con,
        opts,
        &all_rows,
        &agent_stats,
        &ra_cands,
        backfill_limit_override,
        active_gw.is_none_or(|g| g.export_ir_enabled),
    );

    let rollup_inputs = build_session_rollup_inputs(&all_rows);
    upsert_session_rollups(&ledger_con, &rollup_inputs)?;
    let retain_days = opts
        .policy
        .map_or(0, |p| p.session_governance.ledger_retain_days);
    if opts.mode != "audit" && retain_days > 0 {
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
    let (reclaim_executed_count, reclaim_executed_mb, reclaim_executed_items, skipped_by_reason) =
        if opts.mode == "clean" {
            let out_q = quarantine_safe_reclaim_candidates(
                opts.out_dir,
                opts.main_dir,
                opts.policy,
                &reclaim_candidates,
                target_agents,
                include_rules,
                exclude_rules,
            );
            if let Some(msg) = format_skipped_summary(&out_q.skipped_by_reason) {
                warnings.push(msg);
            }
            (
                out_q.executed_count,
                out_q.executed_mb,
                out_q.executed_items,
                out_q.skipped_by_reason,
            )
        } else {
            (0, 0.0, Vec::new(), std::collections::BTreeMap::new())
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
        skipped_by_reason,
        warnings,
        fts_indexed_count: cat_sync.fts_indexed_count,
        fts_backfilled_count: cat_sync.fts_backfilled_count,
        fts_total_count: cat_sync.fts_total_count,
        ir_exported_count: cat_sync.ir_exported_count,
        cold_archive_count: cat_sync.cold_archive_count,
        wof_probe_map: &cat_sync.wof_probe_map,
    })
}
