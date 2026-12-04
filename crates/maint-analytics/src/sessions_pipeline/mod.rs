pub mod adapters;
pub mod report;

pub use adapters::{default_agent_adapters, resolve_effective_adapters, MagpieRequestArchiveCands};

use adapters::{
    collect_by_adapter_specs, load_magpie_tracking, scan_agent_archive_dirs, AdapterCollectArgs,
};
use report::{build_unified_reports_and_summary, ReportBuildInput};

use crate::sessions_core::WorkspaceNormCfg;
use crate::usage_ledger::{
    build_token_analytics, get_session_token_map, ingest_magpie_csv, now_unix_secs, open_ledger,
    pull_magpie_usage_incremental, upsert_session_rollups, usage_ledger_db_path, IngestStats,
    SessionRollupInput,
};
use maint_core::config::{GeminiGovCfg, Policy};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub struct UnifiedPipelineOpts<'a> {
    pub mode: &'a str,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub policy_cfg: &'a GeminiGovCfg,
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
}

/// Unified multi-agent session governance, V3 distillation, SQLite token ledger & report generator.
pub fn run_unified_pipeline(opts: &UnifiedPipelineOpts<'_>) -> Result<UnifiedCliSummary> {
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

    let adapters = resolve_effective_adapters(opts.policy);
    let has_magpie_adapter = adapters
        .iter()
        .any(|a| a.id.eq_ignore_ascii_case("magpie") && a.enabled);
    let (mp_distill_ids, gob_stems) = load_magpie_tracking(&adapters, opts.home, &roam_app);
    let sess_dir = opts.out_dir.join("analytics").join("sessions");
    let distilled_root = sess_dir.join("distilled");
    std::fs::create_dir_all(&sess_dir)?;

    let ledger_path = usage_ledger_db_path(opts.out_dir);
    let ledger_con = open_ledger(&ledger_path)?;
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
        let (ct, w) = pull_magpie_usage_incremental(
            &ledger_con,
            maint_core::config::catalog::EXE_MAGPIE,
            opts.full_ledger_sync,
        );
        csv_text = ct;
        sync_win = w;
    }
    if !csv_text.is_empty() {
        ingest_stats = ingest_magpie_csv(&ledger_con, &csv_text)?;
        ingest_stats.window = Some(sync_win);
    }
    if opts.mode == "clean" {
        let _ = crate::usage_ledger::cleanup_superseded_legacy_ledger(opts.out_dir);
    }
    let ledger_sess_map = get_session_token_map(&ledger_con)?;

    let cache_path = sess_dir.join("extraction-cache.json");
    let mut db_cache: HashMap<String, Value> =
        maint_core::sync::read_json_no_bom(&cache_path).unwrap_or_default();

    let ws_norm = if let (Some(pol), Some(md)) = (opts.policy, opts.main_dir) {
        WorkspaceNormCfg::from_policy(pol, md, opts.out_dir)
    } else {
        WorkspaceNormCfg::default()
    };

    let mut collect_args = AdapterCollectArgs {
        home: opts.home,
        roam_app: &roam_app,
        mode: opts.mode,
        hot_days,
        comp_days,
        policy_cfg: cfg,
        noise_keywords: opts
            .policy
            .map(|p| p.dev_memory_sync.noise_keywords.as_slice())
            .unwrap_or(&[]),
        gob_stems: &gob_stems,
        mp_distill_ids: &mp_distill_ids,
        distilled_root: &distilled_root,
        db_cache: &mut db_cache,
        active_conv: &active_conv,
        ledger_sess_map: &ledger_sess_map,
        workspace_norm: &ws_norm,
    };
    let (all_rows, agent_stats) = collect_by_adapter_specs(&adapters, &mut collect_args);

    if db_cache.len() > 8192 {
        let excess = db_cache.len() - 6144;
        let stale: Vec<String> = db_cache.keys().take(excess).cloned().collect();
        for k in stale {
            db_cache.remove(&k);
        }
    }
    write_atomic_utf8(&cache_path, &serde_json::to_string(&db_cache)?)?;
    let idx_path = maint_core::OutPaths::new(opts.out_dir).sessions_index();
    let _ = maint_core::RollingStore::new(&idx_path, 4000).write_capped(&all_rows)?;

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
    let tok_res = build_token_analytics(&ledger_con, opts.out_dir, ingest_stats, Some(now_ts))?;
    let ra_cands = scan_agent_archive_dirs(
        &adapters,
        opts.home,
        &roam_app,
        ra_comp_days,
        ra_prune_days,
        now_ts,
    );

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
    })
}
