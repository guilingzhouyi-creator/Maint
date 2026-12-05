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

use crate::sessions_catalog::{
    export_normalized_ir_jsonl, list_cold_archives, load_parse_cache_lru, open_sessions_catalog,
    save_parse_cache_lru, upsert_digests_fts_batch, upsert_session_catalog_rows,
};
use crate::sessions_core::WorkspaceNormCfg;
use crate::usage_ledger::{
    build_token_analytics, get_session_token_map, ingest_magpie_csv, now_unix_secs, open_ledger,
    upsert_session_rollups, usage_ledger_db_path, IngestStats, SessionRollupInput,
};
use maint_core::config::{GeminiGovCfg, OutPaths, Policy};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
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
    #[serde(rename = "reclaimCandidates")]
    pub reclaim_candidates: Vec<ReclaimCandidateItem>,
    #[serde(rename = "reclaimExecutedCount")]
    pub reclaim_executed_count: usize,
    #[serde(rename = "reclaimExecutedMb")]
    pub reclaim_executed_mb: f64,
    #[serde(rename = "ftsIndexedCount")]
    pub fts_indexed_count: usize,
    #[serde(rename = "irExportedCount")]
    pub ir_exported_count: usize,
}

fn move_cross_volume_safe(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if maint_win32::metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for ent in std::fs::read_dir(src)? {
            let ent = ent?;
            let em = std::fs::symlink_metadata(ent.path())?;
            if maint_win32::metadata_is_reparse_or_symlink(&em) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing nested symlink/reparse point",
                ));
            }
            move_cross_volume_safe(&ent.path(), &dst.join(ent.file_name()))?;
        }
        std::fs::remove_dir_all(src)?;
    } else {
        std::fs::copy(src, dst)?;
        std::fs::remove_file(src)?;
    }
    Ok(())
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

fn quarantine_safe_reclaim_candidates(
    out_dir: &Path,
    main_dir: Option<&Path>,
    policy: Option<&Policy>,
    candidates: &[ReclaimCandidateItem],
) -> (usize, f64) {
    let q_base = OutPaths::new(out_dir).quarantine_dir();
    if let Some(pol) = policy {
        purge_expired_session_quarantines(
            &q_base,
            pol.session_governance.reclaim_quarantine_ttl_days,
        );
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    let run_id = format!(
        "session-clean-{}",
        chrono::Utc::now().format("%Y%m%d%H%M%S")
    );
    let q_root = q_base.join(&run_id);
    let mut receipt_items = Vec::new();
    for (idx, item) in candidates.iter().enumerate() {
        if !item.safe_auto || item.action_kind != "QuarantineClean" {
            continue;
        }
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
            receipt_items.push(serde_json::json!({
                "stepId": format!("R{idx:03}"),
                "originalPath": item.path,
                "quarantinedPath": dst.display().to_string(),
                "actionKind": "QuarantineClean",
            }));
        }
    }
    if !receipt_items.is_empty() {
        let mut receipt = serde_json::json!({
            "schemaVersion": 1,
            "planId": run_id,
            "appliedAtUtc": chrono::Utc::now().to_rfc3339(),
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
        if let Ok(raw) = serde_json::to_string_pretty(&receipt) {
            let _ = write_atomic_utf8(&q_root.join("rollback.json"), &raw);
        }
    }
    (count, crate::charts::round_n(bytes as f64 / 1_048_576.0, 2))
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

    let adapters =
        resolve_effective_adapters_for_home(opts.policy, opts.home, &roam_app, opts.main_dir);
    let active_gw = opts
        .policy
        .and_then(|p| p.session_governance.active_gateway());
    let has_magpie_adapter = adapters
        .iter()
        .any(|a| a.id.eq_ignore_ascii_case("magpie") && a.enabled)
        || active_gw.is_some();
    let (mp_distill_ids, gob_stems) =
        load_gateway_tracking(&adapters, opts.home, &roam_app, opts.policy);
    let sess_dir = opts.out_dir.join("analytics").join("sessions");
    let distilled_root = sess_dir.join("distilled");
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

    let _ = save_parse_cache_lru(&mut cat_con, &db_cache, parse_cache_cap);
    let idx_path = OutPaths::new(opts.out_dir).sessions_index();
    let _ = maint_core::RollingStore::new(&idx_path, 4000).write_capped(&all_rows)?;

    let mut extra_cat_meta: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut all_new_digests = Vec::new();
    let check_wof_meta = opts.mode != "audit-only";
    for st in &agent_stats {
        for (sid, spath) in &st.source_paths {
            let algo_label = if check_wof_meta {
                match maint_win32::query_wof_backing_state(Path::new(spath)) {
                    maint_win32::WofBackingState::WofBacked(alg) => alg.as_str().to_owned(),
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
    let tok_res = build_token_analytics(&ledger_con, opts.out_dir, ingest_stats, Some(now_ts))?;
    let ra_cands = scan_agent_archive_dirs(
        &adapters,
        opts.home,
        &roam_app,
        ra_comp_days,
        ra_prune_days,
        now_ts,
    );
    let reclaim_candidates = collect_reclaim_candidates(
        &adapters,
        opts.home,
        &roam_app,
        now_ts,
        &agent_stats,
        &ra_cands,
    );
    let (reclaim_executed_count, reclaim_executed_mb) = if opts.mode == "clean" {
        quarantine_safe_reclaim_candidates(
            opts.out_dir,
            opts.main_dir,
            opts.policy,
            &reclaim_candidates,
        )
    } else {
        (0, 0.0)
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
        fts_indexed_count,
        ir_exported_count,
        cold_archive_count: cold_archives.iter().filter(|a| a.state == "sealed").count(),
    })
}
