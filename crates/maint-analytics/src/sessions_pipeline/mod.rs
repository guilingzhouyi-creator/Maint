pub mod adapters;
mod backfill;
mod lifecycle;
mod quarantine;
pub mod report;
mod subagent_gc;

pub use adapters::{MagpieRequestArchiveCands, ReclaimCandidateItem};
pub use lifecycle::{run_session_lifecycle_tick, SessionLifecycleOpts, SessionLifecycleReport};
pub(crate) use subagent_gc::run_subagent_gc_for_autogc;

use adapters::{
    collect_by_adapter_specs, collect_reclaim_candidates, load_gateway_tracking,
    scan_agent_archive_dirs, AdapterCollectArgs,
};
use backfill::{build_session_rollup_inputs, probe_wof_and_sync_catalog};
use quarantine::quarantine_safe_reclaim_candidates;
use report::{build_unified_reports_and_summary, ReportBuildInput};

use maint_core::config::{AgentStorageGovCfg, OutPaths, Policy};
use maint_core::error::Result;
use maint_core::FastHashMap;
use maint_sessions::catalog::{
    load_parse_cache_lru, open_sessions_catalog, save_parse_cache_diff_lru, DbCacheEntry,
};
use maint_sessions::core::WorkspaceNormCfg;
use maint_sessions::usage_ledger::{
    build_token_analytics, compact_api_calls_before_days, get_session_token_map, ingest_magpie_csv,
    now_unix_secs, open_ledger, upsert_session_rollups, usage_ledger_db_path, IngestStats,
};
use serde::Serialize;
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
    // INTEROP_EXTERNAL: external Antigravity IDE host exports active conversation id via ANTIGRAVITY_CONVERSATION_ID.
    let active_conv = std::env::var(maint_core::config::catalog::ENV_MAINT_ACTIVE_CONVERSATION_ID)
        .or_else(|_| std::env::var("ANTIGRAVITY_CONVERSATION_ID"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| opts.home.join("AppData").join("Roaming"));

    let adapters = crate::discovery::resolve_effective_adapters_for_home(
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
    let has_magpie_adapter = adapters
        .iter()
        .any(|a| a.id.eq_ignore_ascii_case("magpie") && a.enabled)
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
    if let Some(csv_f) = opts.magpie_csv_file {
        if csv_f.is_file() {
            csv_text = std::fs::read_to_string(csv_f).unwrap_or_default();
            sync_win = "file".to_owned();
        }
    } else if !opts.skip_magpie && has_magpie_adapter {
        let gw_exe = active_gw
            .map(|g| g.executable.as_str())
            .filter(|s| !s.trim().is_empty());
        if let Some(gw_exe) = gw_exe {
            let gw_args: &[String] = active_gw.map_or(&[], |g| g.usage_csv_args.as_slice());
            let (ct, w) =
                maint_sessions::usage_ledger::ingest::pull_magpie_usage_incremental_with_args(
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
        ingest_stats = ingest_magpie_csv(&ledger_con, &csv_text)?;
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
        fts_indexed_count: cat_sync.fts_indexed_count,
        fts_backfilled_count: cat_sync.fts_backfilled_count,
        fts_total_count: cat_sync.fts_total_count,
        ir_exported_count: cat_sync.ir_exported_count,
        cold_archive_count: cat_sync.cold_archive_count,
        wof_probe_map: &cat_sync.wof_probe_map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lifecycle::select_bounded_l4_seal_candidates;
    use maint_core::config::catalog::ACTION_KIND_SEAL_COLD_ARCHIVE;
    use maint_core::config::{AgentAdapterSpec, SessionLifecyclePreset, SubAgentGcCfg};
    use subagent_gc::{execute_subagent_gc_items, select_bounded_subagent_gc_candidates};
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
                rule_id: maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD.to_owned(),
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
                rule_id: maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD.to_owned(),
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
