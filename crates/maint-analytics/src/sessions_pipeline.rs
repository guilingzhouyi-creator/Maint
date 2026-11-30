use crate::charts::{fmt_commas_u64, fmt_commas_usd, round_n};
use crate::sessions_antigravity::{
    collect_antigravity_family, gb_f, mb_f, stat_file_ntfs, AgentStats, AntigravityCollectCtx,
    SessionIndexRow,
};
use crate::sessions_core::DISTILL_SCHEMA_VERSION;
use crate::sessions_other::{
    collect_codex_family, collect_misc_light_agent, collect_sqlite_opencode_or_zcode,
    collect_workbuddy_or_dsh, CodexCollectCtx, SqliteAgentCtx,
};
use crate::usage_ledger::{
    build_token_analytics, get_session_token_map, ingest_magpie_csv, now_unix_secs, open_ledger,
    pull_magpie_usage_incremental, upsert_session_rollups, IngestStats, SessionRollupInput,
};
use chrono::{DateTime, Utc};
use maint_core::config::GeminiGovCfg;
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct MagpieRequestArchiveCands {
    #[serde(rename = "totalFiles")]
    pub total_files: usize,
    #[serde(rename = "totalPhysicalMb")]
    pub total_physical_mb: f64,
    #[serde(rename = "compactCount")]
    pub compact_count: usize,
    #[serde(rename = "compactTargetLogicalMb")]
    pub compact_target_logical_mb: f64,
    #[serde(rename = "compactEstSavedMb")]
    pub compact_est_saved_mb: f64,
    #[serde(rename = "compactPaths")]
    pub compact_paths: Vec<String>,
    #[serde(rename = "pruneFilesCount")]
    pub prune_files_count: usize,
    #[serde(rename = "prunePhysicalMb")]
    pub prune_physical_mb: f64,
    #[serde(rename = "pruneFiles")]
    pub prune_files: Vec<String>,
}

fn scan_magpie_request_archive(
    home: &Path,
    comp_days: f64,
    prune_days: f64,
    now_ts: f64,
) -> MagpieRequestArchiveCands {
    let ra_dir = home.join(".config").join("magpie").join("request-archive");
    let mut comp_paths = Vec::new();
    let mut comp_logical = 0u64;
    let mut prune_files = Vec::new();
    let mut prune_physical = 0u64;
    let (mut total_files, mut total_physical) = (0usize, 0u64);
    if ra_dir.is_dir() {
        let mut stack = vec![ra_dir];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
                    total_files += 1;
                    total_physical += p_sz;
                    let age_d = ((now_ts - mt) / 86_400.0).max(0.0);
                    if age_d >= prune_days {
                        prune_files.push(p.display().to_string());
                        prune_physical += p_sz;
                    } else if age_d >= comp_days && !is_c && l >= 8192 {
                        comp_paths.push(p.display().to_string());
                        comp_logical += l;
                    }
                }
            }
        }
    }
    let cl_mb = mb_f(comp_logical);
    MagpieRequestArchiveCands {
        total_files,
        total_physical_mb: mb_f(total_physical),
        compact_count: comp_paths.len(),
        compact_target_logical_mb: cl_mb,
        compact_est_saved_mb: round_n(cl_mb * 0.75, 1),
        compact_paths: comp_paths,
        prune_files_count: prune_files.len(),
        prune_physical_mb: mb_f(prune_physical),
        prune_files,
    }
}

fn load_magpie_tracking(home: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut distill_ids = HashSet::new();
    let dp = home.join(".config").join("magpie").join("distill.json");
    if let Ok(raw) = std::fs::read_to_string(&dp) {
        if let Ok(obj) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
            if let Some(done) = obj.get("done").and_then(Value::as_object) {
                for k in done.keys() {
                    if let Some((_, tail)) = k.split_once('/') {
                        distill_ids.insert(tail.to_owned());
                    }
                }
            }
        }
    }
    let mut gob_stems = HashSet::new();
    let c15 = home.join(".cache").join("magpie").join("calls-v15");
    if let Ok(rd) = std::fs::read_dir(&c15) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("gob") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    gob_stems.insert(stem.to_owned());
                }
            }
        }
    }
    (distill_ids, gob_stems)
}

pub struct UnifiedPipelineOpts<'a> {
    pub mode: &'a str,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub policy_cfg: &'a GeminiGovCfg,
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
    let active_conv = std::env::var("ANTIGRAVITY_CONVERSATION_ID")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| opts.home.join("AppData").join("Roaming"));

    let (mp_distill_ids, gob_stems) = load_magpie_tracking(opts.home);
    let sess_dir = opts.out_dir.join("analytics").join("sessions");
    let distilled_root = sess_dir.join("distilled");
    std::fs::create_dir_all(&sess_dir)?;

    let ledger_path = opts.out_dir.join("analytics").join("usage-ledger.sqlite");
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
    } else if !opts.skip_magpie {
        let (ct, w) =
            pull_magpie_usage_incremental(&ledger_con, "magpie.com", opts.full_ledger_sync);
        csv_text = ct;
        sync_win = w;
    }
    if !csv_text.is_empty() {
        ingest_stats = ingest_magpie_csv(&ledger_con, &csv_text)?;
        ingest_stats.window = Some(sync_win);
    }
    let ledger_sess_map = get_session_token_map(&ledger_con)?;

    let cache_path = sess_dir.join("extraction-cache.json");
    let mut db_cache: HashMap<String, Value> = std::fs::read_to_string(&cache_path)
        .ok()
        .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok())
        .unwrap_or_default();

    let mut all_rows: Vec<SessionIndexRow> = Vec::new();
    let mut agent_stats: Vec<AgentStats> = Vec::new();

    // 1. Antigravity family
    let agy_bin = opts.home.join(".gemini").join("bin");
    for (name, rel_p, bdir) in [
        (
            "antigravity",
            opts.home.join(".gemini").join("antigravity"),
            Some(agy_bin.as_path()),
        ),
        (
            "antigravity-ide",
            opts.home.join(".gemini").join("antigravity-ide"),
            None,
        ),
        (
            "antigravity-cli",
            opts.home.join(".gemini").join("antigravity-cli"),
            None,
        ),
    ] {
        if rel_p.exists() {
            let mut ctx = AntigravityCollectCtx {
                agent_name: name,
                base_dir: &rel_p,
                bin_dir: bdir,
                mode: opts.mode,
                hot_days,
                policy_cfg: cfg,
                gob_stems: &gob_stems,
                mp_distill_ids: &mp_distill_ids,
                distilled_root: &distilled_root,
                db_cache: &mut db_cache,
                active_conv: &active_conv,
                ledger_sess_map: &ledger_sess_map,
            };
            let (r, s) = collect_antigravity_family(&mut ctx);
            all_rows.extend(r);
            agent_stats.push(s);
        }
    }

    // 2. Codex family
    for (name, cdir) in [
        ("codex", opts.home.join(".codex")),
        ("codex-vscode", opts.home.join(".codex-vscode")),
    ] {
        if cdir.exists() {
            let mut ctx = CodexCollectCtx {
                agent_name: name,
                base_dir: &cdir,
                mode: opts.mode,
                hot_days,
                comp_days,
                gob_stems: &gob_stems,
                distilled_root: &distilled_root,
                db_cache: &mut db_cache,
                ledger_sess_map: &ledger_sess_map,
            };
            let (r, s) = collect_codex_family(&mut ctx);
            all_rows.extend(r);
            agent_stats.push(s);
        }
    }

    // 3. OpenCode
    let oc_dir = opts.home.join(".local").join("share").join("opencode");
    if oc_dir.exists() {
        let mut ctx = SqliteAgentCtx {
            agent_name: "opencode",
            base_dir: &oc_dir,
            db_rel: "opencode.db",
            extra_cache_dirs: &[],
            rollout_dir: None,
            mode: opts.mode,
            hot_days,
            comp_days,
            distilled_root: &distilled_root,
            db_cache: &mut db_cache,
            ledger_sess_map: &ledger_sess_map,
        };
        let (r, s) = collect_sqlite_opencode_or_zcode(&mut ctx);
        all_rows.extend(r);
        agent_stats.push(s);
    }

    // 4. ZCode
    let zc_dir = opts.home.join(".zcode");
    if zc_dir.exists() {
        let zc_rel = if zc_dir.join("cli/db/db.sqlite").is_file() {
            "cli/db/db.sqlite"
        } else {
            "v2/db/db.sqlite"
        };
        let extra = [roam_app.join("ZCode")];
        let rollout = zc_dir.join("cli").join("rollout");
        let mut ctx = SqliteAgentCtx {
            agent_name: "zcode",
            base_dir: &zc_dir,
            db_rel: zc_rel,
            extra_cache_dirs: &extra,
            rollout_dir: Some(rollout.as_path()),
            mode: opts.mode,
            hot_days,
            comp_days,
            distilled_root: &distilled_root,
            db_cache: &mut db_cache,
            ledger_sess_map: &ledger_sess_map,
        };
        let (r, s) = collect_sqlite_opencode_or_zcode(&mut ctx);
        all_rows.extend(r);
        agent_stats.push(s);
    }

    // 5. WorkBuddy & DSH
    for (name, dir_p) in [
        ("workbuddy", opts.home.join(".workbuddy")),
        ("dsh", opts.home.join(".dsh")),
    ] {
        if dir_p.exists() {
            let mut ctx = CodexCollectCtx {
                agent_name: name,
                base_dir: &dir_p,
                mode: opts.mode,
                hot_days,
                comp_days,
                gob_stems: &gob_stems,
                distilled_root: &distilled_root,
                db_cache: &mut db_cache,
                ledger_sess_map: &ledger_sess_map,
            };
            let (r, s) = collect_workbuddy_or_dsh(&mut ctx);
            all_rows.extend(r);
            agent_stats.push(s);
        }
    }

    // 6. Auxiliary stores
    for (name, mdir) in [
        ("pi", opts.home.join(".pi")),
        ("copilot-cli", opts.home.join(".copilot")),
        ("claude", opts.home.join(".claude")),
        ("cc-switch", opts.home.join(".cc-switch")),
    ] {
        if mdir.exists() {
            let (r, s) = collect_misc_light_agent(name, &mdir, comp_days);
            all_rows.extend(r);
            agent_stats.push(s);
        }
    }

    // Persist cache + sessions-index.jsonl
    write_atomic_utf8(&cache_path, &serde_json::to_string(&db_cache)?)?;
    let idx_lines: Vec<String> = all_rows
        .iter()
        .filter_map(|r| serde_json::to_string(r).ok())
        .collect();
    let idx_body = if idx_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", idx_lines.join("\n"))
    };
    write_atomic_utf8(&sess_dir.join("sessions-index.jsonl"), &idx_body)?;

    // Totals & candidates
    let tot_l: u64 = agent_stats.iter().map(|s| s.logical_bytes).sum();
    let tot_p: u64 = agent_stats.iter().map(|s| s.physical_bytes).sum();
    let tot_f: u64 = agent_stats.iter().map(|s| s.files).sum();
    let tot_c: u64 = agent_stats.iter().map(|s| s.compressed_files).sum();
    let tot_sess: usize = agent_stats.iter().map(|s| s.sessions).sum();
    let tot_dist: usize = agent_stats.iter().map(|s| s.distilled).sum();
    let tot_new: usize = agent_stats.iter().map(|s| s.newly_distilled).sum();
    let tot_gob: usize = agent_stats.iter().map(|s| s.magpie_gob_matched).sum();

    let default_agy = AgentStats::default();
    let gem_main = agent_stats
        .iter()
        .find(|s| s.agent == "antigravity")
        .unwrap_or(&default_agy);
    let gm_c = &gem_main.candidates;

    let mut other_compact_paths = Vec::new();
    let mut other_compact_logical = 0u64;
    let mut zc_cache_dirs = Vec::new();
    let mut zc_cache_bytes = 0u64;
    let mut zc_roll_files = Vec::new();
    let mut zc_roll_bytes = 0u64;
    for s in &agent_stats {
        let c = &s.candidates;
        if s.agent != "antigravity" {
            other_compact_paths.extend(c.compact_paths.iter().cloned());
            other_compact_logical += c.compact_logical;
        }
        zc_cache_dirs.extend(c.zcode_cache_dirs.iter().cloned());
        zc_cache_bytes += c.zcode_cache_bytes;
        zc_roll_files.extend(c.zcode_rollout_files.iter().cloned());
        zc_roll_bytes += c.zcode_rollout_bytes;
    }

    // Workspace attribution across all agents
    #[derive(Default)]
    struct WsAcc {
        sessions: usize,
        roots: usize,
        high_signal: usize,
        physical_mb: f64,
        in_tokens: i64,
        out_tokens: i64,
        agents: BTreeSet<String>,
    }
    let mut ws_agg: HashMap<String, WsAcc> = HashMap::new();
    for r in &all_rows {
        let w = if r.workspace.is_empty() {
            "(no-workspace)".to_owned()
        } else {
            r.workspace.clone()
        };
        let acc = ws_agg.entry(w).or_default();
        acc.sessions += 1;
        if r.role == "root" {
            acc.roots += 1;
            if r.signal_score >= 70 {
                acc.high_signal += 1;
            }
        }
        acc.physical_mb += r.physical_mb;
        acc.in_tokens += r.in_tokens;
        acc.out_tokens += r.out_tokens;
        acc.agents.insert(r.agent.clone());
    }
    let mut top_ws_raw: Vec<(String, WsAcc)> = ws_agg.into_iter().collect();
    top_ws_raw.sort_by(|a, b| {
        b.1.high_signal
            .cmp(&a.1.high_signal)
            .then_with(|| b.1.physical_mb.total_cmp(&a.1.physical_mb))
    });
    let top_ws: Vec<Value> = top_ws_raw
        .into_iter()
        .take(20)
        .map(|(w, v)| {
            json!({
                "workspace": w,
                "sessions": v.sessions,
                "roots": v.roots,
                "highSignalRoots": v.high_signal,
                "physicalMb": round_n(v.physical_mb, 1),
                "inTokens": v.in_tokens,
                "outTokens": v.out_tokens,
                "agents": v.agents.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect();

    // Count dev-memory DB rows if available
    let devmem_dir = Path::new(r"R:\dev-memory\projects");
    let mut devmem_dbs = Vec::new();
    let mut devmem_total_active = 0i64;
    if devmem_dir.is_dir() {
        let reg_map: HashMap<String, Value> =
            std::fs::read_to_string(devmem_dir.join("registry.json"))
                .ok()
                .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok())
                .unwrap_or_default();
        if let Ok(rd) = std::fs::read_dir(devmem_dir) {
            let mut db_files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("db") && p.is_file())
                .collect();
            db_files.sort();
            for db_f in db_files {
                let db_name = db_f.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if let Ok(con) = Connection::open_with_flags(
                    &db_f,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ) {
                    let _ = con.busy_timeout(std::time::Duration::from_millis(300));
                    if let Ok(act_cnt) = con.query_row(
                        "SELECT COUNT(*) FROM memories WHERE status='active'",
                        [],
                        |r| r.get::<_, i64>(0),
                    ) {
                        let vec_cnt: i64 = con
                            .query_row("SELECT COUNT(*) FROM memories_vec_rowids", [], |r| r.get(0))
                            .unwrap_or(0);
                        devmem_total_active += act_cnt;
                        let proj_root = reg_map
                            .get(db_name)
                            .and_then(|v| v.get("project_root"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        devmem_dbs.push(json!({
                            "db": db_name,
                            "projectRoot": proj_root,
                            "active": act_cnt,
                            "vectorIndexed": vec_cnt,
                        }));
                    }
                }
            }
        }
    }

    let high_sig_total = all_rows
        .iter()
        .filter(|r| r.role == "root" && r.signal_score >= 70)
        .count();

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

    let ra_cands = scan_magpie_request_archive(opts.home, ra_comp_days, ra_prune_days, now_ts);
    let gen_at = DateTime::<Utc>::from_timestamp(now_ts as i64, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();

    let agents_json: Vec<Value> = agent_stats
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
                "magpieGobMatched": s.magpie_gob_matched,
                "uncompressedColdMb": mb_f(s.candidates.compact_logical),
            })
        })
        .collect();

    let compact_logical_mb = mb_f(gm_c.compact_logical);
    let other_compact_mb = mb_f(other_compact_logical);
    let other_est_save = round_n(other_compact_mb * 0.65, 1);
    let zcode_tot_mb = mb_f(zc_cache_bytes + zc_roll_bytes);

    let unified = json!({
        "schemaVersion": DISTILL_SCHEMA_VERSION,
        "generatedAt": gen_at,
        "mode": opts.mode,
        "totals": {
            "logicalGb": gb_f(tot_l),
            "physicalGb": gb_f(tot_p),
            "savedByNtfsGb": gb_f(tot_l.saturating_sub(tot_p)),
            "files": tot_f,
            "compressedFiles": tot_c,
            "agentsDetected": agent_stats.len(),
            "sessionsTotal": tot_sess,
            "distilledTotal": tot_dist,
            "newlyDistilled": tot_new,
            "highSignalRoots": high_sig_total,
            "magpieGobMatched": tot_gob,
        },
        "agents": agents_json,
        "candidates": {
            "gemini": {
                "oldBin": {"count": gm_c.old_bin_files.len(), "reclaimableMb": mb_f(gm_c.old_bin_bytes), "files": gm_c.old_bin_files},
                "scratchTargets": {"count": gm_c.scratch_dirs.len(), "reclaimableMb": mb_f(gm_c.scratch_bytes), "dirs": gm_c.scratch_dirs},
                "transcriptFullGt7d": {"count": gm_c.tf_files.len(), "reclaimableMb": mb_f(gm_c.tf_bytes), "files": gm_c.tf_files},
                "logsChunksGt3d": {"count": gm_c.logs_chunks_dirs.len(), "reclaimableMb": mb_f(gm_c.logs_chunks_bytes), "dirs": gm_c.logs_chunks_dirs},
                "brainMediaGt7d": {"count": gm_c.brain_media_files.len(), "reclaimableMb": mb_f(gm_c.brain_media_bytes), "files": gm_c.brain_media_files},
                "sysgenShardsGt14d": {"count": gm_c.shard_dirs.len(), "reclaimableMb": mb_f(gm_c.shard_bytes), "dirs": gm_c.shard_dirs},
                "ntfsCompactColdGt3d": {"count": gm_c.compact_paths.len(), "targetLogicalMb": compact_logical_mb, "estSavedMb": round_n(compact_logical_mb * 0.65, 1), "paths": gm_c.compact_paths},
                "subagentOrArchivedGt7d": {"count": gm_c.sub_arch_paths.len(), "physicalMb": mb_f(gm_c.sub_arch_bytes), "paths": gm_c.sub_arch_paths},
            },
            "otherAgentsNtfsCompactGt3d": {
                "count": other_compact_paths.len(),
                "targetLogicalMb": other_compact_mb,
                "estSavedMb": other_est_save,
                "paths": other_compact_paths,
            },
            "zcodeCacheAndRollout": {
                "cacheDirsCount": zc_cache_dirs.len(),
                "cachePhysicalMb": mb_f(zc_cache_bytes),
                "cacheDirs": zc_cache_dirs,
                "rolloutFilesCount": zc_roll_files.len(),
                "rolloutPhysicalMb": mb_f(zc_roll_bytes),
                "rolloutFiles": zc_roll_files,
                "totalReclaimableMb": zcode_tot_mb,
            },
            "magpieRequestArchive": ra_cands,
        },
        "tokenStats": {
            "ledgerPath": ledger_path.display().to_string(),
            "tokenReportJson": tok_res.json_path.display().to_string(),
            "tokenReportMd": tok_res.md_path.display().to_string(),
            "insertedCalls": tok_res.report.ingest.inserted_rows,
            "allTime": tok_res.report.all_time,
            "last30d": tok_res.report.last30d,
            "last24h": tok_res.report.last24h,
            "byAgent": tok_res.report.by_agent,
            "topModels": tok_res.report.by_model.iter().take(8).collect::<Vec<_>>(),
        },
        "devMemory": {
            "activeTotal": devmem_total_active,
            "projectDbs": devmem_dbs,
        },
        "topWorkspaces": top_ws,
    });

    write_atomic_utf8(
        &sess_dir.join("sessions-analytics-latest.json"),
        &format!("{}\n", serde_json::to_string_pretty(&unified)?),
    )?;

    // Markdown summary
    let gem_safe_mb = round_n(
        mb_f(
            gm_c.old_bin_bytes
                + gm_c.scratch_bytes
                + gm_c.tf_bytes
                + gm_c.logs_chunks_bytes
                + gm_c.brain_media_bytes
                + gm_c.shard_bytes,
        ),
        1,
    );
    let ta = &tok_res.report.all_time;
    let t30 = &tok_res.report.last30d;
    let mut md = vec![
        format!("# 全机 AI 编程助手会话治理与工程记忆分析报告 ({})", opts.mode),
        format!("- 生成时间：{gen_at}"),
        format!(
            "- 全机总量：**{} GB** 实占 / **{} GB** 逻辑（NTFS 已无损省 **{} GB**，已压文件={tot_c}/{tot_f}）",
            gb_f(tot_p),
            gb_f(tot_l),
            gb_f(tot_l.saturating_sub(tot_p))
        ),
        format!(
            "- 覆盖助手：**{} 类** ｜ 会话总数：**{tot_sess}** ｜ 已提纯(Dialogue-V3)：**{tot_dist}**（新增 {tot_new}，高信号 Root 工程={high_sig_total}）｜ Magpie `calls-v15`：**{tot_gob}**",
            agent_stats.len()
        ),
        format!(
            "- Token 与请求台账（含 gateway + log 持久化）：全量 **{}** 次请求 ｜ `In`={} ｜ `Out`={} ｜ `CacheRead`={}（命中 **{}%**）｜ Cost=**\\${}**（近 30d **{}** req / **\\${}**）",
            fmt_commas_u64(ta.requests.max(0) as u64),
            fmt_commas_u64(ta.in_tokens.max(0) as u64),
            fmt_commas_u64(ta.out_tokens.max(0) as u64),
            fmt_commas_u64(ta.cache_read_tokens.max(0) as u64),
            ta.cache_hit_pct,
            fmt_commas_usd(ta.cost_usd),
            fmt_commas_u64(t30.requests.max(0) as u64),
            fmt_commas_usd(t30.cost_usd),
        ),
        format!(
            "- Dev-Memory 状态：现存活跃工程记忆 **{devmem_total_active}** 条（{} 个项目库）",
            devmem_dbs.len()
        ),
        String::new(),
        "## 各编程助手明细".to_owned(),
        "| 助手 | 会话 (Root) | 已提纯 | 逻辑 (MB) | 实占 (MB) | 已压省 (MB) | 待LZX冷数据 (MB) | Magpie命中 |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|---:|".to_owned(),
    ];
    for s in &agent_stats {
        md.push(format!(
            "| `{}` | {} ({}) | {} | {} | {} | {} | {} | {} |",
            s.agent,
            s.sessions,
            s.roots,
            s.distilled,
            mb_f(s.logical_bytes),
            mb_f(s.physical_bytes),
            mb_f(s.logical_bytes.saturating_sub(s.physical_bytes)),
            mb_f(s.candidates.compact_logical),
            s.magpie_gob_matched
        ));
    }
    md.extend([
        String::new(),
        "## 非破坏压缩与可选回收候选".to_owned(),
        format!(
            "- `otherAgentsNtfsCompactGt3d` (Codex/OpenCode/ZCode/WorkBuddy/CC-Switch 冷库/JSONL)：**{}** 文件 / **{other_compact_mb} MB**（LZX 预计无损省 ~{other_est_save} MB）",
            other_compact_paths.len()
        ),
        format!(
            "- `magpieRequestArchive` (`request-archive` 总实占 {} MB)：待压缩(3~{}d)=**{}** 文件 ({} MB) ｜ >{}d 可删=**{}** 文件 ({} MB)",
            ra_cands.total_physical_mb,
            ra_prune_days as i64,
            ra_cands.compact_count,
            ra_cands.compact_target_logical_mb,
            ra_prune_days as i64,
            ra_cands.prune_files_count,
            ra_cands.prune_physical_mb
        ),
        format!(
            "- `zcodeCacheAndRollout` (ZCode Electron 缓存 + >14d 模型日志)：**{zcode_tot_mb} MB**"
        ),
        format!(
            "- Gemini 安全可删合计：**{gem_safe_mb} MB**（含 logs/chunks {} MB + >=7d 非上传媒体 {} MB + transcript_full {} MB）",
            mb_f(gm_c.logs_chunks_bytes),
            mb_f(gm_c.brain_media_bytes),
            mb_f(gm_c.tf_bytes)
        ),
        String::new(),
        "## Top 12 活跃开发工作区".to_owned(),
        "| 工作区 | 会话 (Root/高信号) | 实占 (MB) | Tokens (In / Out) | 涉及助手 |".to_owned(),
        "|---|---:|---:|---:|---|".to_owned(),
    ]);
    for tw in top_ws.iter().take(12) {
        let ws_n = tw.get("workspace").and_then(Value::as_str).unwrap_or("");
        let ss = tw.get("sessions").and_then(Value::as_u64).unwrap_or(0);
        let rt = tw.get("roots").and_then(Value::as_u64).unwrap_or(0);
        let hs = tw
            .get("highSignalRoots")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let pm = tw.get("physicalMb").and_then(Value::as_f64).unwrap_or(0.0);
        let it = tw
            .get("inTokens")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let ot = tw
            .get("outTokens")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let ags = tw
            .get("agents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        md.push(format!(
            "| `{ws_n}` | {ss} ({rt}/{hs}) | {pm} | {} / {} | {ags} |",
            fmt_commas_u64(it),
            fmt_commas_u64(ot)
        ));
    }
    write_atomic_utf8(
        &sess_dir.join("sessions-analytics-latest.md"),
        &format!("{}\n", md.join("\n")),
    )?;

    Ok(UnifiedCliSummary {
        ok: true,
        mode: opts.mode.to_owned(),
        agents_detected: agent_stats.len(),
        sessions_total: tot_sess,
        distilled_total: tot_dist,
        newly_distilled: tot_new,
        high_signal_roots: high_sig_total,
        physical_gb: gb_f(tot_p),
        logical_gb: gb_f(tot_l),
        saved_by_ntfs_gb: gb_f(tot_l.saturating_sub(tot_p)),
        magpie_gob_matched: tot_gob,
        requests_total: ta.requests,
        in_tokens_all: ta.in_tokens,
        out_tokens_all: ta.out_tokens,
        cache_hit_pct_all: ta.cache_hit_pct,
        cost_usd_all: ta.cost_usd,
        other_compact_count: other_compact_paths.len(),
        other_compact_est_save_mb: other_est_save,
        zcode_reclaimable_mb: zcode_tot_mb,
    })
}
