use super::adapters::{MagpieRequestArchiveCands, ReclaimCandidateItem};
use super::UnifiedCliSummary;
use maint_core::config::catalog::{
    RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD, SESSION_ROLE_ROOT,
    SESSION_ROLE_SUBAGENT,
};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::math::{fmt_commas_u64, fmt_commas_usd, round_n};
use maint_core::sync::write_atomic_utf8;
use maint_core::FastHashMap;
use maint_core::UtcTimestamp;
use maint_sessions::antigravity::{gb_f, mb_f, AgentStats, SessionIndexRow};
use maint_sessions::core::DISTILL_SCHEMA_VERSION;
use maint_sessions::usage_ledger::BuiltTokenAnalytics;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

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

pub(super) struct ReportBuildInput<'a> {
    pub mode: &'a str,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub sess_dir: &'a Path,
    pub policy: Option<&'a Policy>,
    pub now_ts: f64,
    pub ledger_path: &'a Path,
    pub ra_prune_days: f64,
    pub ra_cands: MagpieRequestArchiveCands,
    pub all_rows: &'a [SessionIndexRow],
    pub agent_stats: &'a [AgentStats],
    pub tok_res: &'a BuiltTokenAnalytics,
    pub reclaim_candidates: Vec<ReclaimCandidateItem>,
    pub reclaim_executed_count: usize,
    pub reclaim_executed_mb: f64,
    pub reclaim_executed_items: Vec<super::UnifiedReclaimExecItem>,
    pub fts_indexed_count: usize,
    pub fts_backfilled_count: usize,
    pub fts_total_count: usize,
    pub ir_exported_count: usize,
    pub cold_archive_count: usize,
    pub wof_probe_map: &'a FastHashMap<String, (maint_win32::WofBackingState, bool)>,
}

struct DevMemSummary {
    active_total: i64,
    vec_total: i64,
    unindexed_total: i64,
    unindexed_warning: bool,
    dbs: Vec<Value>,
}

fn collect_devmem_summary(policy: Option<&Policy>) -> DevMemSummary {
    let devmem_dir_opt: Option<PathBuf> =
        std::env::var(maint_core::config::catalog::ENV_DEV_MEMORY_PROJECTS_DIR)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                policy.and_then(|p| {
                    if !p.memory_bridge_active() {
                        return None;
                    }
                    let cfg_dir = p.memory_bridge.projects_dir.trim();
                    if cfg_dir.is_empty() {
                        return None;
                    }
                    let expanded = maint_core::config::expand_env_vars(cfg_dir);
                    (!expanded.trim().is_empty()).then(|| PathBuf::from(expanded))
                })
            });
    let mut devmem_dbs = Vec::new();
    let mut devmem_total_active = 0i64;
    let mut devmem_total_vec = 0i64;
    if let Some(devmem_dir) = devmem_dir_opt.filter(|d| d.is_dir()) {
        let reg_map: HashMap<String, Value> = std::fs::read_to_string(
            devmem_dir.join(maint_core::config::catalog::FILE_DEVMEM_REGISTRY_JSON),
        )
        .ok()
        .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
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
                if let Ok(con) = maint_sessions::core::open_readonly_sqlite(&db_f, 300) {
                    if let Ok(act_cnt) = con.query_row(
                        "SELECT COUNT(*) FROM memories WHERE status='active'",
                        [],
                        |r| r.get::<_, i64>(0),
                    ) {
                        let vec_cnt: i64 = con
                            .query_row("SELECT COUNT(*) FROM memories_vec_rowids", [], |r| r.get(0))
                            .unwrap_or(0);
                        let unindexed = act_cnt.saturating_sub(vec_cnt);
                        let unindexed_ratio = if act_cnt > 0 {
                            round_n(unindexed as f64 / act_cnt as f64, 3)
                        } else {
                            0.0
                        };
                        devmem_total_active += act_cnt;
                        devmem_total_vec += vec_cnt;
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
                            "unindexed": unindexed,
                            "unindexedRatio": unindexed_ratio,
                        }));
                    }
                }
            }
        }
    }
    let devmem_total_unindexed = devmem_total_active.saturating_sub(devmem_total_vec);
    let devmem_unindexed_warning = devmem_total_unindexed >= 50 && devmem_total_vec == 0;
    DevMemSummary {
        active_total: devmem_total_active,
        vec_total: devmem_total_vec,
        unindexed_total: devmem_total_unindexed,
        unindexed_warning: devmem_unindexed_warning,
        dbs: devmem_dbs,
    }
}

fn aggregate_top_workspaces(all_rows: &[SessionIndexRow]) -> Vec<Value> {
    let mut ws_agg: HashMap<String, WsAcc> = HashMap::new();
    for r in all_rows {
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
    top_ws_raw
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
        .collect()
}

pub(super) fn build_unified_reports_and_summary(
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
    let tot_gob: usize = inp.agent_stats.iter().map(|s| s.magpie_gob_matched).sum();

    let default_agy = AgentStats::default();
    let gem_main = inp
        .agent_stats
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
    for s in inp.agent_stats {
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

    let top_ws = aggregate_top_workspaces(inp.all_rows);
    let devmem = collect_devmem_summary(inp.policy);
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
                "magpieGobMatched": s.magpie_gob_matched,
                "uncompressedColdMb": mb_f(s.candidates.compact_logical),
            })
        })
        .collect();

    let compact_logical_mb = mb_f(gm_c.compact_logical);
    let other_compact_mb = mb_f(other_compact_logical);
    let est_ratio = maint_core::config::catalog::DEFAULT_LZX_EST_SAVINGS_RATIO;
    let other_est_save = round_n(other_compact_mb * est_ratio, 1);
    let zcode_tot_mb = mb_f(zc_cache_bytes + zc_roll_bytes);
    let gem_safe_bytes = gm_c.old_bin_bytes
        + gm_c.scratch_bytes
        + gm_c.brain_scratch_bytes
        + gm_c.orphan_wal_bytes
        + gm_c.tf_bytes
        + gm_c.logs_chunks_bytes
        + gm_c.brain_media_bytes
        + gm_c.shard_bytes;
    let safe_reclaim_mb = round_n(
        mb_f(gem_safe_bytes) + zcode_tot_mb + inp.ra_cands.prune_physical_mb,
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
    for path_str in gm_c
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
            "magpieGobMatched": tot_gob,
            "safeReclaimMb": safe_reclaim_mb,
            "uncompressedColdMb": uncompressed_cold_mb,
            "lzxPendingCount": lzx_pending_paths.len(),
            "lzxEstSavedMb": lzx_est_saved_mb,
        },
        "lzxPendingPaths": lzx_pending_paths,
        "agents": agents_json,
        "candidates": {
            "antigravity": {
                "oldBin": {"count": gm_c.old_bin_files.len(), "reclaimableMb": mb_f(gm_c.old_bin_bytes), "files": gm_c.old_bin_files},
                "scratchTargets": {"count": gm_c.scratch_dirs.len(), "reclaimableMb": mb_f(gm_c.scratch_bytes), "dirs": gm_c.scratch_dirs},
                "brainScratch": {"count": gm_c.brain_scratch_dirs.len(), "reclaimableMb": mb_f(gm_c.brain_scratch_bytes)},
                "orphanWalSidecars": {"count": gm_c.orphan_wal_files.len(), "reclaimableMb": mb_f(gm_c.orphan_wal_bytes)},
                "subagentArtifactsGt7d": {"count": gm_c.subagent_artifact_paths.len(), "reclaimableMb": mb_f(gm_c.subagent_artifact_bytes)},
                "transcriptFullGt7d": {"count": gm_c.tf_files.len(), "reclaimableMb": mb_f(gm_c.tf_bytes), "files": gm_c.tf_files},
                "logsChunksGt3d": {"count": gm_c.logs_chunks_dirs.len(), "reclaimableMb": mb_f(gm_c.logs_chunks_bytes), "dirs": gm_c.logs_chunks_dirs},
                "brainMediaGt7d": {"count": gm_c.brain_media_files.len(), "reclaimableMb": mb_f(gm_c.brain_media_bytes), "files": gm_c.brain_media_files},
                "sysgenShardsGt14d": {"count": gm_c.shard_dirs.len(), "reclaimableMb": mb_f(gm_c.shard_bytes), "dirs": gm_c.shard_dirs},
                "ntfsCompactColdGt3d": {"count": gm_c.compact_paths.len(), "targetLogicalMb": compact_logical_mb, "estSavedMb": round_n(compact_logical_mb * est_ratio, 1), "paths": gm_c.compact_paths},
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
            "magpieRequestArchive": inp.ra_cands,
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
        "devMemory": {
            "activeTotal": devmem.active_total,
            "vectorIndexedTotal": devmem.vec_total,
            "unindexedTotal": devmem.unindexed_total,
            "unindexedWarning": devmem.unindexed_warning,
            "projectDbs": devmem.dbs,
        },
        "magpieMemory": {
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
        "topWorkspaces": top_ws,
    });

    write_atomic_utf8(
        &inp.sess_dir
            .join(maint_core::config::catalog::FILE_SESSIONS_ANALYTICS_LATEST_JSON),
        &format!("{}\n", maint_core::to_pretty_json(&unified)?),
    )?;

    let gem_safe_mb = round_n(mb_f(gem_safe_bytes), 1);
    let ta = &inp.tok_res.report.all_time;
    let t30 = &inp.tok_res.report.last30d;
    let mut md = vec![
        format!("# 全机 AI 编程助手会话治理与工程记忆分析报告 ({})", inp.mode),
        format!("- 生成时间：{gen_at}"),
        format!(
            "- 全机总量：**{} GB** 实占 / **{} GB** 逻辑（NTFS 已无损省 **{} GB**，已压文件={tot_c}/{tot_f}）",
            gb_f(tot_p),
            gb_f(tot_l),
            gb_f(tot_l.saturating_sub(tot_p))
        ),
        format!(
            "- 覆盖助手：**{} 类** ｜ 会话总数：**{tot_sess}** ｜ 已提纯(Dialogue-V3)：**{tot_dist}**（新增 {tot_new}，高信号 Root 工程={high_sig_total}）｜ Magpie `calls-v15`：**{tot_gob}**",
            inp.agent_stats.len()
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
            "- Dev-Memory 状态：现存活跃工程记忆 **{}** 条（{} 个项目库，向量已索引 {} / 未索引 {}{}）｜ Magpie 记忆索引：**{mp_mem_total}** 条（只读计数：工程={mp_mem_project} / 全局={mp_mem_global}）",
            devmem.active_total,
            devmem.dbs.len(),
            devmem.vec_total,
            devmem.unindexed_total,
            if devmem.unindexed_warning { " [WARN:未建向量索引]" } else { "" }
        ),
        String::new(),
        "## 各编程助手明细".to_owned(),
        "| 助手 | 会话 (Root) | 已提纯 | 逻辑 (MB) | 实占 (MB) | 已压省 (MB) | 待LZX冷数据 (MB) | Magpie命中 |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|---:|".to_owned(),
    ];
    for s in inp.agent_stats {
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
            inp.ra_cands.total_physical_mb,
            inp.ra_prune_days as i64,
            inp.ra_cands.compact_count,
            inp.ra_cands.compact_target_logical_mb,
            inp.ra_prune_days as i64,
            inp.ra_cands.prune_files_count,
            inp.ra_cands.prune_physical_mb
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
        &inp.sess_dir
            .join(maint_core::config::catalog::FILE_SESSIONS_ANALYTICS_LATEST_MD),
        &format!("{}\n", md.join("\n")),
    )?;

    Ok(UnifiedCliSummary {
        ok: true,
        mode: inp.mode.to_owned(),
        agents_detected: inp.agent_stats.len(),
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
    })
}

fn collect_gateway_memory_counts(home: &Path, policy: Option<&Policy>) -> (usize, usize, usize) {
    let Some(mem_rel) = policy
        .and_then(|p| p.session_governance.active_gateway())
        .map(|g| g.memory_index_json.as_str())
        .filter(|s| !s.trim().is_empty())
    else {
        return (0, 0, 0);
    };
    let idx_p = maint_core::expand_home_and_env(mem_rel, home);
    collect_memory_index_file_counts(&idx_p)
}

fn collect_memory_index_file_counts(idx_p: &Path) -> (usize, usize, usize) {
    let Ok(raw) = std::fs::read_to_string(idx_p) else {
        return (0, 0, 0);
    };
    let Ok(val) = serde_json::from_str::<Value>(maint_core::strip_utf8_bom(&raw)) else {
        return (0, 0, 0);
    };
    let Some(files) = val.get("files").and_then(Value::as_object) else {
        return (0, 0, 0);
    };
    let mut tot = 0usize;
    let mut glob = 0usize;
    let mut proj = 0usize;
    for entry in files.values() {
        let scope = entry
            .get("memory")
            .and_then(|m| m.get("scope"))
            .and_then(Value::as_str)
            .unwrap_or("");
        tot += 1;
        if scope.starts_with("project:") {
            proj += 1;
        } else {
            glob += 1;
        }
    }
    (tot, glob, proj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_gateway_memory_counts_aggregates_only_without_exposing_text() {
        let Ok(td) = tempfile::tempdir() else { return };
        let mdir = td.path().join(".config").join("gateway").join("memory");
        assert!(std::fs::create_dir_all(&mdir).is_ok());
        let idx = serde_json::json!({
            "version": 1,
            "files": {
                "m1.md": { "memory": { "scope": "global", "text": "secret preference" } },
                "m2.md": { "memory": { "scope": "project:github.com/a/b", "text": "repo fact" } }
            }
        });
        assert!(std::fs::write(mdir.join("index.json"), idx.to_string()).is_ok());
        let mut pol = Policy::default();
        pol.session_governance.gateway_interop.push(
            maint_core::config::session_cfg::GatewayInteropProfileCfg {
                id: "gateway".to_owned(),
                enabled: true,
                memory_index_json: "~/.config/gateway/memory/index.json".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(
            collect_gateway_memory_counts(td.path(), Some(&pol)),
            (2, 1, 1)
        );
    }
}
