#[cfg(feature = "sqlite-sessions")]
use crate::sessions_pipeline::{UnifiedPipelineOpts, run_unified_pipeline_filtered};
use maint_core::FastHashSet;
use maint_core::config::Policy;
use maint_core::math::{BYTES_PER_MIB, round_n};
#[cfg(feature = "sqlite-sessions")]
use maint_core::sync::read_json_no_bom;
use maint_observe::storage_reclaim::{ReclaimLedgerItem, volume_key};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use super::super::append_gc_log;
use super::super::runner::{AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts};
use super::lzx_matcher::LzxPolicyMatcher;
use super::wof::{LzxCompactStats, compact_paths_lzx_detailed};

#[cfg(feature = "sqlite-sessions")]
pub(crate) fn session_reclaim_category_for(rule_id: &str, action_kind: &str) -> String {
    match rule_id {
        maint_core::config::catalog::RULE_SESSION_LOGS_CHUNKS => "SessionLogsChunks".to_owned(),
        maint_core::config::catalog::RULE_SESSION_TRANSCRIPT_FULL => {
            "SessionTranscriptFull".to_owned()
        }
        maint_core::config::catalog::RULE_SESSION_SYSGEN_SHARDS => "SessionSysGenShards".to_owned(),
        maint_core::config::catalog::RULE_SESSION_SCRATCH_TARGETS => "SessionScratch".to_owned(),
        maint_core::config::catalog::RULE_SESSION_OLD_BIN => "SessionOldBin".to_owned(),
        maint_core::config::catalog::RULE_SESSION_BRAIN_MEDIA => "SessionBrainMedia".to_owned(),
        maint_core::config::catalog::RULE_SESSION_ROLLOUT_LOGS
        | maint_core::config::catalog::RULE_SESSION_ELECTRON_CACHE => {
            "SessionCacheAndRollout".to_owned()
        }
        maint_core::config::catalog::RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE => {
            "GatewayArchivePrune".to_owned()
        }
        maint_core::config::catalog::RULE_SESSION_SUBAGENT_ARTIFACTS => {
            "SubAgentArtifacts".to_owned()
        }
        maint_core::config::catalog::RULE_SESSION_BRAIN_SCRATCH => "SessionBrainScratch".to_owned(),
        maint_core::config::catalog::RULE_SESSION_ORPHAN_WAL => "OrphanSqliteSidecar".to_owned(),
        maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD => "SubAgentColdSession".to_owned(),
        _ if action_kind == maint_core::config::catalog::ACTION_KIND_SEAL_COLD_ARCHIVE => {
            "AgentColdSeal".to_owned()
        }
        _ => "SessionReclaim".to_owned(),
    }
}

pub(super) struct SessionExecInput<'a> {
    pub opts: &'a AutoGcOpts<'a>,
    pub policy: &'a Policy,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub log_file: &'a Path,
    pub active_zone_ids: &'a FastHashSet<String>,
}

pub(super) struct SessionExecState<'a> {
    pub candidates: &'a mut Vec<AutoGcCandidate>,
    pub sidecar: &'a mut BTreeMap<String, Vec<String>>,
    pub executed: &'a mut Vec<AutoGcExecutedEntry>,
    pub ledger_items: &'a mut Vec<ReclaimLedgerItem>,
    pub by_drive: &'a mut BTreeMap<String, f64>,
    pub by_cat: &'a mut BTreeMap<String, f64>,
    pub total_reclaimed_mb: &'a mut f64,
}

#[cfg(feature = "sqlite-sessions")]
pub(super) fn execute_ai_session_pipeline(
    inp: &SessionExecInput<'_>,
    st: &mut SessionExecState<'_>,
    alloc_id: &mut impl FnMut() -> String,
) -> (u64, u64) {
    let opts = inp.opts;
    let policy = inp.policy;
    let home = inp.home;
    let out_dir = inp.out_dir;
    let log_file = inp.log_file;
    let run_ai_sessions = inp
        .active_zone_ids
        .contains(maint_core::rules::ZONE_AI_AGENTS)
        && opts.ids.is_empty()
        && (opts.categories.is_empty()
            || opts.categories.iter().any(|c| {
                c.eq_ignore_ascii_case("AiSessions") || c.eq_ignore_ascii_case("LzxCompact")
            }));
    let allow_session_exec = !opts.dry_run
        && (opts.approve
            || opts.auto_compact_cold
            || opts.auto_safe_tier1
            || policy.autogc.auto_safe_tier1);
    let lc = &policy.session_governance.auto_lifecycle;
    let use_auto_lc =
        lc.enabled && lc.sync_with_autogc_ai_zone && allow_session_exec && !opts.compact_only;
    let pipe_mode = if allow_session_exec && !opts.compact_only {
        if use_auto_lc {
            match lc.resolved_mode() {
                "clean" | "clean_and_seal" => "clean",
                _ if lc.auto_l2_quarantine_clean => "clean",
                other => other,
            }
        } else {
            policy.session_governance.resolved_autogc_distill_mode()
        }
    } else {
        "audit"
    };
    let probe_sw = std::time::Instant::now();
    let mut lzx_exec_ms = 0u64;
    if run_ai_sessions {
        let sess_json_cache = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
        let cached_dry_report: Option<(Vec<String>, f64)> = if !allow_session_exec
            && opts.dry_run
            && sess_json_cache
                .metadata()
                .and_then(|m| m.modified())
                .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                .is_ok_and(|age| age.as_secs() < 600)
        {
            read_json_no_bom::<Value>(&sess_json_cache).ok().map(|sv| {
                let c_paths: Vec<String> = sv
                    .get("lzxPendingPaths")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let est = sv
                    .get("totals")
                    .and_then(|t| t.get("lzxEstSavedMb"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                (c_paths, est)
            })
        } else {
            None
        };

        let mut cached_or_fresh: Option<(Vec<String>, f64)> = None;
        if let Some((c_paths, est)) = cached_dry_report {
            cached_or_fresh = Some((c_paths, est));
        } else {
            let pipe_res = if use_auto_lc {
                run_unified_pipeline_filtered(
                    &UnifiedPipelineOpts {
                        mode: pipe_mode,
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(opts.main_dir),
                        policy: Some(policy),
                        skip_gateway: false,
                        usage_csv_file: None,
                        full_ledger_sync: false,
                    },
                    &lc.target_agents,
                    &lc.include_reclaim_rules,
                    &lc.exclude_reclaim_rules,
                )
            } else {
                run_unified_pipeline_filtered(
                    &UnifiedPipelineOpts {
                        mode: pipe_mode,
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(opts.main_dir),
                        policy: Some(policy),
                        skip_gateway: false,
                        usage_csv_file: None,
                        full_ledger_sync: false,
                    },
                    &[],
                    &[],
                    &[],
                )
            };
            if let Ok(pr) = pipe_res {
                let mut exec_items = pr.reclaim_executed_items.clone();
                if allow_session_exec && !opts.compact_only {
                    let already_paths: FastHashSet<String> =
                        exec_items.iter().map(|e| e.path.clone()).collect();
                    let remaining_cands: Vec<_> = pr
                        .reclaim_candidates
                        .iter()
                        .filter(|c| !already_paths.contains(&c.path))
                        .cloned()
                        .collect();
                    let (_sub_cnt, _sub_mb, sub_items, _sub_warn) =
                        crate::sessions_pipeline::run_subagent_gc_for_autogc(
                            out_dir,
                            Some(opts.main_dir),
                            policy,
                            &remaining_cands,
                        );
                    exec_items.extend(sub_items);
                }
                let mut paths = pr.lzx_pending_paths.clone();
                if paths.is_empty()
                    && let Ok(sv) = read_json_no_bom::<Value>(&sess_json_cache)
                    && let Some(arr) = sv.get("lzxPendingPaths").and_then(|v| v.as_array())
                {
                    paths = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                        .collect();
                }
                let est_mb = round_n(pr.lzx_est_saved_mb.max(pr.other_compact_est_save_mb), 1);
                cached_or_fresh = Some((paths, est_mb));
                if !exec_items.is_empty() {
                    let sys_drv = policy.resolved_system_drive();
                    let mut cat_mb: BTreeMap<String, (f64, String, usize)> = BTreeMap::new();
                    for it in &exec_items {
                        if it.mb <= 0.0 {
                            continue;
                        }
                        let cn = session_reclaim_category_for(&it.rule_id, &it.action_kind);
                        let entry = cat_mb
                            .entry(cn)
                            .or_insert_with(|| (0.0, it.path.clone(), 0));
                        entry.0 += it.mb;
                        entry.2 += 1;
                    }
                    for (cn, (mb, sample_path, cnt)) in cat_mb {
                        let mb_r = round_n(mb, 2);
                        if mb_r <= 0.0 {
                            continue;
                        }
                        let cid = alloc_id();
                        let drv = volume_key(&sample_path, &sys_drv);
                        *st.total_reclaimed_mb += mb_r;
                        *st.by_drive.entry(drv.clone()).or_insert(0.0) += mb_r;
                        *st.by_cat.entry(cn.clone()).or_insert(0.0) += mb_r;
                        st.ledger_items.push(ReclaimLedgerItem {
                            id: cid.clone(),
                            category: cn.clone(),
                            volume_id: drv,
                            mib: mb_r,
                            target: sample_path.clone(),
                        });
                        st.executed.push(AutoGcExecutedEntry::simple(
                            cid.clone(),
                            "EXECUTED",
                            mb_r,
                        ));
                        append_gc_log(
                            log_file,
                            &format!(
                                "EXECUTED [{cid}] 会话冗余可逆隔离 {cn} ({cnt} 项) | reclaimed={mb_r:.1} MB"
                            ),
                        );
                        st.candidates.push(AutoGcCandidate {
                            id: cid,
                            category: cn,
                            title: format!("多助手会话冗余隔离 ({cnt} 项)"),
                            path: sample_path,
                            total_bytes: Some((mb_r * BYTES_PER_MIB) as u64),
                            total_gb: round_n(mb_r / 1024.0, 2),
                            total_mb: mb_r,
                            reclaimable_bytes: 0,
                            reclaimable_gb: 0.0,
                            reclaimable_mb: 0.0,
                            safe_auto: true,
                            locked: false,
                            soft_locked: false,
                            reason: "已完成 L3 蒸馏核验与可逆 QuarantineClean 隔离".to_owned(),
                            action_kind:
                                maint_core::config::catalog::ACTION_KIND_REMOVE_PATHS_SIDECAR
                                    .to_owned(),
                            action_meta: json!({ "itemCount": cnt }),
                            executed: true,
                        });
                    }
                }
            }
        }
        if let Some((paths, est_mb)) = cached_or_fresh {
            let allow_l1_exec = allow_session_exec
                && (!use_auto_lc || lc.auto_l1_wof_compact || opts.auto_compact_cold);
            if !paths.is_empty() {
                let id = alloc_id();
                st.sidecar.insert(id.clone(), paths.clone());
                let mut ex = false;
                let mut saved_mb = 0.0;
                let mut lzx_stats = LzxCompactStats::default();
                if allow_l1_exec {
                    let lzx_sw = std::time::Instant::now();
                    lzx_stats = compact_paths_lzx_detailed(
                        policy,
                        opts.main_dir,
                        home,
                        Some(out_dir),
                        &paths,
                        log_file,
                    );
                    lzx_exec_ms = lzx_sw.elapsed().as_millis() as u64;
                    saved_mb = round_n(lzx_stats.saved_bytes as f64 / BYTES_PER_MIB, 1);
                    ex = true;
                    st.executed.push(AutoGcExecutedEntry::simple(
                        id.clone(),
                        "EXECUTED",
                        saved_mb,
                    ));
                    let title_str = format!("多助手冷库 LZX 无损压缩 ({} 文件)", paths.len());
                    let before_mb_disp = round_n(lzx_stats.bytes_before as f64 / BYTES_PER_MIB, 1);
                    let after_mb_disp = round_n(lzx_stats.bytes_after as f64 / BYTES_PER_MIB, 1);
                    append_gc_log(
                        log_file,
                        &format!(
                            "EXECUTED [{id}] {title_str} | {before_mb_disp:.1} -> {after_mb_disp:.1} MB (reclaimed={saved_mb:.1} MB)"
                        ),
                    );
                    if saved_mb > 0.0 {
                        let sys_drv = policy.resolved_system_drive();
                        let drv =
                            volume_key(paths.first().map(String::as_str).unwrap_or(""), &sys_drv);
                        *st.total_reclaimed_mb += saved_mb;
                        *st.by_drive.entry(drv.clone()).or_insert(0.0) += saved_mb;
                        *st.by_cat
                            .entry("AgentNtfsCompact".to_owned())
                            .or_insert(0.0) += saved_mb;
                        st.ledger_items.push(ReclaimLedgerItem {
                            id: id.clone(),
                            category: "AgentNtfsCompact".to_owned(),
                            volume_id: drv,
                            mib: saved_mb,
                            target: paths.first().cloned().unwrap_or_default(),
                        });
                    }
                } else {
                    let matcher = LzxPolicyMatcher::new(policy, opts.main_dir, home);
                    for p_raw in &paths {
                        *lzx_stats
                            .by_source
                            .entry(matcher.classify_source(p_raw))
                            .or_insert(0) += 1;
                    }
                }
                let dominant_path = paths
                    .first()
                    .and_then(|first| Path::new(first).parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| home.to_path_buf());
                let show_mb = if ex {
                    round_n(lzx_stats.bytes_before as f64 / BYTES_PER_MIB, 1).max(saved_mb)
                } else {
                    est_mb
                };
                st.candidates.push(AutoGcCandidate {
                    id: id.clone(),
                    category: "AgentNtfsCompact".to_owned(),
                    title: format!("多助手冷库 LZX 无损压缩 ({} 文件)", paths.len()),
                    path: dominant_path.display().to_string(),
                    total_bytes: (lzx_stats.bytes_before > 0).then_some(lzx_stats.bytes_before),
                    total_gb: round_n(show_mb / 1024.0, 2),
                    total_mb: show_mb,
                    reclaimable_bytes: if ex {
                        0
                    } else {
                        (show_mb * BYTES_PER_MIB) as u64
                    },
                    reclaimable_gb: if ex {
                        0.0
                    } else {
                        round_n(show_mb / 1024.0, 2)
                    },
                    reclaimable_mb: if ex { 0.0 } else { show_mb },
                    safe_auto: true,
                    locked: false,
                    soft_locked: false,
                    reason: if ex {
                        format!(
                            "原位 NTFS LZX 透明压缩完成 (compressed={} skipped={} protectedSkip={})",
                            lzx_stats.compressed_files,
                            lzx_stats.skipped_files,
                            lzx_stats.skipped_protected
                        )
                    } else {
                        "原位 NTFS LZX 透明压缩冷数据，兼顾回溯与空间".to_owned()
                    },
                    action_kind: maint_core::config::catalog::ACTION_KIND_COMPACT_NTFS_PATHS.to_owned(),
                    action_meta: json!({
                        "pathCount": paths.len(),
                        "sourceBreakdown": lzx_stats.by_source,
                        "compressedFiles": lzx_stats.compressed_files,
                        "skippedFiles": lzx_stats.skipped_files,
                        "skippedProtected": lzx_stats.skipped_protected,
                        "bytesBefore": lzx_stats.bytes_before,
                        "bytesAfter": lzx_stats.bytes_after,
                        "savedMb": saved_mb,
                        "samplePaths": paths.iter().take(3).cloned().collect::<Vec<_>>(),
                        "sidecarRef": format!("autogc-paths.json#{id}"),
                    }),
                    executed: ex,
                });
            }
        }
    }
    (probe_sw.elapsed().as_millis() as u64, lzx_exec_ms)
}

#[cfg(not(feature = "sqlite-sessions"))]
pub(super) fn execute_ai_session_pipeline(
    inp: &SessionExecInput<'_>,
    st: &mut SessionExecState<'_>,
    alloc_id: &mut impl FnMut() -> String,
) -> (u64, u64) {
    let _ = (inp, st, alloc_id);
    (0, 0)
}
