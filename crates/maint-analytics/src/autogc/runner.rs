use super::rules::{build_candidate, CandidateSpec};
use super::scanners::{
    append_gc_log, bucket_top_level_crates, collect_redundant_incremental_sessions,
    collect_sccache_lru_candidates, discover_cargo_registry_src_roots, discover_live_cargo_roots,
    evaluate_r_watermark, is_bucket_locked, latest_write_age_days, match_bucket_manifest,
    prune_gradle_old_versions, scan_dormant_tools, scan_r_drive_breakdown,
    sccache_cap_for_watermark,
};
use crate::context_telemetry::invoke_context_audit;
use crate::gc::{build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent};
use chrono::Utc;
use maint_core::config::{or_pos_f64, or_pos_usize, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::{round_n, snapshot_processes};
use maint_win32::os_env::write_maint_event;
use maint_win32::sync::with_named_mutex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct AutoGcOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub approve: bool,
    pub auto_safe_tier1: bool,
    pub dry_run: bool,
    pub include_dormant_scan: bool,
    pub force_cargo_sweep: bool,
    pub auto_compact_cold: bool,
    pub skip_context_audit: bool,
    pub ids: Vec<String>,
    pub categories: Vec<String>,
    pub compact_only: bool,
    pub include_soft_locked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcCandidate {
    pub id: String,
    pub category: String,
    pub title: String,
    pub path: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: Option<u64>,
    #[serde(rename = "totalGb")]
    pub total_gb: f64,
    #[serde(rename = "totalMb")]
    pub total_mb: f64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableGb")]
    pub reclaimable_gb: f64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    pub locked: bool,
    #[serde(rename = "softLocked")]
    pub soft_locked: bool,
    pub reason: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "actionMeta")]
    pub action_meta: Value,
    pub executed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcExecutedEntry {
    pub id: String,
    pub status: String,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub mode: String,
    #[serde(rename = "durationSec")]
    pub duration_sec: f64,
    pub watermark: String,
    #[serde(rename = "activeProcesses")]
    pub active_processes: Value,
    pub drives: Value,
    #[serde(rename = "rDriveBreakdownGb")]
    pub r_drive_breakdown_gb: BTreeMap<String, f64>,
    #[serde(rename = "totalReclaimableGb")]
    pub total_reclaimable_gb: f64,
    #[serde(rename = "preScanSummary")]
    pub pre_scan_summary: Value,
    pub triage: Value,
    pub summary: Value,
    #[serde(rename = "contextAudit")]
    pub context_audit: Option<Value>,
    #[serde(rename = "sidecarPaths")]
    pub sidecar_paths: String,
    pub candidates: Vec<AutoGcCandidate>,
    pub executed: Vec<AutoGcExecutedEntry>,
}

/// Complete Rust equivalent of `actions\Invoke-AutoGc.ps1` (Schema 2.2 + sidecar + ledger).
pub fn run_auto_gc(opts: &AutoGcOpts<'_>) -> Result<AutoGcReport> {
    let sw = Instant::now();
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    let rep_dir = out_dir.join("reports");
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let mtx = named_mutex_key("AutoGc");
    with_named_mutex(&mtx, 120_000, || {
        run_auto_gc_inner(opts, &policy, &out_dir, &log_dir, &rep_dir, sw)
    })
}

#[allow(clippy::too_many_lines)]
fn run_auto_gc_inner(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    out_dir: &Path,
    log_dir: &Path,
    rep_dir: &Path,
    sw: Instant,
) -> Result<AutoGcReport> {
    let op_id = new_op_id("autogc");
    let log_file = log_dir.join(format!(
        "auto-gc-{}.log",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let _ = write_atomic_utf8(&log_file, "");
    let mode_str = if opts.dry_run {
        "DRY_RUN"
    } else if opts.approve {
        "APPROVE_EXEC"
    } else {
        "AUTO_SAFE"
    };

    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let sys_drv = policy.resolved_system_drive();
    let dev_root_opt = policy.resolved_dev_drive();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let dev_tag = dev_drv_opt.as_deref().unwrap_or("DevDrive");

    let procs = snapshot_processes(false);
    let cargo_busy = crate::shared::is_cargo_or_rustc_running(&procs);
    let ra_busy = crate::shared::is_rust_analyzer_running(&procs);

    let c_free = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_free = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let vols = query_fixed_volumes();
    let r_used = dev_drv_opt
        .as_deref()
        .and_then(|dd| vols.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let watermark = evaluate_r_watermark(r_free, &policy.autogc).to_owned();
    let r_breakdown = scan_r_drive_breakdown(dev_root_opt.as_deref());

    append_gc_log(
        &log_file,
        &format!(
            "=== AutoGc start mode={mode_str} watermark={watermark} cFree={c_free} devFree={:?} ===",
            r_free
        ),
    );

    let mut candidates: Vec<AutoGcCandidate> = Vec::new();
    let mut sidecar: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut next_id = 1usize;
    let mut alloc_id = || {
        let id = format!("GC-{next_id:02}");
        next_id += 1;
        id
    };

    // 1. Cargo buckets under R:\cargo-build\*\*
    let live_roots = discover_live_cargo_roots(policy, &home);
    if let Some(cargo_build_root) = dev_root_opt
        .as_ref()
        .map(|d| d.join("cargo-build"))
        .filter(|p| p.is_dir())
    {
        let cap_mb = match watermark.as_str() {
            "RED" => 4096u64,
            "YELLOW" => 6144u64,
            _ => 8192u64,
        };
        let sweep_days = if watermark == "GREEN" && !opts.force_cargo_sweep {
            14
        } else {
            7
        };
        let mut buckets: Vec<PathBuf> = Vec::new();
        if let Ok(l1) = fs::read_dir(&cargo_build_root) {
            for e1 in l1.flatten() {
                if !e1.path().is_dir() {
                    continue;
                }
                if let Ok(l2) = fs::read_dir(e1.path()) {
                    for e2 in l2.flatten() {
                        if e2.path().is_dir() {
                            buckets.push(e2.path());
                        }
                    }
                }
            }
        }
        for bkt in buckets {
            let b_stats = get_dir_stats_fast(&bkt, true);
            if b_stats.physical_bytes < 512 * 1024 * 1024 {
                continue;
            }
            let locked = is_bucket_locked(&bkt, cargo_busy);
            let rel_tag = bkt
                .strip_prefix(&cargo_build_root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| bkt.display().to_string());
            let tot_gb = round_n(b_stats.physical_bytes as f64 / 1_073_741_824.0, 2);
            let tot_mb = round_n(b_stats.physical_bytes as f64 / 1_048_576.0, 1);
            let matched = match_bucket_manifest(&bkt, &live_roots);
            let (age_days, _) = latest_write_age_days(&bkt, 2);

            if let Some((pkg, mf_dir)) = matched {
                let cap_bytes = cap_mb * 1_048_576;
                let excess_bytes = b_stats.physical_bytes.saturating_sub(cap_bytes);
                if excess_bytes > 0 || opts.force_cargo_sweep {
                    let id = alloc_id();
                    candidates.push(AutoGcCandidate {
                        id,
                        category: "CargoSweep".to_owned(),
                        title: format!("Cargo构建裁枝: {pkg} [{dev_tag}]"),
                        path: bkt.display().to_string(),
                        total_bytes: None,
                        total_gb: tot_gb,
                        total_mb: tot_mb,
                        reclaimable_bytes: excess_bytes,
                        reclaimable_gb: round_n(excess_bytes as f64 / 1_073_741_824.0, 2),
                        reclaimable_mb: round_n(excess_bytes as f64 / 1_048_576.0, 1),
                        safe_auto: !locked,
                        locked,
                        soft_locked: false,
                        reason: format!(
                            "{}; 源码={}",
                            if excess_bytes > 0 {
                                format!(
                                    "超上限({}GB)可裁 {:.2}GB",
                                    cap_mb / 1024,
                                    excess_bytes as f64 / 1_073_741_824.0
                                )
                            } else {
                                "强制 Cargo sweep".to_owned()
                            },
                            mf_dir.display()
                        ),
                        action_kind: "CargoSweep".to_owned(),
                        action_meta: json!({
                            "manifestDir": mf_dir.display().to_string(),
                            "capMb": cap_mb,
                            "targetDir": bkt.display().to_string(),
                            "days": sweep_days,
                        }),
                        executed: false,
                    });
                }
                let (inc_recl, inc_victims) =
                    collect_redundant_incremental_sessions(&bkt, 6.0, 1);
                if inc_recl >= 64 * 1024 * 1024 && !inc_victims.is_empty() {
                    let id = alloc_id();
                    let samples: Vec<String> = inc_victims
                        .iter()
                        .take(3)
                        .map(|p| p.display().to_string())
                        .collect();
                    sidecar.insert(
                        id.clone(),
                        inc_victims
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect(),
                    );
                    candidates.push(build_candidate(CandidateSpec {
                        id: id.clone(),
                        category: "IncrementalPrune",
                        title: format!("Rust冗余增量会话裁枝: {pkg} [{dev_tag}]"),
                        path: &bkt,
                        total_bytes_for_display: b_stats.physical_bytes,
                        reclaimable_bytes: inc_recl,
                        safe_auto: !locked,
                        locked,
                        reason: format!(
                            "保留每crate最新增量会话及<6h活跃分片，安全裁枝 {} 个历史副本",
                            inc_victims.len()
                        ),
                        action_kind: "RemovePathsSidecar",
                        action_meta: json!({
                            "pathCount": inc_victims.len(),
                            "samplePaths": samples,
                            "sidecarRef": format!("autogc-paths.json#{id}"),
                        }),
                    }));
                }
            } else {
                let is_orphan = age_days >= 3.0;
                let recl_b = if is_orphan { b_stats.physical_bytes } else { 0 };
                let id = alloc_id();
                let crates = bucket_top_level_crates(&bkt);
                candidates.push(build_candidate(CandidateSpec {
                    id,
                    category: if is_orphan {
                        "OrphanBucket"
                    } else {
                        "UnindexedProject"
                    },
                    title: format!("未纳管Cargo项目桶: {rel_tag}"),
                    path: &bkt,
                    total_bytes_for_display: b_stats.physical_bytes,
                    reclaimable_bytes: recl_b,
                    safe_auto: is_orphan && !locked && (recl_b as f64 / 1_073_741_824.0) <= or_pos_f64(policy.autogc.tier1_max_item_gb, 2.0),
                    locked,
                    reason: format!("闲置{age_days}天; 特征crate=[{}]", crates.into_iter().take(6).collect::<Vec<_>>().join(", ")),
                    action_kind: if is_orphan { "RemoveDir" } else { "None" },
                    action_meta: json!({ "targetDir": bkt.display().to_string(), "ageDays": age_days }),
                }));
                if !is_orphan {
                    let (inc_recl, inc_victims) =
                        collect_redundant_incremental_sessions(&bkt, 6.0, 1);
                    if inc_recl >= 64 * 1024 * 1024 && !inc_victims.is_empty() {
                        let sid = alloc_id();
                        sidecar.insert(
                            sid.clone(),
                            inc_victims
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect(),
                        );
                        candidates.push(build_candidate(CandidateSpec {
                            id: sid.clone(),
                            category: "IncrementalPrune",
                            title: format!("Rust冗余增量会话裁枝: {rel_tag} [{dev_tag}]"),
                            path: &bkt,
                            total_bytes_for_display: b_stats.physical_bytes,
                            reclaimable_bytes: inc_recl,
                            safe_auto: !locked,
                            locked,
                            reason: format!(
                                "保留最新增量会话及<6h活跃分片，安全裁枝 {} 个历史副本",
                                inc_victims.len()
                            ),
                            action_kind: "RemovePathsSidecar",
                            action_meta: json!({
                                "pathCount": inc_victims.len(),
                                "sidecarRef": format!("autogc-paths.json#{sid}"),
                            }),
                        }));
                    }
                }
            }
        }
    }

    // 2. Cargo registry\src unpacked cache across CARGO_HOME, <dev_root>\cargo, and ~/.cargo
    for reg_src in discover_cargo_registry_src_roots(&home, dev_root_opt.as_deref()) {
        let b = get_dir_stats_fast(&reg_src, true).physical_bytes;
        if b > 50 * 1024 * 1024 {
            let id = alloc_id();
            candidates.push(AutoGcCandidate {
                id,
                category: "ToolchainCache".to_owned(),
                title: format!("Cargo已解压源码缓存(registry\\src: {})", reg_src.display()),
                path: reg_src.display().to_string(),
                total_bytes: None,
                total_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                total_mb: round_n(b as f64 / 1_048_576.0, 1),
                reclaimable_bytes: b,
                reclaimable_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                reclaimable_mb: round_n(b as f64 / 1_048_576.0, 1),
                safe_auto: !cargo_busy,
                locked: cargo_busy,
                soft_locked: false,
                reason: "可由 .crate 压缩包即时重解压，安全删除".to_owned(),
                action_kind: "RemoveDir".to_owned(),
                action_meta: json!({ "targetDir": reg_src.display().to_string() }),
                executed: false,
            });
        }
    }

    // 3. sccache LRU trim
    let sccache_dir_opt = std::env::var("SCCACHE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| dev_root_opt.as_ref().map(|d| d.join("sccache")));
    let sccache_cap = sccache_cap_for_watermark(&watermark, &policy.autogc);
    let min_age_h = or_pos_f64(policy.autogc.sccache_min_file_age_hours, 12.0);
    if let Some(sccache_dir) = sccache_dir_opt.filter(|p| p.is_dir()) {
        let (sc_tot, sc_recl, sc_victims) =
            collect_sccache_lru_candidates(&sccache_dir, sccache_cap, min_age_h);
        if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
            let id = alloc_id();
            let samples: Vec<String> = sc_victims
                .iter()
                .take(3)
                .map(|p| p.display().to_string())
                .collect();
            let all_paths: Vec<String> = sc_victims.iter().map(|p| p.display().to_string()).collect();
            sidecar.insert(id.clone(), all_paths);
            candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "SccacheTrim",
                title: format!("{dev_tag} sccache LRU冷缓存裁枝 (目标<={sccache_cap}GB)"),
                path: &sccache_dir,
                total_bytes_for_display: sc_tot,
                reclaimable_bytes: sc_recl,
                safe_auto: true,
                locked: false,
                reason: format!(
                    "当前{:.2}GB超{watermark}上限({sccache_cap}GB), 按最旧(>{min_age_h}h)LRU淘汰 {} 个冷对象",
                    sc_tot as f64 / 1_073_741_824.0,
                    sc_victims.len()
                ),
                action_kind: "TrimSccacheLru",
                action_meta: json!({
                    "capGb": sccache_cap,
                    "targetDir": sccache_dir.display().to_string(),
                    "minAgeHours": min_age_h,
                    "pathCount": sc_victims.len(),
                    "samplePaths": samples,
                    "sidecarRef": format!("autogc-paths.json#{id}"),
                }),
            }));
        }
    }

    // 4. Gradle old dists/caches + stale tool logs (`.workbuddy/logs`)
    if let Some(gradle_dists) = dev_root_opt
        .as_ref()
        .map(|d| d.join(r"gradle\wrapper\dists"))
        .filter(|p| p.is_dir())
    {
        let keep_gradle = or_pos_usize(policy.autogc.gradle_keep_versions, 2);
        let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
        if gr_recl > 32 * 1024 * 1024 {
            let id = alloc_id();
            let all_p: Vec<String> = gr_victims.iter().map(|p| p.display().to_string()).collect();
            sidecar.insert(id.clone(), all_p);
            candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "GradleCache",
                title: format!("Gradle 陈旧版本发行包 (保留最新 {keep_gradle} 版)"),
                path: &gradle_dists,
                total_bytes_for_display: gr_recl,
                reclaimable_bytes: gr_recl,
                safe_auto: true,
                locked: false,
                reason: format!("可淘汰 {} 个历史 Gradle wrapper 发行目录", gr_victims.len()),
                action_kind: "RemovePathsSidecar",
                action_meta: json!({ "pathCount": gr_victims.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
            }));
        }
    }

    let wb_logs = home.join(r".workbuddy\logs");
    if wb_logs.is_dir() {
        let (age, dt) = latest_write_age_days(&wb_logs, 2);
        let b = get_dir_stats_fast(&wb_logs, false).logical_bytes;
        if age >= 14.0 && b > 5 * 1024 * 1024 {
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: "ToolLogs",
                title: ".workbuddy 陈旧日志 (>14d)".to_owned(),
                path: &wb_logs,
                total_bytes_for_display: b,
                reclaimable_bytes: b,
                safe_auto: true,
                locked: false,
                reason: format!("已停用工具日志(最近写入: {})", dt.format("%Y-%m-%dZ")),
                action_kind: "RemoveDir",
                action_meta: json!({ "targetDir": wb_logs.display().to_string() }),
            }));
        }
    }

    // 5. Dormant tool directories scan
    if opts.include_dormant_scan {
        for d in scan_dormant_tools(
            &home,
            &localapp,
            &std::env::var("APPDATA").unwrap_or_default(),
            dev_root_opt.as_deref(),
        ) {
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: "DormantTool",
                title: format!("休眠目录: {}", d.label),
                path: &d.path,
                total_bytes_for_display: d.logical_bytes,
                reclaimable_bytes: 0,
                safe_auto: false,
                locked: false,
                reason: format!(
                    "只报不自动删; 已闲置 {} 天(最近写入: {})",
                    d.age_days,
                    d.dt.format("%Y-%m-%dZ")
                ),
                action_kind: "None",
                action_meta: json!({ "scope": d.scope, "ageDays": d.age_days }),
            }));
        }
    }

    let exec_out = super::executors::execute_candidates_and_lzx(
        opts, policy, &home, out_dir, &log_file, &mut candidates, &mut sidecar, &mut alloc_id,
    );
    let executed = exec_out.executed;
    let ledger_items = exec_out.ledger_items;
    let by_drive = exec_out.by_drive;
    let by_cat = exec_out.by_cat;
    let total_reclaimed_mb = exec_out.total_reclaimed_mb;

    // 8. Optional Context Audit summary
    let ctx_summary = if !opts.skip_context_audit {
        if let Ok(ca) = invoke_context_audit(&home, out_dir, opts.main_dir, policy, false, &op_id) {
            serde_json::from_str::<Value>(&ca.agent_summary_json).ok()
        } else {
            None
        }
    } else {
        None
    };

    let c_after = query_drive_free_gb(&sys_drv).unwrap_or(c_free);
    let r_after = dev_drv_opt
        .as_deref()
        .and_then(query_drive_free_gb)
        .or(r_free);

    let pending_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_now_ids: Vec<String> = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked && c.reclaimable_bytes > 0)
        .map(|c| c.id.clone())
        .collect();
    let dormant_items: Vec<&AutoGcCandidate> = candidates
        .iter()
        .filter(|c| c.category == "DormantTool")
        .collect();
    let dormant_gb = round_n(dormant_items.iter().map(|c| c.total_gb).sum(), 2);
    let unindexed_cnt = candidates
        .iter()
        .filter(|c| matches!(c.category.as_str(), "UnindexedProject" | "OrphanBucket"))
        .count();

    let sidecar_path = rep_dir.join("autogc-paths.json");
    write_atomic_utf8(&sidecar_path, &serde_json::to_string_pretty(&sidecar)?)?;

    let report = AutoGcReport {
        schema_version: "2.2".to_owned(),
        generated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        mode: mode_str.to_owned(),
        duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
        watermark: watermark.clone(),
        active_processes: json!({
            "cargoOrRustc": cargo_busy,
            "rustAnalyzer": ra_busy,
        }),
        drives: json!({
            "cFreeGb": c_after,
            "rFreeGb": r_after.unwrap_or(0.0),
            "rUsedGb": r_used,
        }),
        r_drive_breakdown_gb: r_breakdown,
        total_reclaimable_gb: round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
        pre_scan_summary: json!({
            "reclaimableGb": round_n((pending_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
            "safeImmediateGb": round_n((safe_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
        }),
        triage: json!({
            "safeNowIds": safe_now_ids,
            "softLockedIds": Value::Array(Vec::new()),
            "safeNowGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "dormantCount": dormant_items.len(),
            "dormantTotalGb": dormant_gb,
        }),
        summary: json!({
            "totalItems": candidates.len(),
            "reclaimableGb": round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
            "safeImmediateGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "orphanCount": candidates.iter().filter(|c| c.category == "OrphanBucket").count(),
            "unindexedCount": unindexed_cnt,
            "dormantCount": dormant_items.len(),
        }),
        context_audit: ctx_summary,
        sidecar_paths: "autogc-paths.json".to_owned(),
        candidates,
        executed,
    };

    write_atomic_utf8(
        &rep_dir.join("autogc-latest.json"),
        &serde_json::to_string(&report)?,
    )?;

    let mut md = vec![
        format!("# R:/Dev 自动化 GC 报告 (Schema {} · {})", report.schema_version, report.generated_at),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ C: 可用 **{c_after} GB** ｜ R: 可用 **{:.2} GB** ｜ 本次实收：**{:.1} MB**",
            report.mode,
            report.watermark,
            r_after.unwrap_or(0.0),
            total_reclaimed_mb
        ),
        String::new(),
        "| ID | 类别 | 标题 | 体积(MB) | 可收(MB) | 已执行 | 说明 |".to_owned(),
        "|---|---|---|---:|---:|:---:|---|".to_owned(),
    ];
    for c in &report.candidates {
        md.push(format!(
            "| {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            c.id,
            c.category,
            c.title,
            c.total_mb,
            c.reclaimable_mb,
            if c.executed { "YES" } else { "-" },
            c.reason
        ));
    }
    write_atomic_utf8(
        &rep_dir.join("autogc-latest.md"),
        &format!("{}\n", md.join("\n")),
    )?;

    if !opts.dry_run && total_reclaimed_mb >= 0.1 {
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("auto-gc.log");
        let _ = write_maint_gc_event(
            out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("autogc|{op_id}"),
                ts: report.generated_at.clone(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "autogc".to_owned(),
                mode: mode_str.to_owned(),
                op_id: op_id.clone(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(total_reclaimed_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                c_free_before_gb: Some(c_free),
                c_free_after_gb: Some(c_after),
                r_free_before_gb: r_free,
                r_free_after_gb: r_after,
                items: ledger_items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(out_dir, opts.main_dir, false);
    }

    let msg = format!(
        "mode={mode_str} watermark={watermark} reclaimedMb={:.1} pendingGb={}",
        total_reclaimed_mb, report.total_reclaimable_gb
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir: opts.main_dir,
        component: "autogc",
        event: "autogc_done",
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });

    Ok(report)
}
