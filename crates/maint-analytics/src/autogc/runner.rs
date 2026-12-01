use super::rules::{build_candidate, CandidateSpec};
use super::scanners::{
    append_gc_log, bucket_top_level_crates, collect_redundant_incremental_sessions,
    collect_sccache_lru_candidates, discover_cargo_registry_src_roots, discover_live_cargo_roots,
    evaluate_r_watermark, is_bucket_locked, latest_write_age_days, match_bucket_manifest,
    prune_gradle_old_versions, scan_dormant_project_artifacts, scan_dormant_tools,
    scan_r_drive_breakdown_skip, sccache_cap_for_watermark,
};
use crate::context_telemetry::invoke_context_audit;
use crate::gc::{build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent};
use crate::scan_zones::{
    select_interleaved_zones, ScanZone, ScanZoneCacheStore, ZoneAutoGcCacheEntry, ZoneProbeInput,
};
use chrono::Utc;
use maint_core::config::{or_pos_f64, or_pos_usize, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::{query_power_and_idle_status, round_n, snapshot_process_names};
use maint_win32::os_env::write_maint_event;
use maint_win32::sync::with_named_mutex;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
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
    pub interleaved: bool,
    pub all_zones: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    if opts.approve && !opts.dry_run {
        policy.require_mutation_safelist()?;
    }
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

struct CargoBucketScanCtx<'a> {
    policy: &'a Policy,
    opts: &'a AutoGcOpts<'a>,
    home: &'a Path,
    dev_root_opt: Option<&'a Path>,
    dev_tag: &'a str,
    watermark: &'a str,
    cargo_busy: bool,
}

struct CargoBucketScanOut<'a> {
    r_breakdown: &'a mut BTreeMap<String, f64>,
    candidates: &'a mut Vec<AutoGcCandidate>,
    sidecar: &'a mut BTreeMap<String, Vec<String>>,
}

fn scan_cargo_buckets_into(
    ctx: &CargoBucketScanCtx<'_>,
    out: &mut CargoBucketScanOut<'_>,
    alloc_id: &mut impl FnMut() -> String,
) {
    let CargoBucketScanCtx {
        policy,
        opts,
        home,
        dev_root_opt,
        dev_tag,
        watermark,
        cargo_busy,
    } = *ctx;
    let r_breakdown = &mut *out.r_breakdown;
    let candidates = &mut *out.candidates;
    let sidecar = &mut *out.sidecar;
    let live_roots = discover_live_cargo_roots(policy, home);
    let Some(cargo_build_root) = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|p| p.is_dir())
    else {
        if dev_root_opt.is_some() {
            r_breakdown.entry("cargo-build".to_owned()).or_insert(0.0);
        }
        return;
    };

    let base_cap_mb = match watermark {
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
    let scanned_buckets: Vec<_> = buckets
        .into_par_iter()
        .map(|bkt| {
            let b_stats = get_dir_stats_fast(&bkt, true);
            if b_stats.physical_bytes < 512 * 1024 * 1024 {
                return (b_stats.physical_bytes, None);
            }
            let locked = is_bucket_locked(&bkt, cargo_busy);
            let rel_tag = bkt
                .strip_prefix(&cargo_build_root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| bkt.display().to_string());
            let matched = match_bucket_manifest(&bkt, &live_roots).cloned();
            let (age_days, _) = latest_write_age_days(&bkt, 2);
            let is_orphan = matched.is_none() && age_days >= 3.0;
            let inc_res = if !is_orphan {
                collect_redundant_incremental_sessions(&bkt, 6.0, 1)
            } else {
                (0, Vec::new())
            };
            let crates_list = if matched.is_none() {
                bucket_top_level_crates(&bkt)
            } else {
                Vec::new()
            };
            (
                b_stats.physical_bytes,
                Some((
                    bkt,
                    b_stats,
                    locked,
                    rel_tag,
                    matched,
                    age_days,
                    inc_res,
                    crates_list,
                )),
            )
        })
        .collect();

    let cargo_build_tot_bytes: u64 = scanned_buckets.iter().map(|(phys, _)| *phys).sum();
    // Apply soft 4 GiB per-bucket target when cumulative cargo-build exceeds 16 GiB across buckets.
    let cap_mb = if cargo_build_tot_bytes > 16 * 1_073_741_824 {
        base_cap_mb.min(4096)
    } else {
        base_cap_mb
    };

    for (_, entry_opt) in scanned_buckets {
        let Some((bkt, b_stats, locked, rel_tag, matched_owned, age_days, inc_res, crates_list)) =
            entry_opt
        else {
            continue;
        };
        let tot_gb = round_n(b_stats.physical_bytes as f64 / 1_073_741_824.0, 2);
        let tot_mb = round_n(b_stats.physical_bytes as f64 / 1_048_576.0, 1);

        if let Some((pkg, mf_dir)) = matched_owned.as_ref() {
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
                        "forceSweep": opts.force_cargo_sweep,
                    }),
                    executed: false,
                });
            }
            push_incremental_prune_candidate(
                IncrementalPruneInput {
                    bkt: &bkt,
                    label: &format!("{pkg} [{dev_tag}]"),
                    total_bytes: b_stats.physical_bytes,
                    locked,
                    inc_res,
                },
                candidates,
                sidecar,
                alloc_id,
            );
        } else {
            let is_orphan = age_days >= 3.0;
            let recl_b = if is_orphan { b_stats.physical_bytes } else { 0 };
            let id = alloc_id();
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
                safe_auto: is_orphan
                    && !locked
                    && (recl_b as f64 / 1_073_741_824.0)
                        <= or_pos_f64(policy.autogc.tier1_max_item_gb, 2.0),
                locked,
                reason: format!(
                    "闲置{age_days}天; 特征crate=[{}]",
                    crates_list
                        .into_iter()
                        .take(6)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                action_kind: if is_orphan { "RemoveDir" } else { "None" },
                action_meta: json!({ "targetDir": bkt.display().to_string(), "ageDays": age_days }),
            }));
            if !is_orphan {
                push_incremental_prune_candidate(
                    IncrementalPruneInput {
                        bkt: &bkt,
                        label: &format!("{rel_tag} [{dev_tag}]"),
                        total_bytes: b_stats.physical_bytes,
                        locked,
                        inc_res,
                    },
                    candidates,
                    sidecar,
                    alloc_id,
                );
            }
        }
    }
    r_breakdown.insert(
        "cargo-build".to_owned(),
        round_n(cargo_build_tot_bytes as f64 / 1_073_741_824.0, 3),
    );
}

struct IncrementalPruneInput<'a> {
    bkt: &'a Path,
    label: &'a str,
    total_bytes: u64,
    locked: bool,
    inc_res: (u64, Vec<PathBuf>),
}

fn push_incremental_prune_candidate(
    spec: IncrementalPruneInput<'_>,
    candidates: &mut Vec<AutoGcCandidate>,
    sidecar: &mut BTreeMap<String, Vec<String>>,
    alloc_id: &mut impl FnMut() -> String,
) {
    let IncrementalPruneInput {
        bkt,
        label,
        total_bytes,
        locked,
        inc_res,
    } = spec;
    let (inc_recl, inc_victims) = inc_res;
    if inc_recl < 64 * 1024 * 1024 || inc_victims.is_empty() {
        return;
    }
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
        title: format!("Rust冗余增量会话裁枝: {label}"),
        path: bkt,
        total_bytes_for_display: total_bytes,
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

    let procs = snapshot_process_names();
    let cargo_busy = procs.iter().any(|p| {
        matches!(
            p.name_lower.trim_end_matches(".exe"),
            "cargo" | "rustc" | "cargo-clippy" | "clippy-driver"
        )
    });
    let ra_busy = procs.iter().any(|p| p.name_lower.contains("rust-analyzer"));

    let c_free = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_free = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let vols = query_fixed_volumes();
    let r_used = dev_drv_opt
        .as_deref()
        .and_then(|dd| vols.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let watermark = evaluate_r_watermark(r_free, &policy.autogc).to_owned();
    let pwr_idle = query_power_and_idle_status();
    let defer_heavy = cargo_busy
        || (policy.scan_zones.defer_on_battery && !pwr_idle.on_ac_power)
        || (policy.scan_zones.defer_on_active_fullscreen && pwr_idle.foreground_fullscreen);
    let mut zone_store = ScanZoneCacheStore::load(out_dir);
    let use_interleaved = opts.interleaved
        && !opts.all_zones
        && watermark == "GREEN"
        && !opts.force_cargo_sweep
        && !opts.include_dormant_scan;
    let zone_sel = select_interleaved_zones(
        &zone_store.autogc,
        &mut zone_store.next_autogc_cursor,
        &ZoneProbeInput {
            cfg: &policy.scan_zones,
            now_utc: Utc::now(),
            c_free_gb: c_free,
            r_free_gb: r_free,
            force_all: !use_interleaved,
            emergency: watermark != "GREEN",
            defer_heavy,
            has_dev_drive: dev_root_opt.is_some(),
        },
    );
    let active_zone_set = zone_sel.scan_set();
    let want_zone = |z: ScanZone| active_zone_set.contains(&z);

    let zone_sw = Instant::now();
    let mut r_breakdown = if want_zone(ScanZone::DevDrive) {
        scan_r_drive_breakdown_skip(dev_root_opt.as_deref(), &["cargo-build", "sccache"])
    } else {
        zone_store
            .autogc
            .get(ScanZone::DevDrive.as_str())
            .map(|e| e.r_breakdown.clone())
            .unwrap_or_default()
    };

    append_gc_log(
        &log_file,
        &format!(
            "=== AutoGc start mode={mode_str} watermark={watermark} cFree={c_free} devFree={:?} zonesScanned={:?} zonesCached={:?} ===",
            r_free,
            zone_sel.scan_zones.iter().map(|z| z.as_str()).collect::<Vec<_>>(),
            zone_sel.cached_zones.iter().map(|z| z.as_str()).collect::<Vec<_>>(),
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

    // 1. Cargo buckets under <dev_root>\cargo-build\*\* (DevDrive zone: #1 + #2 + #3)
    if want_zone(ScanZone::DevDrive) {
        let scan_ctx = CargoBucketScanCtx {
            policy,
            opts,
            home: &home,
            dev_root_opt: dev_root_opt.as_deref(),
            dev_tag,
            watermark: &watermark,
            cargo_busy,
        };
        let mut scan_out = CargoBucketScanOut {
            r_breakdown: &mut r_breakdown,
            candidates: &mut candidates,
            sidecar: &mut sidecar,
        };
        scan_cargo_buckets_into(&scan_ctx, &mut scan_out, &mut alloc_id);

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
            if dev_root_opt
                .as_ref()
                .is_some_and(|d| d.join("sccache") == sccache_dir)
            {
                r_breakdown.insert(
                    "sccache".to_owned(),
                    round_n(sc_tot as f64 / 1_073_741_824.0, 3),
                );
            } else if let Some(ref d) = dev_root_opt {
                let sub_sc = d.join("sccache");
                if !r_breakdown.contains_key("sccache") {
                    let gb = if sub_sc.is_dir() {
                        round_n(
                            get_dir_stats_fast(&sub_sc, true).physical_bytes as f64
                                / 1_073_741_824.0,
                            3,
                        )
                    } else {
                        0.0
                    };
                    r_breakdown.insert("sccache".to_owned(), gb);
                }
            }
            if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
                let id = alloc_id();
                let samples: Vec<String> = sc_victims
                    .iter()
                    .take(3)
                    .map(|p| p.display().to_string())
                    .collect();
                let all_paths: Vec<String> =
                    sc_victims.iter().map(|p| p.display().to_string()).collect();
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
    } // end ScanZone::DevDrive (#1 + #2 + #3)

    let dev_split_idx = candidates.len();

    // 4. Gradle old dists/caches (CachesBlindspot) + stale tool logs `.workbuddy/logs` (AiAgents)
    if want_zone(ScanZone::CachesBlindspot) {
        if let Some(gradle_dists) = dev_root_opt
            .as_ref()
            .map(|d| d.join(r"gradle\wrapper\dists"))
            .filter(|p| p.is_dir())
        {
            let keep_gradle = or_pos_usize(policy.autogc.gradle_keep_versions, 2);
            let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
            if gr_recl > 32 * 1024 * 1024 {
                let id = alloc_id();
                let all_p: Vec<String> =
                    gr_victims.iter().map(|p| p.display().to_string()).collect();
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
    }

    let ai_split_idx = candidates.len();
    if want_zone(ScanZone::AiAgents) {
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
        for h in scan_dormant_project_artifacts(policy, &home, 30.0, 128 * 1024 * 1024) {
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: "DormantProjectArtifact",
                title: format!(
                    "休眠项目依赖 ({}): {}",
                    h.ecosystem,
                    h.path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&h.pkg_name)
                ),
                path: &h.path,
                total_bytes_for_display: h.bytes,
                reclaimable_bytes: h.bytes,
                safe_auto: false,
                locked: false,
                reason: format!(
                    "{} 项目 '{}' 已停更 {:.1} 天; 需人工 --ids 确认清理",
                    h.ecosystem, h.pkg_name, h.age_days
                ),
                action_kind: "RemoveDir",
                action_meta: json!({ "ecosystem": h.ecosystem, "package": h.pkg_name, "ageDays": h.age_days }),
            }));
        }
    }

    let ledger_db = crate::usage_ledger::usage_ledger_db_path(out_dir);
    if let Ok(sql_rep) =
        crate::sqlite_maint::inspect_and_vacuum_sqlite(&crate::sqlite_maint::SqliteMaintOpts {
            db_path: ledger_db.clone(),
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: true,
        })
    {
        let needs_maint =
            sql_rep.before_freelist_pct >= 20.0 || sql_rep.wal_bytes >= 4 * 1024 * 1024;
        if needs_maint {
            let est_recl = ((sql_rep.before_bytes as f64) * (sql_rep.before_freelist_pct / 100.0))
                as u64
                + sql_rep.wal_bytes;
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: "SqliteVacuum",
                title: "SQLite 账本 WAL CheckPoint + VACUUM".to_owned(),
                path: &ledger_db,
                total_bytes_for_display: sql_rep.before_bytes + sql_rep.wal_bytes,
                reclaimable_bytes: est_recl.max(1024),
                safe_auto: true,
                locked: false,
                reason: format!(
                    "碎片率 {:.1}%, WAL {:.1} MB, 执行无锁 VACUUM",
                    sql_rep.before_freelist_pct,
                    sql_rep.wal_bytes as f64 / 1_048_576.0
                ),
                action_kind: "SqliteVacuum",
                action_meta: json!({
                    "freelistPct": sql_rep.before_freelist_pct,
                    "walBytes": sql_rep.wal_bytes,
                }),
            }));
        }
    }

    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    let now_zone_iso = maint_core::now_iso_utc();
    let cand_zones: Vec<ScanZone> = (0..candidates.len())
        .map(|idx| {
            if idx < dev_split_idx {
                ScanZone::DevDrive
            } else if idx >= ai_split_idx && candidates[idx].category == "ToolLogs" {
                ScanZone::AiAgents
            } else {
                ScanZone::CachesBlindspot
            }
        })
        .collect();
    for &z in &zone_sel.scan_zones {
        let mut z_cands = Vec::new();
        let mut z_sidecar = BTreeMap::new();
        for (idx, c) in candidates.iter().enumerate() {
            if cand_zones.get(idx).copied() == Some(z) {
                z_cands.push(c.clone());
                if let Some(paths) = sidecar.get(&c.id) {
                    z_sidecar.insert(c.id.clone(), paths.clone());
                }
            }
        }
        zone_store.autogc.insert(
            z.as_str().to_owned(),
            ZoneAutoGcCacheEntry {
                scanned_utc: now_zone_iso.clone(),
                duration_ms: z_dur_ms,
                c_free_gb: Some(c_free),
                r_free_gb: r_free,
                r_breakdown: if z == ScanZone::DevDrive {
                    r_breakdown.clone()
                } else {
                    BTreeMap::new()
                },
                candidates: z_cands,
                sidecar: z_sidecar,
            },
        );
    }
    if !zone_sel.scan_zones.is_empty() {
        let _ = zone_store.save_atomic(out_dir);
    }
    for z in &zone_sel.cached_zones {
        if let Some(ent) = zone_store.autogc.get(z.as_str()) {
            for cached_c in &ent.candidates {
                if !Path::new(&cached_c.path).exists() {
                    continue;
                }
                let mut cloned = cached_c.clone();
                let old_id = cloned.id.clone();
                let new_id = alloc_id();
                cloned.id = new_id.clone();
                if let Some(paths) = ent.sidecar.get(&old_id) {
                    sidecar.insert(new_id.clone(), paths.clone());
                    if let Some(meta_obj) = cloned.action_meta.as_object_mut() {
                        if meta_obj.contains_key("sidecarRef") {
                            meta_obj.insert(
                                "sidecarRef".to_owned(),
                                json!(format!("autogc-paths.json#{new_id}")),
                            );
                        }
                    }
                }
                candidates.push(cloned);
            }
        }
    }

    let exec_ctx = super::executors::AutoGcExecCtx {
        opts,
        policy,
        home: &home,
        out_dir,
        log_file: &log_file,
    };
    let exec_out = super::executors::execute_candidates_and_lzx(
        &exec_ctx,
        &mut candidates,
        &mut sidecar,
        &mut alloc_id,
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
        generated_at: maint_core::now_iso_utc(),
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

    let dev_free_display = if dev_drv_opt.is_some() {
        format!("{dev_tag} 可用 **{:.2} GB**", r_after.unwrap_or(0.0))
    } else {
        "DevDrive 未配置".to_owned()
    };
    let mut md = vec![
        format!(
            "# {dev_tag} 自动化 GC 报告 (Schema {} · {})",
            report.schema_version, report.generated_at
        ),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ {sys_drv} 可用 **{c_after} GB** ｜ {dev_free_display} ｜ 本次实收：**{:.1} MB**",
            report.mode,
            report.watermark,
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
