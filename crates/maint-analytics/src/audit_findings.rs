use crate::clean_catalog::{
    build_host_path_env, collect_blindspot_skip_names, effective_recognition_zones,
    effective_registered_rules,
};
use crate::probe_engine::{evaluate_registered_rule_host, AuditFindingProjCtx};
use crate::shared::is_proc_macro_temp_dir;
use maint_core::config::{or_pos_f64, or_pos_u32, or_pos_u64, Policy, DEFAULT_A6_MIN_REPORT_MB};
use maint_core::math::{bytes_to_gb, bytes_to_mb, BYTES_PER_MIB_U64, SECS_PER_DAY_U64};
use maint_core::rules::{
    RegisteredRuleSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};
use maint_core::{FastHashMap, FastHashSet, ProbeProjection};
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel, get_dir_stats_kernel_simple, get_dir_stats_parallel, is_file_locked,
    list_top_level_entries_win32, probe_dir_hotspot_tree, select_adaptive_hotspot_nodes,
    walk_kernel_tree_with, DirVisitSink, HotspotScanOpts, KernelDirScanOpts, KernelEntryRef,
};
use maint_win32::memory_pdh::ProcessTableSoA;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub use crate::shared::AuditFinding;

#[derive(Debug, Clone)]
pub struct FindingsSummary {
    pub totals: Value,
    pub findings: Vec<AuditFinding>,
}

#[derive(Default)]
struct DirStatsSessionState {
    depth: usize,
    entries: FastHashMap<(u64, bool), u64>,
}

#[inline]
fn path_hash_icase(p: &Path) -> u64 {
    let bytes = p.as_os_str().as_encoded_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ ((bytes.len() as u64) << 40)
}

static DIR_STATS_SESSION_CACHE: std::sync::OnceLock<std::sync::Mutex<DirStatsSessionState>> =
    std::sync::OnceLock::new();

struct DirStatsSessionGuard;

impl DirStatsSessionGuard {
    fn enter() -> Self {
        let lock = DIR_STATS_SESSION_CACHE
            .get_or_init(|| std::sync::Mutex::new(DirStatsSessionState::default()));
        if let Ok(mut g) = lock.lock() {
            g.depth = g.depth.saturating_add(1);
        }
        Self
    }
}

impl Drop for DirStatsSessionGuard {
    fn drop(&mut self) {
        if let Some(lock) = DIR_STATS_SESSION_CACHE.get() {
            if let Ok(mut g) = lock.lock() {
                g.depth = g.depth.saturating_sub(1);
                if g.depth == 0 {
                    g.entries.clear();
                    if g.entries.capacity() > 1024 {
                        g.entries.shrink_to(256);
                    }
                }
            }
        }
    }
}

fn dir_stats_session_cached(p: &Path, use_phys: bool, compute: impl FnOnce() -> u64) -> u64 {
    if let Some(lock) = DIR_STATS_SESSION_CACHE.get() {
        let key = (path_hash_icase(p), use_phys);
        let mut cache_active = false;
        if let Ok(g) = lock.lock() {
            if g.depth > 0 {
                cache_active = true;
                if let Some(&cached) = g.entries.get(&key) {
                    return cached;
                }
            }
        }
        if !cache_active {
            return compute();
        }
        let val = compute();
        if let Ok(mut g) = lock.lock() {
            if g.depth > 0 {
                g.entries.insert(key, val);
            }
        }
        return val;
    }
    compute()
}

fn dir_finding_bytes(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    dir_stats_session_cached(p, use_phys, || {
        let st = get_dir_stats_kernel_simple(p, use_phys);
        if use_phys && st.physical_bytes > 0 {
            st.physical_bytes
        } else {
            st.logical_bytes
        }
    })
}

fn dir_finding_bytes_parallel(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    dir_stats_session_cached(p, use_phys, || {
        let st = get_dir_stats_parallel(p, use_phys);
        if use_phys && st.physical_bytes > 0 {
            st.physical_bytes
        } else {
            st.logical_bytes
        }
    })
}

struct FindingInput<'a> {
    id: &'a str,
    name: &'a str,
    path: &'a Path,
    bytes: u64,
    approval: &'a str,
    elevate: bool,
    cleanable: bool,
    running_lock: bool,
    note: &'a str,
}

fn make_finding(f: FindingInput<'_>) -> AuditFinding {
    AuditFinding {
        id: f.id.to_owned(),
        name: f.name.to_owned(),
        path: f.path.display().to_string(),
        bytes: f.bytes,
        gb: bytes_to_gb(f.bytes, 2),
        mb: bytes_to_mb(f.bytes, 1),
        approval: f.approval.to_owned(),
        elevate: f.elevate,
        cleanable: f.cleanable,
        running_lock: f.running_lock,
        note: f.note.to_owned(),
    }
}

fn scan_aged_temp_snapshot(temp_dir: &Path, days: i64) -> (u64, usize, u64) {
    let cut = maint_core::UtcTimestamp::now() - maint_core::TimeDelta::days(days.max(1));
    let cut_ft = maint_core::unix_secs_to_filetime_100ns(cut.timestamp());
    let entries = list_top_level_entries_win32(temp_dir);
    let mut tot = 0u64;
    let mut old_cnt = 0usize;
    let mut old_b = 0u64;
    let mut subdirs: Vec<(PathBuf, bool, bool)> = Vec::new();
    for ent in entries {
        let is_old = ent.write_ft < cut_ft;
        let skip_age = is_proc_macro_temp_dir(&ent.name, ent.is_dir);
        if ent.is_dir {
            subdirs.push((temp_dir.join(&ent.name), skip_age, is_old));
        } else {
            tot = tot.saturating_add(ent.logical_bytes);
            if !skip_age && is_old {
                old_cnt += 1;
                old_b = old_b.saturating_add(ent.logical_bytes);
            }
        }
    }
    let dir_sizes: Vec<(u64, bool, bool)> = if subdirs.len() >= 4 {
        crate::pool::run_in_default_bounded_pool(|| {
            subdirs
                .into_par_iter()
                .map(|(p, skip_age, is_old)| {
                    (
                        get_dir_stats_kernel_simple(&p, false).logical_bytes,
                        skip_age,
                        is_old,
                    )
                })
                .collect()
        })
    } else {
        subdirs
            .into_iter()
            .map(|(p, skip_age, is_old)| {
                (
                    get_dir_stats_kernel_simple(&p, false).logical_bytes,
                    skip_age,
                    is_old,
                )
            })
            .collect()
    };
    for (b, skip_age, is_old) in dir_sizes {
        tot = tot.saturating_add(b);
        if !skip_age && is_old {
            old_cnt += 1;
            old_b = old_b.saturating_add(b);
        }
    }
    (tot, old_cnt, old_b)
}

#[cfg(test)]
fn is_orphan_app_candidate(
    policy: &Policy,
    dir: &Path,
    leaf_lower: &str,
    installed_lower: &[String],
) -> bool {
    is_orphan_app_candidate_with_ft(
        policy,
        &policy.agent_adapters,
        dir,
        leaf_lower,
        installed_lower,
        0,
        0,
    )
}

fn is_orphan_app_candidate_with_ft(
    policy: &Policy,
    effective_adapters: &[maint_core::config::AgentAdapterSpec],
    dir: &Path,
    leaf_lower: &str,
    installed_lower: &[String],
    max_write_ft: u64,
    cutoff_45d_ft: u64,
) -> bool {
    if policy.is_protected_path(dir) || leaf_lower.len() < 3 {
        return false;
    }
    const COMMON_VENDOR_SAFELIST: &[&str] = &[
        "microsoft",
        "windows",
        "packages",
        "programs",
        "nvidia",
        "nvidia corporation",
        "intel",
        "amd",
        "google",
        "bravesoftware",
        "mozilla",
        "anthropic",
        "openai",
        "cursor",
        "code",
        "git",
        "rust",
        "cargo",
        "uv",
        "npm",
        "pnpm",
        "python",
        "jetbrains",
        "adobe",
        "realtek",
        "temp",
        "crashdumps",
        "d3dscache",
        "pip",
        "go",
        "scoop",
        "squirrel",
        "local",
        "cache",
    ];
    if !policy.autogc.blindspot_vendor_safelist_replace
        && COMMON_VENDOR_SAFELIST
            .iter()
            .any(|s| leaf_lower.contains(s))
    {
        return false;
    }
    if policy
        .blindspot_vendor_safelist_extra
        .iter()
        .chain(
            effective_adapters
                .iter()
                .filter(|a| a.enabled)
                .flat_map(|a| a.vendor_safelist_names.iter()),
        )
        .any(|s| {
            let low = s.trim().to_ascii_lowercase();
            !low.is_empty() && leaf_lower.contains(&low)
        })
    {
        return false;
    }
    if installed_lower
        .iter()
        .any(|app| app.contains(leaf_lower) || leaf_lower.contains(app.as_str()))
    {
        return false;
    }
    if max_write_ft > 0 && cutoff_45d_ft > 0 {
        return max_write_ft <= cutoff_45d_ft;
    }
    dir.metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| std::time::SystemTime::now().duration_since(t).ok())
        .is_some_and(|d| d.as_secs() >= 45 * SECS_PER_DAY_U64)
}

fn is_blindspot_container_segment(seg_low: &str) -> bool {
    matches!(
        seg_low,
        "microsoft"
            | "google"
            | "programs"
            | "bravesoftware"
            | "mozilla"
            | "jetbrains"
            | "adobe"
            | "anthropic"
            | "openai"
            | "nvidia"
            | "nvidia corporation"
            | "intel"
            | "amd"
            | "user data"
            | "application"
            | "data"
            | "roaming"
            | "local"
            | "cache"
            | "caches"
    )
}

fn is_blindspot_container_node(rel_path: &str, l1_low: &str) -> bool {
    if is_blindspot_container_segment(l1_low) && !rel_path.contains('\\') {
        return true;
    }
    rel_path
        .rsplit('\\')
        .next()
        .is_some_and(|seg| is_blindspot_container_segment(&seg.to_ascii_lowercase()))
}

fn is_blindspot_atomic_leaf(rel_path: &str) -> bool {
    maint_core::config::catalog::is_safe_cache_leaf_segment(rel_path)
}

fn scan_blind_spot_dirs(
    policy: &Policy,
    home: &Path,
    localapp: &str,
    appdata: &str,
    known_skip: &FastHashSet<&str>,
    main_dir: Option<&Path>,
) -> Vec<AuditFinding> {
    let min_bytes: u64 = policy
        .thresholds
        .resolved_rule_default_min_mb()
        .saturating_mul(BYTES_PER_MIB_U64);
    let drill_depth = policy.autogc.resolved_hotspot_drilldown_depth();
    let installed_cell: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let get_installed = || {
        installed_cell.get_or_init(|| {
            maint_win32::list_installed_app_footprints()
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| s.len() >= 3)
                .collect()
        })
    };
    let mut targets: Vec<(String, String, PathBuf, bool)> = Vec::new();
    for (base, prefix, is_appdata_scope) in [
        (home.to_path_buf(), "用户根目录", false),
        (PathBuf::from(localapp), "LocalAppData", true),
        (PathBuf::from(appdata), "Roaming", true),
        (home.join(".config"), "~/.config", false),
    ] {
        for ent in list_top_level_entries_win32(&base) {
            if !ent.is_dir {
                continue;
            }
            let p = base.join(&ent.name);
            let low = ent.name.to_ascii_lowercase();
            if base == home && !ent.name.starts_with('.') && low != "scoop" {
                continue;
            }
            if is_appdata_scope
                && matches!(
                    low.as_str(),
                    "temp" | "packages" | "maint" | "crashdumps" | "d3dscache"
                )
            {
                continue;
            }
            if known_skip.contains(low.as_str()) || policy.is_protected_path(&p) {
                continue;
            }
            targets.push((prefix.to_owned(), ent.name, p, is_appdata_scope));
        }
    }
    let kopts = KernelDirScanOpts {
        compute_physical: true,
        probe_wof_physical: false,
        dedup_hardlinks: true,
        max_tracked_file_ids: 200_000,
        max_depth: None,
    };
    let cutoff_45d_ft: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| {
            d.as_secs()
                .checked_sub(45 * SECS_PER_DAY_U64)
                .map(|unix_cut| {
                    unix_cut
                        .saturating_add(maint_core::UNIX_EPOCH_IN_FILETIME_SECS.max(0) as u64)
                        .saturating_mul(maint_core::FILETIME_TICKS_PER_SEC)
                })
        })
        .unwrap_or(0);
    let roam_app = if !appdata.is_empty() {
        PathBuf::from(appdata)
    } else {
        home.join("AppData").join("Roaming")
    };
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home,
        &roam_app,
        main_dir,
    );
    let list_all: Vec<AuditFinding> = crate::pool::run_in_bounded_pool(
        crate::compute_guard::evaluate_hardware_guard_with_mode(
            &policy.hardware_guard,
            false,
            false,
            crate::compute_guard::HardwareGuardMode::ReadOnlyFast,
        )
        .effective_threads,
        policy.hardware_guard.background_io_priority,
        || {
            targets
                .into_par_iter()
                .flat_map(|(scope_label, l1_name, p, is_appdata_scope)| {
                    let low = l1_name.to_ascii_lowercase();
                    if !is_appdata_scope {
                        let st = get_dir_stats_kernel(&p, kopts);
                        let b = st.physical_bytes;
                        if b < min_bytes {
                            return Vec::new();
                        }
                        return vec![make_finding(FindingInput {
                            id: "F",
                            name: &format!("{scope_label}大目录: {l1_name}"),
                            path: &p,
                            bytes: b,
                            approval: "只报告",
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note: "CLI/工具/运行态盲区观测（>=250MB）",
                        })];
                    }

                    // Multi-level adaptive drill-down inside LocalAppData / Roaming containers.
                    let nodes = probe_dir_hotspot_tree(
                        &p,
                        HotspotScanOpts {
                            max_hotspot_depth: drill_depth,
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 200_000,
                            workers: 1,
                            bg_priority: true,
                        },
                    );
                    let Some(root_node) = nodes.iter().find(|n| n.depth == 0) else {
                        return Vec::new();
                    };
                    if root_node.physical_bytes < min_bytes {
                        return Vec::new();
                    }
                    let drilled = select_adaptive_hotspot_nodes(
                        &nodes,
                        min_bytes,
                        6,
                        |n| n.depth <= 1 || is_blindspot_container_node(&n.rel_path, &low),
                        |n| is_blindspot_atomic_leaf(&n.rel_path),
                    );
                    let mut findings = Vec::new();
                    for hn in drilled {
                        if policy.is_protected_path(&hn.path) {
                            continue;
                        }
                        let leaf_seg_low = hn
                            .rel_path
                            .rsplit('\\')
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if known_skip.contains(leaf_seg_low.as_str()) {
                            continue;
                        }
                        let orphan = is_orphan_app_candidate_with_ft(
                            policy,
                            &effective_adapters,
                            &hn.path,
                            &low,
                            get_installed(),
                            hn.max_write_ft,
                            cutoff_45d_ft,
                        );
                        let note = if orphan {
                            "CLI/工具/运行态盲区观测（>=250MB）[疑似已卸载软件残留缓存 — T0 只读]"
                        } else {
                            "CLI/工具/运行态多层级盲区下钻观测（>=250MB）"
                        };
                        findings.push(make_finding(FindingInput {
                            id: "F",
                            name: &format!("{scope_label}盲区下钻: {l1_name}\\{}", hn.rel_path),
                            path: &hn.path,
                            bytes: hn.physical_bytes,
                            approval: "只报告",
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note,
                        }));
                    }
                    if findings.is_empty() && !is_blindspot_container_segment(&low) {
                        let orphan = is_orphan_app_candidate_with_ft(
                            policy,
                            &effective_adapters,
                            &p,
                            &low,
                            get_installed(),
                            root_node.max_write_ft,
                            cutoff_45d_ft,
                        );
                        let note = if orphan {
                            "CLI/工具/运行态盲区观测（>=250MB）[疑似已卸载软件残留缓存 — T0 只读]"
                        } else {
                            "CLI/工具/运行态盲区观测（>=250MB）"
                        };
                        findings.push(make_finding(FindingInput {
                            id: "F",
                            name: &format!("{scope_label}大目录: {l1_name}"),
                            path: &p,
                            bytes: root_node.physical_bytes,
                            approval: "只报告",
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note,
                        }));
                    }
                    findings
                })
                .collect()
        },
    );
    maint_core::select_top_k_unstable_by(list_all, 20, |a, b| b.bytes.cmp(&a.bytes))
}

#[derive(Default)]
struct ZoneBuckets {
    builtin: [Vec<AuditFinding>; 4],
    extra: BTreeMap<String, Vec<AuditFinding>>,
}

impl ZoneBuckets {
    #[inline]
    fn builtin_slot(zone_id: &str) -> Option<usize> {
        match zone_id {
            ZONE_OS_TEMP => Some(0),
            ZONE_DEV_DRIVE => Some(1),
            ZONE_AI_AGENTS => Some(2),
            ZONE_CACHES_BLINDSPOT => Some(3),
            _ => None,
        }
    }

    #[inline]
    fn push(&mut self, zone_id: &str, f: AuditFinding) {
        if let Some(slot) = Self::builtin_slot(zone_id) {
            self.builtin[slot].push(f);
        } else {
            self.extra.entry(zone_id.to_owned()).or_default().push(f);
        }
    }

    fn extend(&mut self, zone_id: &str, items: impl IntoIterator<Item = AuditFinding>) {
        if let Some(slot) = Self::builtin_slot(zone_id) {
            self.builtin[slot].extend(items);
        } else {
            self.extra
                .entry(zone_id.to_owned())
                .or_default()
                .extend(items);
        }
    }

    fn into_btree(mut self) -> BTreeMap<String, Vec<AuditFinding>> {
        let slots = [
            ZONE_OS_TEMP,
            ZONE_DEV_DRIVE,
            ZONE_AI_AGENTS,
            ZONE_CACHES_BLINDSPOT,
        ];
        for (idx, &zid) in slots.iter().enumerate() {
            let bucket = std::mem::take(&mut self.builtin[idx]);
            if !bucket.is_empty() {
                self.extra.insert(zid.to_owned(), bucket);
            }
        }
        self.extra
    }
}

fn collect_os_temp_zone(policy: &Policy, by_zone: &mut ZoneBuckets, items: &mut Vec<AuditFinding>) {
    let temp_dir = std::env::temp_dir();
    let a1_days = or_pos_u32(policy.thresholds.a1_days, 7);
    let (temp_tot, old_cnt, old_b) = scan_aged_temp_snapshot(&temp_dir, i64::from(a1_days));
    let temp_old_label = format!("Temp >{}天 ({old_cnt} 项)", a1_days);
    let os_list = vec![
        make_finding(FindingInput {
            id: "A1",
            name: "Temp 全量快照",
            path: &temp_dir,
            bytes: temp_tot,
            approval: "按R1",
            elevate: false,
            cleanable: false,
            running_lock: false,
            note: "默认只清 >7 天且排除构建/AI会话目录",
        }),
        make_finding(FindingInput {
            id: "A1",
            name: &temp_old_label,
            path: &temp_dir,
            bytes: old_b,
            approval: "否",
            elevate: false,
            cleanable: old_b > 0,
            running_lock: false,
            note: "",
        }),
    ];
    items.extend(os_list.clone());
    by_zone.extend(ZONE_OS_TEMP, os_list);
}

fn collect_dev_drive_cargo_zone(
    dev_root_opt: Option<&Path>,
    by_zone: &mut ZoneBuckets,
    items: &mut Vec<AuditFinding>,
) {
    // Cargo buckets B2 on configured DevDrive\cargo-build\*\* and optional CARGO_TARGET_DIR
    let dev_cargo_dir = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|cb| cb.is_dir());
    if let Some(ref cb) = dev_cargo_dir {
        let buckets = crate::autogc::scanners::discover_cargo_build_buckets(cb);
        let b2_items: Vec<AuditFinding> = crate::pool::run_in_default_bounded_pool(|| {
            buckets
                .into_par_iter()
                .filter_map(|bkt| {
                    // DevDrive (ReFS) cargo-build buckets never carry NTFS LZX compression; deduplicate hardlinked FileIds.
                    let b = get_dir_stats_kernel(
                        &bkt,
                        KernelDirScanOpts {
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 250_000,
                            max_depth: None,
                        },
                    )
                    .physical_bytes;
                    if b < 512 * 1024 * 1024 {
                        return None;
                    }
                    let rel = bkt
                        .strip_prefix(cb)
                        .map(|r| r.display().to_string())
                        .unwrap_or_default();
                    let locked = is_file_locked(&bkt.join(".cargo-lock"));
                    let title = format!("全局 Cargo build-dir ({rel})");
                    Some(make_finding(FindingInput {
                        id: "B2",
                        name: &title,
                        path: &bkt,
                        bytes: b,
                        approval: "按R1",
                        elevate: false,
                        cleanable: false,
                        running_lock: locked,
                        note: "[DevDrive] 可用 cargo sweep 或 AutoGc 裁剪",
                    }))
                })
                .collect()
        });
        by_zone.extend(ZONE_DEV_DRIVE, b2_items.clone());
        items.extend(b2_items);
    }
    if let Ok(ctd) = std::env::var("CARGO_TARGET_DIR") {
        let ctd_trim = ctd.trim();
        if !ctd_trim.is_empty() {
            let ctd_p = PathBuf::from(ctd_trim);
            let ctd_low = ctd_p.to_string_lossy().to_ascii_lowercase();
            let covered_by_dev = dev_cargo_dir.as_ref().is_some_and(|cb| {
                let cb_low = cb.to_string_lossy().to_ascii_lowercase();
                ctd_low == cb_low || ctd_low.starts_with(&format!("{cb_low}\\"))
            });
            if !covered_by_dev && ctd_p.is_dir() {
                let b = dir_finding_bytes_parallel(&ctd_p, true);
                if b >= 512 * 1024 * 1024 {
                    let locked = is_file_locked(&ctd_p.join(".cargo-lock"));
                    let f = make_finding(FindingInput {
                        id: "B2",
                        name: "CARGO_TARGET_DIR",
                        path: &ctd_p,
                        bytes: b,
                        approval: "按R1",
                        elevate: false,
                        cleanable: false,
                        running_lock: locked,
                        note: "[CARGO_TARGET_DIR] 可用 cargo sweep 或 AutoGc 裁剪",
                    });
                    by_zone.push(ZONE_DEV_DRIVE, f.clone());
                    items.push(f);
                }
            }
        }
    }
}

fn evaluate_registered_rule_precise(
    rule: &RegisteredRuleSpec,
    env: &maint_core::HostPathEnv,
    policy: &Policy,
    full_scan: bool,
) -> Option<maint_core::ProbeEvaluation> {
    let ev = evaluate_registered_rule_host(rule, env, policy, full_scan).ok()?;
    ev.exists.then_some(ev)
}

/// Dynamic string-zoned findings scanner backing both built-in `ScanZone`s and custom registered zones.
pub fn scan_audit_findings_dynamic(
    policy: &Policy,
    procs: &ProcessTableSoA,
    full_scan: bool,
    active_zone_ids: Option<&HashSet<String>>,
) -> (FindingsSummary, BTreeMap<String, Vec<AuditFinding>>) {
    scan_audit_findings_dynamic_in(policy, procs, full_scan, active_zone_ids, None)
}

/// Dynamic string-zoned findings scanner honoring `catalog-overrides.local.json` under `main_dir`.
pub fn scan_audit_findings_dynamic_in(
    policy: &Policy,
    procs: &ProcessTableSoA,
    full_scan: bool,
    active_zone_ids: Option<&HashSet<String>>,
    main_dir: Option<&Path>,
) -> (FindingsSummary, BTreeMap<String, Vec<AuditFinding>>) {
    let _dir_cache_guard = DirStatsSessionGuard::enter();
    let want_zone = |zid: &str| active_zone_ids.is_none_or(|s| s.contains(zid));
    let env = build_host_path_env(policy);
    let zones = effective_recognition_zones(policy);
    let mut rules = effective_registered_rules(policy);
    rules.retain(|r| {
        if !want_zone(&r.zone_id) {
            return false;
        }
        if !full_scan
            && r.zone_id == ZONE_CACHES_BLINDSPOT
            && r.id == "A13"
            && !r.lock_procs.is_empty()
        {
            return false;
        }
        // Lightweight O(1) stat prune (`origin` + `detectPaths`) before dispatching rules to worker pool.
        if !maint_core::should_activate_rule_detect(r, &env, &|p| p.exists()) {
            return false;
        }
        if let Some(ref ori) = r.origin {
            if let Some(p) = crate::clean_catalog::resolve_rule_origin_opt(ori, &env) {
                if !p.exists() {
                    return false;
                }
            }
        }
        true
    });

    let running = procs.collect_running_names_lower();
    let mut by_zone = ZoneBuckets::default();
    let mut items: Vec<AuditFinding> = Vec::new();

    if want_zone(ZONE_OS_TEMP) {
        collect_os_temp_zone(policy, &mut by_zone, &mut items);
    }

    let sys_drv = env.sys_drive.clone();
    let fallback_recycle_root = format!("{sys_drv}\\$Recycle.Bin");
    let rule_default_min_bytes = policy.thresholds.resolved_rule_default_min_mb() * 1_048_576;
    let probed: Vec<(String, AuditFinding)> = crate::pool::run_in_default_bounded_pool(|| {
        rules
            .par_iter()
            .filter_map(|r| {
                let ev = evaluate_registered_rule_precise(r, &env, policy, full_scan)?;
                let b = ev.matched_physical_bytes;
                if b < r.min_report_bytes {
                    return None;
                }
                if let Some(trig_gb) = r.trigger_gb {
                    let b_gb = b as f64 / maint_core::math::BYTES_PER_GIB;
                    if b_gb < trig_gb
                        && !r.approval.eq_ignore_ascii_case("report-only")
                        && r.approval != "只报告"
                    {
                        // Below trigger_gb -> keep informational only if >= configured min, else skip noise
                        if b < rule_default_min_bytes {
                            return None;
                        }
                    }
                }
                let locked = r.lock_procs.iter().any(|lp| {
                    if lp.bytes().any(|c| c.is_ascii_uppercase()) {
                        running.contains(lp.to_ascii_lowercase().as_str())
                    } else {
                        running.contains(lp.as_str())
                    }
                });
                let cleanable_eff = r.cleanable
                    && b > 0
                    && !ev.is_protected
                    && r.trigger_gb
                        .is_none_or(|tg| (b as f64 / maint_core::math::BYTES_PER_GIB) >= tg);
                Some((
                    r.zone_id.clone(),
                    r.project(
                        &ev,
                        &AuditFindingProjCtx {
                            cleanable_eff,
                            running_lock: locked,
                            fallback_recycle_root: fallback_recycle_root.clone(),
                        },
                    ),
                ))
            })
            .collect()
    });
    for (zid, f) in probed {
        by_zone.push(&zid, f.clone());
        items.push(f);
    }

    if want_zone(ZONE_DEV_DRIVE) {
        collect_dev_drive_cargo_zone(env.dev_root.as_deref(), &mut by_zone, &mut items);
        if full_scan {
            let venv_issues = collect_dev_stale_venvs(policy);
            by_zone.extend(ZONE_DEV_DRIVE, venv_issues.clone());
            items.extend(venv_issues);
        }
    }

    if full_scan && want_zone(ZONE_CACHES_BLINDSPOT) {
        let a6 = collect_a6_multi_version_dirs(policy);
        by_zone.extend(ZONE_CACHES_BLINDSPOT, a6.clone());
        items.extend(a6);

        // Probe additional Edge/Chrome User Data `Profile *` & IDE Chromium surgical sub-caches cleanly.
        let profile_roots = [
            (
                "Edge",
                env.local_app.join(r"Microsoft\Edge\User Data"),
                "msedge",
            ),
            (
                "Chrome",
                env.local_app.join(r"Google\Chrome\User Data"),
                "chrome",
            ),
        ];
        for (browser, ud_root, lock_stem) in profile_roots {
            for ent in list_top_level_entries_win32(&ud_root) {
                if !ent.is_dir || !ent.name.starts_with("Profile ") {
                    continue;
                }
                let pdir = ud_root.join(&ent.name);
                let mut total_b = 0u64;
                for sub in maint_core::config::catalog::CHROMIUM_SURGICAL_CACHE_SUBDIRS {
                    let sp = pdir.join(sub);
                    if sp.is_dir() {
                        total_b = total_b.saturating_add(dir_finding_bytes(&sp, false));
                    }
                }
                if total_b >= 32 * 1024 * 1024 {
                    let f = make_finding(FindingInput {
                        id: "A13",
                        name: &format!("{browser} {} 精细缓存", ent.name),
                        path: &pdir,
                        bytes: total_b,
                        approval: "是",
                        elevate: false,
                        cleanable: false,
                        running_lock: running.contains(lock_stem),
                        note: "多配置浏览器 Profile 磁盘与着色器缓存（T2 确认可清）",
                    });
                    by_zone.push(ZONE_CACHES_BLINDSPOT, f.clone());
                    items.push(f);
                }
            }
        }
    }

    if want_zone(ZONE_AI_AGENTS) {
        let roam_app = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| env.home.join("AppData").join("Roaming"));
        let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
            Some(policy),
            &env.home,
            &roam_app,
            main_dir,
        );
        for ad in &effective_adapters {
            if !ad.enabled || ad.db_rel.trim().is_empty() {
                continue;
            }
            for raw_sp in &ad.store_paths {
                let base = maint_core::expand_home_and_env(raw_sp, &env.home);
                for rel in ad.db_rel.split('|') {
                    let r = rel.trim();
                    if r.is_empty() {
                        continue;
                    }
                    let db_p = base.join(r);
                    if db_p.is_file() {
                        let b = db_p.metadata().map(|m| m.len()).unwrap_or(0);
                        let label = format!("Win {} ({})", ad.id, r);
                        let f = make_finding(FindingInput {
                            id: "A5",
                            name: &label,
                            path: &db_p,
                            bytes: b,
                            approval: "只报告",
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note: "受保护聊天记录 (A5 仅清理 event 表)",
                        });
                        by_zone.push(ZONE_AI_AGENTS, f.clone());
                        items.push(f);
                    }
                }
            }
        }
    }

    if full_scan && want_zone(ZONE_CACHES_BLINDSPOT) {
        let known_skip_dyn = collect_blindspot_skip_names(&zones, &rules, &env);
        let skip_refs: FastHashSet<&str> = known_skip_dyn.iter().map(String::as_str).collect();
        let blind = scan_blind_spot_dirs(
            policy,
            &env.home,
            &env.local_app.to_string_lossy(),
            &env.app_data.to_string_lossy(),
            &skip_refs,
            main_dir,
        );
        by_zone.extend(ZONE_CACHES_BLINDSPOT, blind.clone());
        items.extend(blind);

        let mut dangling_hits = Vec::new();
        for probe_dir in [env.home.join("Desktop"), env.local_app.join("Programs")] {
            for hit in maint_win32::find_dangling_reparse_points(&probe_dir, 2, 16) {
                if !policy.is_protected_path(&hit) {
                    dangling_hits.push(hit);
                }
            }
        }
        if !dangling_hits.is_empty() {
            let preview: Vec<String> = dangling_hits
                .iter()
                .take(4)
                .map(|p| p.display().to_string())
                .collect();
            let note = format!(
                "检测到 {} 个失效 NTFS 符号链接/联接点(T0 只读): {}",
                dangling_hits.len(),
                preview.join("; ")
            );
            let f = make_finding(FindingInput {
                id: "DanglingReparse",
                name: "失效符号链接/联接点",
                path: &dangling_hits[0],
                bytes: 0,
                approval: "只报告",
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: &note,
            });
            by_zone.push(ZONE_CACHES_BLINDSPOT, f.clone());
            items.push(f);
        }
    }

    if full_scan && want_zone(ZONE_OS_TEMP) && maint_win32::is_current_process_admin() {
        if let Some(f) = probe_winsxs_dism_reclaimable(&env.sys_root) {
            by_zone.push(ZONE_OS_TEMP, f.clone());
            items.push(f);
        }
        if let Some(f) = probe_driver_store_stale(&env.sys_root) {
            by_zone.push(ZONE_OS_TEMP, f.clone());
            items.push(f);
        }
        if let Some(f) = probe_installer_orphans(&env.sys_root) {
            by_zone.push(ZONE_OS_TEMP, f.clone());
            items.push(f);
        }
    }

    for cm in crate::shared::execute_custom_measures_for_phase(policy, "probe", true, false) {
        let name = if cm.label.is_empty() {
            format!("CustomProbe: {}", cm.id)
        } else {
            format!("CustomProbe: {} ({})", cm.label, cm.id)
        };
        let note = if cm.output_excerpt.is_empty() {
            cm.status.clone()
        } else {
            format!("{}: {}", cm.status, cm.output_excerpt)
        };
        let f = make_finding(FindingInput {
            id: "CUSTOM",
            name: &name,
            path: &env.home,
            bytes: 0,
            approval: "只报告",
            elevate: false,
            cleanable: false,
            running_lock: false,
            note: &note,
        });
        let zkey = if cm.zone_id.is_empty() {
            ZONE_CACHES_BLINDSPOT
        } else {
            cm.zone_id.as_str()
        };
        by_zone.push(zkey, f.clone());
        items.push(f);
    }

    (
        summarize_audit_findings(policy, items),
        by_zone.into_btree(),
    )
}

fn parse_dism_component_store_recommendation(stdout: &str) -> (bool, Option<String>) {
    let mut recommended = false;
    let mut size_str: Option<String> = None;
    let mut pkg_count: Option<String> = None;
    for line in stdout.lines() {
        let tr = line.trim();
        let low = tr.to_ascii_lowercase();
        if (low.contains("component store cleanup recommended")
            || tr.contains("建议进行组件存储清理"))
            && (low.ends_with("yes") || tr.ends_with("是"))
        {
            recommended = true;
        }
        if low.starts_with("back-up and disabled features")
            || low.starts_with("backups and disabled features")
            || low.starts_with("backup and disabled features")
            || tr.starts_with("备份与禁用的功能")
        {
            if let Some((_, rhs)) = tr.split_once(':') {
                let clean = rhs.trim();
                if !clean.is_empty() {
                    size_str = Some(clean.to_owned());
                }
            }
        } else if low.starts_with("reclaimable packages") || tr.starts_with("可回收程序包") {
            if let Some((_, rhs)) = tr.split_once(':') {
                let clean = rhs.trim();
                if !clean.is_empty() {
                    pkg_count = Some(clean.to_owned());
                }
            }
        }
    }
    let hint = size_str.or_else(|| pkg_count.map(|n| format!("{n} packages")));
    (recommended, hint)
}

fn parse_human_size_bytes(raw: &str) -> u64 {
    let tr = raw.trim();
    let num_end = tr
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(tr.len());
    let Ok(val) = tr[..num_end].trim().parse::<f64>() else {
        return 0;
    };
    let unit = tr[num_end..].trim().to_ascii_lowercase();
    let mult: f64 = if unit.starts_with("tb") {
        1_099_511_627_776.0
    } else if unit.starts_with("gb") {
        1_073_741_824.0
    } else if unit.starts_with("mb") {
        1_048_576.0
    } else if unit.starts_with("kb") {
        1024.0
    } else {
        1.0
    };
    (val.max(0.0) * mult).round() as u64
}

fn probe_winsxs_dism_reclaimable(sys_root: &Path) -> Option<AuditFinding> {
    let (ok, raw) = maint_win32::run_command_capture_bounded(
        maint_core::config::catalog::EXE_DISM,
        &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
        None,
        std::time::Duration::from_millis(
            maint_core::config::catalog::DEFAULT_DISM_ANALYZE_TIMEOUT_MS,
        ),
    )?;
    if !ok {
        return None;
    }
    let stdout = maint_win32::decode_win_cli_bytes(&raw);
    let (recommended, pkg_hint) = parse_dism_component_store_recommendation(&stdout);
    if !recommended {
        return None;
    }
    let bytes = pkg_hint.as_deref().map_or(0, parse_human_size_bytes);
    let detail = pkg_hint.unwrap_or_else(|| "Yes".to_owned());
    let winsxs = sys_root.join("WinSxS");
    Some(make_finding(FindingInput {
        id: "A15",
        name: "WinSxS 组件存储可回收 (DISM 只读)",
        path: &winsxs,
        bytes,
        approval: "是",
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!("DISM AnalyzeComponentStore 建议清理 (Reclaimable Packages={detail}); 请人工核对后执行 /StartComponentCleanup"),
    }))
}

fn probe_driver_store_stale(sys_root: &Path) -> Option<AuditFinding> {
    let rep = maint_win32::scan_stale_driver_packages();
    if rep.stale_packages.is_empty() || rep.total_stale_bytes < 32 * 1024 * 1024 {
        return None;
    }
    let repo_dir = sys_root.join(r"System32\DriverStore\FileRepository");
    let top_infs: Vec<&str> = rep
        .stale_packages
        .iter()
        .take(4)
        .map(|s| s.published_name.as_str())
        .collect();
    Some(make_finding(FindingInput {
        id: "A16",
        name: "DriverStore 冗余历史驱动包 (只读)",
        path: &repo_dir,
        bytes: rep.total_stale_bytes,
        approval: "是",
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!(
            "发现 {} 个未被活跃设备引用的历史 OEM 驱动包 (示例: {}); 可经 T3 UAC 计划受控清理",
            rep.stale_packages.len(),
            top_infs.join(", ")
        ),
    }))
}

fn probe_installer_orphans(sys_root: &Path) -> Option<AuditFinding> {
    let rep = maint_win32::scan_orphaned_msi_packages(sys_root);
    if rep.orphans.is_empty() || rep.orphan_total_bytes < 32 * 1024 * 1024 {
        return None;
    }
    Some(make_finding(FindingInput {
        id: "A17",
        name: "Windows Installer 孤立安装包/补丁 (只读)",
        path: &rep.installer_dir,
        bytes: rep.orphan_total_bytes,
        approval: "是",
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!(
            "经 MsiEnumProductsExW/MsiEnumPatchesExW 比对发现 {} 个在册表外孤立 .msi/.msp; 仅建议 T3 隔离归档",
            rep.orphans.len()
        ),
    }))
}

fn is_dotted_numeric_version(name: &str) -> bool {
    let mut dot_count = 0usize;
    let mut seg_has_digit = false;
    for b in name.bytes() {
        if b.is_ascii_digit() {
            seg_has_digit = true;
        } else if b == b'.' && seg_has_digit {
            dot_count += 1;
            seg_has_digit = false;
        } else {
            return false;
        }
    }
    dot_count >= 1 && seg_has_digit
}

#[must_use]
fn collect_a6_multi_version_dirs(policy: &Policy) -> Vec<AuditFinding> {
    let rx_pool = maint_core::global_regex_pool();
    let excl_rx = (!policy.a6_exclude_dir_regex.trim().is_empty())
        .then(|| rx_pool.get_or_compile(&policy.a6_exclude_dir_regex).ok())
        .flatten();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let pf = std::env::var("ProgramFiles")
        .unwrap_or_else(|_| maint_win32::constants::DEFAULT_PROGRAM_FILES.to_owned());
    let pf86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| maint_win32::constants::DEFAULT_PROGRAM_FILES_X86.to_owned());

    let mut roots: Vec<(PathBuf, usize)> = vec![(PathBuf::from(pf), 4), (PathBuf::from(pf86), 4)];
    if !localapp.is_empty() {
        roots.push((Path::new(&localapp).join("Programs"), 3));
    }

    let mut out = Vec::new();
    let min_old_bytes =
        or_pos_u64(policy.thresholds.a6_min_report_mb, DEFAULT_A6_MIN_REPORT_MB) * 1_048_576;
    let mut inspect_dir = |app_dir: &Path| {
        let low = app_dir.to_string_lossy().to_ascii_lowercase();
        if low.contains(r"\microsoft\edge")
            || low.contains("windowsapps")
            || low.contains(r"\windows ")
        {
            return;
        }
        if excl_rx.as_ref().is_some_and(|r| r.is_match(&low)) {
            return;
        }
        let mut vers: Vec<(u64, PathBuf)> = Vec::new();
        for ch in list_top_level_entries_win32(app_dir) {
            if ch.is_dir && is_dotted_numeric_version(&ch.name) {
                vers.push((ch.write_ft, app_dir.join(&ch.name)));
            }
        }
        if vers.len() >= 2 {
            vers.sort_by_key(|a| std::cmp::Reverse(a.0));
            let old_b: u64 = vers
                .iter()
                .skip(1)
                .map(|(_, p)| dir_finding_bytes(p, true))
                .sum();
            if old_b >= min_old_bytes {
                let name = format!(
                    "多版本软件目录 ({} 个版本): {}",
                    vers.len(),
                    app_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app")
                );
                out.push(make_finding(FindingInput {
                    id: "A6",
                    name: &name,
                    path: app_dir,
                    bytes: old_b,
                    approval: "是",
                    elevate: true,
                    cleanable: false,
                    running_lock: false,
                    note: "需确认非硬链接共存并获批后提权清理旧版",
                }));
            }
        }
    };

    for (root, max_d) in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
        while let Some((cur, depth)) = stack.pop() {
            inspect_dir(&cur);
            if depth >= max_d {
                continue;
            }
            for ent in list_top_level_entries_win32(&cur) {
                if ent.is_dir && !is_dotted_numeric_version(&ent.name) {
                    let next = cur.join(&ent.name);
                    let next_low = next.to_string_lossy().to_ascii_lowercase();
                    if !next_low.contains("windowsapps") && !next_low.contains("winsxs") {
                        stack.push((next, depth + 1));
                    }
                }
            }
        }
    }
    out
}

#[must_use]
fn collect_dev_stale_venvs(policy: &Policy) -> Vec<AuditFinding> {
    struct VenvWalkSink {
        out: std::sync::Mutex<Vec<PathBuf>>,
    }
    impl DirVisitSink for VenvWalkSink {
        type Local = Vec<PathBuf>;

        fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
            let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
            let nm = cname.as_str();
            if nm.eq_ignore_ascii_case(".venv") || nm.eq_ignore_ascii_case("venv") {
                let venv = entry.parent_dir.join(nm);
                if venv.join("pyvenv.cfg").is_file() {
                    local.push(venv);
                }
                return false;
            }
            !matches!(
                nm.to_ascii_lowercase().as_str(),
                ".git"
                    | "node_modules"
                    | "target"
                    | ".cargo"
                    | ".rustup"
                    | ".nuget"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".next"
                    | ".turbo"
                    | "dist"
                    | "build"
                    | "out"
                    | "bin"
                    | "obj"
            )
        }

        fn on_file(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) {}

        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for l in locals {
                    g.extend(l);
                }
            }
        }
    }

    let max_depth = policy.autogc.resolved_project_discovery_max_depth();
    let mut venv_dirs: Vec<PathBuf> = Vec::new();
    for raw_root in &policy.code_roots {
        let root = PathBuf::from(maint_core::expand_env_vars(raw_root));
        if !root.is_dir() {
            continue;
        }
        let sink = VenvWalkSink {
            out: std::sync::Mutex::new(Vec::new()),
        };
        walk_kernel_tree_with(
            &root,
            KernelDirScanOpts {
                compute_physical: false,
                probe_wof_physical: false,
                dedup_hardlinks: false,
                max_tracked_file_ids: 0,
                max_depth: Some(max_depth),
            },
            2,
            true,
            &sink,
        );
        if let Ok(found) = sink.out.into_inner() {
            venv_dirs.extend(found);
        }
    }
    venv_dirs.sort();
    venv_dirs.dedup();

    let mut out = Vec::new();
    for venv in venv_dirs {
        let cfg = venv.join("pyvenv.cfg");
        if let Ok(raw) = fs::read_to_string(&cfg) {
            for ln in raw.lines() {
                if let Some((k, v)) = ln.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("home") {
                        let base = Path::new(v.trim());
                        if !base.exists() {
                            let b = dir_finding_bytes(&venv, false);
                            out.push(make_finding(FindingInput {
                                id: "B5",
                                name: "失效 .venv 基解释器",
                                path: &venv,
                                bytes: b.max(4096),
                                approval: "按R1",
                                elevate: false,
                                cleanable: false,
                                running_lock: false,
                                note: "pyvenv.cfg 指向不存在 Python 解释器；建议重建虚拟环境",
                            }));
                        }
                        break;
                    }
                }
            }
        }
    }
    out
}

#[must_use]
pub fn summarize_audit_findings(policy: &Policy, items: Vec<AuditFinding>) -> FindingsSummary {
    let dev_root_opt = policy.resolved_dev_drive();
    let mut cleanable_b = 0u64;
    let mut r1_c_b = 0u64;
    let mut r1_r_b = 0u64;
    let mut appr_b = 0u64;
    let mut seen_paths: FastHashMap<String, usize> = FastHashMap::default();

    let dev_prefix_low = dev_root_opt.as_ref().map(|p| {
        let mut s = p.to_string_lossy().to_ascii_lowercase();
        if !s.ends_with('\\') {
            s.push('\\');
        }
        s
    });
    let r1_approval_min = or_pos_f64(policy.thresholds.r1_approval_gb, 2.0);
    for f in &items {
        if f.cleanable && !f.running_lock {
            cleanable_b = cleanable_b.saturating_add(f.bytes);
        } else if f.approval == "按R1" {
            let p_low = f.path.to_ascii_lowercase();
            let cnt = seen_paths.entry(p_low.clone()).or_insert(0);
            *cnt += 1;
            if *cnt == 1 {
                if dev_prefix_low
                    .as_deref()
                    .is_some_and(|pref| p_low.starts_with(pref))
                {
                    r1_r_b = r1_r_b.saturating_add(f.bytes);
                } else {
                    r1_c_b = r1_c_b.saturating_add(f.bytes);
                }
            }
            if f.gb >= r1_approval_min {
                appr_b = appr_b.saturating_add(f.bytes);
            }
        }
    }

    let totals = json!({
        "cleanableBytes": cleanable_b,
        "cleanableGb": bytes_to_gb(cleanable_b, 2),
        "r1Gb": bytes_to_gb(r1_c_b, 2),
        "r1DevDriveGb": bytes_to_gb(r1_r_b, 2),
        "approvalGb": bytes_to_gb(appr_b, 2),
        "totalFindingsCount": items.len(),
    });
    FindingsSummary {
        totals,
        findings: items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphan_app_detector_respects_safelist_and_installed_names() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let app = td.path().join("VendorFooBar");
        let ms_dir = td.path().join("MicrosoftEdge");
        assert!(fs::create_dir_all(&app).is_ok());
        assert!(fs::create_dir_all(&ms_dir).is_ok());
        let pol = Policy::default();
        let installed = vec!["7-zip".to_owned(), "firefox".to_owned()];

        assert!(!is_orphan_app_candidate(
            &pol,
            &ms_dir,
            "microsoftedge",
            &installed
        ));
        assert!(!is_orphan_app_candidate(
            &pol,
            &app,
            "vendorfoobar",
            &installed
        ));
        let installed_with = vec!["vendorfoobar".to_owned()];
        assert!(!is_orphan_app_candidate(
            &pol,
            &app,
            "vendorfoobar",
            &installed_with
        ));
    }

    #[test]
    fn dism_parser_preserves_backup_size_and_ignores_package_count() {
        let sample = "\
Backups and Disabled Features : 1.24 GB
Reclaimable Packages : 2
Component Store Cleanup Recommended : Yes
";
        let (rec, hint) = parse_dism_component_store_recommendation(sample);
        assert!(rec);
        assert_eq!(hint.as_deref(), Some("1.24 GB"));
        assert!(parse_human_size_bytes(hint.as_deref().unwrap_or("")) > 1_000_000_000);
    }

    #[test]
    fn nested_stale_venv_is_discovered_at_multi_level_depth() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let nested_venv = td
            .path()
            .join("group_a")
            .join("sub_team")
            .join("ml_app")
            .join(".venv");
        assert!(fs::create_dir_all(&nested_venv).is_ok());
        assert!(fs::write(
            nested_venv.join("pyvenv.cfg"),
            "home = Z:\\__nonexistent_python_dir_for_test__\ninclude-system-site-packages = false\n"
        )
        .is_ok());
        let pol = Policy {
            code_roots: vec![td.path().display().to_string()],
            ..Default::default()
        };
        let findings = collect_dev_stale_venvs(&pol);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "B5");
        assert!(findings[0].path.ends_with(".venv"));
    }

    #[test]
    fn blindspot_drilldown_pinpoints_multi_level_vendor_subdir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let localapp = td.path().join("Local");
        let nested_cache = localapp
            .join("Microsoft")
            .join("Edge")
            .join("User Data")
            .join("Default")
            .join("Cache");
        assert!(fs::create_dir_all(&nested_cache).is_ok());
        assert!(fs::write(nested_cache.join("data_0.bin"), vec![0x42u8; 2 * 1_048_576]).is_ok());

        let mut pol = Policy::default();
        pol.thresholds.rule_default_min_mb = 1;
        let skip = FastHashSet::default();
        let findings = scan_blind_spot_dirs(
            &pol,
            td.path(),
            &localapp.display().to_string(),
            &td.path().join("Roaming").display().to_string(),
            &skip,
            None,
        );
        assert!(
            !findings.is_empty(),
            "expected multi-level blindspot drilldown"
        );
        assert!(findings[0].name.contains("Edge"));
        assert!(findings[0].name.contains("Cache"));
    }
}
