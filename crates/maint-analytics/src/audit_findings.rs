use crate::scan_zones::ScanZone;
use crate::shared::is_proc_macro_temp_dir;
use maint_core::config::{or_pos_f64, or_pos_u32, Policy};
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, get_dir_stats_parallel, is_file_locked};
use maint_win32::memory_pdh::{round_n, WinProcessInfo};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub gb: f64,
    pub mb: f64,
    pub approval: String,
    pub elevate: bool,
    pub cleanable: bool,
    #[serde(rename = "runningLock")]
    pub running_lock: bool,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct FindingsSummary {
    pub totals: Value,
    pub findings: Vec<AuditFinding>,
}

fn dir_finding_bytes(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    let st = get_dir_stats_fast(p, use_phys);
    if use_phys && st.physical_bytes > 0 {
        st.physical_bytes
    } else {
        st.logical_bytes
    }
}

fn dir_finding_bytes_parallel(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    let st = get_dir_stats_parallel(p, use_phys);
    if use_phys && st.physical_bytes > 0 {
        st.physical_bytes
    } else {
        st.logical_bytes
    }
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
        gb: round_n(f.bytes as f64 / 1_073_741_824.0, 2),
        mb: round_n(f.bytes as f64 / 1_048_576.0, 1),
        approval: f.approval.to_owned(),
        elevate: f.elevate,
        cleanable: f.cleanable,
        running_lock: f.running_lock,
        note: f.note.to_owned(),
    }
}

fn scan_aged_temp_snapshot(temp_dir: &Path, days: i64) -> (u64, usize, u64) {
    let mut tot = 0u64;
    let mut old_cnt = 0usize;
    let mut old_b = 0u64;
    let cut = chrono::Utc::now() - chrono::Duration::days(days.max(1));
    if let Ok(rd) = fs::read_dir(temp_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let b = if p.is_file() {
                ent.metadata().map(|m| m.len()).unwrap_or(0)
            } else if p.is_dir() {
                get_dir_stats_fast(&p, false).logical_bytes
            } else {
                0
            };
            tot = tot.saturating_add(b);
            if is_proc_macro_temp_dir(nm, p.is_dir()) {
                continue;
            }
            let mt = ent
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(chrono::DateTime::<chrono::Utc>::from)
                .unwrap_or_else(chrono::Utc::now);
            if mt < cut {
                old_cnt += 1;
                old_b = old_b.saturating_add(b);
            }
        }
    }
    (tot, old_cnt, old_b)
}

fn scan_blind_spot_dirs(
    home: &Path,
    localapp: &str,
    appdata: &str,
    known_skip: &HashSet<&str>,
) -> Vec<AuditFinding> {
    let min_bytes: u64 = 250 * 1024 * 1024;
    let mut targets: Vec<(String, PathBuf)> = Vec::new();
    for (base, prefix) in [
        (home.to_path_buf(), "用户根目录: "),
        (PathBuf::from(localapp), "LocalAppData大目录: "),
        (PathBuf::from(appdata), "Roaming大目录: "),
        (home.join(".config"), "~/.config大目录: "),
    ] {
        if let Ok(rd) = fs::read_dir(&base) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                let nm = ent.file_name().to_string_lossy().into_owned();
                let low = nm.to_ascii_lowercase();
                if base == home && !nm.starts_with('.') && low != "scoop" {
                    continue;
                }
                if known_skip.contains(low.as_str()) {
                    continue;
                }
                targets.push((format!("{prefix}{nm}"), p));
            }
        }
    }
    let mut list: Vec<AuditFinding> = targets
        .into_par_iter()
        .filter_map(|(title, p)| {
            let b = get_dir_stats_fast(&p, false).logical_bytes;
            if b < min_bytes {
                return None;
            }
            Some(make_finding(FindingInput {
                id: "F",
                name: &title,
                path: &p,
                bytes: b,
                approval: "只报告",
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: "CLI/工具/运行态盲区观测（>=250MB）",
            }))
        })
        .collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    list.truncate(20);
    list
}

struct ProbeSpec {
    zone: ScanZone,
    id: &'static str,
    name: &'static str,
    path: PathBuf,
    approval: &'static str,
    elevate: bool,
    cleanable: bool,
    locked: bool,
    note: &'static str,
    use_phys: bool,
}

macro_rules! probe {
    ($zone:expr, $id:expr, $name:expr, $path:expr, $approval:expr, $elevate:expr, $cleanable:expr, $locked:expr, $note:expr, $use_phys:expr) => {
        ProbeSpec {
            zone: $zone,
            id: $id,
            name: $name,
            path: $path,
            approval: $approval,
            elevate: $elevate,
            cleanable: $cleanable,
            locked: $locked,
            note: $note,
            use_phys: $use_phys,
        }
    };
}

fn build_probe_specs(
    home: &Path,
    localapp: &str,
    appdata: &str,
    win_dir: &Path,
    dev_root_opt: Option<&Path>,
    running: &HashSet<&str>,
) -> Vec<ProbeSpec> {
    let is_running = |names: &[&str]| names.iter().any(|n| running.contains(n));
    let sp = |zone: ScanZone,
              id: &'static str,
              name: &'static str,
              path: PathBuf,
              approval: &'static str,
              elevate: bool,
              cleanable: bool,
              locked: bool,
              note: &'static str,
              use_phys: bool| {
        probe!(zone, id, name, path, approval, elevate, cleanable, locked, note, use_phys)
    };
    let mut probe_specs = vec![
        sp(
            ScanZone::OsTemp,
            "A1",
            "系统 Windows\\Temp",
            win_dir.join("Temp"),
            "否",
            true,
            false,
            false,
            "",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A2",
            "NVIDIA DXCache",
            PathBuf::from(&localapp).join(r"NVIDIA\DXCache"),
            "按R1",
            false,
            false,
            false,
            "<5GB 按需可再生清理",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A2",
            "NVIDIA ComputeCache",
            PathBuf::from(&appdata).join(r"NVIDIA\ComputeCache"),
            "按R1",
            false,
            false,
            false,
            "<5GB 按需可再生清理",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A3",
            "VS Code workspaceStorage 全量",
            PathBuf::from(&appdata).join(r"Code\User\workspaceStorage"),
            "按R1",
            false,
            false,
            false,
            "只报告活跃数据",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A3",
            "VS Code User\\History (本地编辑历史)",
            PathBuf::from(&appdata).join(r"Code\User\History"),
            "按R1",
            false,
            false,
            false,
            "只报不默认删",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A3",
            "VS Code CachedExtensionVSIXs",
            PathBuf::from(&appdata).join(r"Code\CachedExtensionVSIXs"),
            "否",
            false,
            true,
            false,
            "",
            false,
        ),
        sp(
            ScanZone::AiAgents,
            "A4",
            "~/.cache/magpie",
            home.join(r".cache\magpie"),
            "按R1",
            false,
            false,
            false,
            "",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A4",
            "cargo registry bin",
            home.join(r".cargo\registry\cache"),
            "按R1",
            false,
            false,
            false,
            "",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A8",
            "WinGet Packages(受控只报)",
            PathBuf::from(&localapp).join(r"Microsoft\WinGet\Packages"),
            "只报告",
            false,
            false,
            false,
            "便携软件本体，严禁通配删除",
            false,
        ),
        sp(
            ScanZone::OsTemp,
            "A8",
            "Windows Update 缓存",
            win_dir.join(r"SoftwareDistribution\Download"),
            "按R1",
            true,
            false,
            false,
            "",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A12",
            "Explorer 缩略图/图标缓存",
            PathBuf::from(&localapp).join(r"Microsoft\Windows\Explorer"),
            "按R1",
            false,
            false,
            false,
            "Explorer 占用，可按需重建",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A13",
            "浏览器/CEF缓存: Edge",
            PathBuf::from(&localapp).join(r"Microsoft\Edge\User Data"),
            "按R1",
            false,
            false,
            is_running(&["msedge", "msedge.exe"]),
            "进程运行中，跳过",
            false,
        ),
        sp(
            ScanZone::CachesBlindspot,
            "A13",
            "Electron缓存: Code",
            PathBuf::from(&appdata).join("Code"),
            "按R1",
            false,
            false,
            is_running(&["code", "code.exe"]),
            "应用运行中，跳过",
            false,
        ),
        sp(
            ScanZone::AiAgents,
            "A13",
            "Electron缓存: Antigravity",
            PathBuf::from(&appdata).join("Antigravity"),
            "按R1",
            false,
            false,
            is_running(&["antigravity", "antigravity.exe"]),
            "应用运行中，跳过",
            false,
        ),
        sp(
            ScanZone::AiAgents,
            "B4",
            "工具缓存: .codex\\cache",
            home.join(r".codex\cache"),
            "按R1",
            false,
            false,
            false,
            "",
            false,
        ),
    ];
    if let Some(dev_root) = dev_root_opt.as_ref() {
        probe_specs.extend([
            sp(
                ScanZone::DevDrive,
                "A4",
                "npm-cache",
                dev_root.join("npm-cache"),
                "按R1",
                false,
                false,
                false,
                "[DevDrive]",
                true,
            ),
            sp(
                ScanZone::DevDrive,
                "A4",
                "uv cache",
                dev_root.join("uv-cache"),
                "按R1",
                false,
                false,
                false,
                "[DevDrive] <2GB 暂缓，>2GB 可 prune",
                true,
            ),
            sp(
                ScanZone::DevDrive,
                "A4",
                "DevDrive cargo registry",
                dev_root.join(r"cargo\registry"),
                "按R1",
                false,
                false,
                false,
                "[DevDrive]",
                true,
            ),
            sp(
                ScanZone::DevDrive,
                "A13",
                "pnpm store",
                dev_root.join("pnpm-store"),
                "按R1",
                false,
                false,
                false,
                "[DevDrive] pnpm store prune 仅删未引用包",
                true,
            ),
            sp(
                ScanZone::DevDrive,
                "B2",
                "sccache 编译缓存",
                dev_root.join("sccache"),
                "只报告",
                false,
                false,
                false,
                "[DevDrive] 跨工作区共享缓存",
                true,
            ),
        ]);
    }
    probe_specs
}

fn collect_os_temp_zone(
    policy: &Policy,
    by_zone: &mut BTreeMap<ScanZone, Vec<AuditFinding>>,
    items: &mut Vec<AuditFinding>,
) {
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
    by_zone.entry(ScanZone::OsTemp).or_default().extend(os_list);
}

fn collect_dev_drive_cargo_zone(
    dev_root_opt: Option<&Path>,
    by_zone: &mut BTreeMap<ScanZone, Vec<AuditFinding>>,
    items: &mut Vec<AuditFinding>,
) {
    // Cargo buckets B2 on configured DevDrive\cargo-build\*\* and optional CARGO_TARGET_DIR
    let dev_cargo_dir = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|cb| cb.is_dir());
    if let Some(ref cb) = dev_cargo_dir {
        let mut buckets: Vec<PathBuf> = Vec::new();
        if let Ok(l1) = fs::read_dir(cb) {
            for e1 in l1.flatten() {
                if e1.path().is_dir() {
                    if let Ok(l2) = fs::read_dir(e1.path()) {
                        for e2 in l2.flatten() {
                            if e2.path().is_dir() {
                                buckets.push(e2.path());
                            }
                        }
                    }
                }
            }
        }
        let b2_items: Vec<AuditFinding> = buckets
            .into_par_iter()
            .filter_map(|bkt| {
                let b = dir_finding_bytes(&bkt, true);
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
            .collect();
        by_zone
            .entry(ScanZone::DevDrive)
            .or_default()
            .extend(b2_items.clone());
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
                    by_zone
                        .entry(ScanZone::DevDrive)
                        .or_default()
                        .push(f.clone());
                    items.push(f);
                }
            }
        }
    }
}

fn collect_blind_spot_zone(
    home: &Path,
    localapp: &str,
    appdata: &str,
    by_zone: &mut BTreeMap<ScanZone, Vec<AuditFinding>>,
    items: &mut Vec<AuditFinding>,
) {
    let known_skip: HashSet<&str> = [
        "temp",
        "windows",
        "microsoft",
        "packages",
        "programs",
        "nvidia",
        "nvidia corporation",
        "d3dscache",
        "crashdumps",
        "antigravityproxypair",
        "pc-maintenance",
        "wsl",
        "code",
        "antigravity",
        ".cargo",
        ".rustup",
        ".gemini",
        ".codex",
        ".claude",
        ".config",
    ]
    .into_iter()
    .collect();
    let blind = scan_blind_spot_dirs(home, localapp, appdata, &known_skip);
    by_zone
        .entry(ScanZone::CachesBlindspot)
        .or_default()
        .extend(blind.clone());
    items.extend(blind);
}

/// Parallel directory findings scanner matching `Invoke-Audit` `A1..A14 / B2 / B4 / F` and `totals`.
pub fn scan_audit_findings(
    policy: &Policy,
    procs: &[WinProcessInfo],
    full_scan: bool,
) -> FindingsSummary {
    scan_audit_findings_zoned(policy, procs, full_scan, None).0
}

pub fn scan_audit_findings_zoned(
    policy: &Policy,
    procs: &[WinProcessInfo],
    full_scan: bool,
    active_zones: Option<&HashSet<ScanZone>>,
) -> (FindingsSummary, BTreeMap<ScanZone, Vec<AuditFinding>>) {
    let want_zone = |z: ScanZone| active_zones.is_none_or(|s| s.contains(&z));
    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let dev_root_opt = policy.resolved_dev_drive();
    let win_dir = std::env::var("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(format!(r"{}\Windows", policy.resolved_system_drive())));
    let running: HashSet<&str> = procs.iter().map(|p| p.name_lower.as_str()).collect();

    let mut by_zone: BTreeMap<ScanZone, Vec<AuditFinding>> = BTreeMap::new();
    let mut items: Vec<AuditFinding> = Vec::new();

    if want_zone(ScanZone::OsTemp) {
        collect_os_temp_zone(policy, &mut by_zone, &mut items);
    }

    let mut probe_specs = build_probe_specs(
        &home,
        &localapp,
        &appdata,
        &win_dir,
        dev_root_opt.as_deref(),
        &running,
    );
    probe_specs.retain(|s| want_zone(s.zone));

    let probed: Vec<(ScanZone, AuditFinding)> = probe_specs
        .into_par_iter()
        .filter_map(|s| {
            let b = if s.use_phys {
                dir_finding_bytes_parallel(&s.path, true)
            } else {
                dir_finding_bytes(&s.path, false)
            };
            if b < 1_048_576 && s.id != "A8" && s.id != "A1" {
                return None;
            }
            Some((
                s.zone,
                make_finding(FindingInput {
                    id: s.id,
                    name: s.name,
                    path: &s.path,
                    bytes: b,
                    approval: s.approval,
                    elevate: s.elevate,
                    cleanable: s.cleanable && b > 0,
                    running_lock: s.locked,
                    note: s.note,
                }),
            ))
        })
        .collect();
    for (z, f) in probed {
        by_zone.entry(z).or_default().push(f.clone());
        items.push(f);
    }

    if want_zone(ScanZone::DevDrive) {
        collect_dev_drive_cargo_zone(dev_root_opt.as_deref(), &mut by_zone, &mut items);
    }

    if want_zone(ScanZone::AiAgents) {
        // M5 opencode.db notice
        let ocdb = home.join(r".local\share\opencode\opencode.db");
        if ocdb.is_file() {
            let b = ocdb.metadata().map(|m| m.len()).unwrap_or(0);
            let f = make_finding(FindingInput {
                id: "A5",
                name: "Win opencode.db",
                path: &ocdb,
                bytes: b,
                approval: "只报告",
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: "受保护聊天记录",
            });
            by_zone
                .entry(ScanZone::AiAgents)
                .or_default()
                .push(f.clone());
            items.push(f);
        }
    }

    if full_scan && want_zone(ScanZone::CachesBlindspot) {
        collect_blind_spot_zone(&home, &localapp, &appdata, &mut by_zone, &mut items);
    }

    (summarize_audit_findings(policy, items), by_zone)
}

#[must_use]
pub fn summarize_audit_findings(policy: &Policy, items: Vec<AuditFinding>) -> FindingsSummary {
    let dev_root_opt = policy.resolved_dev_drive();
    let mut cleanable_b = 0u64;
    let mut r1_c_b = 0u64;
    let mut r1_r_b = 0u64;
    let mut appr_b = 0u64;
    let mut seen_paths: HashMap<String, usize> = HashMap::new();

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
        "cleanableGb": round_n(cleanable_b as f64 / 1_073_741_824.0, 2),
        "r1Gb": round_n(r1_c_b as f64 / 1_073_741_824.0, 2),
        "r1DevDriveGb": round_n(r1_r_b as f64 / 1_073_741_824.0, 2),
        "approvalGb": round_n(appr_b as f64 / 1_073_741_824.0, 2),
        "totalFindingsCount": items.len(),
    });
    FindingsSummary {
        totals,
        findings: items,
    }
}
