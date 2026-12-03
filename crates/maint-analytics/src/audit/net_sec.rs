use maint_core::config::{expand_env_vars, DnsHealthState, ElevationRegistry, Policy};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_win32::doh::verify_ports_contract;
use maint_win32::filesystem_ntfs::get_physical_file_size;
use maint_win32::memory_pdh::WinProcessInfo;
use maint_win32::network_win::{
    query_active_adapters, query_service_state, query_tcp_table, WinServiceState,
};
use maint_win32::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use maint_win32::sync::NamedMutex;
use maint_win32::sys_info::query_defender_telemetry;
use maint_win32::win_tasks::query_all_tasks;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const WSL_AUDIT_SH: &str = include_str!("../wsl_audit.sh");

pub(super) fn discover_host_vhdx_footprints(localapp: &str) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut out: Vec<(u64, Value)> = Vec::new();
    let mut inspect_file = |kind: &str, p: PathBuf| {
        if !p.is_file() {
            return;
        }
        let key = p.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let log_b = p.metadata().map(|m| m.len()).unwrap_or(0);
        let phy_b = get_physical_file_size(&p).unwrap_or(log_b);
        let log_gb = round_n(log_b as f64 / 1_073_741_824.0, 2);
        let phy_gb = round_n(phy_b as f64 / 1_073_741_824.0, 2);
        out.push((
            phy_b,
            json!({
                "kind": kind,
                "path": p.display().to_string(),
                "logicalGb": log_gb,
                "physicalGb": phy_gb,
                "isSparse": phy_b < ((log_b as f64 * 0.96) as u64),
            }),
        ));
    };

    let base = Path::new(localapp);
    for (kind, rel) in [
        ("docker_desktop_data", r"Docker\wsl\disk\docker_data.vhdx"),
        ("docker_wsl_data", r"Docker\wsl\data\ext4.vhdx"),
    ] {
        inspect_file(kind, base.join(rel));
    }
    for (kind, sub, depth) in [
        ("wsl2", "wsl", 3usize),
        ("wsl_store_pkg", "Packages", 3usize),
    ] {
        let root = base.join(sub);
        if root.is_dir() {
            for ent in WalkDir::new(&root).max_depth(depth).into_iter().flatten() {
                if ent.file_type().is_file()
                    && ent
                        .file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case("ext4.vhdx")
                {
                    inspect_file(kind, ent.into_path());
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    out.into_iter().map(|(_, v)| v).collect()
}

pub(super) fn find_largest_wsl_vhdx(localapp: &str) -> Option<(PathBuf, f64, f64)> {
    let mut best: Option<(PathBuf, u64, u64)> = None;
    let wsl_root = Path::new(localapp).join("wsl");
    if wsl_root.is_dir() {
        for ent in WalkDir::new(&wsl_root).max_depth(3).into_iter().flatten() {
            if ent.file_type().is_file()
                && ent
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("ext4.vhdx")
            {
                let p = ent.path().to_path_buf();
                let log_b = ent.metadata().map(|m| m.len()).unwrap_or(0);
                let phy_b = get_physical_file_size(&p).unwrap_or(log_b);
                if best.as_ref().is_none_or(|b| log_b > b.1) {
                    best = Some((p, log_b, phy_b));
                }
            }
        }
    }
    best.map(|(p, l, ph)| {
        (
            p,
            round_n(l as f64 / 1_073_741_824.0, 2),
            round_n(ph as f64 / 1_073_741_824.0, 2),
        )
    })
}

#[derive(Debug, Clone, Default)]
pub struct WslWorktreeEntry {
    pub name: String,
    pub bytes: u64,
    pub last_date: String,
    pub dirty: u64,
    pub merged: String,
    pub git_type: String,
    pub main_repo: String,
}

#[derive(Debug, Clone, Default)]
pub struct WslAuditSnapshot {
    pub used_gb: f64,
    pub dev_gb: f64,
    pub oc_mb: Option<f64>,
    pub oc_events: Option<u64>,
    pub worktrees: Vec<WslWorktreeEntry>,
    pub vscode_server_old_mb: f64,
}

/// Parse pipe- and newline-delimited metrics emitted by `wsl_audit.sh` (plus legacy M3/M4 keys).
#[must_use]
pub fn parse_wsl_audit_output(out_s: &str) -> Option<WslAuditSnapshot> {
    let mut used_gb: Option<f64> = None;
    let mut dev_gb = 0.0_f64;
    let mut oc_mb: Option<f64> = None;
    let mut oc_events: Option<u64> = None;
    let mut worktrees = Vec::new();
    let mut vscode_server_old_bytes = 0u64;

    for raw_line in out_s.lines() {
        let trimmed_line = raw_line.trim();
        if let Some(rest) = trimmed_line.strip_prefix("WT|") {
            let cols: Vec<&str> = rest.split('|').collect();
            if cols.len() >= 7 {
                worktrees.push(WslWorktreeEntry {
                    name: cols[0].trim().to_owned(),
                    bytes: cols[1].trim().parse::<u64>().unwrap_or(0),
                    last_date: cols[2].trim().to_owned(),
                    dirty: cols[3].trim().parse::<u64>().unwrap_or(0),
                    merged: cols[4].trim().to_owned(),
                    git_type: cols[5].trim().to_owned(),
                    main_repo: cols[6].trim().to_owned(),
                });
            }
            continue;
        }
        if let Some(rest) = trimmed_line.strip_prefix("WSL_VSC_OLD|") {
            let cols: Vec<&str> = rest.split('|').collect();
            if cols.len() >= 3 {
                vscode_server_old_bytes = vscode_server_old_bytes
                    .saturating_add(cols[2].trim().parse::<u64>().unwrap_or(0));
            }
            continue;
        }
        for field in raw_line.split('|') {
            let trimmed = field.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let val_clean = v.trim().trim_end_matches(['G', 'g', 'B', 'b']);
                match k.trim() {
                    "WSL_USED_GB" | "M3_USED_GB" => {
                        if let Ok(parsed) = val_clean.parse::<f64>() {
                            used_gb = Some(round_n(parsed, 2));
                        }
                    }
                    "DEV_BYTES" => {
                        if let Ok(bytes) = v.trim().parse::<f64>() {
                            dev_gb = round_n(bytes / 1_073_741_824.0, 2);
                        }
                    }
                    "M4_DEV_GB" => {
                        if let Ok(parsed) = val_clean.parse::<f64>() {
                            dev_gb = round_n(parsed, 2);
                        }
                    }
                    "WSL_OC_BYTES" => {
                        if let Ok(bytes) = v.trim().parse::<f64>() {
                            oc_mb = Some(round_n(bytes / 1_048_576.0, 1));
                        }
                    }
                    "WSL_OC_EVENT" => {
                        if let Ok(cnt) = v.trim().parse::<i64>() {
                            oc_events = u64::try_from(cnt).ok();
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    used_gb.map(|u| WslAuditSnapshot {
        used_gb: u,
        dev_gb,
        oc_mb,
        oc_events,
        worktrees,
        vscode_server_old_mb: round_n(vscode_server_old_bytes as f64 / 1_048_576.0, 1),
    })
}

pub(super) fn run_wsl_audit_script(distro: &str) -> Option<WslAuditSnapshot> {
    let (_, raw_buf) = run_command_capture_bounded(
        "wsl.exe",
        &["-d", distro, "--", "sh", "-s"],
        Some(WSL_AUDIT_SH.as_bytes()),
        std::time::Duration::from_secs(20),
    )?;
    let out_s = decode_win_cli_bytes(&raw_buf);
    parse_wsl_audit_output(&out_s)
}

pub(super) fn build_network_section(policy: &Policy, procs: &[WinProcessInfo]) -> Result<Value> {
    let proxy_dir = policy.resolved_proxy_setup_dir();
    let ports_path = proxy_dir.join("ports.json");
    if !policy.network_profile.enabled || !ports_path.is_file() {
        return Ok(json!({
            "skipped": true,
            "reason": if !policy.network_profile.enabled {
                "network_profile.enabled=false"
            } else {
                "ports.json not present"
            }
        }));
    }
    let ports_rep = verify_ports_contract(&proxy_dir).ok();
    let sup_mtx = policy.network_profile.resolved_supervisor_mutex().trim();
    let mtx_alive = if sup_mtx.is_empty() {
        false
    } else {
        NamedMutex::is_existing(sup_mtx)
    };
    let drv_name = policy
        .network_profile
        .supervisor_policy
        .packet_driver_service
        .trim();
    let (wd_state, windivert_running) = if drv_name.is_empty() {
        (WinServiceState::Missing, false)
    } else {
        let st = query_service_state(drv_name);
        let run = matches!(st, WinServiceState::Running);
        (st, run)
    };
    let pb_proc = procs.iter().any(|p| {
        policy.network_profile.bridge_process_names.iter().any(|b| {
            let cl = b.trim().to_ascii_lowercase();
            !cl.is_empty() && p.name_lower.contains(&cl)
        })
    });
    let clash_proc = procs.iter().any(|p| {
        policy
            .network_profile
            .upstream_process_names
            .iter()
            .any(|u| {
                let cl = u.trim().to_ascii_lowercase();
                !cl.is_empty() && p.name_lower.contains(&cl)
            })
    });

    let (tcp_rows, tcp_stats) = query_tcp_table();
    let mut wildcard_ports: Vec<u16> = Vec::new();
    let loopback_only_ports: HashSet<u16> =
        if let Ok(pc) = maint_core::cached_ports_config(&ports_path) {
            pc.roles
                .values()
                .filter(|r| r.exposure_policy.eq_ignore_ascii_case("LoopbackOnly"))
                .map(|r| r.port)
                .collect()
        } else {
            HashSet::new()
        };
    for r in &tcp_rows {
        if r.state == 2
            && (r.local_addr == "0.0.0.0" || r.local_addr == "::")
            && loopback_only_ports.contains(&r.local_port)
            && !wildcard_ports.contains(&r.local_port)
        {
            wildcard_ports.push(r.local_port);
        }
    }

    let doh_cfg_p = proxy_dir.join(r"archive\dns-doh-config.json");
    let doh_health_p = proxy_dir.join(r"archive\dns-health.json");
    let doh_cfg = maint_core::cached_doh_config(&doh_cfg_p).ok();
    let doh_health = fs::read_to_string(&doh_health_p)
        .ok()
        .and_then(|s| serde_json::from_str::<DnsHealthState>(maint_core::strip_utf8_bom(&s)).ok());
    let adapters = query_active_adapters();
    let primary_dns: Vec<String> = adapters
        .first()
        .map(|a| a.dns_servers.clone())
        .unwrap_or_default();

    Ok(json!({
        "supervisorMutexAlive": mtx_alive,
        "proxyBridgeRunning": pb_proc,
        "winDivertState": format!("{wd_state:?}"),
        "winDivertRunning": windivert_running,
        "clashOnline": clash_proc,
        "wildcardViolations": wildcard_ports,
        "tcpSockets": { "total": tcp_stats.total, "listen": tcp_stats.listen, "established": tcp_stats.established },
        "verifyPorts": ports_rep,
        "dohConfigured": doh_cfg.is_some(),
        "dohFailures": doh_health.as_ref().map(|h| h.failures).unwrap_or(0),
        "primaryIpv4Dns": primary_dns,
    }))
}

/// Extract normalized non-Microsoft scheduled task URIs configured with `<RunLevel>HighestAvailable</RunLevel>`.
#[must_use]
pub fn parse_schtasks_xml_highest(xml: &str) -> Vec<String> {
    let mut highest = Vec::new();
    for block in xml.split("</Task>") {
        let trimmed = block.trim();
        if !trimmed.contains("<Task") {
            continue;
        }
        let is_highest = trimmed.contains("<RunLevel>HighestAvailable</RunLevel>");
        if !is_highest {
            continue;
        }
        if let Some(start) = trimmed.find("<URI>") {
            let rest = &trimmed[start + 5..];
            if let Some(end) = rest.find("</URI>") {
                let uri = rest[..end].trim();
                let uri_lower = uri.to_ascii_lowercase();
                if uri.is_empty() || uri_lower.starts_with(r"\microsoft\") {
                    continue;
                }
                highest.push(uri.trim_start_matches('\\').to_owned());
            }
        }
    }
    highest
}

pub(super) fn build_security_section(policy: &Policy, main_dir: &Path) -> Value {
    let (def, tasks_res, orphan_audit, reliability_events, path_collisions, temp_uac_leftovers) =
        std::thread::scope(|s| {
            let h_def = s.spawn(query_defender_telemetry);
            let h_tasks = s.spawn(query_all_tasks);
            let h_orph =
                s.spawn(|| maint_win32::reg_helpers::scan_orphan_registry_tasks_and_path(12));
            let h_ev = s.spawn(|| maint_win32::sys_info::query_recent_system_events(168, 12));
            let h_col = s.spawn(|| maint_win32::sys_info::scan_path_executable_collisions(12));
            let h_tmp = s.spawn(|| {
                maint_win32::filesystem_ntfs::list_top_level_entries_win32(&std::env::temp_dir())
                    .into_iter()
                    .filter(|e| {
                        let n = e.name.to_ascii_lowercase();
                        n.starts_with("maint_uac_")
                            || n.starts_with("maint-uac-")
                            || n.starts_with("elev-worker-")
                    })
                    .count()
            });
            (
                h_def.join().unwrap_or_default(),
                h_tasks.join().unwrap_or_else(|_| Ok(Vec::new())),
                h_orph.join().unwrap_or_default(),
                h_ev.join().unwrap_or_default(),
                h_col.join().unwrap_or_default(),
                h_tmp.join().unwrap_or(0),
            )
        });

    let reg_path = policy.resolve_cfg_path(
        &policy.elevation_registry_path,
        main_dir,
        r"config\elevation-registry.json",
    );
    let mut unreg_tasks: Vec<String> = Vec::new();
    let mut admin_scripts_total = 0usize;
    let mut admin_scripts_bad: Vec<String> = Vec::new();

    if let Ok(reg) = ElevationRegistry::load(&reg_path) {
        let reg_highest = reg.registered_highest_names_lower();
        let reg_all = reg.registered_task_names_lower();
        if let Ok(tasks) = tasks_res {
            for t in tasks {
                if !t.highest_run_level {
                    continue;
                }
                let uri = t.uri;
                let norm = uri.to_ascii_lowercase();
                if norm.starts_with(r"\microsoft\") {
                    continue;
                }
                let leaf = norm.rsplit('\\').next().unwrap_or(&norm).to_owned();
                let registered = reg_highest.contains(&norm)
                    || reg_highest.contains(&leaf)
                    || reg_all.contains(&norm)
                    || reg_all.contains(&leaf);
                if !registered && !unreg_tasks.iter().any(|x| x.eq_ignore_ascii_case(&uri)) {
                    unreg_tasks.push(uri);
                }
            }
        }
        admin_scripts_total = reg.admin_scripts.len();
        for raw_sp in &reg.admin_scripts {
            let expanded = expand_env_vars(raw_sp);
            let sp = Path::new(&expanded);
            if !sp.is_file() {
                admin_scripts_bad.push(format!("{raw_sp}(missing)"));
                continue;
            }
            match fs::read_to_string(sp) {
                Ok(txt) => {
                    let has_guard = txt.contains("IsInRole")
                        || txt.contains("WindowsBuiltInRole")
                        || txt.contains("#Requires -RunAsAdministrator");
                    if !has_guard {
                        admin_scripts_bad.push(format!("{raw_sp}(missing IsInRole guard)"));
                    }
                }
                Err(_) => admin_scripts_bad.push(format!("{raw_sp}(unreadable)")),
            }
        }
    }
    // C3: metadata-only credential inventory across built-in & registered adapter stores (never read secret values per R6).
    let home_dir = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let mut cred_candidates: Vec<PathBuf> = [r".claude\settings.json", r".codex\auth.json"]
        .iter()
        .map(|r| home_dir.join(r))
        .collect();
    for raw_cf in &policy.context_governance.auth_credential_files {
        let trimmed = raw_cf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let exp = maint_core::expand_env_vars(trimmed);
        let p = if let Some(rest) = exp.strip_prefix("~/").or_else(|| exp.strip_prefix(r"~\")) {
            home_dir.join(rest.replace('/', r"\"))
        } else if Path::new(&exp).is_absolute() {
            PathBuf::from(exp)
        } else {
            home_dir.join(exp)
        };
        if !cred_candidates.contains(&p) {
            cred_candidates.push(p);
        }
    }
    for spec in &policy.agent_adapters {
        if !spec.enabled {
            continue;
        }
        for raw_sp in &spec.store_paths {
            let exp_sp = maint_core::expand_env_vars(raw_sp.trim());
            let base = if let Some(rest) = exp_sp
                .strip_prefix("~/")
                .or_else(|| exp_sp.strip_prefix(r"~\"))
            {
                home_dir.join(rest.replace('/', r"\"))
            } else {
                PathBuf::from(exp_sp)
            };
            let leaves: Vec<&str> = if spec.auth_rel_paths.is_empty() {
                vec!["auth.json", "settings.json", "credentials.json"]
            } else {
                spec.auth_rel_paths.iter().map(String::as_str).collect()
            };
            for leaf in leaves {
                let p = base.join(leaf.trim());
                if !cred_candidates.contains(&p) {
                    cred_candidates.push(p);
                }
            }
        }
    }
    let mut cred_files: Vec<Value> = Vec::new();
    for cp in cred_candidates {
        if cp.is_file() {
            let age_days = cp
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|mt| std::time::SystemTime::now().duration_since(mt).ok())
                .map_or(0.0, |d| round_n(d.as_secs_f64() / 86_400.0, 1));
            let rel_disp = cp
                .strip_prefix(&home_dir)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| cp.display().to_string());
            cred_files.push(json!({ "path": rel_disp, "ageDays": age_days }));
        }
    }
    let mut secret_env_keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let ks = k.to_string_lossy().into_owned();
            let up = ks.to_ascii_uppercase();
            (up.contains("API_KEY")
                || up.contains("SECRET")
                || up.contains("TOKEN")
                || up.contains("PASSWORD"))
            .then_some(ks)
        })
        .collect();
    secret_env_keys.sort();

    json!({
        "defenderRtpEnabled": def.rtp_enabled,
        "devDriveProtection": def.dev_drive_protection,
        "scanAvgCpuFactor": def.scan_avg_cpu_factor,
        "exclusionPathsCount": def.exclusion_paths_count,
        "tempUacLeftovers": temp_uac_leftovers,
        "unregisteredHighestTasks": unreg_tasks,
        "adminScriptsCount": admin_scripts_total,
        "adminScriptsBad": admin_scripts_bad,
        "orphanAudit": orphan_audit,
        "reliabilityEvents": reliability_events,
        "pathCollisions": path_collisions,
        "credentialInventory": {
            "files": cred_files,
            "envKeyNames": secret_env_keys,
        },
    })
}
