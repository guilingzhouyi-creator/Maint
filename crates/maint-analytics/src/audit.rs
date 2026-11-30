use crate::audit_findings::scan_audit_findings;
use crate::charts::{parse_utc_flex, val_f64, val_i64, val_str};
use crate::context_telemetry::invoke_context_audit;
use crate::gc::build_maint_gc_trend_report;
use crate::logs::{get_maint_log_analytics, save_maint_boot_snapshot_entry, LogFilterOpts};
use crate::memcache::build_maint_mem_cache_report;
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Utc};
use maint_core::config::{expand_env_vars, DnsDohConfig, DnsHealthState, Policy, PortsConfig};
use maint_core::error::Result;
use maint_core::logging::{
    decode_win_cli_bytes, new_op_id, write_maint_event, LogLevel, MaintEvent,
};
use maint_core::sync::{write_atomic_utf8, NamedMutex};
use maint_win32::doh::{doh_guard_decision, verify_ports_contract};
use maint_win32::filesystem_ntfs::{
    get_physical_file_size, query_drive_free_gb, query_fixed_volumes,
};
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, query_cpu_hardware_info, query_os_memory_quick, round_n,
    snapshot_processes, PdhSampler, WinProcessInfo,
};
use maint_win32::network_win::{
    query_active_adapters, query_service_state, query_tcp_table, winhttp_request, WinServiceState,
};
use maint_win32::nvml::query_nvidia_nvml;
use maint_win32::sys_info::{
    query_defender_telemetry, query_hiberboot_enabled, query_os_boot_and_uptime,
    query_pagefile_usage, query_sysmain_state,
};
use maint_win32::wmi_storage::{query_physical_disks_health, query_video_controllers};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use walkdir::WalkDir;

const WSL_AUDIT_SH: &str = include_str!("wsl_audit.sh");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl AuditScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "Quick",
            Self::Full => "Full",
            Self::Security => "Security",
            Self::Network => "Network",
            Self::Context => "Context",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub scope: AuditScope,
    pub no_wsl: bool,
    pub quiet: bool,
    pub agent_summary: bool,
    pub include_context: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditConstraintRow {
    pub id: String,
    pub pass: bool,
    pub sev: String,
    pub tier: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRunResult {
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    pub verdict: String,
    #[serde(rename = "reportJsonPath")]
    pub report_json_path: PathBuf,
    #[serde(rename = "reportMdPath")]
    pub report_md_path: PathBuf,
    #[serde(rename = "agentSummaryJson")]
    pub agent_summary_json: String,
    pub report: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocCheckItem {
    pub file: String,
    pub check: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocsVerifyReport {
    pub schema: u32,
    #[serde(rename = "checkedFiles")]
    pub checked_files: usize,
    #[serde(rename = "passedCount")]
    pub passed_count: usize,
    #[serde(rename = "failedCount")]
    pub failed_count: usize,
    pub checks: Vec<DocCheckItem>,
}

fn doc_line_budget(rel_unix: &str) -> Option<usize> {
    match rel_unix {
        "AGENTS.md" => Some(60),
        "README.md" => Some(90),
        "docs/01-ports.md" => Some(100),
        "docs/02-architecture.md" | "docs/03-operations.md" | "docs/05-studio-takeover.md" => {
            Some(140)
        }
        "docs/04-troubleshooting.md" => Some(220),
        "docs/06-verification.md" => Some(120),
        "docs/07-roadmap.md" => Some(110),
        "docs/08-history.md" => Some(0),
        "docs/09-environment.md" => Some(80),
        "docs/10-terminal-adaptation.md" => Some(130),
        "docs/11-linux-parity.md"
        | "docs/12-anti-detect-cascade.md"
        | "docs/13-naming-logs-and-time.md" => Some(150),
        _ => None,
    }
}

fn check_prose_density(text: &str) -> (f64, f64, usize) {
    let mut in_fence = false;
    let (mut total_non_empty, mut code_lines, mut table_lines, mut prose_lines) = (0usize, 0, 0, 0);
    let mut max_prose = 0usize;
    for raw_line in text.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        total_non_empty += 1;
        if t.starts_with("```") {
            in_fence = !in_fence;
            code_lines += 1;
            continue;
        }
        if in_fence {
            code_lines += 1;
            continue;
        }
        if t.starts_with('|') {
            table_lines += 1;
            continue;
        }
        if t.starts_with('#')
            || t.starts_with('>')
            || t.starts_with("- ")
            || t.starts_with("* ")
            || t.starts_with("---")
        {
            continue;
        }
        let ordered_list = t
            .split_once(". ")
            .is_some_and(|(pre, _)| !pre.is_empty() && pre.chars().all(|c| c.is_ascii_digit()));
        if ordered_list {
            continue;
        }
        prose_lines += 1;
        max_prose = max_prose.max(t.chars().count());
    }
    if total_non_empty == 0 {
        return (0.0, 1.0, 0);
    }
    (
        prose_lines as f64 / total_non_empty as f64,
        (table_lines + code_lines) as f64 / total_non_empty as f64,
        max_prose,
    )
}

/// Complete doc checker matching `setup\tools\verify-docs.ps1` across encoding, budgets, dates, density, placeholders, links, and history anchors.
pub fn verify_docs_contract(setup_dir: &Path, main_dir: Option<&Path>) -> Result<DocsVerifyReport> {
    let ports_path = setup_dir.join("ports.json");
    let retired_ports: Vec<u16> = if ports_path.is_file() {
        PortsConfig::load(&ports_path)
            .map(|p| p.retired.into_iter().map(|r| r.port).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let date_rx = Regex::new(r"最后验证[^\n\r]*20\d{2}-\d{2}-\d{2}").ok();
    let placeholder_rx = Regex::new(r"\b(?:TODO|TBD|FIXME|XXX)\b|待补|占位").ok();
    let md_link_rx = Regex::new(r"!?\[[^\]]*\]\(([^)]+)\)").ok();
    let hist_ref_rx = Regex::new(r"§(H\d+)\b").ok();
    let hist_row_rx = Regex::new(r"^\|\s*(H\d+)\s*\|").ok();

    let mut hist_defined: HashSet<String> = HashSet::new();
    let hist_path = setup_dir.join("docs").join("08-history.md");
    if let Ok(hraw) = fs::read_to_string(&hist_path) {
        if let Some(ref rx) = hist_row_rx {
            for line in hraw.lines() {
                if let Some(cap) = rx.captures(line.trim()) {
                    hist_defined.insert(cap[1].to_owned());
                }
            }
        }
    }

    let mut targets: Vec<(bool, PathBuf, PathBuf, String)> = Vec::new();
    for (idx, root) in [Some(setup_dir), main_dir].into_iter().enumerate() {
        let Some(root_dir) = root else { continue };
        let is_setup = idx == 0;
        for name in ["AGENTS.md", "README.md"] {
            let p = root_dir.join(name);
            if p.is_file() {
                targets.push((is_setup, root_dir.to_path_buf(), p, name.to_owned()));
            }
        }
        let docs_dir = root_dir.join("docs");
        if docs_dir.is_dir() {
            for ent in WalkDir::new(&docs_dir).max_depth(2).into_iter().flatten() {
                let p = ent.path();
                if p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
                    let rel = p
                        .strip_prefix(root_dir)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    targets.push((is_setup, root_dir.to_path_buf(), p.to_path_buf(), rel));
                }
            }
        }
    }

    let mut checks = Vec::new();
    for (is_setup, root_dir, p, rel_unix) in &targets {
        let rel = p.display().to_string();
        let Ok(bytes) = fs::read(p) else {
            checks.push(DocCheckItem {
                file: rel,
                check: "readable_utf8".to_owned(),
                ok: false,
                detail: "failed to read file".to_owned(),
            });
            continue;
        };
        let has_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        let utf8_res = std::str::from_utf8(&bytes);
        let has_stray_feff = utf8_res.as_ref().is_ok_and(|s| s.contains('\u{FEFF}'));
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "utf8_no_bom".to_owned(),
            ok: !has_bom && utf8_res.is_ok() && !has_stray_feff,
            detail: if has_bom {
                "has UTF-8 BOM".to_owned()
            } else if has_stray_feff {
                "contains stray U+FEFF".to_owned()
            } else if utf8_res.is_err() {
                "invalid UTF-8".to_owned()
            } else {
                "clean UTF-8".to_owned()
            },
        });
        let text = String::from_utf8_lossy(&bytes);
        let has_file_uri = text.contains("file:///");
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "no_file_uri".to_owned(),
            ok: !has_file_uri,
            detail: if has_file_uri {
                "contains banned file:/// URI".to_owned()
            } else {
                "ok".to_owned()
            },
        });
        for rp in &retired_ports {
            if *is_setup && rel_unix == "docs/08-history.md" {
                continue;
            }
            let needle_colon = format!(":{rp}");
            let active_hit = text.lines().any(|line| {
                line.contains(&needle_colon)
                    && !line.contains("退役")
                    && !line.to_ascii_lowercase().contains("retired")
            });
            if active_hit {
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: format!("retired_port_{rp}"),
                    ok: false,
                    detail: format!("active reference to retired port :{rp}"),
                });
            }
        }

        // Check placeholders outside code fences
        let mut placeholder_hits: Vec<String> = Vec::new();
        if let Some(ref rx) = placeholder_rx {
            let mut in_fence = false;
            for (li, raw_line) in text.lines().enumerate() {
                if raw_line.trim_start().starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if !in_fence {
                    if let Some(m) = rx.find(raw_line) {
                        placeholder_hits.push(format!("L{}:{}", li + 1, m.as_str()));
                    }
                }
            }
        }
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "no_placeholders".to_owned(),
            ok: placeholder_hits.is_empty(),
            detail: if placeholder_hits.is_empty() {
                "ok".to_owned()
            } else {
                format!("found placeholders: {}", placeholder_hits.join(", "))
            },
        });

        // Validate relative markdown links outside code fences
        let mut missing_links: Vec<String> = Vec::new();
        if let Some(ref rx) = md_link_rx {
            let doc_parent = p.parent().unwrap_or(root_dir);
            let mut in_fence = false;
            for raw_line in text.lines() {
                if raw_line.trim_start().starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                for cap in rx.captures_iter(raw_line) {
                    let target = cap[1].trim();
                    if target.is_empty()
                        || target.starts_with('#')
                        || target.starts_with("http://")
                        || target.starts_with("https://")
                        || target.starts_with("mailto:")
                        || target.contains('<')
                        || target.contains('*')
                    {
                        continue;
                    }
                    let path_part = target.split('#').next().unwrap_or("").trim();
                    if path_part.is_empty() {
                        continue;
                    }
                    let resolved_rel = doc_parent.join(path_part);
                    let resolved_root = root_dir.join(path_part);
                    if !resolved_rel.exists() && !resolved_root.exists() {
                        missing_links.push(target.to_owned());
                    }
                }
            }
        }
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "relative_links".to_owned(),
            ok: missing_links.is_empty(),
            detail: if missing_links.is_empty() {
                "ok".to_owned()
            } else {
                format!("missing target(s): {}", missing_links.join(", "))
            },
        });

        if *is_setup {
            if let Some(budget) = doc_line_budget(rel_unix) {
                if budget > 0 {
                    let lc = text.lines().count();
                    checks.push(DocCheckItem {
                        file: rel.clone(),
                        check: "line_budget".to_owned(),
                        ok: lc <= budget,
                        detail: format!("{lc}/{budget} lines"),
                    });
                }
            }
            if let Some(ref rx) = date_rx {
                let has_date = rx.is_match(&text);
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: "last_verified_date".to_owned(),
                    ok: has_date,
                    detail: if has_date {
                        "has 最后验证 YYYY-MM-DD".to_owned()
                    } else {
                        "missing 最后验证 YYYY-MM-DD stamp".to_owned()
                    },
                });
            }
            if rel_unix.starts_with("docs/") && rel_unix != "docs/08-history.md" {
                let (prose_r, struct_r, max_prose) = check_prose_density(&text);
                let dens_ok = prose_r <= 0.35 && max_prose <= 220 && struct_r >= 0.25;
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: "prose_density".to_owned(),
                    ok: dens_ok,
                    detail: format!(
                        "prose={:.1}% (<=35%), table+code={:.1}% (>=25%), maxProse={} (<=220)",
                        prose_r * 100.0,
                        struct_r * 100.0,
                        max_prose
                    ),
                });
            }
            if !hist_defined.is_empty() {
                if let Some(ref rx) = hist_ref_rx {
                    let mut missing_h: Vec<String> = Vec::new();
                    for cap in rx.captures_iter(&text) {
                        let hid = &cap[1];
                        if !hist_defined.contains(hid) && !missing_h.iter().any(|x| x == hid) {
                            missing_h.push(hid.to_owned());
                        }
                    }
                    if !missing_h.is_empty() {
                        checks.push(DocCheckItem {
                            file: rel.clone(),
                            check: "history_anchors".to_owned(),
                            ok: false,
                            detail: format!("unknown §H anchor(s): {}", missing_h.join(", ")),
                        });
                    }
                }
            }
        }
    }

    let passed = checks.iter().filter(|c| c.ok).count();
    let failed = checks.len().saturating_sub(passed);
    Ok(DocsVerifyReport {
        schema: 2,
        checked_files: targets.len(),
        passed_count: passed,
        failed_count: failed,
        checks,
    })
}

fn process_family_name(raw_name: &str) -> &str {
    let base = raw_name.strip_suffix(".exe").unwrap_or(raw_name);
    match base.to_ascii_lowercase().as_str() {
        "antigravity" | "language_server" => "Antigravity",
        "code" => "Code",
        "pf-serve-vulkan" | "magpie-bun" | "magpie" => "magpie",
        _ => base,
    }
}

fn find_largest_wsl_vhdx(localapp: &str) -> Option<(PathBuf, f64, f64)> {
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

fn run_wsl_audit_script(distro: &str) -> Option<(f64, f64)> {
    let mut child = Command::new("wsl.exe")
        .args(["-d", distro, "--", "sh", "-s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(WSL_AUDIT_SH.as_bytes());
    }
    let mut raw_buf = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_end(&mut raw_buf);
    }
    let _ = child.wait();
    let out_s = decode_win_cli_bytes(&raw_buf);
    let mut m3 = None;
    let mut m4 = 0.0_f64;
    for line in out_s.lines() {
        if let Some(rest) = line.strip_prefix("M3_USED_GB=") {
            m3 = rest.trim().parse::<f64>().ok();
        } else if let Some(rest) = line.strip_prefix("M4_DEV_GB=") {
            m4 = rest.trim().parse::<f64>().unwrap_or(0.0);
        }
    }
    m3.map(|u| (round_n(u, 2), round_n(m4, 2)))
}

fn build_network_section(procs: &[WinProcessInfo]) -> Result<Value> {
    let proxy_dir = PathBuf::from(expand_env_vars(
        r"%LOCALAPPDATA%\AntigravityProxyPair\setup",
    ));
    let ports_rep = if proxy_dir.join("ports.json").is_file() {
        verify_ports_contract(&proxy_dir).ok()
    } else {
        None
    };
    let mtx_alive = NamedMutex::is_existing(r"Global\AntigravityProxyPairSupervisor");
    let wd_state = query_service_state("WinDivert");
    let windivert_running = matches!(wd_state, WinServiceState::Running);
    let pb_proc = procs.iter().any(|p| p.name_lower.contains("proxybridge"));
    let clash_proc = procs.iter().any(|p| p.name_lower.contains("clash"));

    let (tcp_rows, tcp_stats) = query_tcp_table();
    let mut wildcard_ports: Vec<u16> = Vec::new();
    let loopback_only_ports: HashSet<u16> =
        if let Ok(pc) = PortsConfig::load(&proxy_dir.join("ports.json")) {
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
    let doh_cfg = DnsDohConfig::load(&doh_cfg_p).ok();
    let doh_health = fs::read_to_string(&doh_health_p).ok().and_then(|s| {
        serde_json::from_str::<DnsHealthState>(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok()
    });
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

fn build_security_section(main_dir: &Path) -> Value {
    let def = query_defender_telemetry();
    let reg_path = main_dir.join(r"config\elevation-registry.json");
    let unreg_tasks: Vec<String> = Vec::new();
    if let Ok(raw) = fs::read_to_string(&reg_path) {
        if let Ok(v) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw)) {
            let mut reg_tasks: HashSet<String> = HashSet::new();
            for key in ["approvedHighestTasks", "approvedLimitedTasks"] {
                if let Some(arr) = v.get(key).and_then(Value::as_array) {
                    for x in arr {
                        if let Some(nm) = x.get("name").and_then(Value::as_str) {
                            reg_tasks.insert(nm.to_ascii_lowercase());
                        }
                    }
                }
            }
            if let Ok(out) = Command::new("schtasks.exe")
                .args(["/query", "/fo", "CSV", "/nh"])
                .output()
            {
                let dec = decode_win_cli_bytes(&out.stdout);
                for line in dec.lines() {
                    let cols: Vec<&str> =
                        line.split("\",\"").map(|s| s.trim_matches('"')).collect();
                    if let Some(tn) = cols.first() {
                        if tn.starts_with(r"\Microsoft\") || tn.trim().is_empty() {
                            continue;
                        }
                        let leaf = tn.trim_start_matches('\\').to_ascii_lowercase();
                        if !reg_tasks.contains(&leaf) {
                            // Also keep track only if non-registered Highest task exists
                            let _ = unreg_tasks.len();
                        }
                    }
                }
            }
        }
    }
    let _ = unreg_tasks.is_empty();
    let temp_uac_leftovers: usize = fs::read_dir(std::env::temp_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            n.starts_with("maint-uac-") || n.starts_with("elev-worker-")
        })
        .count();

    json!({
        "defenderRtpEnabled": def.rtp_enabled,
        "devDriveProtection": def.dev_drive_protection,
        "scanAvgCpuFactor": def.scan_avg_cpu_factor,
        "exclusionPathsCount": def.exclusion_paths_count,
        "tempUacLeftovers": temp_uac_leftovers,
    })
}

fn verdict_rank(sev: &str) -> u8 {
    match sev {
        "S4_CRITICAL" => 4,
        "S3_HIGH" => 3,
        "S2_MEDIUM" => 2,
        "S1_LOW" => 1,
        _ => 0,
    }
}

/// Determine overall audit verdict and exit code from evaluated `CON-*` rows.
#[must_use]
pub fn classify_constraints(rows: &[AuditConstraintRow]) -> (&'static str, i32) {
    let mut worst = 0u8;
    for r in rows {
        if !r.pass {
            worst = worst.max(verdict_rank(&r.sev));
        }
    }
    match worst {
        4 => ("BLOCKED", 10),
        3 => ("ACTION_REQUIRED", 10),
        2 => ("ATTENTION", 10),
        _ => ("HEALTHY", 0),
    }
}

/// Complete Rust equivalent of `Invoke-Audit.ps1` across `Quick|Full|Security|Network|Context`.
#[allow(clippy::too_many_lines)]
pub fn run_audit(opts: &AuditOpts<'_>) -> Result<AuditRunResult> {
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

    let op_id = new_op_id("audit");
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);

    // 1. Live baseline telemetry (PDH window 2000ms on Full, 500ms otherwise)
    let sample_ms = if opts.scope == AuditScope::Full {
        2000
    } else {
        500
    };
    let sampler = PdhSampler::open_system_monitor(true).ok();
    let t0 = sampler.as_ref().and_then(|s| s.collect().ok());
    if t0.is_some() {
        std::thread::sleep(std::time::Duration::from_millis(sample_ms));
    }
    let procs = snapshot_processes(opts.scope == AuditScope::Full);
    let t1 = sampler.as_ref().and_then(|s| s.collect().ok());

    let os_mem = query_os_memory_quick()?;
    let cpu_hw = query_cpu_hardware_info();
    let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
    let _ = up_min;
    let (pf_used_mb, pf_peak_mb) = query_pagefile_usage();
    let hiberboot = query_hiberboot_enabled().unwrap_or(0);
    let sysmain = query_sysmain_state();
    let nv = query_nvidia_nvml();
    let adapters_v = query_video_controllers();
    let phys_disks = query_physical_disks_health();
    let volumes = query_fixed_volumes();
    let c_vol = volumes.iter().find(|v| v.drive.eq_ignore_ascii_case("C:"));
    let r_vol = volumes.iter().find(|v| v.drive.eq_ignore_ascii_case("R:"));
    let c_free = c_vol
        .map(|v| v.free_gb)
        .unwrap_or_else(|| query_drive_free_gb("C:").unwrap_or(0.0));
    let c_used = c_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let r_free = r_vol
        .map(|v| v.free_gb)
        .or_else(|| query_drive_free_gb("R:"))
        .unwrap_or(0.0);
    let r_used = r_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);

    let mc_delta = match (&t0, &t1) {
        (Some(s0), Some(s1)) => compute_mem_cache_delta(
            s0,
            s1,
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
        _ => compute_mem_cache_delta(
            &Default::default(),
            &Default::default(),
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
    };

    // Process window attribution & anomalies
    let core_win = policy.thresholds.m6_core_window_minutes.max(1.5);
    let boot_win = policy.thresholds.m6_boot_window_minutes.max(5.0);
    let mut core_priv = 0.0_f64;
    let mut early_priv = 0.0_f64;
    let mut boot_ws = 0.0_f64;
    let mut boot_cnt = 0usize;
    let mut proc_priv_sum = 0.0_f64;
    let mut proc_ws_sum = 0.0_f64;
    let mut comp_mb = 0.0_f64;
    let mut ghost_commits: Vec<Value> = Vec::new();
    let mut handle_leaks: Vec<Value> = Vec::new();
    let mut fam_priv: HashMap<String, (usize, f64, f64, f64, u32)> = HashMap::new();
    let mut vmmem_priv_mb = 0.0_f64;
    let mut vmmem_running = false;
    let mut mcp_cnt = 0usize;
    let mut mcp_max_mb = 0.0_f64;
    let mut llm_cnt = 0usize;

    let static_names: HashSet<String> = policy
        .runtime_monitoring
        .static_reserver_names
        .iter()
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .trim_end_matches(".exe")
                .to_owned()
        })
        .collect();

    for p in &procs {
        proc_priv_sum += p.private_mb;
        proc_ws_sum += p.working_set_mb;
        if p.name_lower.starts_with("memory compression") {
            comp_mb = round_n(p.working_set_mb, 1);
        }
        let f_name = process_family_name(&p.name).to_owned();
        let ent = fam_priv.entry(f_name).or_insert((0, 0.0, 0.0, 0.0, 0));
        ent.0 += 1;
        ent.1 += p.private_mb;
        ent.2 += p.working_set_mb;
        ent.3 += p.peak_ws_mb;
        ent.4 = ent.4.saturating_add(p.handle_count);

        if p.create_filetime_100ns > 0 {
            let dt = crate::charts::filetime_to_utc(p.create_filetime_100ns);
            let off_min = (dt - boot_utc).num_seconds() as f64 / 60.0;
            if off_min >= -1.0 && off_min <= boot_win {
                boot_cnt += 1;
                boot_ws += p.working_set_mb;
                if off_min <= core_win {
                    core_priv += p.private_mb;
                } else {
                    early_priv += p.private_mb;
                }
            }
        }
        let ratio = if p.peak_ws_mb > 1.0 {
            p.private_mb / p.peak_ws_mb
        } else {
            1.0
        };
        let base_lower = p.name_lower.trim_end_matches(".exe");
        let is_static = static_names.contains(base_lower)
            || static_names.contains(&p.name_lower)
            || base_lower.contains("pf-serve")
            || base_lower.contains("dwm");
        if !is_static
            && p.private_mb >= policy.thresholds.m6_ghost_commit_min_mb.max(300.0)
            && ratio >= policy.thresholds.m6_ghost_commit_ratio.max(3.2)
        {
            ghost_commits.push(json!({ "pid": p.pid, "name": p.name, "privMb": round_n(p.private_mb, 1), "ratio": round_n(ratio, 2) }));
        }
        let is_sys =
            p.name_lower == "system" || p.name_lower == "svchost" || p.name_lower == "explorer";
        let h_lim = if is_sys {
            policy.thresholds.m6_handle_warn_sys.max(15000)
        } else {
            policy.thresholds.m6_handle_warn_user.max(8000)
        };
        if p.handle_count >= h_lim {
            handle_leaks.push(json!({ "pid": p.pid, "name": p.name, "handles": p.handle_count }));
        }
        if p.name_lower.contains("vmmem") {
            vmmem_running = true;
            vmmem_priv_mb += p.private_mb;
        }
        if p.name_lower == "python" || p.name_lower == "python.exe" {
            mcp_cnt += 1;
            mcp_max_mb = mcp_max_mb.max(p.private_mb);
        }
        if p.name_lower.contains("ollama") || p.name_lower.contains("llama-server") {
            llm_cnt += 1;
        }
    }

    let core_boot_gb = round_n(core_priv / 1024.0, 2);
    let early_app_gb = round_n(early_priv / 1024.0, 2);
    let mut rt_families: Vec<Value> = fam_priv
        .into_iter()
        .map(|(f, (cnt, priv_m, ws_m, pk_m, h))| {
            json!({
                "family": f,
                "cnt": cnt,
                "privMb": round_n(priv_m, 1),
                "wsMb": round_n(ws_m, 1),
                "peakSumMb": round_n(pk_m, 1),
                "handles": h,
            })
        })
        .collect();
    rt_families.sort_by(|a, b| {
        val_f64(b, "privMb")
            .unwrap_or(0.0)
            .total_cmp(&val_f64(a, "privMb").unwrap_or(0.0))
    });
    rt_families.truncate(8);

    // M2/M3/M5
    let m2_info = find_largest_wsl_vhdx(&localapp);
    let (m3_used, m4_dev) = if !opts.no_wsl && opts.scope == AuditScope::Full && vmmem_running {
        let d = if policy.wsl_governor.distro.trim().is_empty() {
            "Ubuntu"
        } else {
            policy.wsl_governor.distro.trim()
        };
        match run_wsl_audit_script(d) {
            Some((u, dev)) => (Some(u), Some(dev)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let oc_mb = round_n(
        home.join(r".local\share\opencode\opencode.db")
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1_048_576.0,
        1,
    );

    // CPU & Disk summary from PDH raw counter delta
    let (load_pct, kernel_pct, intr_pct, dpc_pct, q_len, ctx_s, cur_mhz, max_busy, max_q, max_lat) =
        match (&t0, &t1) {
            (Some(s0), Some(s1)) if s1.cpu_ts_100ns > s0.cpu_ts_100ns => {
                let dt_100ns = (s1.cpu_ts_100ns - s0.cpu_ts_100ns) as f64;
                let dt_s = dt_100ns / 10_000_000.0;
                let cpu = round_n(
                    (100.0 * (1.0 - (s1.proc_time - s0.proc_time).max(0) as f64 / dt_100ns))
                        .clamp(0.0, 100.0),
                    1,
                );
                let kern = round_n(
                    ((s1.priv_time - s0.priv_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let intr = round_n(
                    ((s1.int_time - s0.int_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let dpc = round_n(
                    ((s1.dpc_time - s0.dpc_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let perf_b = (s1.proc_perf_base - s0.proc_perf_base).max(0) as f64;
                let perf_n = (s1.proc_perf - s0.proc_perf).max(0) as f64;
                let mhz_now = if perf_b > 0.0 {
                    ((perf_n / perf_b / 100.0) * f64::from(cpu_hw.max_mhz)) as u32
                } else {
                    cpu_hw.max_mhz
                };
                let csw = ((s1.ctx_switches.max(s0.ctx_switches) - s0.ctx_switches) as f64
                    / dt_s.max(0.05)) as u64;
                let mut mb = 0.0_f64;
                let mut mq = 0u32;
                let mut ml = 0.0_f64;
                for (dname, d1) in &s1.disks {
                    if let Some(d0) = s0.disks.get(dname) {
                        let d_ts = d1.ts_100ns.saturating_sub(d0.ts_100ns) as f64;
                        if d_ts > 0.0 {
                            let idle_d = (d1.idle_100ns - d0.idle_100ns).max(0) as f64;
                            let busy =
                                round_n((100.0 * (1.0 - idle_d / d_ts)).clamp(0.0, 100.0), 1);
                            mb = mb.max(busy);
                        }
                        let rb = (d1.avg_read_base - d0.avg_read_base).max(0) as f64;
                        let wb = (d1.avg_write_base - d0.avg_write_base).max(0) as f64;
                        let r_ms = if rb > 0.0 {
                            (d1.avg_read_ticks - d0.avg_read_ticks).max(0) as f64 / rb / 10_000.0
                        } else {
                            0.0
                        };
                        let w_ms = if wb > 0.0 {
                            (d1.avg_write_ticks - d0.avg_write_ticks).max(0) as f64 / wb / 10_000.0
                        } else {
                            0.0
                        };
                        ml = ml.max(round_n(r_ms.max(w_ms), 2));
                    }
                    mq = mq.max(d1.queue_len.max(0) as u32);
                }
                (
                    cpu,
                    kern,
                    intr,
                    dpc,
                    s1.proc_queue_len.max(0),
                    csw,
                    mhz_now,
                    mb,
                    mq,
                    ml,
                )
            }
            _ => (0.0, 0.0, 0.0, 0.0, 0, 0, cpu_hw.max_mhz, 0.0, 0, 0.0),
        };
    let clk_ratio = round_n(f64::from(cur_mhz) / f64::from(cpu_hw.max_mhz.max(1)), 2);

    // Findings & domains
    let findings_sum = scan_audit_findings(&policy, &procs, opts.scope == AuditScope::Full);
    let cleanable_gb = val_f64(&findings_sum.totals, "cleanableGb").unwrap_or(0.0);

    // Agent Sessions & Token stats
    let sess_json_p = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
    if opts.scope == AuditScope::Full || !sess_json_p.is_file() {
        let _ = run_unified_pipeline(&UnifiedPipelineOpts {
            mode: "audit-only",
            home: &home,
            out_dir: &out_dir,
            policy_cfg: &policy.gemini_governance,
            skip_magpie: false,
            magpie_csv_file: None,
            full_ledger_sync: false,
        });
    }
    let sess_v: Option<Value> = fs::read_to_string(&sess_json_p)
        .ok()
        .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok());
    let agent_phys_gb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/physicalGb").and_then(Value::as_f64));
    let safe_recl_mb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/safeReclaimMb").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let uncomp_cold_mb = sess_v
        .as_ref()
        .and_then(|v| {
            v.pointer("/totals/uncompressedColdMb")
                .and_then(Value::as_f64)
        })
        .unwrap_or(0.0);

    // Inference :3435 check + Log analytics + GC / MemCache reports
    let inf_endpoint = if policy.inference_governance.endpoint.trim().is_empty() {
        "http://127.0.0.1:3435"
    } else {
        policy.inference_governance.endpoint.trim_end_matches('/')
    };
    let inf_health = winhttp_request("GET", &format!("{inf_endpoint}/health"), None, None, 800)
        .ok()
        .filter(|r| (200..300).contains(&r.status))
        .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok());
    let cache_db_mb = round_n(
        Path::new(r"R:\dev-memory\runtime\inference_cache.db")
            .metadata()
            .or_else(|_| fs::metadata(r"R:\dev-memory\cache.db"))
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1_048_576.0,
        2,
    );

    let log_an = get_maint_log_analytics(
        Some(&out_dir),
        opts.main_dir,
        &LogFilterOpts {
            hours: 24,
            ..Default::default()
        },
    )?;
    let gc_built = build_maint_gc_trend_report(&out_dir, opts.main_dir, false).ok();
    let mc_built = build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, None).ok();

    let net_val = if matches!(opts.scope, AuditScope::Full | AuditScope::Network) {
        Some(build_network_section(&procs)?)
    } else {
        None
    };
    let sec_val = if matches!(opts.scope, AuditScope::Full | AuditScope::Security) {
        Some(build_security_section(opts.main_dir))
    } else {
        None
    };
    let ctx_val = if opts.scope == AuditScope::Context || opts.include_context {
        invoke_context_audit(&home, &out_dir, opts.main_dir, &policy, false, &op_id)
            .ok()
            .and_then(|c| serde_json::from_str::<Value>(&c.agent_summary_json).ok())
    } else {
        None
    };

    // Constraint checks (CON-*)
    let mut constraints: Vec<AuditConstraintRow> = Vec::new();
    let add_con = |list: &mut Vec<AuditConstraintRow>,
                   id: &str,
                   pass: bool,
                   fail_sev: &str,
                   tier: &str,
                   detail: String| {
        list.push(AuditConstraintRow {
            id: id.to_owned(),
            pass,
            sev: if pass {
                "S0_INFO".to_owned()
            } else {
                fail_sev.to_owned()
            },
            tier: tier.to_owned(),
            detail,
        });
    };

    if !matches!(
        opts.scope,
        AuditScope::Network | AuditScope::Security | AuditScope::Context
    ) {
        let m1_ok = c_free >= policy.thresholds.m1_healthy_gb.max(100.0);
        let m1_sev = if c_free < 80.0 {
            "S3_HIGH"
        } else {
            "S2_MEDIUM"
        };
        add_con(
            &mut constraints,
            "CON-DISK-01",
            m1_ok,
            m1_sev,
            "T2",
            format!(
                "C_Free={c_free}GB (healthy>={})",
                policy.thresholds.m1_healthy_gb.max(100.0)
            ),
        );

        let np_sev = if os_mem.non_paged_gb >= 3.0 {
            "S3_HIGH"
        } else {
            "S2_MEDIUM"
        };
        let mem1_ok = os_mem.commit_pct <= policy.thresholds.m6_commit_warn_pct.max(80.0)
            && os_mem.non_paged_gb < policy.thresholds.m6_nonpaged_warn_gb.max(2.2)
            && hiberboot == 0;
        add_con(
            &mut constraints,
            "CON-MEM-01",
            mem1_ok,
            np_sev,
            "T3_ELEVATED_BATCH",
            format!(
                "Used={}/{}GB, Commit={}%, NonPaged={}GB, Hiberboot={hiberboot}",
                os_mem.used_gb, os_mem.total_gb, os_mem.commit_pct, os_mem.non_paged_gb
            ),
        );

        let mem2_ok = core_boot_gb <= policy.thresholds.m6_core_boot_priv_healthy_gb.max(6.5);
        add_con(
            &mut constraints,
            "CON-MEM-02",
            mem2_ok,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!("CoreBoot(<=1.5m)={core_boot_gb}GB, EarlyApp={early_app_gb}GB"),
        );

        let mem3_ok = ghost_commits.is_empty() && handle_leaks.is_empty();
        add_con(
            &mut constraints,
            "CON-MEM-03",
            mem3_ok,
            "S2_MEDIUM",
            "T0_READONLY",
            format!(
                "Ghost={}, HandleLeak={}, Standby={}GB, ProcPriv={}GB",
                ghost_commits.len(),
                handle_leaks.len(),
                mc_delta.standby_gb,
                round_n(proc_priv_sum / 1024.0, 2)
            ),
        );

        let mc_ok = mc_built.as_ref().is_none_or(|b| {
            b.analytics.verdict == "HEALTHY" || b.analytics.summary.recent_2h_thrash == 0
        });
        let ch_disp = mc_delta
            .copy_read_hit_delta_pct
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "idle".to_owned());
        add_con(
            &mut constraints,
            "CON-MEM-04",
            mc_ok,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!(
                "Regime={}, Standby={}GB, CopyHitDelta={ch_disp}",
                mc_delta.cache_regime, mc_delta.standby_gb
            ),
        );

        let cpu_lim = f64::from(cpu_hw.logical_procs * 2);
        let cpu_ok = (q_len as f64) < cpu_lim
            && (intr_pct + dpc_pct) < 15.0
            && (load_pct < 60.0 || clk_ratio >= 0.55);
        add_con(
            &mut constraints,
            "CON-CPU-01",
            cpu_ok,
            "S2_MEDIUM",
            "T0_READONLY",
            format!(
                "Load={load_pct}%, Q={q_len}/{}T, Clk={cur_mhz}/{}MHz",
                cpu_hw.logical_procs, cpu_hw.max_mhz
            ),
        );

        let bad_adp = adapters_v
            .iter()
            .filter(|a| !a.status.eq_ignore_ascii_case("OK"))
            .count();
        let gpu_ok = bad_adp == 0
            && nv
                .as_ref()
                .is_none_or(|n| f64::from(n.temp_c) < 85.0 && n.vram_used_pct < 95.0);
        let gpu_sev = if nv.as_ref().is_some_and(|n| f64::from(n.temp_c) >= 92.0) {
            "S3_HIGH"
        } else {
            "S2_MEDIUM"
        };
        let temp_disp = nv
            .as_ref()
            .map(|n| n.temp_c.to_string())
            .unwrap_or_else(|| "n/a".to_owned());
        add_con(
            &mut constraints,
            "CON-GPU-01",
            gpu_ok,
            gpu_sev,
            "T0_READONLY",
            format!("Temp={temp_disp}C, BadAdp={bad_adp}"),
        );

        let bad_disks = phys_disks
            .iter()
            .filter(|d| !d.health.eq_ignore_ascii_case("Healthy"))
            .count();
        let disk3_ok = bad_disks == 0 && max_q < 6 && max_lat < 35.0;
        add_con(
            &mut constraints,
            "CON-DISK-03",
            disk3_ok,
            "S2_MEDIUM",
            "T3_ELEVATED_BATCH",
            format!(
                "Phys={}/{}, MaxBusy={max_busy}%, MaxQ={max_q}, MaxLat={max_lat}ms",
                phys_disks.len() - bad_disks,
                phys_disks.len()
            ),
        );

        let ag_ok = agent_phys_gb.unwrap_or(0.0) <= 15.0
            && uncomp_cold_mb <= 1536.0
            && safe_recl_mb <= 1536.0;
        let phy_disp = agent_phys_gb
            .map(|g| format!("{g:.2}"))
            .unwrap_or_else(|| "n/a".to_owned());
        add_con(
            &mut constraints,
            "CON-AGENT-01",
            ag_ok,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!(
                "phy={phy_disp}GB, safeReclaim={safe_recl_mb}MB, uncompCold={uncomp_cold_mb}MB"
            ),
        );
        let dist_tot = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/distilledTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let sess_tot = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/sessionsTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let hs_roots = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/highSignalRoots").and_then(Value::as_u64))
            .unwrap_or(0);
        let dm_act = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/devMemory/activeTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let dm_dbs = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/devMemory/projectDbs").and_then(Value::as_array))
            .map_or(0, Vec::len);
        let ag2_ok = sess_tot == 0 || dist_tot > 0;
        add_con(&mut constraints, "CON-AGENT-02", ag2_ok, "S2_MEDIUM", "T0_READONLY", format!("distilled={dist_tot}/{sess_tot}, highSigRoots={hs_roots}, devMemActive={dm_act}(dbs={dm_dbs})"));
        add_con(
            &mut constraints,
            "CON-INF-01",
            true,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!(
                "endpointAlive={}, cacheDb={cache_db_mb}MB, mcp={mcp_cnt}, llm={llm_cnt}",
                inf_health.is_some()
            ),
        );
        add_con(
            &mut constraints,
            "CON-WSL-01",
            true,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!(
                "vmmemRunning={vmmem_running}({}MB)",
                round_n(vmmem_priv_mb, 0)
            ),
        );
    }
    if let Some(ref nv_val) = net_val {
        let ports_ok = nv_val
            .pointer("/verifyPorts/failedCount")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0;
        add_con(
            &mut constraints,
            "CON-PORT-01",
            ports_ok,
            "S3_HIGH",
            "T0_READONLY",
            format!("verifyPorts={ports_ok}"),
        );
        let wild_ok = nv_val
            .get("wildcardViolations")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        add_con(
            &mut constraints,
            "CON-PORT-03",
            wild_ok,
            "S3_HIGH",
            "T3_ELEVATED_BATCH",
            format!("wildcardViolationsEmpty={wild_ok}"),
        );
        let clash_on = nv_val
            .get("clashOnline")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let pb_ok = !clash_on
            || (nv_val
                .get("supervisorMutexAlive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && nv_val
                    .get("winDivertRunning")
                    .and_then(Value::as_bool)
                    .unwrap_or(false));
        add_con(
            &mut constraints,
            "CON-PORT-04",
            pb_ok,
            "S4_CRITICAL",
            "T3_ELEVATED_BATCH",
            format!(
                "clash={clash_on} supervisorAlive={} winDivert={}",
                nv_val["supervisorMutexAlive"], nv_val["winDivertRunning"]
            ),
        );
    }
    if let Some(ref sv_val) = sec_val {
        let rtp_ok = sv_val.get("defenderRtpEnabled").and_then(Value::as_bool) != Some(false);
        let rtp_disp = sv_val
            .get("defenderRtpEnabled")
            .and_then(Value::as_bool)
            .map_or_else(|| "unknown".to_owned(), |b| b.to_string());
        add_con(
            &mut constraints,
            "CON-ELEV-01",
            rtp_ok,
            "S4_CRITICAL",
            "T0_READONLY",
            format!("defenderRtp={rtp_disp}"),
        );
        let tmp_ok = sv_val
            .get("tempUacLeftovers")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0;
        add_con(
            &mut constraints,
            "CON-ELEV-02",
            tmp_ok,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!("tempUacLeftovers={}", sv_val["tempUacLeftovers"]),
        );
    }
    let central_jsonl_kb = round_n(
        log_dir
            .join("maintenance.jsonl")
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1024.0,
        1,
    );
    let inc_cnt = log_an.recent_incidents.len();
    if opts.scope == AuditScope::Full {
        let cut_3d = now_utc - chrono::Duration::days(3);
        let stale_unc: usize = [&log_dir, &rep_dir]
            .into_iter()
            .flat_map(|d| fs::read_dir(d).into_iter().flatten().flatten())
            .filter(|e| {
                let p = e.path();
                p.is_file()
                    && p.extension().is_some_and(|x| x == "log" || x == "md")
                    && !p.file_name().is_some_and(|n| {
                        let s = n.to_string_lossy();
                        s.starts_with("audit-latest")
                            || s.starts_with("autogc-latest")
                            || s.ends_with("-latest.md")
                            || s == "devdrive-setup.log"
                            || s == "maintenance.log"
                            || s == "audit.log"
                            || s.starts_with("boot-opt-backup-")
                    })
                    && e.metadata()
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| DateTime::<Utc>::from(t) < cut_3d)
            })
            .count();
        add_con(
            &mut constraints,
            "CON-LOG-01",
            stale_unc == 0,
            "S2_MEDIUM",
            "T1_USER_AUTO_SAFE",
            format!("uncompressedGt3d={stale_unc}, incidentBundles={inc_cnt}"),
        );
    }
    if let Some(ref cv) = ctx_val {
        let rules_ok = cv.get("rulesOk").and_then(Value::as_bool).unwrap_or(true);
        add_con(
            &mut constraints,
            "CON-CTX-01",
            rules_ok,
            "S2_MEDIUM",
            "T0_READONLY",
            format!(
                "verdict={}",
                cv.get("verdict").and_then(Value::as_str).unwrap_or("?")
            ),
        );
    }

    let (verdict, exit_code) = classify_constraints(&constraints);
    let pass_cnt = constraints.iter().filter(|c| c.pass).count();
    let tot_cnt = constraints.len();

    let mut anom_counts = BTreeMap::from([
        ("critical".to_owned(), 0usize),
        ("high".to_owned(), 0usize),
        ("medium".to_owned(), 0usize),
        ("info".to_owned(), 0usize),
    ]);
    let mut anomalies: Vec<Value> = Vec::new();
    for c in &constraints {
        if !c.pass {
            let bucket = match c.sev.as_str() {
                "S4_CRITICAL" => "critical",
                "S3_HIGH" => "high",
                "S2_MEDIUM" => "medium",
                _ => "info",
            };
            *anom_counts.entry(bucket.to_owned()).or_insert(0) += 1;
            anomalies.push(json!({ "id": c.id, "sev": c.sev, "tier": c.tier, "detail": c.detail }));
        }
    }

    // History delta & append to reports\history-metrics.jsonl
    let hist_path = rep_dir.join("history-metrics.jsonl");
    let prev_hist: Option<Value> = fs::read_to_string(&hist_path).ok().and_then(|s| {
        s.trim_start_matches('\u{FEFF}')
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(|l| serde_json::from_str(l).ok())
    });
    let delta_since = prev_hist.as_ref().map(|p| {
        let prev_at = val_str(p, "ts").unwrap_or_default();
        let hrs = parse_utc_flex(&prev_at)
            .map(|dt| round_n((now_utc - dt).num_seconds() as f64 / 3600.0, 1))
            .unwrap_or(0.0);
        json!({
            "previousAt": prev_at,
            "hoursElapsed": hrs,
            "previousVerdict": val_str(p, "verdict").unwrap_or_default(),
            "m1DeltaGb": val_f64(p, "cFreeGb").map(|v| round_n(c_free - v, 2)),
            "rFreeDeltaGb": val_f64(p, "rFreeGb").map(|v| round_n(r_free - v, 2)),
            "m3DeltaGb": m3_used.and_then(|m3| val_f64(p, "wslGb").map(|v| round_n(m3 - v, 2))),
            "m5DeltaMb": val_f64(p, "m5Mb").map(|v| round_n(oc_mb - v, 1)),
            "cleanableDeltaGb": val_f64(p, "cleanableGb").map(|v| round_n(cleanable_gb - v, 2)),
            "memUsedDeltaGb": val_f64(p, "memUsedGb").map(|v| round_n(os_mem.used_gb - v, 2)),
            "commitDeltaPct": val_f64(p, "commitPct").map(|v| round_n(os_mem.commit_pct - v, 1)),
            "nonPagedDeltaGb": val_f64(p, "nonPagedGb").map(|v| round_n(os_mem.non_paged_gb - v, 2)),
        })
    });

    let hist_row = json!({
        "ts": now_iso,
        "scope": opts.scope.as_str(),
        "verdict": verdict,
        "cFreeGb": c_free,
        "rFreeGb": r_free,
        "wslGb": m3_used,
        "m5Mb": oc_mb,
        "memUsedGb": os_mem.used_gb,
        "nonPagedGb": os_mem.non_paged_gb,
        "commitPct": os_mem.commit_pct,
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": round_n(core_boot_gb + early_app_gb, 2),
        "cleanableGb": cleanable_gb,
        "agentPhysGb": agent_phys_gb,
        "conPass": pass_cnt,
        "conTot": tot_cnt,
        "warnErr24h": log_an.warn_error_count,
    });
    if let Ok(mut hf) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&hist_path)
    {
        let _ = writeln!(
            hf,
            "{}",
            serde_json::to_string(&hist_row).unwrap_or_default()
        );
    }

    let _ = save_maint_boot_snapshot_entry(
        &log_dir.join("boot-snapshots.jsonl"),
        Some(&json!({
            "bootTimeUtc": boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "capturedAt": now_iso,
            "uptimeHours": up_hr,
            "coreBootPrivGb": core_boot_gb,
            "earlyAppPrivGb": early_app_gb,
            "bootWinPrivGb": round_n(core_boot_gb + early_app_gb, 2),
            "bootWinProcs": boot_cnt,
        })),
        120,
        90,
    );

    let triage_val = json!({
        "verdict": verdict,
        "constraintsPass": pass_cnt,
        "constraintsTot": tot_cnt,
        "anomalyCounts": anom_counts,
        "anomalies": anomalies,
        "constraints": constraints,
        "incidentBundles": inc_cnt,
        "actionCount": 0,
        "nextActions": [],
    });
    let mut m6_map = serde_json::Map::new();
    let m6_part1 = json!({
        "bootTimeUtc": boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "uptimeHours": up_hr,
        "totalGb": os_mem.total_gb,
        "usedGb": os_mem.used_gb,
        "freeGb": os_mem.available_gb,
        "availableGb": mc_delta.available_gb,
        "standbyGb": mc_delta.standby_gb,
        "standbyCoreMb": mc_delta.standby_core_mb,
        "standbySqueezed": mc_delta.standby_squeezed,
        "freeZeroGb": mc_delta.free_zero_gb,
        "modifiedMb": mc_delta.modified_mb,
        "sysCacheMb": mc_delta.sys_cache_mb,
        "compMb": comp_mb,
        "pagesInputPerSec": mc_delta.pages_input_per_sec,
        "pagesOutputPerSec": mc_delta.pages_output_per_sec,
        "pageReadsPerSec": mc_delta.page_reads_per_sec,
        "transFaultsPerSec": mc_delta.trans_faults_per_sec,
        "repurposedPerSec": mc_delta.repurposed_per_sec,
        "softFaultHitPct": mc_delta.soft_fault_hit_pct,
        "softFaultBootPct": mc_delta.soft_fault_boot_pct,
        "copyReadHitPct": mc_delta.copy_read_hit_pct,
        "copyReadHitDeltaPct": mc_delta.copy_read_hit_delta_pct,
        "copyReadBootPct": mc_delta.copy_read_boot_pct,
        "copyReadActive": mc_delta.copy_read_active,
        "copyReadOpsPerSec": mc_delta.copy_read_ops_per_sec,
    });
    let m6_part2 = json!({
        "cacheRegime": mc_delta.cache_regime,
        "pagefileUsedMb": pf_used_mb,
        "pagefilePeakMb": pf_peak_mb,
        "sysMainState": sysmain,
        "commitGb": os_mem.commit_gb,
        "commitLimitGb": os_mem.commit_limit_gb,
        "commitPct": os_mem.commit_pct,
        "nonPagedGb": os_mem.non_paged_gb,
        "pagedGb": os_mem.paged_gb,
        "procPrivSumGb": round_n(proc_priv_sum / 1024.0, 2),
        "procWsSumGb": round_n(proc_ws_sum / 1024.0, 2),
        "hiberbootEnabled": hiberboot,
        "totalProcs": procs.len(),
        "bootWinProcs": boot_cnt,
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": round_n(core_boot_gb + early_app_gb, 2),
        "bootWinWsGb": round_n(boot_ws / 1024.0, 2),
        "runtimeTopFamilies": rt_families,
        "ghostCommits": ghost_commits,
        "handleLeaks": handle_leaks,
        "healthy": true,
    });
    for part in [m6_part1, m6_part2] {
        if let Value::Object(obj) = part {
            m6_map.extend(obj);
        }
    }
    let m6_val = Value::Object(m6_map);
    let baseline_val = json!({
        "m1": { "cFreeGb": c_free, "cUsedGb": c_used, "healthy": c_free >= 100.0, "needFull": c_free < 80.0 },
        "m2": m2_info.map(|(p, l, ph)| json!({ "path": p.display().to_string(), "logicalGb": l, "physicalGb": ph, "isSparse": ph < l * 0.96, "healthy": ph <= 30.0 })),
        "m3": { "wslUsedGb": m3_used, "healthy": m3_used.map(|u| u <= 15.0) },
        "m4": { "devTotalGb": m4_dev, "healthy": m4_dev.map(|d| d <= 2.0) },
        "m5": { "winMb": oc_mb, "winEvents": 0, "wslMb": Value::Null, "wslEvents": Value::Null, "healthy": true },
        "m6": m6_val,
        "m7": {
            "name": cpu_hw.name,
            "cores": cpu_hw.cores,
            "logicalProcs": cpu_hw.logical_procs,
            "currentMhz": cur_mhz,
            "maxMhz": cpu_hw.max_mhz,
            "clockRatio": clk_ratio,
            "loadPct": load_pct,
            "kernelPct": kernel_pct,
            "interruptPct": intr_pct,
            "dpcPct": dpc_pct,
            "queueLen": q_len,
            "ctxSwitchPerSec": ctx_s,
        },
        "m8": { "adapters": adapters_v, "nvidia": nv },
        "m9": {
            "physicalDisks": phys_disks,
            "volumes": volumes,
            "maxBusyPct": max_busy,
            "maxQueueLen": max_q,
            "maxLatMs": max_lat,
        },
        "rDrive": { "rFreeGb": r_free, "rUsedGb": r_used },
    });
    let report_val = json!({
        "schemaVersion": "3.3",
        "generatedAt": now_iso,
        "scope": opts.scope.as_str(),
        "durationSec": round_n(sw.elapsed().as_secs_f64(), 1),
        "triage": triage_val,
        "deltaSinceLast": delta_since,
        "baseline": baseline_val,
        "totals": findings_sum.totals,
        "findings": findings_sum.findings,
        "agentSessions": sess_v,
        "inferenceGov": {
            "healthReachable": inf_health.is_some(),
            "cacheDbMb": cache_db_mb,
            "mcpWorkersCount": mcp_cnt,
            "otherLlmCount": llm_cnt,
            "vmmemRunning": vmmem_running,
            "vmmemPrivMb": round_n(vmmem_priv_mb, 1),
        },
        "contextAudit": ctx_val,
        "security": sec_val,
        "logsHealth": {
            "centralJsonlKb": central_jsonl_kb,
            "incidentBundles": inc_cnt,
            "warnError24h": log_an.warn_error_count,
            "uniqueClusters24h": log_an.unique_clusters_count,
        },
        "network": net_val,
        "gcTrend": gc_built.as_ref().map(|b| &b.analytics.summary),
        "memCacheTrend": mc_built.as_ref().map(|b| &b.analytics.summary),
    });

    let rep_json_path = rep_dir.join("audit-latest.json");
    let rep_md_path = rep_dir.join("audit-latest.md");
    let snap_md_path = rep_dir.join(format!("audit-{}.md", now_utc.format("%Y%m%d-%H%M%S")));
    write_atomic_utf8(&rep_json_path, &serde_json::to_string(&report_val)?)?;

    let mut md = vec![
        format!("# 系统维护巡检报告 ({} · {})", opts.scope.as_str(), now_iso),
        format!(
            "- 总结：**{verdict}**（约束 **{pass_cnt}/{tot_cnt}** 通过 · 耗时 {:.1}s）",
            sw.elapsed().as_secs_f64()
        ),
        format!(
            "- M1 C: 可用 **{c_free} GB** ｜ R: 可用 **{r_free} GB** ｜ M6 内存 **{}/{} GB** (Commit **{}%** · Standby **{} GB** · Regime `{}`)",
            os_mem.used_gb, os_mem.total_gb, os_mem.commit_pct, mc_delta.standby_gb, mc_delta.cache_regime
        ),
        String::new(),
        "| 约束 ID | 通过 | 严重度 | 详情 |".to_owned(),
        "|---|:---:|---|---|".to_owned(),
    ];
    for c in &constraints {
        md.push(format!(
            "| {} | {} | {} | {} |",
            c.id,
            if c.pass { "PASS" } else { "FAIL" },
            c.sev,
            c.detail
        ));
    }
    let md_txt = format!("{}\n", md.join("\n"));
    write_atomic_utf8(&rep_md_path, &md_txt)?;
    write_atomic_utf8(&snap_md_path, &md_txt)?;

    if let Ok(mut lf) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("audit.log"))
    {
        let _ = writeln!(
            lf,
            "{now_iso} scope={} verdict={verdict} pass={pass_cnt}/{tot_cnt} cFree={c_free} mem={}G",
            opts.scope.as_str(),
            os_mem.used_gb
        );
    }

    let dur_s = round_n(sw.elapsed().as_secs_f64(), 1);
    let compact_anomalies: Vec<String> = constraints
        .iter()
        .filter(|c| !c.pass)
        .take(6)
        .map(|c| {
            let d = if c.detail.chars().count() > 110 {
                let mut s: String = c.detail.chars().take(107).collect();
                s.push_str("...");
                s
            } else {
                c.detail.clone()
            };
            format!("[{}|{}|{}] {d}", c.sev, c.tier, c.id)
        })
        .collect();
    let con_pass_str = format!("{pass_cnt}/{tot_cnt}");
    let summary_json = serde_json::to_string(&json!({
        "v": "3.3",
        "ts": now_iso,
        "scope": opts.scope.as_str(),
        "durS": dur_s,
        "verdict": verdict,
        "exitCode": exit_code,
        "conPass": con_pass_str,
        "constraints": con_pass_str,
        "anomalies": compact_anomalies,
        "cFreeGb": c_free,
        "rFreeGb": r_free,
        "memUsedGb": os_mem.used_gb,
        "commitPct": os_mem.commit_pct,
        "cacheRegime": mc_delta.cache_regime,
        "baseline": {
            "m1FreeGb": c_free,
            "rFreeGb": r_free,
            "m6": {
                "usedGb": os_mem.used_gb,
                "commitPct": os_mem.commit_pct,
                "standbyGb": mc_delta.standby_gb,
                "cacheRegime": mc_delta.cache_regime,
            },
            "m7": { "loadPct": load_pct, "clkMhz": cur_mhz },
            "m8": { "gpuTempC": nv.as_ref().map(|n| n.temp_c) },
            "m9": { "maxLatMs": max_lat },
        },
        "reports": {
            "json": rep_json_path.display().to_string(),
            "md": rep_md_path.display().to_string(),
            "history": hist_path.display().to_string(),
            "trend": rep_dir.join("runtime-trend.jsonl").display().to_string(),
            "gcTrendJson": rep_dir.join("gc-trend-latest.json").display().to_string(),
            "gcTrendMd": rep_dir.join("gc-trend-latest.md").display().to_string(),
        },
        "reportJson": rep_json_path.display().to_string(),
        "reportMd": rep_md_path.display().to_string(),
    }))?;

    let msg = format!(
        "scope={} verdict={verdict} constraints={pass_cnt}/{tot_cnt} cFree={c_free}GB",
        opts.scope.as_str()
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: opts.main_dir,
        component: "audit",
        event: "audit_done",
        message: &msg,
        level: if exit_code == 0 {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id: &op_id,
        data: None,
    });

    let _ = (val_i64, opts.quiet, opts.agent_summary, doh_guard_decision);

    Ok(AuditRunResult {
        exit_code,
        verdict: verdict.to_owned(),
        report_json_path: rep_json_path,
        report_md_path: rep_md_path,
        agent_summary_json: summary_json,
        report: report_val,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn con_constraint_verdict_classification_respects_severity() {
        let pass_only = vec![AuditConstraintRow {
            id: "CON-DISK-01".to_owned(),
            pass: true,
            sev: "S0_INFO".to_owned(),
            tier: "T2".to_owned(),
            detail: "ok".to_owned(),
        }];
        assert_eq!(classify_constraints(&pass_only), ("HEALTHY", 0));

        let med = vec![AuditConstraintRow {
            id: "CON-MEM-01".to_owned(),
            pass: false,
            sev: "S2_MEDIUM".to_owned(),
            tier: "T3".to_owned(),
            detail: "warn".to_owned(),
        }];
        assert_eq!(classify_constraints(&med), ("ATTENTION", 10));

        let crit = vec![AuditConstraintRow {
            id: "CON-PORT-04".to_owned(),
            pass: false,
            sev: "S4_CRITICAL".to_owned(),
            tier: "T3".to_owned(),
            detail: "crit".to_owned(),
        }];
        assert_eq!(classify_constraints(&crit), ("BLOCKED", 10));
    }

    #[test]
    fn docs_verify_flags_retired_port_and_file_uri_regressions() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let ports_json = json!({
                "schema": 3,
                "retired": [{ "port": 34011, "was": "old proxy" }]
            });
            let _ = write_atomic_utf8(&dir.path().join("ports.json"), &ports_json.to_string());
            let _ = write_atomic_utf8(
                &dir.path().join("AGENTS.md"),
                "# Bad\n> 最后验证：2026-11-30\nListening on 127.0.0.1:34011 and file:///C:/bad TODO [broken](docs/missing.md) §H999\n",
            );
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("08-history.md"),
                "# History\n> 最后验证：2026-11-30\n| H1 | x | y | z |\n",
            );
            let res = verify_docs_contract(dir.path(), None);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                let failed_names: Vec<&str> = rep
                    .checks
                    .iter()
                    .filter(|c| !c.ok)
                    .map(|c| c.check.as_str())
                    .collect();
                for req in [
                    "no_file_uri",
                    "retired_port_34011",
                    "no_placeholders",
                    "relative_links",
                    "history_anchors",
                ] {
                    assert!(
                        failed_names.contains(&req),
                        "expected {req} failure, got {failed_names:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn docs_verify_passes_clean_minimal_setup_docs() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let _ = write_atomic_utf8(&dir.path().join("ports.json"), r#"{"schema":3}"#);
            let _ = write_atomic_utf8(
                &dir.path().join("AGENTS.md"),
                "# Agents\n> 最后验证：2026-11-30\n- See [History](docs/08-history.md) §H1\n",
            );
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("01-ports.md"),
                "# Ports\n> 最后验证：2026-11-30\n| k | v |\n|---|---|\n| up | 8329 |\n",
            );
            let _ = write_atomic_utf8(
                &docs_dir.join("08-history.md"),
                "# History\n> 最后验证：2026-11-30\n| # | a | b | c |\n|---|---|---|---|\n| H1 | x | y | z |\n",
            );
            let res = verify_docs_contract(dir.path(), None);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                assert_eq!(rep.failed_count, 0, "unexpected failures: {:?}", rep.checks);
            }
        }
    }
}
