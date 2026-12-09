use crate::discovery::build_live_normalized_port_map;
use maint_core::config::{
    expand_env_vars, DnsHealthState, NormalizedPortSummary, Policy, ScheduledTaskTemplateSpec,
};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_win32::doh::{verify_ports_contract_with_tcp, PortsVerifyReport};
use maint_win32::filesystem_ntfs::get_physical_file_size;
use maint_win32::memory_pdh::ProcessTableSoA;
use maint_win32::network_win::{
    discover_active_proxy_runtime, probe_proxy_hygiene, query_active_adapters, query_service_state,
    query_tcp_table, read_cascade_proxy_state, ActiveProxyRuntime, ProxyHygieneReport,
    WinServiceState,
};
use maint_win32::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use maint_win32::sync::NamedMutex;
use maint_win32::sys_info::query_defender_telemetry;
use maint_win32::tz_lookup::{
    probe_toolchain_timezone, read_env_tz_baseline, ToolchainTzProbeReport,
};
use maint_win32::win_tasks::{
    query_user_and_custom_tasks, resolve_catalog_templates, ScheduledTaskInfo, TaskRunState,
};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Serialize)]
struct TcpSocketsSummary {
    total: usize,
    listen: usize,
    established: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkSectionReport {
    supervisor_mutex_alive: bool,
    proxy_bridge_running: bool,
    proxy_bridge_expected: bool,
    win_divert_state: String,
    win_divert_running: bool,
    proxy_online: bool,
    wildcard_violations: Vec<u16>,
    tcp_sockets: TcpSocketsSummary,
    verify_ports: Option<PortsVerifyReport>,
    doh_configured: bool,
    doh_failures: u32,
    primary_ipv4_dns: Vec<String>,
    proxy_hygiene: ProxyHygieneReport,
    normalized_ports: NormalizedPortSummary,
    active_proxy_runtime: ActiveProxyRuntime,
    toolchain_tz_probe: ToolchainTzProbeReport,
}
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use std::fs;
use std::path::{Path, PathBuf};

const WSL_AUDIT_SH: &str = include_str!("../wsl_audit.sh");

pub(crate) fn discover_host_vhdx_and_largest_wsl(
    localapp: &str,
) -> (Vec<Value>, Option<(PathBuf, f64, f64)>) {
    let mut seen = FastHashSet::default();
    let mut out: Vec<(u64, Value)> = Vec::new();
    let mut best_wsl: Option<(PathBuf, u64, u64)> = None;
    let mut inspect_file = |kind: &str, p: PathBuf, track_best_wsl: bool| {
        if !p.is_file() {
            return;
        }
        let key = p.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let log_b = p.metadata().map(|m| m.len()).unwrap_or(0);
        let phy_b = get_physical_file_size(&p).unwrap_or(log_b);
        if track_best_wsl && best_wsl.as_ref().is_none_or(|b| log_b > b.1) {
            best_wsl = Some((p.clone(), log_b, phy_b));
        }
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
        inspect_file(kind, base.join(rel), false);
    }
    for (kind, sub, depth, track_best) in [
        ("wsl2", "wsl", 3usize, true),
        ("wsl_store_pkg", "Packages", 3usize, true),
    ] {
        let root = base.join(sub);
        if root.is_dir() {
            struct VhdxWalkSink {
                out: std::sync::Mutex<Vec<PathBuf>>,
            }
            impl DirVisitSink for VhdxWalkSink {
                type Local = Vec<PathBuf>;
                fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                    use std::os::windows::ffi::OsStringExt;
                    let nm = std::ffi::OsString::from_wide(entry.name_u16);
                    if nm.to_string_lossy().eq_ignore_ascii_case("ext4.vhdx") {
                        local.push(entry.parent_dir.join(nm));
                    }
                }
                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for l in locals {
                            g.extend(l);
                        }
                    }
                }
            }
            let sink = VhdxWalkSink {
                out: std::sync::Mutex::new(Vec::new()),
            };
            walk_kernel_tree_with(
                &root,
                KernelDirScanOpts {
                    max_depth: Some(depth.saturating_sub(1)),
                    ..Default::default()
                },
                1,
                false,
                &sink,
            );
            if let Ok(files) = sink.out.into_inner() {
                for p in files {
                    inspect_file(kind, p, track_best);
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    let largest_wsl = best_wsl.map(|(p, l, ph)| {
        (
            p,
            round_n(l as f64 / 1_073_741_824.0, 2),
            round_n(ph as f64 / 1_073_741_824.0, 2),
        )
    });
    (out.into_iter().map(|(_, v)| v).collect(), largest_wsl)
}

#[cfg(test)]
pub(super) fn discover_host_vhdx_footprints(localapp: &str) -> Vec<Value> {
    discover_host_vhdx_and_largest_wsl(localapp).0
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

/// Parse pipe- and newline-delimited metrics emitted by `wsl_audit.sh`.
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
                    "WSL_USED_GB" => {
                        if let Ok(parsed) = val_clean.parse::<f64>() {
                            used_gb = Some(round_n(parsed, 2));
                        }
                    }
                    "DEV_BYTES" => {
                        if let Ok(bytes) = v.trim().parse::<f64>() {
                            dev_gb = round_n(bytes / 1_073_741_824.0, 2);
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

pub(super) fn build_quick_network_section(policy: &Policy, out_dir: &Path) -> Value {
    let cascade_marker_active = read_cascade_proxy_state(
        &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
    )
    .is_some_and(|st| st.cascade_owned);
    let wsl_script = policy.network_profile.resolved_wsl_proxy_script();
    let proxy_hygiene = probe_proxy_hygiene(
        policy.network_profile.enabled,
        wsl_script,
        cascade_marker_active,
        None,
    );
    let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
    let expected_exit_iana = read_env_tz_baseline(&baseline_p)
        .filter(|b| b.override_active)
        .and_then(|b| b.managed_exit_iana);
    let wsl_tz_file = policy
        .resolved_proxy_setup_dir()
        .join(maint_core::config::catalog::DIR_ARCHIVE)
        .join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
    let tz_probe = probe_toolchain_timezone(
        expected_exit_iana.as_deref(),
        Some(&baseline_p),
        Some(&wsl_tz_file),
    );
    json!({
        "skipped": true,
        "quickHygieneOnly": true,
        "reason": "scope=Quick (proxyHygiene)",
        "proxyHygiene": proxy_hygiene,
        "toolchainTzProbe": tz_probe
    })
}

pub(super) fn build_network_section(
    policy: &Policy,
    procs: &ProcessTableSoA,
    out_dir: &Path,
) -> Result<Value> {
    let proxy_dir = policy.resolved_proxy_setup_dir();
    let ports_path = proxy_dir.join(maint_core::config::catalog::FILE_PORTS_JSON);
    let cascade_marker_active = read_cascade_proxy_state(
        &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
    )
    .is_some_and(|st| st.cascade_owned);
    let wsl_script = policy.network_profile.resolved_wsl_proxy_script();
    let (tcp_rows, tcp_stats) = query_tcp_table();
    let listening_ports: std::collections::HashSet<u16> = tcp_rows
        .iter()
        .filter(|r| r.state == 2 && r.local_port > 0)
        .map(|r| r.local_port)
        .collect();
    let ports_cfg_opt = ports_path
        .is_file()
        .then(|| maint_core::cached_ports_config(&ports_path).ok())
        .flatten();
    let normalized_ports =
        build_live_normalized_port_map(ports_cfg_opt.as_deref(), Some(procs), Some(&tcp_rows))
            .summary();
    let active_proxy_runtime =
        discover_active_proxy_runtime(&policy.network_profile, ports_cfg_opt.as_deref());
    let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
    let expected_exit_iana = read_env_tz_baseline(&baseline_p)
        .filter(|b| b.override_active)
        .and_then(|b| b.managed_exit_iana);
    let wsl_tz_file = proxy_dir
        .join(maint_core::config::catalog::DIR_ARCHIVE)
        .join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
    let toolchain_tz_probe = probe_toolchain_timezone(
        expected_exit_iana.as_deref(),
        Some(&baseline_p),
        Some(&wsl_tz_file),
    );
    let proxy_bridge_expected = ports_cfg_opt.as_ref().is_some_and(|c| {
        c.resolve_proxy_ports(
            &policy.network_profile.upstream_role,
            &policy.network_profile.bridge_role,
        )
        .1 > 0
    });
    if !policy.network_profile.enabled || !ports_path.is_file() {
        let proxy_hygiene = probe_proxy_hygiene(
            policy.network_profile.enabled,
            wsl_script,
            cascade_marker_active,
            Some(&listening_ports),
        );
        return Ok(json!({
            "skipped": true,
            "reason": if !policy.network_profile.enabled {
                "network_profile.enabled=false"
            } else {
                "ports.json not present"
            },
            "proxyBridgeExpected": proxy_bridge_expected,
            "proxyHygiene": proxy_hygiene,
            "normalizedPorts": normalized_ports,
            "activeProxyRuntime": active_proxy_runtime,
            "toolchainTzProbe": toolchain_tz_probe
        }));
    }
    let proxy_hygiene = probe_proxy_hygiene(
        true,
        wsl_script,
        cascade_marker_active,
        Some(&listening_ports),
    );
    let ports_rep = verify_ports_contract_with_tcp(&proxy_dir, &tcp_rows).ok();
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
    let pb_proc = procs.any_name_lower(|name_lower| {
        policy.network_profile.bridge_process_names.iter().any(|b| {
            let cl = b.trim().to_ascii_lowercase();
            !cl.is_empty() && name_lower.contains(&cl)
        })
    });
    let proxy_proc = procs.any_name_lower(|name_lower| {
        policy
            .network_profile
            .upstream_process_names
            .iter()
            .any(|u| {
                let cl = u.trim().to_ascii_lowercase();
                !cl.is_empty() && name_lower.contains(&cl)
            })
    });

    let mut wildcard_ports: Vec<u16> = Vec::new();
    let loopback_only_ports: FastHashSet<u16> =
        if let Ok(pc) = maint_core::cached_ports_config(&ports_path) {
            pc.roles
                .values()
                .filter(|r| r.exposure_policy.eq_ignore_ascii_case("LoopbackOnly"))
                .map(|r| r.port)
                .collect()
        } else {
            FastHashSet::default()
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

    let doh_cfg_p = proxy_dir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);
    let doh_health_p = proxy_dir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
    let doh_cfg = maint_core::cached_doh_config(&doh_cfg_p).ok();
    let doh_health = fs::read_to_string(&doh_health_p)
        .ok()
        .and_then(|s| serde_json::from_str::<DnsHealthState>(maint_core::strip_utf8_bom(&s)).ok());
    let adapters = query_active_adapters();
    let primary_dns: Vec<String> = adapters
        .first()
        .map(|a| a.dns_servers.clone())
        .unwrap_or_default();

    Ok(serde_json::to_value(NetworkSectionReport {
        supervisor_mutex_alive: mtx_alive,
        proxy_bridge_running: pb_proc,
        proxy_bridge_expected,
        win_divert_state: format!("{wd_state:?}"),
        win_divert_running: windivert_running,
        proxy_online: proxy_proc,
        wildcard_violations: wildcard_ports,
        tcp_sockets: TcpSocketsSummary {
            total: tcp_stats.total,
            listen: tcp_stats.listen,
            established: tcp_stats.established,
        },
        verify_ports: ports_rep,
        doh_configured: doh_cfg.is_some(),
        doh_failures: doh_health.as_ref().map(|h| h.failures).unwrap_or(0),
        primary_ipv4_dns: primary_dns,
        proxy_hygiene,
        normalized_ports,
        active_proxy_runtime,
        toolchain_tz_probe,
    })?)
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

pub use maint_core::SCHED_NON_FAILURE_CODES;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedTaskHealthItem {
    pub id: String,
    pub task_path: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    pub state: Option<TaskRunState>,
    pub last_run_time: Option<String>,
    pub next_run_time: Option<String>,
    pub last_task_result: Option<i32>,
    pub missed_runs: Option<u32>,
    pub health_monitored: bool,
    pub healthy: bool,
    pub optional: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owner: String,
    pub issue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TaskCatalogHealthSummary {
    pub total_enabled_templates: usize,
    pub registered_count: usize,
    pub monitored_count: usize,
    pub unhealthy_count: usize,
    pub optional_unregistered_count: usize,
    pub optional_disabled_count: usize,
    pub failed_tasks: Vec<String>,
    pub stuck_tasks: Vec<String>,
    pub overdue_tasks: Vec<String>,
    pub items: Vec<ManagedTaskHealthItem>,
}

/// Evaluate configured scheduled tasks against live COM task info without OS side effects.
#[must_use]
pub fn evaluate_catalog_tasks_health(
    templates: &[ScheduledTaskTemplateSpec],
    live_tasks: &[ScheduledTaskInfo],
    now: chrono::DateTime<chrono::Utc>,
) -> TaskCatalogHealthSummary {
    use std::collections::HashMap;

    let by_uri: HashMap<String, &ScheduledTaskInfo> = live_tasks
        .iter()
        .map(|t| (t.uri.to_ascii_lowercase(), t))
        .collect();
    let mut sum = TaskCatalogHealthSummary::default();

    for tpl in templates {
        if !tpl.enabled {
            continue;
        }
        sum.total_enabled_templates += 1;
        let hit = by_uri
            .get(&tpl.task_path.trim().to_ascii_lowercase())
            .copied();
        if hit.is_some() {
            sum.registered_count += 1;
        }
        let monitored = tpl.health_check.enabled;
        if monitored {
            sum.monitored_count += 1;
        }

        let mut issue: Option<String> = None;
        if monitored {
            match hit {
                None => {
                    if tpl.optional {
                        sum.optional_unregistered_count += 1;
                    } else {
                        issue = Some("not_registered".to_owned());
                    }
                }
                Some(live) => {
                    if !live.enabled || live.state == TaskRunState::Disabled {
                        if tpl.optional {
                            sum.optional_disabled_count += 1;
                        } else {
                            issue = Some("disabled".to_owned());
                        }
                    } else if live.state == TaskRunState::Running
                        && tpl.health_check.max_running_sec > 0
                    {
                        if let Some(ref lr) = live.last_run_time {
                            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(lr) {
                                let elapsed = now
                                    .signed_duration_since(dt.with_timezone(&chrono::Utc))
                                    .num_seconds();
                                if elapsed
                                    > i64::try_from(tpl.health_check.max_running_sec)
                                        .unwrap_or(i64::MAX)
                                {
                                    issue = Some(format!("stuck_running_{elapsed}s"));
                                    sum.stuck_tasks.push(tpl.task_path.clone());
                                }
                            }
                        }
                    } else if let Some(rc) = live.last_task_result {
                        let allowed = tpl.health_check.is_exit_code_allowed(rc)
                            || SCHED_NON_FAILURE_CODES.contains(&rc);
                        if !allowed {
                            issue = Some(format!("last_task_result={rc} (0x{:08X})", rc as u32));
                            sum.failed_tasks.push(tpl.task_path.clone());
                        }
                    }

                    if issue.is_none() && tpl.health_check.expected_max_interval_sec > 0 {
                        if let Some(ref lr) = live.last_run_time {
                            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(lr) {
                                let age = now
                                    .signed_duration_since(dt.with_timezone(&chrono::Utc))
                                    .num_seconds();
                                if age
                                    > i64::try_from(tpl.health_check.expected_max_interval_sec)
                                        .unwrap_or(i64::MAX)
                                {
                                    issue = Some(format!("overdue_{age}s"));
                                    sum.overdue_tasks.push(tpl.task_path.clone());
                                }
                            }
                        }
                    }
                    if issue.is_none() && live.missed_runs.unwrap_or(0) > 0 {
                        let mr = live.missed_runs.unwrap_or(0);
                        issue = Some(format!("missed_runs={mr}"));
                        sum.overdue_tasks.push(tpl.task_path.clone());
                    }
                }
            }
        }
        let healthy = issue.is_none();
        if monitored && !healthy {
            sum.unhealthy_count += 1;
        }
        sum.items.push(ManagedTaskHealthItem {
            id: tpl.id.clone(),
            task_path: tpl.task_path.clone(),
            registered: hit.is_some(),
            enabled: hit.map(|h| h.enabled),
            state: hit.map(|h| h.state),
            last_run_time: hit.and_then(|h| h.last_run_time.clone()),
            next_run_time: hit.and_then(|h| h.next_run_time.clone()),
            last_task_result: hit.and_then(|h| h.last_task_result),
            missed_runs: hit.and_then(|h| h.missed_runs),
            health_monitored: monitored,
            healthy,
            optional: tpl.optional,
            owner: tpl.owner.trim().to_owned(),
            issue,
        });
    }
    sum
}

pub(super) fn build_security_section(policy: &Policy, main_dir: &Path, out_dir: &Path) -> Value {
    let tpl_list = resolve_catalog_templates(policy);
    let extra_ms_tasks: Vec<String> = tpl_list
        .iter()
        .filter(|t| {
            t.task_path
                .trim()
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft\"))
        })
        .map(|t| t.task_path.trim().to_owned())
        .collect();
    let (def, tasks_res, mut orphan_audit, reliability_events, path_collisions, temp_uac_leftovers) =
        std::thread::scope(|s| {
            let h_def = s.spawn(query_defender_telemetry);
            let h_tasks = s.spawn(|| query_user_and_custom_tasks(&extra_ms_tasks));
            let h_orph = s.spawn(|| maint_win32::reg_helpers::scan_orphan_registry_and_path(12));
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

    let managed_tasks_health = if let Ok(ref tasks) = tasks_res {
        maint_win32::reg_helpers::scan_task_script_orphans(tasks, 12, &mut orphan_audit);
        Some(evaluate_catalog_tasks_health(
            &tpl_list,
            tasks,
            chrono::Utc::now(),
        ))
    } else {
        None
    };

    let reg_path = policy.resolve_cfg_path(
        &policy.elevation_registry_path,
        main_dir,
        r"config\elevation-registry.json",
    );
    let mut unreg_tasks: Vec<String> = Vec::new();
    let mut admin_scripts_total = 0usize;
    let mut admin_scripts_bad: Vec<String> = Vec::new();

    if let Ok(reg) = maint_core::cached_elevation_registry(&reg_path) {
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
        let p_raw = maint_core::expand_home_and_env(trimmed, &home_dir);
        let p = if p_raw.is_absolute() {
            p_raw
        } else {
            home_dir.join(p_raw)
        };
        if !cred_candidates.contains(&p) {
            cred_candidates.push(p);
        }
    }
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &home_dir,
        &roam_app,
        None,
    );
    for spec in &effective_adapters {
        if !spec.enabled {
            continue;
        }
        for raw_sp in &spec.store_paths {
            let base = maint_core::expand_home_and_env(raw_sp, &home_dir);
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

    let probe_ctx = maint_win32::CompanionProbeContext::capture_for(&policy.companion_supervisors);
    let mut comp_running = 0usize;
    let mut comp_paused = 0usize;
    let mut comp_optional = 0usize;
    let mut comp_third_party = 0usize;
    for spec in &policy.companion_supervisors {
        if spec.optional {
            comp_optional += 1;
        }
        if !spec.owner.trim().is_empty() || !spec.log_component.trim().is_empty() {
            comp_third_party += 1;
        }
        if !spec.enabled {
            continue;
        }
        let lp = maint_win32::probe_companion_health_in(Some(&probe_ctx), spec, Some(out_dir));
        if lp.paused {
            comp_paused += 1;
        } else if lp.all_companions_up {
            comp_running += 1;
        }
    }

    json!({
        "defenderRtpEnabled": def.rtp_enabled,
        "devDriveProtection": def.dev_drive_protection,
        "scanAvgCpuFactor": def.scan_avg_cpu_factor,
        "exclusionPathsCount": def.exclusion_paths_count,
        "tempUacLeftovers": temp_uac_leftovers,
        "unregisteredHighestTasks": unreg_tasks,
        "managedTasksHealth": managed_tasks_health,
        "companionSummary": {
            "total": policy.companion_supervisors.len(),
            "running": comp_running,
            "paused": comp_paused,
            "optional": comp_optional,
            "thirdPartyCount": comp_third_party,
        },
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
