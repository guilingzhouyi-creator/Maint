use maint_core::FastHashSet;
use maint_core::config::{DnsHealthState, NetworkConfig, NormalizedPortSummary};
use maint_core::error::Result;
use maint_win32::doh::{PortsVerifyReport, verify_ports_contract_for_cfg_with_tcp};
use maint_win32::memory_pdh::ProcessTableSoA;
use maint_win32::network_win::{
    ActiveProxyRuntime, ProxyHygieneReport, WinServiceState,
    discover_active_proxy_runtime_with_overrides, probe_proxy_hygiene, query_active_adapters,
    query_service_state, query_tcp_table, read_cascade_proxy_state,
};
use maint_win32::sync::NamedMutex;
use maint_win32::tz_lookup::{ToolchainTzProbeReport, read_env_tz_baseline};
use serde::Serialize;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpSocketsSummary {
    total: usize,
    listen: usize,
    established: usize,
    time_wait: usize,
    close_wait: usize,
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

pub(in crate::audit) fn build_quick_network_section(
    net_cfg: &NetworkConfig,
    main_dir: &Path,
    out_dir: &Path,
) -> Value {
    let cascade_marker_active = read_cascade_proxy_state(
        &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
    )
    .is_some_and(|st| st.cascade_owned);
    let wsl_script = net_cfg.profile.resolved_wsl_proxy_script();
    let proxy_hygiene = probe_proxy_hygiene(
        net_cfg.profile.enabled,
        wsl_script,
        cascade_marker_active,
        None,
    );
    let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
    let expected_exit_iana = read_env_tz_baseline(&baseline_p)
        .filter(|b| b.override_active)
        .and_then(|b| b.managed_exit_iana);
    let wsl_tz_file = net_cfg
        .resolved_proxy_setup_dir()
        .join(maint_core::config::catalog::DIR_ARCHIVE)
        .join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
    let tz_probe = maint_win32::tz_lookup::probe_toolchain_timezone_with_specs(
        expected_exit_iana.as_deref(),
        Some(&baseline_p),
        Some(&wsl_tz_file),
        false,
        &maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| s.catalog_overrides.toolchain_probes.clone())
            .unwrap_or_default(),
    );
    json!({
        "skipped": true,
        "quickHygieneOnly": true,
        "reason": "scope=Quick (proxyHygiene)",
        "proxyHygiene": proxy_hygiene,
        "toolchainTzProbe": tz_probe
    })
}

pub(in crate::audit) fn build_network_section(
    net_cfg: &NetworkConfig,
    main_dir: &Path,
    procs: &ProcessTableSoA,
    out_dir: &Path,
) -> Result<Value> {
    let proxy_dir = net_cfg.resolved_proxy_setup_dir_in(main_dir);
    let cascade_marker_active = read_cascade_proxy_state(
        &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
    )
    .is_some_and(|st| st.cascade_owned);
    let wsl_script = net_cfg.profile.resolved_wsl_proxy_script();
    let (tcp_rows, tcp_stats) = query_tcp_table();
    let listening_ports: std::collections::HashSet<u16> = tcp_rows
        .iter()
        .filter(|r| r.state == maint_win32::constants::TCP_STATE_LISTEN && r.local_port > 0)
        .map(|r| r.local_port)
        .collect();
    let ports_configured = net_cfg.is_ports_configured();
    let ports_cfg_opt = ports_configured.then_some(&net_cfg.ports);
    let catalog_ov = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| std::sync::Arc::clone(&s.catalog_overrides));
    let normalized_ports = crate::discovery::build_live_normalized_port_map_with_overrides(
        ports_cfg_opt,
        Some(procs),
        Some(&tcp_rows),
        catalog_ov.as_deref(),
    )
    .summary();
    let active_proxy_runtime = discover_active_proxy_runtime_with_overrides(
        &net_cfg.profile,
        ports_cfg_opt,
        catalog_ov.as_deref().and_then(|c| c.proxy_stacks.as_ref()),
    );
    let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
    let expected_exit_iana = read_env_tz_baseline(&baseline_p)
        .filter(|b| b.override_active)
        .and_then(|b| b.managed_exit_iana);
    let wsl_tz_file = proxy_dir
        .join(maint_core::config::catalog::DIR_ARCHIVE)
        .join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
    let toolchain_tz_probe = maint_win32::tz_lookup::probe_toolchain_timezone_with_specs(
        expected_exit_iana.as_deref(),
        Some(&baseline_p),
        Some(&wsl_tz_file),
        false,
        catalog_ov.as_deref().map_or(&[], |c| &c.toolchain_probes),
    );
    let proxy_bridge_expected = ports_cfg_opt.is_some_and(|c| {
        c.resolve_proxy_ports(&net_cfg.profile.upstream_role, &net_cfg.profile.bridge_role)
            .1
            > 0
    });
    if !net_cfg.profile.enabled || !ports_configured {
        let proxy_hygiene = probe_proxy_hygiene(
            net_cfg.profile.enabled,
            wsl_script,
            cascade_marker_active,
            Some(&listening_ports),
        );
        return Ok(json!({
            "skipped": true,
            "reason": if !net_cfg.profile.enabled {
                "network_profile.enabled=false"
            } else {
                "network.ports not configured"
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
    let ports_rep =
        verify_ports_contract_for_cfg_with_tcp(&proxy_dir, &net_cfg.ports, &tcp_rows).ok();
    let sup_mtx = net_cfg.profile.resolved_supervisor_mutex().trim();
    let mtx_alive = if sup_mtx.is_empty() {
        false
    } else {
        NamedMutex::is_existing(sup_mtx)
    };
    let drv_name = net_cfg
        .profile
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
        net_cfg.profile.bridge_process_names.iter().any(|b| {
            let cl = b.trim().to_ascii_lowercase();
            !cl.is_empty() && name_lower.contains(&cl)
        })
    });
    let proxy_proc = procs.any_name_lower(|name_lower| {
        net_cfg.profile.upstream_process_names.iter().any(|u| {
            let cl = u.trim().to_ascii_lowercase();
            !cl.is_empty() && name_lower.contains(&cl)
        })
    });

    let mut wildcard_ports: Vec<u16> = Vec::new();
    let loopback_only_ports: FastHashSet<u16> = net_cfg
        .ports
        .roles
        .values()
        .filter(|r| r.exposure_policy.eq_ignore_ascii_case("LoopbackOnly"))
        .map(|r| r.port)
        .collect();
    for r in &tcp_rows {
        if r.state == maint_win32::constants::TCP_STATE_LISTEN
            && (r.local_addr == "0.0.0.0" || r.local_addr == "::")
            && loopback_only_ports.contains(&r.local_port)
            && !wildcard_ports.contains(&r.local_port)
        {
            wildcard_ports.push(r.local_port);
        }
    }

    let doh_health_p = proxy_dir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
    let doh_cfg = net_cfg.has_doh_configured().then_some(&net_cfg.doh);
    let doh_health = fs::read_to_string(&doh_health_p).ok().and_then(|s| {
        maint_core::from_json_bytes::<DnsHealthState>(maint_core::strip_utf8_bom(&s).as_bytes())
            .ok()
    });
    let adapters = query_active_adapters();
    let primary_dns: Vec<String> = adapters
        .first()
        .map(|a| a.dns_servers.clone())
        .unwrap_or_default();

    Ok(maint_core::to_json_value(NetworkSectionReport {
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
            time_wait: tcp_stats.time_wait,
            close_wait: tcp_stats.close_wait,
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
