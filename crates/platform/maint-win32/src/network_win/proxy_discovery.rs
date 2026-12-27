use super::adapters_routes::{
    query_active_adapters, query_best_ipv4_interface_index, query_default_routes,
};
use super::probe_tables::{
    TcpRow, is_loopback_ip, probe_proxy_port_protocol, query_tcp_listener_rows,
};
use super::proxy_hygiene::parse_loopback_proxy_port;
use crate::constants::{REG_HKCU_ENVIRONMENT_SUBKEY, REG_INTERNET_SETTINGS_SUBKEY};
use crate::memory_pdh::{ProcessTableSoA, snapshot_processes_soa};
use maint_core::config::catalog::{KNOWN_PROXY_STACK_SPECS, TUN_ADAPTER_KEYWORDS};
use maint_core::config::{NetworkProfileCfg, PortsConfig, ProxyTransportKind};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

/// Active proxy / tunnel runtime endpoint discovered dynamically without hardcoding vendors.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActiveProxyRuntime {
    pub detected: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    pub transport: ProxyTransportKind,
    pub host: String,
    pub port: u16,
    pub bridge_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_adapter: Option<String>,
}

/// Check if an interface appears to be a virtual TUN/TAP/VPN/accelerator network adapter.
#[must_use]
pub fn classify_tun_adapter_name(name: &str, if_type: u32) -> bool {
    classify_tun_adapter_name_with(name, if_type, &[], &[])
}

/// Parameterized TUN/TAP/VPN adapter matcher merging policy `extra_tun_adapter_keywords` and `adapter_exclude_keywords`.
#[must_use]
pub fn classify_tun_adapter_name_with(
    name: &str,
    if_type: u32,
    extra_tun_keywords: &[String],
    exclude_keywords: &[String],
) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_excluded = maint_core::contains_ignore_ascii_case(trimmed, "vethernet")
        || maint_core::contains_ignore_ascii_case(trimmed, "bluetooth")
        || exclude_keywords.iter().any(|kw| {
            let k = kw.trim();
            !k.is_empty() && maint_core::contains_ignore_ascii_case(trimmed, k)
        });
    if is_excluded {
        return false;
    }
    // IF_TYPE_PROP_VIRTUAL = 53, IF_TYPE_TUNNEL = 131
    if if_type == 53 || if_type == 131 {
        return !maint_core::contains_ignore_ascii_case(trimmed, "hyper-v");
    }
    TUN_ADAPTER_KEYWORDS
        .iter()
        .any(|kw| maint_core::contains_ignore_ascii_case(trimmed, kw))
        || extra_tun_keywords.iter().any(|kw| {
            let k = kw.trim();
            !k.is_empty() && maint_core::contains_ignore_ascii_case(trimmed, k)
        })
}

/// Match a lowercase process name against configured upstream names and `KNOWN_PROXY_STACK_SPECS`.
#[must_use]
pub fn is_known_proxy_process_lower(
    name_lower: &str,
    configured_names: &[String],
) -> Option<&'static str> {
    let trimmed = name_lower.trim();
    if trimmed.is_empty() {
        return None;
    }
    for spec in KNOWN_PROXY_STACK_SPECS.iter().filter(|s| !s.is_bridge) {
        if spec.process_names.iter().any(|p| trimmed.contains(p)) {
            return Some(spec.id);
        }
    }
    if configured_names.iter().any(|c| {
        let cl = c.trim().to_ascii_lowercase();
        !cl.is_empty() && trimmed.contains(&cl)
    }) {
        return Some("configured");
    }
    None
}

/// Match a lowercase process name against configured names, [`maint_core::config::ProxyStackCatalogOverrideCfg`], and `KNOWN_PROXY_STACK_SPECS`.
#[must_use]
pub fn is_known_proxy_process_lower_with_overrides(
    name_lower: &str,
    configured_names: &[String],
    overrides: Option<&maint_core::config::ProxyStackCatalogOverrideCfg>,
) -> Option<String> {
    let trimmed = name_lower.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ov) = overrides {
        for spec in &ov.stacks {
            if !spec.is_bridge
                && spec.process_names.iter().any(|p| {
                    let pl = p.trim().to_ascii_lowercase();
                    !pl.is_empty() && trimmed.contains(&pl)
                })
            {
                return Some(spec.id.clone());
            }
        }
        for spec in KNOWN_PROXY_STACK_SPECS.iter().filter(|s| !s.is_bridge) {
            if ov
                .disable_ids
                .iter()
                .any(|d| d.eq_ignore_ascii_case(spec.id))
            {
                continue;
            }
            if spec.process_names.iter().any(|p| trimmed.contains(p)) {
                return Some(spec.id.to_owned());
            }
        }
        if configured_names.iter().any(|c| {
            let cl = c.trim().to_ascii_lowercase();
            !cl.is_empty() && trimmed.contains(&cl)
        }) {
            return Some("configured".to_owned());
        }
        return None;
    }
    is_known_proxy_process_lower(name_lower, configured_names).map(str::to_owned)
}

fn read_live_wininet_or_env_proxy(
    listening_ports: &HashSet<u16>,
    probe_ms: u64,
) -> Option<(String, u16, ProxyTransportKind)> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(ie) = hkcu.open_subkey_with_flags(REG_INTERNET_SETTINGS_SUBKEY, KEY_READ) {
        let en = ie.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
        if en == 1 {
            let srv = ie.get_value::<String, _>("ProxyServer").unwrap_or_default();
            if let Some(p) = parse_loopback_proxy_port(&srv)
                && listening_ports.contains(&p)
                && let Some(kind) = probe_proxy_port_protocol(
                    maint_core::config::catalog::LOOPBACK_IPV4,
                    p,
                    probe_ms,
                )
            {
                return Some(("wininet".to_owned(), p, kind));
            }
        }
        let pac = ie
            .get_value::<String, _>("AutoConfigURL")
            .unwrap_or_default();
        if let Some(p) = parse_loopback_proxy_port(&pac)
            && listening_ports.contains(&p)
            && let Some(kind) =
                probe_proxy_port_protocol(maint_core::config::catalog::LOOPBACK_IPV4, p, probe_ms)
        {
            return Some(("wininet_pac".to_owned(), p, kind));
        }
    }
    if let Ok(env_k) = hkcu.open_subkey_with_flags(REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ) {
        for var in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            if let Ok(val) = env_k.get_value::<String, _>(var)
                && let Some(p) = parse_loopback_proxy_port(&val)
                && listening_ports.contains(&p)
                && let Some(kind) = probe_proxy_port_protocol(
                    maint_core::config::catalog::LOOPBACK_IPV4,
                    p,
                    probe_ms,
                )
            {
                return Some(("env_proxy".to_owned(), p, kind));
            }
        }
    }
    None
}

#[doc(hidden)]
pub fn collect_candidate_ports_from_processes(
    procs: &ProcessTableSoA,
    tcp_rows: &[TcpRow],
    configured_names: &[String],
    proxy_overrides: Option<&maint_core::config::ProxyStackCatalogOverrideCfg>,
) -> Vec<(u16, String, String, String)> {
    let mut proxy_pids: HashMap<u32, (String, String)> = HashMap::new();
    for ((&pid, name), name_low) in procs
        .pids
        .iter()
        .zip(procs.names.iter())
        .zip(procs.names_lower.iter())
    {
        if let Some(stack_id) = is_known_proxy_process_lower_with_overrides(
            name_low.as_str(),
            configured_names,
            proxy_overrides,
        ) {
            proxy_pids.insert(pid, (stack_id, name.to_string()));
        }
    }
    let mut seen_ports: HashSet<u16> = HashSet::new();
    let mut rows_sorted: Vec<&TcpRow> = tcp_rows.iter().collect();
    // Prefer IPv4 (`127.0.0.1` / `0.0.0.0`) before IPv6 (`::1` / `::`) when both listen on same port.
    rows_sorted.sort_by_key(|r| (r.local_port, r.local_addr.contains(':')));

    let mut candidates = Vec::new();
    for r in rows_sorted {
        if r.state != crate::constants::TCP_STATE_LISTEN || r.local_port == 0 {
            continue;
        }
        let bind_host = if r.local_addr == "::1" || r.local_addr == "::" {
            "::1"
        } else if is_loopback_ip(&r.local_addr) || r.local_addr == "0.0.0.0" {
            maint_core::config::catalog::LOOPBACK_IPV4
        } else {
            continue;
        };
        if let Some((stack_id, pname)) = proxy_pids.get(&r.pid)
            && seen_ports.insert(r.local_port)
        {
            candidates.push((
                r.local_port,
                bind_host.to_owned(),
                stack_id.clone(),
                pname.clone(),
            ));
        }
    }
    candidates
}

fn detect_active_tunnel_adapter(
    extra_tun_keywords: &[String],
    exclude_keywords: &[String],
) -> Option<String> {
    let adapters = query_active_adapters();
    let best_idx = query_best_ipv4_interface_index();
    let routes = query_default_routes();

    if let Some(idx) = best_idx
        && let Some(ad) = adapters.iter().find(|a| a.if_index == idx)
        && classify_tun_adapter_name_with(
            &ad.name,
            ad.if_type,
            extra_tun_keywords,
            exclude_keywords,
        )
    {
        return Some(ad.name.clone());
    }
    // Check default routes sorted by lowest metric (split-tunnel or secondary TUN adapters).
    let mut best_tun: Option<(u32, String)> = None;
    for route in routes {
        if let Some(ad) = adapters.iter().find(|a| a.if_index == route.if_index)
            && classify_tun_adapter_name_with(
                &ad.name,
                ad.if_type,
                extra_tun_keywords,
                exclude_keywords,
            )
            && best_tun
                .as_ref()
                .is_none_or(|(cur_m, _)| route.metric < *cur_m)
        {
            best_tun = Some((route.metric, ad.name.clone()));
        }
    }
    best_tun.map(|(_, n)| n)
}

/// Dynamically discover any active proxy client (HTTP/SOCKS5/Mixed), WinINET proxy, or TUN/VPN adapter.
///
/// Never assumes Clash or ProxyBridge: if `ports.json` omits `bridge` or `upstream`, automatically probes
/// running proxy stacks, protocol handshakes, WinINET/Env overrides, and virtual TUN adapters.
#[must_use]
pub fn discover_active_proxy_runtime(
    net_cfg: &NetworkProfileCfg,
    ports_cfg: Option<&PortsConfig>,
) -> ActiveProxyRuntime {
    discover_active_proxy_runtime_with_overrides(net_cfg, ports_cfg, None)
}

/// Discover active proxy runtime while honoring `CatalogOverridesDoc.proxy_stacks`.
#[must_use]
pub fn discover_active_proxy_runtime_with_overrides(
    net_cfg: &NetworkProfileCfg,
    ports_cfg: Option<&PortsConfig>,
    proxy_overrides: Option<&maint_core::config::ProxyStackCatalogOverrideCfg>,
) -> ActiveProxyRuntime {
    let probe_ms = net_cfg.resolved_probe_timeout_ms();
    let (cfg_up, cfg_br) = ports_cfg.map_or((0, 0), |c| {
        c.resolve_proxy_ports(&net_cfg.upstream_role, &net_cfg.bridge_role)
    });

    if cfg_up > 0
        && let Some(kind) =
            probe_proxy_port_protocol(maint_core::config::catalog::LOOPBACK_IPV4, cfg_up, probe_ms)
    {
        return ActiveProxyRuntime {
            detected: true,
            source: "config_ports".to_owned(),
            stack_id: Some("configured".to_owned()),
            process_name: None,
            transport: kind,
            host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
            port: cfg_up,
            bridge_port: cfg_br,
            tunnel_adapter: None,
        };
    }

    let tcp_rows = query_tcp_listener_rows();
    let listening_ports: HashSet<u16> = tcp_rows
        .iter()
        .filter(|r| r.state == crate::constants::TCP_STATE_LISTEN && r.local_port > 0)
        .map(|r| r.local_port)
        .collect();
    let _ = &listening_ports;

    if !net_cfg.auto_detect_proxy {
        return ActiveProxyRuntime {
            source: "disabled".to_owned(),
            bridge_port: cfg_br,
            ..Default::default()
        };
    }

    let procs = snapshot_processes_soa();
    let candidates = collect_candidate_ports_from_processes(
        &procs,
        &tcp_rows,
        &net_cfg.upstream_process_names,
        proxy_overrides,
    );

    for (port, bind_host, stack_id, pname) in candidates {
        if let Some(kind) = probe_proxy_port_protocol(&bind_host, port, probe_ms) {
            return ActiveProxyRuntime {
                detected: true,
                source: "process_spec".to_owned(),
                stack_id: Some(stack_id),
                process_name: Some(pname),
                transport: kind,
                host: bind_host,
                port,
                bridge_port: cfg_br,
                tunnel_adapter: None,
            };
        }
    }

    if let Some((src, port, kind)) = read_live_wininet_or_env_proxy(&listening_ports, probe_ms) {
        return ActiveProxyRuntime {
            detected: true,
            source: src,
            stack_id: None,
            process_name: None,
            transport: kind,
            host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
            port,
            bridge_port: cfg_br,
            tunnel_adapter: None,
        };
    }

    if let Some(tun_name) = detect_active_tunnel_adapter(
        &net_cfg.extra_tun_adapter_keywords,
        &net_cfg.adapter_exclude_keywords,
    ) {
        return ActiveProxyRuntime {
            detected: true,
            source: "tun_adapter".to_owned(),
            stack_id: Some("tun".to_owned()),
            process_name: None,
            transport: ProxyTransportKind::TunnelOrDirect,
            host: String::new(),
            port: 0,
            bridge_port: cfg_br,
            tunnel_adapter: Some(tun_name),
        };
    }

    ActiveProxyRuntime {
        source: "none".to_owned(),
        bridge_port: cfg_br,
        ..Default::default()
    }
}
