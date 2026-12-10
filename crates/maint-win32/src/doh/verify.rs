use super::common::query_portproxy_target;
use crate::network_win::{query_tcp_table, TcpRow};
use crate::os_env::decode_win_cli_bytes;
use maint_core::config::{expand_env_vars, ClientBindingFormat, ClientPortBinding, PortRole};
use maint_core::error::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct PortCheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortsVerifyReport {
    pub ok: bool,
    #[serde(rename = "passedCount")]
    pub passed_count: usize,
    #[serde(rename = "failedCount")]
    pub failed_count: usize,
    pub checks: Vec<PortCheckItem>,
}

/// Query dynamic/Hyper-V excluded ephemeral port ranges via the supported `netsh` CLI
/// (backing `\Device\Nsi` state has no documented Win32 API).
fn parse_excluded_port_ranges(proto: &str) -> Vec<(u16, u16)> {
    let Some((_ok, stdout)) = crate::os_env::run_command_capture_bounded(
        "netsh",
        &[
            "int",
            "ipv4",
            "show",
            "excludedportrange",
            &format!("protocol={proto}"),
        ],
        None,
        std::time::Duration::from_secs(5),
    ) else {
        return Vec::new();
    };
    let text = decode_win_cli_bytes(&stdout);
    let mut ranges = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>()) {
            if start >= 10 && end >= start {
                ranges.push((start, end));
            }
        }
    }
    ranges
}

fn resolve_binding_path(raw: &str, setup_dir: &Path) -> PathBuf {
    let sub = raw.replace("%PROXY_SETUP%", &setup_dir.display().to_string());
    PathBuf::from(expand_env_vars(&sub))
}

fn extract_binding_port(path: &Path, binding: &ClientPortBinding) -> Option<u16> {
    match binding.format {
        ClientBindingFormat::YamlPrefix => {
            let txt = fs::read_to_string(path).ok()?;
            let prefix = binding.query.trim();
            txt.lines().find_map(|l| {
                let after = l.trim().strip_prefix(prefix)?;
                after.trim().parse::<u16>().ok()
            })
        }
        ClientBindingFormat::JsonPointer => {
            let v = maint_core::sync::read_json_no_bom::<Value>(path).ok()?;
            let target = v.pointer(binding.query.trim()).or_else(|| {
                let alt = binding.alt_query.trim();
                (!alt.is_empty()).then(|| v.pointer(alt)).flatten()
            })?;
            target
                .as_u64()
                .or_else(|| target.as_str()?.trim().parse::<u64>().ok())
                .and_then(|n| u16::try_from(n).ok())
        }
    }
}

fn verify_client_binding(
    setup_dir: &Path,
    binding: &ClientPortBinding,
    roles: &BTreeMap<String, PortRole>,
) -> Option<PortCheckItem> {
    let expected = roles
        .get(binding.expected_role.trim())
        .map(|r| r.port)
        .unwrap_or(0);
    if expected == 0 {
        return None;
    }
    let path = resolve_binding_path(&binding.path, setup_dir);
    let got = extract_binding_port(&path, binding)?;
    Some(PortCheckItem {
        name: binding.label.clone(),
        ok: got == expected,
        detail: format!("got {got}, want {expected}"),
    })
}

/// Config-driven port-band & external client binding governance (`verify_ports_contract`).
pub fn verify_ports_contract(setup_dir: &Path) -> Result<PortsVerifyReport> {
    let (tcp_rows, _) = query_tcp_table();
    verify_ports_contract_with_tcp(setup_dir, &tcp_rows)
}

/// Config-driven port-band & external client binding verification reusing pre-fetched `tcp_rows`.
pub fn verify_ports_contract_with_tcp(
    setup_dir: &Path,
    tcp_rows: &[TcpRow],
) -> Result<PortsVerifyReport> {
    let cfg = maint_core::cached_ports_config(&super::common::resolve_ports_file_path(setup_dir))?;
    verify_ports_contract_for_cfg_with_tcp(setup_dir, &cfg, tcp_rows)
}

/// Config-driven port-band & external client binding verification against an in-memory [`maint_core::PortsConfig`].
pub fn verify_ports_contract_for_cfg_with_tcp(
    setup_dir: &Path,
    cfg: &maint_core::config::PortsConfig,
    tcp_rows: &[TcpRow],
) -> Result<PortsVerifyReport> {
    let mut checks = Vec::new();
    let mut push = |name: &str, ok: bool, detail: String| {
        checks.push(PortCheckItem {
            name: name.to_owned(),
            ok,
            detail,
        });
    };

    // 1. Disjoint bandPlan check
    let mut sorted_bands = cfg.band_plan.clone();
    sorted_bands.sort_by_key(|b| b.range[0]);
    let mut overlaps = Vec::new();
    for pair in sorted_bands.windows(2) {
        if pair[0].range[1] >= pair[1].range[0] {
            overlaps.push(format!("{} overlaps {}", pair[0].id, pair[1].id));
        }
    }
    push(
        &format!("bandPlan ({} bands) disjoint 1-65535", sorted_bands.len()),
        overlaps.is_empty(),
        if overlaps.is_empty() {
            "zero overlaps".to_owned()
        } else {
            overlaps.join("; ")
        },
    );

    // 2. Duplicate static port check across all roles & bands dynamically
    let mut seen_ports: HashMap<u16, String> = HashMap::new();
    let mut dups = Vec::new();
    for (rk, rv) in &cfg.roles {
        if rv.port > 0 {
            if let Some(prev) = seen_ports.insert(rv.port, rk.clone()) {
                dups.push(format!("{}({rk}/{prev})", rv.port));
            }
        }
    }
    for band in cfg.bands.values() {
        for svc in &band.registered_services {
            for &sp in &svc.ports {
                if sp > 0 {
                    if let Some(prev) = seen_ports.insert(sp, svc.name.clone()) {
                        dups.push(format!("{sp}({}/{prev})", svc.name));
                    }
                }
            }
        }
    }
    push(
        "no duplicate static port assignments",
        dups.is_empty(),
        if dups.is_empty() {
            format!("unique={}", seen_ports.len())
        } else {
            dups.join(", ")
        },
    );

    // 3. Windows TCP/UDP exclusions & LoopbackOnly listener verification
    let excl_tcp = parse_excluded_port_ranges("tcp");
    let excl_udp = parse_excluded_port_ranges("udp");
    let listeners: Vec<&TcpRow> = tcp_rows.iter().filter(|r| r.state == 2).collect();
    let mut exp_violations = Vec::new();

    let mut non_loopback_by_port: std::collections::HashMap<u16, Vec<&str>> =
        std::collections::HashMap::new();
    for c in &listeners {
        if c.local_addr != "127.0.0.1" && c.local_addr != "::1" {
            non_loopback_by_port
                .entry(c.local_port)
                .or_default()
                .push(c.local_addr.as_str());
        }
    }

    for (rk, rv) in &cfg.roles {
        let in_ex = excl_tcp
            .iter()
            .any(|&(lo, hi)| rv.port >= lo && rv.port <= hi);
        push(
            &format!("{rk} not in an excluded range"),
            !in_ex,
            format!("port {} tcpExcl={}", rv.port, excl_tcp.len()),
        );
        if rv.exposure_policy == "LoopbackOnly" {
            if let Some(addrs) = non_loopback_by_port.get(&rv.port) {
                for addr in addrs {
                    exp_violations.push(format!("{rk}:{} on {addr}", rv.port));
                }
            }
        }
    }
    for band in cfg.bands.values() {
        for svc in &band.registered_services {
            if svc.exposure_policy == "LoopbackOnly" {
                for &sp in &svc.ports {
                    if let Some(addrs) = non_loopback_by_port.get(&sp) {
                        for addr in addrs {
                            exp_violations.push(format!("{}:{sp} on {addr}", svc.name));
                        }
                    }
                }
            }
        }
    }
    push(
        "LoopbackOnly exposure constraint honored",
        exp_violations.is_empty(),
        if exp_violations.is_empty() {
            "all strictly loopback".to_owned()
        } else {
            exp_violations.join("; ")
        },
    );

    // 4. WSL PortProxy check
    if let Some(ref wpp) = cfg.bridges.wsl_port_proxy {
        let wp_ex = excl_tcp
            .iter()
            .any(|&(lo, hi)| wpp.port >= lo && wpp.port <= hi);
        push(
            "wslPortProxy not in an excluded range",
            !wp_ex,
            format!("port {}", wpp.port),
        );
        let role_key = if wpp.target_port_role.trim().is_empty() {
            "upstream"
        } else {
            wpp.target_port_role.trim()
        };
        let up_port = cfg.roles.get(role_key).map(|r| r.port).unwrap_or(0);
        if up_port > 0 {
            let want = format!("127.0.0.1/{up_port}");
            let got = query_portproxy_target(wpp.port);
            push(
                &format!("WSL PortProxy target == {role_key}"),
                got.as_deref() == Some(want.as_str()),
                format!("got {}, want {want}", got.as_deref().unwrap_or("<missing>")),
            );
        }
    }

    // 5. Dynamic band exclusion clearance across every configured band
    for (bn, b) in &cfg.bands {
        let [lo, hi] = b.range;
        let hit = excl_tcp
            .iter()
            .chain(excl_udp.iter())
            .any(|&(s, e)| lo <= e && hi >= s);
        push(
            &format!("band {bn} ({lo}-{hi}) clear of exclusions"),
            !hit,
            format!("tcp={} udp={}", excl_tcp.len(), excl_udp.len()),
        );
    }

    // 6. Declarative external client profile bindings from `ports.json` (`clientBindings`)
    for binding in &cfg.client_bindings {
        if let Some(item) = verify_client_binding(setup_dir, binding, &cfg.roles) {
            checks.push(item);
        }
    }

    let failed = checks.iter().filter(|c| !c.ok).count();
    let passed = checks.len() - failed;
    Ok(PortsVerifyReport {
        ok: failed == 0,
        passed_count: passed,
        failed_count: failed,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_client_binding_parses_yaml_and_json_pointer() {
        let Ok(td) = tempfile::tempdir() else { return };
        let yaml_p = td.path().join("client.yaml");
        let json_p = td.path().join("studio.json");
        let _ = fs::write(&yaml_p, "mode: rule\nmixed-port: 7897\n");
        let _ = fs::write(&json_p, r#"{"outbound_proxy":{"port":7897}}"#);

        let mut roles = BTreeMap::new();
        roles.insert(
            "upstream".to_owned(),
            PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        let c1 = verify_client_binding(
            td.path(),
            &ClientPortBinding {
                label: "yaml check".to_owned(),
                path: yaml_p.display().to_string(),
                format: ClientBindingFormat::YamlPrefix,
                query: "mixed-port:".to_owned(),
                expected_role: "upstream".to_owned(),
                alt_query: String::new(),
            },
            &roles,
        );
        let c2 = verify_client_binding(
            td.path(),
            &ClientPortBinding {
                label: "json ptr check".to_owned(),
                path: json_p.display().to_string(),
                format: ClientBindingFormat::JsonPointer,
                query: "/outbound_proxy/port".to_owned(),
                expected_role: "upstream".to_owned(),
                alt_query: String::new(),
            },
            &roles,
        );
        assert!(c1.is_some_and(|x| x.ok));
        assert!(c2.is_some_and(|x| x.ok));
    }
}
