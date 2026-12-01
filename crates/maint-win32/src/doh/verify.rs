use super::common::query_portproxy_target;
use crate::network_win::query_tcp_table;
use crate::os_env::decode_win_cli_bytes;
use maint_core::config::PortsConfig;
use maint_core::error::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;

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

fn parse_excluded_port_ranges(proto: &str) -> Vec<(u16, u16)> {
    use std::os::windows::process::CommandExt;
    let Ok(out) = Command::new("netsh")
        .args([
            "int",
            "ipv4",
            "show",
            "excludedportrange",
            &format!("protocol={proto}"),
        ])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return Vec::new();
    };
    let text = decode_win_cli_bytes(&out.stdout);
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

/// Complete Rust equivalent of `setup\tools\verify-ports.ps1` (pure read-only port-band governance).
pub fn verify_ports_contract(setup_dir: &Path) -> Result<PortsVerifyReport> {
    let cfg = PortsConfig::load(&setup_dir.join("ports.json"))?;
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

    // 2. Duplicate static port check
    let mut seen_ports: HashMap<u16, String> = HashMap::new();
    let mut dups = Vec::new();
    for (rk, rv) in &cfg.roles {
        if let Some(prev) = seen_ports.insert(rv.port, rk.clone()) {
            dups.push(format!("{}({rk}/{prev})", rv.port));
        }
    }
    for bn in ["aiServices", "devDaemons"] {
        if let Some(band) = cfg.bands.get(bn) {
            for svc in &band.registered_services {
                for &sp in &svc.ports {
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
    let (tcp_rows, _) = query_tcp_table();
    let listeners: Vec<_> = tcp_rows.into_iter().filter(|r| r.state == 2).collect();
    let mut exp_violations = Vec::new();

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
            for c in listeners.iter().filter(|r| r.local_port == rv.port) {
                if c.local_addr != "127.0.0.1" && c.local_addr != "::1" {
                    exp_violations.push(format!("{rk}:{} on {}", rv.port, c.local_addr));
                }
            }
        }
    }
    for bn in ["aiServices", "devDaemons"] {
        if let Some(band) = cfg.bands.get(bn) {
            for svc in &band.registered_services {
                if svc.exposure_policy == "LoopbackOnly" {
                    for &sp in &svc.ports {
                        for c in listeners.iter().filter(|r| r.local_port == sp) {
                            if c.local_addr != "127.0.0.1" && c.local_addr != "::1" {
                                exp_violations
                                    .push(format!("{}:{sp} on {}", svc.name, c.local_addr));
                            }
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
        let up_port = cfg.roles.get("upstream").map(|r| r.port).unwrap_or(0);
        if up_port > 0 {
            let want = format!("127.0.0.1/{up_port}");
            let got = query_portproxy_target(wpp.port);
            push(
                "WSL PortProxy target == upstream",
                got.as_deref() == Some(want.as_str()),
                format!("got {}, want {want}", got.as_deref().unwrap_or("<missing>")),
            );
        }
    }

    // 5. Band clearance
    for bn in [
        "coreProxy",
        "bridgeRelay",
        "aiServices",
        "workspaceDev",
        "devDaemons",
    ] {
        if let Some(b) = cfg.bands.get(bn) {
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
    }

    // 6. Live Clash / Bridge profile / Studio JSON checks
    let up_port = cfg.roles.get("upstream").map(|r| r.port).unwrap_or(0);
    let relay_port = cfg.roles.get("relay").map(|r| r.port).unwrap_or(0);
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if !appdata.is_empty() && up_port > 0 {
        let clash_dir = Path::new(&appdata).join("io.github.clash-verge-rev.clash-verge-rev");
        let verge_yaml = clash_dir.join("verge.yaml");
        if let Ok(txt) = fs::read_to_string(&verge_yaml) {
            let got = txt
                .lines()
                .find_map(|l| l.trim().strip_prefix("verge_mixed_port:"))
                .and_then(|v| v.trim().parse::<u16>().ok())
                .unwrap_or(0);
            push(
                "Clash verge_mixed_port == upstream",
                got == up_port,
                format!("got {got}, want {up_port}"),
            );
        }
        for (fname, label) in [
            ("config.yaml", "Clash template config.yaml"),
            ("clash-verge.yaml", "generated runtime config"),
        ] {
            let p = clash_dir.join(fname);
            if let Ok(txt) = fs::read_to_string(&p) {
                let got = txt
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("mixed-port:"))
                    .and_then(|v| v.trim().parse::<u16>().ok())
                    .unwrap_or(0);
                push(
                    &format!("{label} mixed-port == upstream"),
                    got == up_port,
                    format!("got {got}, want {up_port}"),
                );
            }
        }
        let studio = Path::new(&appdata)
            .join("Antigravity Studio")
            .join("config.v2.json");
        if let Ok(raw) = fs::read_to_string(&studio) {
            if let Ok(v) =
                serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
            {
                let sp = v.get("proxy_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let op = v
                    .get("outbound_proxy")
                    .and_then(|o| o.get("port"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16;
                if relay_port > 0 {
                    push(
                        "Studio proxy_port == relay",
                        sp == relay_port,
                        format!("got {sp}, want {relay_port}"),
                    );
                }
                push(
                    "Studio outbound port == upstream",
                    op == up_port,
                    format!("got {op}, want {up_port}"),
                );
            }
        }
    }
    if !localapp.is_empty() {
        for p in [
            setup_dir.join("antigravity.pbprofile"),
            Path::new(&localapp)
                .join("ProxyBridge")
                .join("antigravity.pbprofile"),
        ] {
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(v) =
                    serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
                {
                    let got = v
                        .get("ProxyConfigs")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(|o| o.get("Port"))
                        .and_then(|pv| {
                            pv.as_u64()
                                .or_else(|| pv.as_str()?.trim().parse::<u64>().ok())
                        })
                        .unwrap_or(0) as u16;
                    let dir_tag = p
                        .parent()
                        .and_then(|d| d.file_name())
                        .and_then(|n| n.to_str())
                        .unwrap_or("profile");
                    push(
                        &format!("bridge profile upstream port ({dir_tag})"),
                        got == up_port,
                        format!("got {got}, want {up_port}"),
                    );
                }
            }
        }
    }

    let failed = checks.iter().filter(|c| !c.ok).count();
    let passed = checks.len() - failed;
    let _ = json!({});
    let _ = BTreeMap::<String, u16>::new();
    Ok(PortsVerifyReport {
        ok: failed == 0,
        passed_count: passed,
        failed_count: failed,
        checks,
    })
}
