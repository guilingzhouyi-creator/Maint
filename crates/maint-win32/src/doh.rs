use crate::memory_pdh::snapshot_processes;
use crate::network_win::{
    broadcast_setting_change, notify_wininet_proxy_changed, probe_dns_udp_server,
    query_active_adapters, query_best_ipv4_interface_index, query_tcp_table,
    test_doh_template_endpoint, NetworkAdapterInfo,
};
use chrono::{Datelike, Duration, NaiveDateTime, Utc};
use maint_core::config::{DnsDohConfig, DnsHealthState, PortsConfig};
use maint_core::error::{MaintError, Result};
use maint_core::logging::{decode_win_cli_bytes, is_current_process_admin, rotate_log_file};
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsBaseline {
    pub schema: u32,
    #[serde(rename = "capturedAt")]
    pub captured_at: String,
    #[serde(rename = "interfaceIndex")]
    pub interface_index: u32,
    #[serde(rename = "interfaceAlias")]
    pub interface_alias: String,
    #[serde(rename = "interfaceGuid")]
    pub interface_guid: String,
    #[serde(rename = "networkProfile")]
    pub network_profile: String,
    pub gateway: String,
    #[serde(rename = "ipv4Mode")]
    pub ipv4_mode: String,
    #[serde(rename = "ipv6Mode")]
    pub ipv6_mode: String,
    #[serde(rename = "staticNameServer")]
    pub static_name_server: String,
    #[serde(rename = "staticNameServer6")]
    pub static_name_server6: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsAppliedState {
    pub schema: u32,
    #[serde(rename = "appliedAt")]
    pub applied_at: String,
    #[serde(rename = "interfaceIndex")]
    pub interface_index: u32,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub template: String,
    #[serde(rename = "ipv6Template")]
    pub ipv6_template: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DohGuardReport {
    pub action: String,
    pub decision: String,
    pub healthy: bool,
    #[serde(rename = "onDoh")]
    pub on_doh: bool,
    pub cooling: bool,
    #[serde(rename = "portProxyAligned")]
    pub port_proxy_aligned: bool,
    #[serde(rename = "browserPoliciesSynced")]
    pub browser_policies_synced: usize,
    #[serde(rename = "setIndex")]
    pub set_index: i32,
    pub logs: Vec<String>,
}

/// Canonical pure decision table matching `Get-GuardDecision` in `ensure-doh.ps1`.
#[must_use]
pub fn doh_guard_decision(on_doh: bool, healthy: bool, cooling: bool) -> &'static str {
    if cooling {
        return "cooldown";
    }
    if on_doh && !healthy {
        return "failopen";
    }
    if !healthy {
        return "skip";
    }
    "continue"
}

fn append_dns_log(
    log_path: &Path,
    comp: &str,
    event: &str,
    action: &str,
    detail: &str,
    level: &str,
) {
    let now = Utc::now();
    let ms = now.timestamp_subsec_millis() % 1000;
    let pid = std::process::id();
    let msg = if detail.is_empty() {
        format!("event={event} action={action}")
    } else {
        format!("event={event} action={action} {detail}")
    };
    let line = format!(
        "{}.{ms:03}Z [{level:<5}] [{comp:<5}] [{pid}] {msg}\n",
        now.format("%Y-%m-%d %H:%M:%S")
    );
    let _ = rotate_log_file(log_path, 524_288, 5, true);
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn reg_set_str_if_diff(key: &RegKey, name: &str, want: &str) -> bool {
    let cur = key.get_value::<String, _>(name).ok();
    if cur.as_deref() == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

fn reg_set_u32_if_diff(key: &RegKey, name: &str, want: u32) -> bool {
    let cur = key.get_value::<u32, _>(name).ok();
    if cur == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

/// Enforce Edge + Chrome HKLM anti-leak policies without registry write churn when aligned.
pub fn enforce_browser_policies(log_cb: &mut impl FnMut(&str)) -> usize {
    let want_doh_tpl = "https://223.5.5.5/dns-query{?dns} https://1.12.12.12/dns-query{?dns} https://dns.alidns.com/dns-query{?dns} https://doh.pub/dns-query{?dns}";
    let mut updates = 0usize;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for sub in [
        r"SOFTWARE\Policies\Google\Chrome",
        r"SOFTWARE\Policies\Microsoft\Edge",
    ] {
        let Ok((key, _)) = hklm.create_subkey_with_flags(sub, KEY_READ | KEY_WRITE) else {
            continue;
        };
        let leaf = Path::new(sub)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Browser");
        if reg_set_str_if_diff(&key, "DnsOverHttpsMode", "secure") {
            updates += 1;
            log_cb(&format!(
                "policy=\"{leaf}\" name=DnsOverHttpsMode val=secure"
            ));
        }
        if reg_set_str_if_diff(&key, "DnsOverHttpsTemplates", want_doh_tpl) {
            updates += 1;
            log_cb(&format!(
                "policy=\"{leaf}\" name=DnsOverHttpsTemplates val=multi_ip_bootstrap"
            ));
        }
        if reg_set_u32_if_diff(&key, "BuiltinDnsClientEnabled", 1) {
            updates += 1;
        }
        if reg_set_str_if_diff(&key, "WebRtcIPHandling", "disable_non_proxied_udp") {
            updates += 1;
            log_cb(&format!(
                "policy=\"{leaf}\" name=WebRtcIPHandling val=disable_non_proxied_udp"
            ));
        }
        if reg_set_str_if_diff(&key, "WebRtcLocalhostIpHandling", "disable_non_proxied_udp") {
            updates += 1;
        }
        if reg_set_u32_if_diff(&key, "QuicAllowed", 0) {
            updates += 1;
            log_cb(&format!("policy=\"{leaf}\" name=QuicAllowed val=0"));
        }
        if reg_set_u32_if_diff(&key, "DefaultGeolocationSetting", 2) {
            updates += 1;
        }
        if key
            .get_value::<String, _>("DefinePreferredLanguages")
            .unwrap_or_default()
            .trim()
            .is_empty()
            && reg_set_str_if_diff(&key, "DefinePreferredLanguages", "en-US,en")
        {
            updates += 1;
        }
        if reg_set_u32_if_diff(&key, "NetworkPredictionOptions", 2) {
            updates += 1;
        }
        if reg_set_u32_if_diff(&key, "MetricsReportingEnabled", 0) {
            updates += 1;
        }
        if reg_set_u32_if_diff(&key, "UrlKeyedAnonymizedDataCollectionEnabled", 0) {
            updates += 1;
        }
        if reg_set_u32_if_diff(&key, "AlternateErrorPagesEnabled", 0) {
            updates += 1;
        }
    }
    updates
}

/// Apply full anti-leak system + browser hardening (`apply-hardening` equivalent).
pub fn apply_proxy_hardening() -> Result<Vec<String>> {
    if !is_current_process_admin() {
        return Err(MaintError::RequiresAdmin {
            op: "apply_proxy_hardening",
        });
    }
    let mut notes = Vec::new();
    let n_pol = enforce_browser_policies(&mut |msg| notes.push(msg.to_owned()));
    notes.push(format!("Browser policies updated: {n_pol}"));

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(cap) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
        KEY_WRITE,
    ) {
        let _ = cap.set_value("Value", &"Allow");
        notes.push("Location Consent set to Allow".to_owned());
    }
    let _ = Command::new("sc.exe")
        .args(["config", "lfsvc", "start=", "demand"])
        .output();
    if let Ok(lf) =
        hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services\lfsvc", KEY_WRITE)
    {
        let _ = lf.set_value("Start", &3u32);
    }
    let _ = crate::network_win::start_service_by_name("lfsvc");
    if let Ok((t6, _)) = hklm.create_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters")
    {
        let _ = t6.set_value("DisabledComponents", &40u32);
        notes.push("Tcpip6 DisabledComponents=0x28 (40)".to_owned());
    }
    for rule_name in [
        "AntigravityProxyPair-Block-Direct-IPv6-Outbound",
        "AntigravityProxyPair-Allow-Mihomo-IPv6-Outbound",
    ] {
        let _ = Command::new("netsh.exe")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .output();
    }
    Ok(notes)
}

fn query_portproxy_target(listen_port: u16) -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let pp = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp")
        .ok()?;
    let key = format!("0.0.0.0/{listen_port}");
    pp.get_value::<String, _>(&key).ok()
}

/// Ensure WSL2 `0.0.0.0:<wsl_port> -> 127.0.0.1:<upstream_port>` PortProxy + firewall rule match `ports.json`.
pub fn ensure_wsl_portproxy(wsl_port: u16, upstream_port: u16) -> (bool, bool) {
    let want = format!("127.0.0.1/{upstream_port}");
    if query_portproxy_target(wsl_port).as_deref() == Some(want.as_str()) {
        return (true, false);
    }
    if !is_current_process_admin() {
        return (false, false);
    }
    let ok = Command::new("netsh.exe")
        .args([
            "interface",
            "portproxy",
            "set",
            "v4tov4",
            &format!("listenport={wsl_port}"),
            "listenaddress=0.0.0.0",
            &format!("connectport={upstream_port}"),
            "connectaddress=127.0.0.1",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        let _ = Command::new("netsh.exe")
            .args([
                "advfirewall",
                "firewall",
                "set",
                "rule",
                &format!("name=CCSwitch WSL proxy {wsl_port}"),
                "new",
                "remoteip=172.16.0.0/12,192.168.0.0/16,127.0.0.1",
            ])
            .output();
    }
    (ok, ok)
}

fn find_primary_adapter() -> Option<NetworkAdapterInfo> {
    let adapters = query_active_adapters();
    if let Some(best_idx) = query_best_ipv4_interface_index() {
        if let Some(found) = adapters.iter().find(|a| a.if_index == best_idx) {
            return Some(found.clone());
        }
    }
    adapters.into_iter().next()
}

fn test_dns_resolve_udp_or_os(dns_servers: &[String], name: &str) -> bool {
    for srv in dns_servers {
        let clean = srv.split('/').next().unwrap_or(srv).trim();
        if !clean.is_empty() && probe_dns_udp_server(clean, name, 1500).0 {
            return true;
        }
    }
    // Fallback check against OS public/local resolver or Cloudflare/Quad9 when UDP probe returns empty
    use std::net::ToSocketAddrs;
    format!("{name}:80").to_socket_addrs().is_ok()
}

fn compact_proxypair_logs(root_dir: &Path, archive_dir: &Path) {
    let caps: &[(&Path, &str, u64, usize)] = &[
        (root_dir, "service.log", 2 * 1024 * 1024, 6),
        (root_dir, "cascade.log", 512 * 1024, 5),
        (root_dir, "stack.log", 512 * 1024, 5),
        (root_dir, "timezone-cascade.log", 512 * 1024, 5),
        (root_dir, "bridge.log", 8 * 1024 * 1024, 10),
        (root_dir, "bridge-error.log", 1024 * 1024, 4),
        (root_dir, "runner.log", 1024 * 1024, 3),
        (root_dir, "fatal.log", 1024 * 1024, 3),
        (archive_dir, "dns-guard.log", 512 * 1024, 5),
        (archive_dir, "dns-switch.log", 512 * 1024, 5),
        (archive_dir, "dns-restore.log", 512 * 1024, 5),
    ];
    for &(dir, fname, max_bytes, keep) in caps {
        let p = dir.join(fname);
        if p.is_file() {
            let _ = rotate_log_file(&p, max_bytes, keep, true);
        }
    }
}

fn same_str_set(a: &[String], b: &[String]) -> bool {
    let mut xa: Vec<String> = a.iter().filter(|s| !s.is_empty()).cloned().collect();
    let mut xb: Vec<String> = b.iter().filter(|s| !s.is_empty()).cloned().collect();
    xa.sort();
    xa.dedup();
    xb.sort();
    xb.dedup();
    xa == xb
}

fn query_adapter_dns_via_netsh(iface_name: &str, ipv6: bool) -> Vec<String> {
    let proto = if ipv6 { "ipv6" } else { "ipv4" };
    let out = Command::new("netsh.exe")
        .args(["interface", proto, "show", "dnsservers", iface_name])
        .output();
    let Ok(out) = out else {
        return Vec::new();
    };
    let text = decode_win_cli_bytes(&out.stdout);
    let mut list = Vec::new();
    for line in text.lines() {
        for tok in line.split_whitespace() {
            let trimmed = tok.trim();
            let valid = if ipv6 {
                trimmed.contains(':') && trimmed.parse::<std::net::Ipv6Addr>().is_ok()
            } else {
                trimmed.parse::<std::net::Ipv4Addr>().is_ok()
            };
            if valid {
                list.push(trimmed.to_owned());
            }
        }
    }
    list
}

fn read_doh_health(path: &Path) -> DnsHealthState {
    if let Ok(raw) = fs::read_to_string(path) {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        if let Ok(st) = serde_json::from_str::<DnsHealthState>(trimmed) {
            return st;
        }
    }
    DnsHealthState::default()
}

fn save_doh_health(path: &Path, st: &DnsHealthState) {
    if let Ok(js) = serde_json::to_string(st) {
        let _ = write_atomic_utf8(path, &format!("{js}\n"));
    }
}

fn read_doh_registered_servers() -> HashSet<String> {
    let mut out = HashSet::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(wk) = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers")
    {
        for sub in wk.enum_keys().flatten() {
            out.insert(sub);
        }
    }
    out
}

fn ensure_doh_template(ip: &str, tpl: &str, log_path: &Path, action_ev: &str) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sub =
        format!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers\{ip}");
    if let Ok(k) = hklm.open_subkey(&sub) {
        let cur_t = k.get_value::<String, _>("Template").unwrap_or_default();
        let flags = k.get_value::<u64, _>("Flags").unwrap_or(0);
        if cur_t.trim_end_matches('/') == tpl.trim_end_matches('/') && flags != 0 {
            return;
        }
    }
    let _ = Command::new("netsh.exe")
        .args([
            "dns",
            "add",
            "encryption",
            &format!("server={ip}"),
            &format!("dohtemplate={tpl}"),
            "autoupgrade=yes",
            "udpfallback=no",
        ])
        .output();
    append_dns_log(
        log_path,
        "DNS",
        action_ev,
        "template",
        &format!("server=\"{ip}\" state=registered"),
        "INFO",
    );
}

#[derive(Debug, Clone)]
pub struct DohApplyOpts {
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6_server: String,
    pub ipv6_secondary: String,
    pub ipv6_template: String,
    pub probe_timeout_sec: u64,
    pub new_baseline: bool,
    pub baseline_only: bool,
    pub quiet: bool,
}

impl Default for DohApplyOpts {
    fn default() -> Self {
        Self {
            server: "1.12.12.12".to_owned(),
            secondary: "120.53.53.53".to_owned(),
            template: "https://doh.pub/dns-query".to_owned(),
            ipv6_server: String::new(),
            ipv6_secondary: String::new(),
            ipv6_template: String::new(),
            probe_timeout_sec: 12,
            new_baseline: false,
            baseline_only: false,
            quiet: false,
        }
    }
}

/// Apply DoH resolver with baseline capture, RFC8484 preflight & auto-rollback.
pub fn set_doh_resolver(
    setup_dir: &Path,
    archive_dir: &Path,
    mut opts: DohApplyOpts,
) -> Result<i32> {
    let baseline_file = archive_dir.join("dns-baseline.json");
    let applied_file = archive_dir.join("dns-applied.json");
    let config_file = archive_dir.join("dns-doh-config.json");
    let flag_file = archive_dir.join("dns-doh-disabled.flag");
    let log_file = archive_dir.join("dns-switch.log");
    let _ = fs::create_dir_all(archive_dir);

    if !is_current_process_admin() {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "done",
            "exit=2 reason=not_admin",
            "ERROR",
        );
        return Ok(2);
    }
    let Some(adapter) = find_primary_adapter() else {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "done",
            "exit=2 reason=no_default_route",
            "ERROR",
        );
        return Ok(2);
    };
    append_dns_log(
        &log_file,
        "DNS",
        "dns_switch",
        "start",
        &format!("adapter={} iface=\"{}\"", adapter.if_index, adapter.name),
        "INFO",
    );

    if !baseline_file.is_file() || opts.new_baseline {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let guid_braced = if adapter.guid.starts_with('{') {
            adapter.guid.clone()
        } else {
            format!("{{{}}}", adapter.guid)
        };
        let static4 = hklm
            .open_subkey(format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_braced}"
            ))
            .ok()
            .and_then(|k| k.get_value::<String, _>("NameServer").ok())
            .unwrap_or_default();
        let static6 = hklm
            .open_subkey(format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{guid_braced}"
            ))
            .ok()
            .and_then(|k| k.get_value::<String, _>("NameServer").ok())
            .unwrap_or_default();
        let v4 = query_adapter_dns_via_netsh(&adapter.name, false);
        let v6 = query_adapter_dns_via_netsh(&adapter.name, true);
        let bl = DnsBaseline {
            schema: 2,
            captured_at: format!("{}Z", Utc::now().format("%Y-%m-%d %H:%M:%S")),
            interface_index: adapter.if_index,
            interface_alias: adapter.name.clone(),
            interface_guid: adapter.guid.clone(),
            network_profile: String::new(),
            gateway: adapter.gateways.first().cloned().unwrap_or_default(),
            ipv4_mode: if static4.is_empty() { "dhcp" } else { "static" }.to_owned(),
            ipv6_mode: if static6.is_empty() { "dhcp" } else { "static" }.to_owned(),
            static_name_server: static4,
            static_name_server6: static6,
            ipv4: v4.clone(),
            ipv6: v6,
        };
        if let Ok(js) = serde_json::to_string_pretty(&bl) {
            let _ = write_atomic_utf8(&baseline_file, &format!("{js}\n"));
        }
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "baseline",
            &format!(
                "mode=captured gateway=\"{}\" ipv4Mode={}",
                bl.gateway, bl.ipv4_mode
            ),
            "INFO",
        );
    }

    if opts.baseline_only {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "done",
            "exit=0 reason=baseline_only",
            "INFO",
        );
        return Ok(0);
    }

    let probe_timeout_ms =
        (opts.probe_timeout_sec.saturating_mul(1000)).min(i32::MAX as u64) as i32;
    if !test_doh_template_endpoint(&opts.template, probe_timeout_ms) {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "preflight",
            &format!("family=ipv4 template=\"{}\" result=fail", opts.template),
            "ERROR",
        );
        return Ok(3);
    }
    if !opts.ipv6_server.is_empty()
        && !opts.ipv6_template.is_empty()
        && !test_doh_template_endpoint(&opts.ipv6_template, probe_timeout_ms)
    {
        opts.ipv6_server.clear();
    }

    ensure_doh_template(&opts.server, &opts.template, &log_file, "dns_switch");
    if !opts.secondary.is_empty() {
        ensure_doh_template(&opts.secondary, &opts.template, &log_file, "dns_switch");
    }

    let name_arg = format!("name={}", adapter.name);
    let _ = Command::new("netsh.exe")
        .args([
            "interface",
            "ip",
            "set",
            "dns",
            &name_arg,
            "static",
            &opts.server,
            "primary",
        ])
        .output();
    if !opts.secondary.is_empty() {
        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ip",
                "add",
                "dns",
                &name_arg,
                &opts.secondary,
                "index=2",
            ])
            .output();
    }

    let mut v6_applied = Vec::new();
    if !opts.ipv6_server.is_empty() {
        ensure_doh_template(
            &opts.ipv6_server,
            &opts.ipv6_template,
            &log_file,
            "dns_switch",
        );
        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &name_arg,
                "static",
                &opts.ipv6_server,
                "primary",
            ])
            .output();
        v6_applied.push(opts.ipv6_server.clone());
        if !opts.ipv6_secondary.is_empty() {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ipv6",
                    "add",
                    "dnsservers",
                    &name_arg,
                    &opts.ipv6_secondary,
                    "index=2",
                ])
                .output();
            v6_applied.push(opts.ipv6_secondary.clone());
        }
    }
    let _ = Command::new("ipconfig.exe").arg("/flushdns").output();

    let applied = DnsAppliedState {
        schema: 1,
        applied_at: format!("{}Z", Utc::now().format("%Y-%m-%d %H:%M:%S")),
        interface_index: adapter.if_index,
        ipv4: vec![opts.server.clone(), opts.secondary.clone()],
        ipv6: v6_applied,
        template: opts.template.clone(),
        ipv6_template: opts.ipv6_template.clone(),
    };
    if let Ok(js) = serde_json::to_string_pretty(&applied) {
        let _ = write_atomic_utf8(&applied_file, &format!("{js}\n"));
    }

    let prev_rot = DnsDohConfig::load(&config_file).ok().map(|c| c.rotation);
    let new_cfg = DnsDohConfig {
        schema: 1,
        server: opts.server.clone(),
        secondary: opts.secondary.clone(),
        template: opts.template.clone(),
        ipv6: opts.ipv6_server.clone(),
        ipv6_secondary: opts.ipv6_secondary.clone(),
        ipv6_template: opts.ipv6_template.clone(),
        rotation: prev_rot.unwrap_or_default(),
    };
    if let Ok(js) = serde_json::to_string_pretty(&new_cfg) {
        let _ = write_atomic_utf8(&config_file, &format!("{js}\n"));
    }
    let _ = fs::remove_file(&flag_file);

    std::thread::sleep(std::time::Duration::from_secs(2));
    let ok = test_dns_resolve_udp_or_os(&[opts.server.clone()], "example.com")
        && test_dns_resolve_udp_or_os(&[opts.server.clone()], "www.baidu.com");
    if !ok {
        let _ = restore_dns_baseline(
            setup_dir,
            archive_dir,
            DohRestoreOpts {
                quiet: opts.quiet,
                full: false,
            },
        );
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "done",
            "exit=1 reason=verify_failed",
            "ERROR",
        );
        return Ok(1);
    }
    append_dns_log(&log_file, "DNS", "dns_switch", "done", "exit=0", "INFO");
    Ok(0)
}

#[derive(Debug, Clone, Default)]
pub struct DohRestoreOpts {
    pub quiet: bool,
    pub full: bool,
}

/// Restore OS DNS settings back to `dns-baseline.json` (or DHCP) and opt out via `dns-doh-disabled.flag`.
pub fn restore_dns_baseline(
    _setup_dir: &Path,
    archive_dir: &Path,
    opts: DohRestoreOpts,
) -> Result<i32> {
    let baseline_file = archive_dir.join("dns-baseline.json");
    let applied_file = archive_dir.join("dns-applied.json");
    let config_file = archive_dir.join("dns-doh-config.json");
    let flag_file = archive_dir.join("dns-doh-disabled.flag");
    let wsl_flag_file = archive_dir.join("wsl-proxy-disabled.flag");
    let tz_iana_file = archive_dir.join("current-tz.iana");
    let log_file = archive_dir.join("dns-restore.log");
    let _ = fs::create_dir_all(archive_dir);

    if !is_current_process_admin() {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_restore",
            "done",
            "exit=2 reason=not_admin",
            "ERROR",
        );
        return Ok(2);
    }

    let baseline: Option<DnsBaseline> = fs::read_to_string(&baseline_file)
        .ok()
        .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok());
    let adapter = if let Some(ref bl) = baseline {
        query_active_adapters()
            .into_iter()
            .find(|a| a.if_index == bl.interface_index)
            .or_else(find_primary_adapter)
    } else {
        find_primary_adapter()
    };
    let Some(adapter) = adapter else {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_restore",
            "done",
            "exit=2 reason=no_adapter",
            "ERROR",
        );
        return Ok(2);
    };

    let name_arg = format!("name={}", adapter.name);
    let st4 = baseline
        .as_ref()
        .map(|b| b.static_name_server.trim().to_owned())
        .unwrap_or_default();
    if !st4.is_empty() {
        let ips: Vec<&str> = st4
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(first) = ips.first() {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    &name_arg,
                    "static",
                    first,
                    "primary",
                ])
                .output();
            for (idx, ip) in ips.iter().skip(1).enumerate() {
                let _ = Command::new("netsh.exe")
                    .args([
                        "interface",
                        "ip",
                        "add",
                        "dns",
                        &name_arg,
                        ip,
                        &format!("index={}", idx + 2),
                    ])
                    .output();
            }
        }
    } else {
        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &name_arg,
                "source=dhcp",
            ])
            .output();
    }

    let v6mode = baseline
        .as_ref()
        .map(|b| b.ipv6_mode.as_str())
        .unwrap_or("dhcp");
    if v6mode == "static" {
        if let Some(first6) = baseline.as_ref().and_then(|b| b.ipv6.first()) {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "static",
                    first6,
                    "primary",
                ])
                .output();
        }
    } else {
        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &name_arg,
                "source=dhcp",
            ])
            .output();
    }

    let mut servers: HashSet<String> = HashSet::new();
    if let Ok(raw) = fs::read_to_string(&applied_file) {
        if let Ok(ap) =
            serde_json::from_str::<DnsAppliedState>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
            for s in ap.ipv4.into_iter().chain(ap.ipv6) {
                if !s.is_empty() {
                    servers.insert(s);
                }
            }
        }
    }
    if let Ok(cfg) = DnsDohConfig::load(&config_file) {
        for s in cfg.rotation.sets {
            if !s.server.is_empty() {
                servers.insert(s.server);
            }
        }
        if !cfg.ipv6.is_empty() {
            servers.insert(cfg.ipv6);
        }
    }
    if servers.is_empty() {
        for s in ["1.12.12.12", "2400:3200::1", "223.5.5.5", "120.53.53.53"] {
            servers.insert(s.to_owned());
        }
    }
    for s in servers {
        let _ = Command::new("netsh.exe")
            .args(["dns", "delete", "encryption", &format!("server={s}")])
            .output();
    }
    let _ = enforce_browser_policies(&mut |_| {});

    if opts.full {
        let _ = Command::new("netsh.exe")
            .args(["winhttp", "reset", "proxy"])
            .output();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(env_k) = hkcu.open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) {
            for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_OPTIONS"] {
                let _ = env_k.delete_value(v);
            }
            if env_k.get_value::<String, _>("BASH_ENV").ok().as_deref()
                == Some("/etc/profile.d/wsl_proxy.sh")
            {
                let _ = env_k.delete_value("BASH_ENV");
            }
        }
        let stamp = format!(
            "{}Z user rollback\n",
            Utc::now().format("%Y-%m-%d %H:%M:%S")
        );
        let _ = write_atomic_utf8(&wsl_flag_file, &stamp);
        let _ = write_atomic_utf8(&tz_iana_file, "Asia/Shanghai\n");
    }

    let stamp = format!(
        "{}Z user rollback\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S")
    );
    let _ = write_atomic_utf8(&flag_file, &stamp);
    let _ = Command::new("ipconfig.exe").arg("/flushdns").output();
    if let Ok(ie) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ | KEY_WRITE,
    ) {
        if ie.get_value::<u32, _>("ProxyEnable").unwrap_or(0) == 1 {
            let _ = ie.set_value("ProxyEnable", &0u32);
        }
    }
    notify_wininet_proxy_changed();
    broadcast_setting_change("Environment");

    std::thread::sleep(std::time::Duration::from_secs(1));
    let ok = test_dns_resolve_udp_or_os(&[], "example.com")
        || test_dns_resolve_udp_or_os(&[], "www.baidu.com");
    append_dns_log(
        &log_file,
        "DNS",
        "dns_restore",
        "done",
        if ok { "exit=0" } else { "exit=1" },
        if ok { "INFO" } else { "ERROR" },
    );
    let _ = opts.quiet;
    Ok(if ok { 0 } else { 1 })
}

/// Periodic / event-driven guard matching `ensure-doh.ps1` cleanly in pure Rust + Win32.
pub fn ensure_doh_tick(
    setup_dir: &Path,
    archive_dir: &Path,
    quiet: bool,
    enforce_policies: bool,
) -> Result<DohGuardReport> {
    let config_file = archive_dir.join("dns-doh-config.json");
    let flag_file = archive_dir.join("dns-doh-disabled.flag");
    let health_file = archive_dir.join("dns-health.json");
    let log_file = archive_dir.join("dns-guard.log");
    let root_dir = setup_dir.parent().unwrap_or(setup_dir);
    let mut logs = Vec::new();

    if enforce_policies {
        let mut policy_msgs = Vec::new();
        let n = enforce_browser_policies(&mut |m| policy_msgs.push(m.to_owned()));
        for pm in &policy_msgs {
            append_dns_log(&log_file, "DNS", "dns_guard", "browser_guard", pm, "INFO");
            logs.push(pm.clone());
        }
        compact_proxypair_logs(root_dir, archive_dir);
        let reload_flag = archive_dir.join("restart-mihomo.flag");
        if reload_flag.is_file() && fs::remove_file(&reload_flag).is_ok() {
            for p in snapshot_processes(false) {
                if p.name_lower == "verge-mihomo.exe" {
                    let _ = crate::memory_pdh::terminate_process_pid(p.pid);
                }
            }
            append_dns_log(
                &log_file,
                "DNS",
                "dns_guard",
                "core_restart",
                "verge-mihomo restarted by elevated guard",
                "INFO",
            );
        }
        let _ = n;
    }

    let (wsl_p, up_p) = PortsConfig::load(&setup_dir.join("ports.json"))
        .map(|pc| {
            let w = pc
                .bridges
                .wsl_port_proxy
                .as_ref()
                .map(|b| b.port)
                .unwrap_or(15722);
            let u = pc.roles.get("upstream").map(|r| r.port).unwrap_or(8329);
            (w, u)
        })
        .unwrap_or((15722, 8329));
    let (pp_aligned, pp_changed) = ensure_wsl_portproxy(wsl_p, up_p);
    if pp_changed {
        let msg = format!("portproxy 0.0.0.0:{wsl_p} -> 127.0.0.1:{up_p} aligned");
        append_dns_log(&log_file, "DNS", "dns_guard", "portproxy", &msg, "INFO");
        logs.push(msg);
    }

    if flag_file.is_file() {
        for stale in ["120.53.53.53", "223.5.5.5", "223.6.6.6", "1.12.12.12"] {
            if read_doh_registered_servers().contains(stale) && is_current_process_admin() {
                let _ = Command::new("netsh.exe")
                    .args(["dns", "delete", "encryption", &format!("server={stale}")])
                    .output();
            }
        }
        return Ok(DohGuardReport {
            action: "disabled_flag".to_owned(),
            decision: "disabled".to_owned(),
            healthy: true,
            on_doh: false,
            cooling: false,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: -1,
            logs,
        });
    }

    let Ok(cfg) = DnsDohConfig::load(&config_file) else {
        return Ok(DohGuardReport {
            action: "no_config".to_owned(),
            decision: "skip".to_owned(),
            healthy: true,
            on_doh: false,
            cooling: false,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: -1,
            logs,
        });
    };

    let (set_idx, exp_srv, exp_sec, exp_tpl) =
        if cfg.rotation.enabled && !cfg.rotation.sets.is_empty() {
            let idx = ((Utc::now().ordinal0() + 1) as usize) % cfg.rotation.sets.len();
            let s = &cfg.rotation.sets[idx];
            (
                idx as i32,
                s.server.clone(),
                s.secondary.clone(),
                s.template.clone(),
            )
        } else if !cfg.server.is_empty() {
            (
                -1,
                cfg.server.clone(),
                cfg.secondary.clone(),
                cfg.template.clone(),
            )
        } else {
            return Ok(DohGuardReport {
                action: "empty_config".to_owned(),
                decision: "skip".to_owned(),
                healthy: true,
                on_doh: false,
                cooling: false,
                port_proxy_aligned: pp_aligned,
                browser_policies_synced: 0,
                set_index: -1,
                logs,
            });
        };

    let Some(adapter) = find_primary_adapter() else {
        return Ok(DohGuardReport {
            action: "no_adapter".to_owned(),
            decision: "skip".to_owned(),
            healthy: false,
            on_doh: false,
            cooling: false,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: set_idx,
            logs,
        });
    };

    let cur4 = query_adapter_dns_via_netsh(&adapter.name, false);
    let cur6 = query_adapter_dns_via_netsh(&adapter.name, true);
    let all_doh_srvs: Vec<String> = if cfg.rotation.enabled && !cfg.rotation.sets.is_empty() {
        cfg.rotation.sets.iter().map(|s| s.server.clone()).collect()
    } else {
        vec![cfg.server.clone()]
    };
    let on_doh = cur4.first().is_some_and(|c| all_doh_srvs.contains(c));

    let mut healthy = test_dns_resolve_udp_or_os(&cur4, "example.com");
    if !healthy {
        std::thread::sleep(std::time::Duration::from_secs(5));
        healthy = test_dns_resolve_udp_or_os(&cur4, "example.com");
    }

    let mut h = read_doh_health(&health_file);
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%d %H:%M:%S").to_string();
    let mut cooling = false;
    if !h.cooldown_until.is_empty() {
        if let Ok(until) =
            NaiveDateTime::parse_from_str(h.cooldown_until.trim(), "%Y-%m-%d %H:%M:%S")
        {
            cooling = now_utc.naive_utc() < until;
        }
        if !cooling {
            h.cooldown_until.clear();
            save_doh_health(&health_file, &h);
        }
    }

    let decision = doh_guard_decision(on_doh, healthy, cooling);
    if healthy && h.failures > 0 {
        h.failures = 0;
        h.first_fail_at.clear();
        save_doh_health(&health_file, &h);
    }

    if decision == "cooldown" {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_guard",
            "cooldown",
            &format!("until=\"{}\"", h.cooldown_until),
            "INFO",
        );
        return Ok(DohGuardReport {
            action: "cooldown".to_owned(),
            decision: decision.to_owned(),
            healthy,
            on_doh,
            cooling,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: set_idx,
            logs,
        });
    }
    if decision == "skip" {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_guard",
            "readiness",
            "resolve=false action=skip",
            "WARN",
        );
        return Ok(DohGuardReport {
            action: "skip_unhealthy".to_owned(),
            decision: decision.to_owned(),
            healthy,
            on_doh,
            cooling,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: set_idx,
            logs,
        });
    }
    if decision == "failopen" {
        if h.first_fail_at.is_empty() {
            h.first_fail_at = now_iso.clone();
        }
        h.failures += 1;
        append_dns_log(
            &log_file,
            "DNS",
            "dns_guard",
            "health",
            &format!(
                "onDoh=true resolve=false failures={} first_fail=\"{}\"",
                h.failures, h.first_fail_at
            ),
            "WARN",
        );
        if is_current_process_admin() {
            let name_arg = format!("name={}", adapter.name);
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "source=dhcp",
                ])
                .output();
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "source=dhcp",
                ])
                .output();
            let _ = Command::new("ipconfig.exe").arg("/flushdns").output();
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        let recovered = test_dns_resolve_udp_or_os(&[], "example.com");
        h.cooldown_until = (now_utc + Duration::minutes(30))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        h.failures = 0;
        h.first_fail_at.clear();
        save_doh_health(&health_file, &h);
        append_dns_log(
            &log_file,
            "DNS",
            "dns_guard",
            "failopen",
            &format!(
                "dhcp_restored=true recovered={recovered} cooldown_until=\"{}\"",
                h.cooldown_until
            ),
            "WARN",
        );
        return Ok(DohGuardReport {
            action: "failopen_dhcp".to_owned(),
            decision: decision.to_owned(),
            healthy: recovered,
            on_doh,
            cooling: true,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: set_idx,
            logs,
        });
    }

    let ok4 = same_str_set(&cur4, &[exp_srv.clone(), exp_sec.clone()]);
    let ok6 = if cfg.ipv6.is_empty() {
        true
    } else {
        same_str_set(&cur6, &[cfg.ipv6.clone(), cfg.ipv6_secondary.clone()])
    };
    if ok4 && ok6 {
        return Ok(DohGuardReport {
            action: "aligned".to_owned(),
            decision: decision.to_owned(),
            healthy,
            on_doh,
            cooling,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: 0,
            set_index: set_idx,
            logs,
        });
    }

    let reason =
        if cfg.rotation.enabled && !ok4 && cur4.first().is_some_and(|c| all_doh_srvs.contains(c)) {
            "rotation"
        } else {
            "drift"
        };
    append_dns_log(
        &log_file,
        "DNS",
        "dns_guard",
        "apply",
        &format!(
            "reason={reason} set={set_idx} actual_v4=\"{}\"",
            cur4.join(",")
        ),
        "INFO",
    );
    let ec = set_doh_resolver(
        setup_dir,
        archive_dir,
        DohApplyOpts {
            server: exp_srv,
            secondary: exp_sec,
            template: exp_tpl,
            ipv6_server: cfg.ipv6.clone(),
            ipv6_secondary: cfg.ipv6_secondary.clone(),
            ipv6_template: cfg.ipv6_template.clone(),
            quiet,
            ..Default::default()
        },
    )?;
    append_dns_log(
        &log_file,
        "DNS",
        "dns_guard",
        "done",
        &format!("exit={ec} set={set_idx}"),
        if ec == 0 { "INFO" } else { "WARN" },
    );

    Ok(DohGuardReport {
        action: format!("reapplied_{reason}"),
        decision: decision.to_owned(),
        healthy: ec == 0,
        on_doh: true,
        cooling: false,
        port_proxy_aligned: pp_aligned,
        browser_policies_synced: 0,
        set_index: set_idx,
        logs,
    })
}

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
    let Ok(out) = Command::new("netsh")
        .args([
            "int",
            "ipv4",
            "show",
            "excludedportrange",
            &format!("protocol={proto}"),
        ])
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
        let up_port = cfg.roles.get("upstream").map(|r| r.port).unwrap_or(8329);
        let want = format!("127.0.0.1/{up_port}");
        let got = query_portproxy_target(wpp.port);
        push(
            "WSL PortProxy target == upstream",
            got.as_deref() == Some(want.as_str()),
            format!("got {}, want {want}", got.as_deref().unwrap_or("<missing>")),
        );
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
    let up_port = cfg.roles.get("upstream").map(|r| r.port).unwrap_or(8329);
    let relay_port = cfg.roles.get("relay").map(|r| r.port).unwrap_or(8321);
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if !appdata.is_empty() {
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
                push(
                    "Studio proxy_port == relay",
                    sp == relay_port,
                    format!("got {sp}, want {relay_port}"),
                );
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
