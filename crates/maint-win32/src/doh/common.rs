use crate::network_win::{
    delete_firewall_rule, probe_dns_udp_server, query_active_adapters,
    query_best_ipv4_interface_index, set_firewall_rule_remote_addresses, NetworkAdapterInfo,
};
use crate::os_env::is_current_process_admin;
use crate::reg_helpers::{reg_set_str_if_diff, reg_set_u32_if_diff, reg_set_u64_if_diff};
use chrono::Utc;
use maint_core::config::DnsHealthState;
use maint_core::error::{MaintError, Result};
use maint_core::logging::rotate_log_file;
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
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

pub(super) fn append_dns_log(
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
    let _ = crate::network_win::set_service_demand_start("lfsvc");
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
        let _ = delete_firewall_rule(rule_name);
    }
    Ok(notes)
}

pub(super) fn query_portproxy_target(listen_port: u16) -> Option<String> {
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
    let ok = {
        use std::os::windows::process::CommandExt;
        Command::new("netsh.exe")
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
            .creation_flags(0x0800_0000)
            .status()
            .is_ok_and(|s| s.success())
    };
    if ok {
        let _ = set_firewall_rule_remote_addresses(
            &format!("CCSwitch WSL proxy {wsl_port}"),
            "172.16.0.0/12,192.168.0.0/16,127.0.0.1",
        );
    }
    (ok, ok)
}

pub(super) fn find_primary_adapter() -> Option<NetworkAdapterInfo> {
    let adapters = query_active_adapters();
    if let Some(best_idx) = query_best_ipv4_interface_index() {
        if let Some(found) = adapters.iter().find(|a| a.if_index == best_idx) {
            return Some(found.clone());
        }
    }
    adapters.into_iter().next()
}

pub(super) fn test_dns_resolve_udp_or_os(dns_servers: &[String], name: &str) -> bool {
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

pub(super) fn compact_proxypair_logs(root_dir: &Path, archive_dir: &Path) {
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

pub(super) fn same_str_set(a: &[String], b: &[String]) -> bool {
    let mut xa: Vec<String> = a.iter().filter(|s| !s.is_empty()).cloned().collect();
    let mut xb: Vec<String> = b.iter().filter(|s| !s.is_empty()).cloned().collect();
    xa.sort();
    xa.dedup();
    xb.sort();
    xb.dedup();
    xa == xb
}

pub(super) fn delete_doh_well_known_server(ip: &str) {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return;
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sub = format!(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers\{trimmed}"
    );
    let _ = hklm.delete_subkey_all(sub);
}

pub(super) fn read_doh_health(path: &Path) -> DnsHealthState {
    if let Ok(raw) = fs::read_to_string(path) {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        if let Ok(st) = serde_json::from_str::<DnsHealthState>(trimmed) {
            return st;
        }
    }
    DnsHealthState::default()
}

pub(super) fn save_doh_health(path: &Path, st: &DnsHealthState) {
    if let Ok(js) = serde_json::to_string(st) {
        let _ = write_atomic_utf8(path, &format!("{js}\n"));
    }
}

pub(super) fn read_doh_registered_servers() -> HashSet<String> {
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

pub(super) fn ensure_doh_template(ip: &str, tpl: &str, log_path: &Path, action_ev: &str) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sub =
        format!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers\{ip}");
    if let Ok((k, _)) = hklm.create_subkey(&sub) {
        let chg_t = reg_set_str_if_diff(&k, "Template", tpl);
        let chg_f = reg_set_u64_if_diff(&k, "Flags", 8u64);
        if !chg_t && !chg_f {
            return;
        }
    }
    append_dns_log(
        log_path,
        "DNS",
        action_ev,
        "template",
        &format!("server=\"{ip}\" state=registered"),
        "INFO",
    );
}
