use crate::constants::{
    REG_LFSVC_SERVICE_SUBKEY, REG_LOCATION_CONSENT_SUBKEY, REG_TCPIP6_PARAMS_SUBKEY,
};
use crate::network_win::{
    delete_firewall_rule, probe_dns_udp_server, query_active_adapters,
    query_best_ipv4_interface_index, set_firewall_rule_remote_addresses, NetworkAdapterInfo,
};
use crate::os_env::is_current_process_admin;
use crate::reg_helpers::{reg_set_str_if_diff, reg_set_u32_if_diff, reg_set_u64_if_diff};
use chrono::Utc;
use maint_core::config::{
    DnsHealthState, DohGuardPolicyCfg, NetworkProfileCfg, SupervisorPolicyCfg,
};
use maint_core::error::{MaintError, Result};
use maint_core::logging::rotate_log_file;
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone, Copy)]
pub enum RegPolicyVal<'a> {
    Sz(&'a str),
    Dword(u32),
    SzIfEmpty(&'a str),
}

/// Apply a declarative table of registry policy entries only when values differ.
pub fn apply_reg_policy_batch(
    key: &RegKey,
    leaf: &str,
    entries: &[(&str, RegPolicyVal<'_>, bool)],
    log_cb: &mut impl FnMut(&str),
) -> usize {
    let mut updates = 0usize;
    for &(name, val, emit_log) in entries {
        let changed = match val {
            RegPolicyVal::Sz(s) => reg_set_str_if_diff(key, name, s),
            RegPolicyVal::Dword(d) => reg_set_u32_if_diff(key, name, d),
            RegPolicyVal::SzIfEmpty(s) => {
                key.get_value::<String, _>(name)
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
                    && reg_set_str_if_diff(key, name, s)
            }
        };
        if changed {
            updates += 1;
            if emit_log {
                let disp = match val {
                    RegPolicyVal::Sz(s) | RegPolicyVal::SzIfEmpty(s) => s.to_owned(),
                    RegPolicyVal::Dword(d) => d.to_string(),
                };
                log_cb(&format!("policy=\"{leaf}\" name={name} val={disp}"));
            }
        }
    }
    updates
}

/// Enforce browser anti-leak policies strictly from `DohGuardPolicyCfg` without unsolicited writes when empty.
pub fn enforce_browser_policies_with(
    cfg: &DohGuardPolicyCfg,
    log_cb: &mut impl FnMut(&str),
) -> usize {
    if cfg.browser_registry_keys.is_empty() {
        return 0;
    }
    let want_doh_tpl = cfg
        .browser_doh_templates
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut updates = 0usize;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for sub in &cfg.browser_registry_keys {
        let Ok((key, _)) = hklm.create_subkey_with_flags(sub, KEY_READ | KEY_WRITE) else {
            continue;
        };
        let leaf = Path::new(sub)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Browser");
        let mut entries: Vec<(&str, RegPolicyVal<'_>, bool)> = Vec::with_capacity(12);
        if !want_doh_tpl.is_empty() {
            entries.push(("DnsOverHttpsMode", RegPolicyVal::Sz("secure"), true));
            entries.push((
                "DnsOverHttpsTemplates",
                RegPolicyVal::Sz(&want_doh_tpl),
                true,
            ));
            entries.push(("BuiltinDnsClientEnabled", RegPolicyVal::Dword(1), false));
        }
        if cfg.disable_non_proxied_udp {
            entries.push((
                "WebRtcIPHandling",
                RegPolicyVal::Sz("disable_non_proxied_udp"),
                true,
            ));
            entries.push((
                "WebRtcLocalhostIpHandling",
                RegPolicyVal::Sz("disable_non_proxied_udp"),
                false,
            ));
        }
        if cfg.disable_quic {
            entries.push(("QuicAllowed", RegPolicyVal::Dword(0), true));
        }
        entries.push(("DefaultGeolocationSetting", RegPolicyVal::Dword(2), false));
        if !cfg.browser_preferred_languages.trim().is_empty() {
            entries.push((
                "DefinePreferredLanguages",
                RegPolicyVal::SzIfEmpty(cfg.browser_preferred_languages.trim()),
                false,
            ));
        }
        entries.push(("NetworkPredictionOptions", RegPolicyVal::Dword(2), false));
        entries.push(("MetricsReportingEnabled", RegPolicyVal::Dword(0), false));
        entries.push((
            "UrlKeyedAnonymizedDataCollectionEnabled",
            RegPolicyVal::Dword(0),
            false,
        ));
        entries.push(("AlternateErrorPagesEnabled", RegPolicyVal::Dword(0), false));
        updates += apply_reg_policy_batch(&key, leaf, &entries, log_cb);
    }
    updates
}

/// Enforce browser anti-leak policies using neutral defaults (no-op unless configured).
pub fn enforce_browser_policies(log_cb: &mut impl FnMut(&str)) -> usize {
    enforce_browser_policies_with(&DohGuardPolicyCfg::default(), log_cb)
}

/// Apply anti-leak system + browser hardening driven by [`NetworkProfileCfg`].
pub fn apply_proxy_hardening_with(net_cfg: &NetworkProfileCfg) -> Result<Vec<String>> {
    if !is_current_process_admin() {
        return Err(MaintError::RequiresAdmin {
            op: "apply_proxy_hardening",
        });
    }
    let mut notes = Vec::new();
    let n_pol =
        enforce_browser_policies_with(&net_cfg.doh_policy, &mut |msg| notes.push(msg.to_owned()));
    notes.push(format!("Browser policies updated: {n_pol}"));

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if !net_cfg.doh_policy.browser_registry_keys.is_empty() {
        if let Ok(cap) = hklm.open_subkey_with_flags(REG_LOCATION_CONSENT_SUBKEY, KEY_WRITE) {
            let _ = cap.set_value("Value", &"Allow");
            notes.push("Location Consent set to Allow".to_owned());
        }
        let _ = crate::network_win::set_service_demand_start("lfsvc");
        if let Ok(lf) = hklm.open_subkey_with_flags(REG_LFSVC_SERVICE_SUBKEY, KEY_WRITE) {
            let _ = lf.set_value("Start", &3u32);
        }
        let _ = crate::network_win::start_service_by_name("lfsvc");
    }
    if let Some(disabled_components) = net_cfg.supervisor_policy.tcpip6_disabled_components {
        if let Ok((t6, _)) = hklm.create_subkey(REG_TCPIP6_PARAMS_SUBKEY) {
            let _ = t6.set_value("DisabledComponents", &disabled_components);
            notes.push(format!(
                "Tcpip6 DisabledComponents=0x{disabled_components:x} ({disabled_components})"
            ));
        }
    }
    for rule_name in &net_cfg.supervisor_policy.cleanup_firewall_rules {
        if !rule_name.trim().is_empty() {
            let _ = delete_firewall_rule(rule_name.trim());
        }
    }
    Ok(notes)
}

/// Apply anti-leak system + browser hardening under neutral policy defaults.
pub fn apply_proxy_hardening() -> Result<Vec<String>> {
    apply_proxy_hardening_with(&NetworkProfileCfg::default())
}

pub(super) fn query_portproxy_target(listen_port: u16) -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let pp = hklm
        .open_subkey(crate::constants::REG_PORTPROXY_V4TOV4_SUBKEY)
        .ok()?;
    let key = format!("0.0.0.0/{listen_port}");
    pp.get_value::<String, _>(&key).ok()
}

/// Ensure WSL2 `0.0.0.0:<wsl_port> -> 127.0.0.1:<upstream_port>` PortProxy + firewall rule match config.
pub fn ensure_wsl_portproxy_with(
    wsl_port: u16,
    upstream_port: u16,
    sup: &SupervisorPolicyCfg,
) -> (bool, bool) {
    let want = format!("127.0.0.1/{upstream_port}");
    if query_portproxy_target(wsl_port).as_deref() == Some(want.as_str()) {
        return (true, false);
    }
    if !is_current_process_admin() {
        return (false, false);
    }
    // Windows PortProxy (`iphlpsvc`) requires `netsh interface portproxy` to register live socket
    // forwarding after persisting `HKLM\...\PortProxy\v4tov4\tcp`; Registry check above avoids spawning
    // `netsh.exe` whenever the desired mapping is already active.
    let ok = crate::os_env::run_command_capture_bounded(
        "netsh.exe",
        &[
            "interface",
            "portproxy",
            "set",
            "v4tov4",
            &format!("listenport={wsl_port}"),
            "listenaddress=0.0.0.0",
            &format!("connectport={upstream_port}"),
            "connectaddress=127.0.0.1",
        ],
        None,
        std::time::Duration::from_secs(5),
    )
    .is_some_and(|(ok, _)| ok);
    if ok {
        let prefix = if sup.portproxy_fw_rule_prefix.trim().is_empty() {
            "Maint WSL proxy"
        } else {
            sup.portproxy_fw_rule_prefix.trim()
        };
        let cidrs = if sup.portproxy_remote_cidrs.trim().is_empty() {
            "172.16.0.0/12,192.168.0.0/16,127.0.0.1"
        } else {
            sup.portproxy_remote_cidrs.trim()
        };
        let _ = set_firewall_rule_remote_addresses(&format!("{prefix} {wsl_port}"), cidrs);
    }
    (ok, ok)
}

pub fn ensure_wsl_portproxy(wsl_port: u16, upstream_port: u16) -> (bool, bool) {
    ensure_wsl_portproxy_with(wsl_port, upstream_port, &SupervisorPolicyCfg::default())
}

/// Paths separating runtime ProxyPair archive/setup state from declarative `ports` & `dns-doh-config` SSOT files.
#[derive(Debug, Clone, Copy)]
pub struct DohPaths<'a> {
    pub setup_dir: &'a Path,
    pub archive_dir: &'a Path,
    pub ports_path: &'a Path,
    pub config_file: &'a Path,
}

impl<'a> DohPaths<'a> {
    #[must_use]
    pub fn with_files(
        setup_dir: &'a Path,
        archive_dir: &'a Path,
        ports_path: &'a Path,
        config_file: &'a Path,
    ) -> Self {
        Self {
            setup_dir,
            archive_dir,
            ports_path,
            config_file,
        }
    }
}

/// Accept either a `ports.json` file path or a directory containing `ports.json`.
#[must_use]
pub fn resolve_ports_file_path(ports_path_or_dir: &Path) -> PathBuf {
    if ports_path_or_dir
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || ports_path_or_dir.is_file()
    {
        ports_path_or_dir.to_path_buf()
    } else {
        ports_path_or_dir.join(maint_core::config::catalog::FILE_PORTS_JSON)
    }
}

/// Resolve configured WSL PortProxy listen port from `ports.json` (accepting file or dir), if present.
#[must_use]
pub fn resolve_wsl_portproxy_listen_port(ports_path_or_dir: &Path) -> Option<u16> {
    let ports_path = resolve_ports_file_path(ports_path_or_dir);
    maint_core::cached_ports_config(&ports_path)
        .ok()
        .and_then(|pc| pc.bridges.wsl_port_proxy.as_ref().map(|w| w.port))
        .filter(|&p| p > 0)
}

/// Remove Maint-managed High-IL WSL2 `0.0.0.0:<wsl_port>` `PortProxy` listener and firewall rule.
///
/// Returns `(clean_or_removed, changed)`. Returns `(false, false)` if elevation is required.
pub fn remove_wsl_portproxy_with(wsl_port: u16, sup: &SupervisorPolicyCfg) -> (bool, bool) {
    if wsl_port == 0 {
        return (true, false);
    }
    let has_portproxy = query_portproxy_target(wsl_port).is_some();
    if !is_current_process_admin() {
        return (!has_portproxy, false);
    }
    let mut changed = false;
    let mut pp_ok = true;
    if has_portproxy {
        pp_ok = crate::os_env::run_command_capture_bounded(
            "netsh.exe",
            &[
                "interface",
                "portproxy",
                "delete",
                "v4tov4",
                &format!("listenport={wsl_port}"),
                "listenaddress=0.0.0.0",
            ],
            None,
            std::time::Duration::from_secs(5),
        )
        .is_some_and(|(ok, _)| ok);
        if pp_ok {
            changed = true;
        }
    }
    let prefix = if sup.portproxy_fw_rule_prefix.trim().is_empty() {
        "Maint WSL proxy"
    } else {
        sup.portproxy_fw_rule_prefix.trim()
    };
    if delete_firewall_rule(&format!("{prefix} {wsl_port}")) {
        changed = true;
    }
    (pp_ok, changed)
}

pub fn remove_wsl_portproxy(wsl_port: u16) -> (bool, bool) {
    remove_wsl_portproxy_with(wsl_port, &SupervisorPolicyCfg::default())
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

pub(super) fn compact_network_logs(root_dir: &Path, archive_dir: &Path, sup: &SupervisorPolicyCfg) {
    for spec in &sup.log_rotations {
        let fname = spec.file_name.trim();
        if fname.is_empty() || spec.max_bytes == 0 || spec.keep_files == 0 {
            continue;
        }
        let dir = if spec.scope.eq_ignore_ascii_case("archive") {
            archive_dir
        } else {
            root_dir
        };
        let p = dir.join(fname);
        if p.is_file() {
            let _ = rotate_log_file(&p, spec.max_bytes, spec.keep_files, true);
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
    let sub = format!(r"{}\{trimmed}", crate::constants::REG_DOH_WELL_KNOWN_SUBKEY);
    let _ = hklm.delete_subkey_all(sub);
}

pub(super) fn read_doh_health(path: &Path) -> DnsHealthState {
    maint_core::sync::read_json_no_bom(path).unwrap_or_default()
}

pub(super) fn save_doh_health(path: &Path, st: &DnsHealthState) {
    if let Ok(js) = serde_json::to_string(st) {
        let _ = write_atomic_utf8(path, &format!("{js}\n"));
    }
}

pub(super) fn read_doh_registered_servers() -> HashSet<String> {
    let mut out = HashSet::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(wk) = hklm.open_subkey(crate::constants::REG_DOH_WELL_KNOWN_SUBKEY) {
        for sub in wk.enum_keys().flatten() {
            out.insert(sub);
        }
    }
    out
}

pub(super) fn ensure_doh_template(ip: &str, tpl: &str, log_path: &Path, action_ev: &str) {
    const DOH_FLAG_AUTO_UPGRADE: u64 = 8;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sub = format!(r"{}\{ip}", crate::constants::REG_DOH_WELL_KNOWN_SUBKEY);
    if let Ok((k, _)) = hklm.create_subkey(&sub) {
        let chg_t = reg_set_str_if_diff(&k, "Template", tpl);
        let chg_f = reg_set_u64_if_diff(&k, "Flags", DOH_FLAG_AUTO_UPGRADE);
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
