use crate::constants::{REG_HKCU_ENVIRONMENT_SUBKEY, REG_INTERNET_SETTINGS_SUBKEY};
use crate::network_win::{
    broadcast_setting_change, notify_wininet_proxy_changed, parse_loopback_http_port,
    query_listening_port_set,
};
use crate::reg_helpers::reg_del_if_present;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use maint_core::config::{DEFAULT_CASCADE_NO_PROXY, DEFAULT_WSL_PROXY_SCRIPT};

const CASCADE_NODE_OPTIONS_VAL: &str = "--use-env-proxy";

/// Persisted marker recording whether `maintd-user` currently owns user-level proxy cascade artifacts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct CascadeProxyState {
    pub schema: u8,
    pub cascade_owned: bool,
    pub upstream_port: u16,
    pub wsl_proxy_script: String,
    pub updated_utc: String,
}

/// Pure observed snapshot of user proxy configuration and listening loopback ports.
#[derive(Debug, Clone, Default)]
pub struct ProxyHygieneSnapshot {
    pub network_profile_enabled: bool,
    pub cascade_marker_active: bool,
    pub wsl_proxy_script: String,
    pub wininet_proxy_enable: u32,
    pub wininet_proxy_server: String,
    pub wininet_autoconfig_url: String,
    pub env_http_proxy: String,
    pub env_https_proxy: String,
    pub env_all_proxy: String,
    pub env_no_proxy: String,
    pub env_node_options: String,
    pub env_bash_env: String,
    pub curlrc_content: Option<String>,
    pub underscore_curlrc_content: Option<String>,
    pub listening_ports: HashSet<u16>,
}

/// Result of evaluating user proxy hygiene (`WinINET`, `HKCU\Environment`, `.curlrc`, and Maint cascade ownership).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyHygieneReport {
    pub ok: bool,
    pub orphan_cascade_detected: bool,
    pub dead_wininet_proxy_port: Option<u16>,
    pub dead_wininet_pac_port: Option<u16>,
    pub dead_env_proxy_vars: Vec<String>,
    pub stale_curlrc_files: Vec<String>,
    pub issues: Vec<String>,
}

/// Summary of safe proxy artifact cleanup performed on `HKCU\Environment`, `.curlrc`, and dead WinINET entries.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CascadeCleanupReport {
    pub dry_run: bool,
    pub env_changed: bool,
    pub inet_changed: bool,
    pub removed_env_vars: Vec<String>,
    pub removed_curlrc_files: Vec<String>,
    pub cleared_wininet_proxy: bool,
    pub cleared_wininet_pac: bool,
}

impl CascadeCleanupReport {
    #[must_use]
    pub fn any_changed(&self) -> bool {
        self.env_changed || self.inet_changed || !self.removed_curlrc_files.is_empty()
    }
}

/// Extract a loopback proxy port from URL, `host:port`, or WinINET `http=127.0.0.1:8329;https=...` strings.
#[must_use]
pub fn parse_loopback_proxy_port(raw: &str) -> Option<u16> {
    for segment in raw.split(';') {
        let trimmed = segment
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | ' '));
        if trimmed.is_empty() {
            continue;
        }
        let val = trimmed
            .split_once('=')
            .map_or(trimmed, |(_, rhs)| rhs.trim());
        let val = val.trim_matches(|c| matches!(c, '"' | '\''));
        if val.contains("://") {
            let normalized = if let Some(rest) = val.split_once("://").map(|(_, r)| r) {
                format!("http://{rest}")
            } else {
                continue;
            };
            if let Some(p) = parse_loopback_http_port(&normalized) {
                return Some(p);
            }
        } else {
            let candidate = format!("http://{val}");
            if let Some(p) = parse_loopback_http_port(&candidate) {
                // Only treat bare `host:port` as explicit proxy port when `:port` was actually present.
                if val.contains(':') {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Inspect `.curlrc` / `_curlrc` content for a loopback `proxy = ...` directive.
/// Returns `(loopback_port, is_cascade_managed_single_entry)`.
#[must_use]
pub fn parse_curlrc_loopback_proxy(content: &str) -> (Option<u16>, bool) {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let mut found_port: Option<u16> = None;
    let mut single_managed = false;
    for line in &lines {
        let lower = line.to_ascii_lowercase();
        let rhs_opt = if lower.starts_with("proxy") {
            let after_kw = line[5..].trim_start();
            if let Some(eq_rhs) = after_kw.strip_prefix('=') {
                Some(eq_rhs.trim())
            } else if after_kw.starts_with(|c: char| c.is_ascii_whitespace())
                || (!after_kw.is_empty() && line.as_bytes()[5].is_ascii_whitespace())
            {
                Some(after_kw.trim())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(rhs) = rhs_opt {
            if let Some(port) = parse_loopback_proxy_port(rhs) {
                found_port = Some(port);
                if lines.len() == 1 && line.contains('=') {
                    single_managed = true;
                }
                break;
            }
        }
    }
    (found_port, single_managed)
}

fn matches_managed_wsl_script(val: &str, configured_script: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let cfg = configured_script.trim();
    (!cfg.is_empty() && t == cfg) || t == DEFAULT_WSL_PROXY_SCRIPT
}

/// Evaluate proxy hygiene from a pure [`ProxyHygieneSnapshot`].
#[must_use]
pub fn evaluate_proxy_hygiene(snap: &ProxyHygieneSnapshot) -> ProxyHygieneReport {
    let env_entries = [
        ("HTTP_PROXY", snap.env_http_proxy.as_str()),
        ("HTTPS_PROXY", snap.env_https_proxy.as_str()),
        ("ALL_PROXY", snap.env_all_proxy.as_str()),
    ];
    let curlrc_info = snap
        .curlrc_content
        .as_deref()
        .map(parse_curlrc_loopback_proxy)
        .unwrap_or((None, false));
    let ucurlrc_info = snap
        .underscore_curlrc_content
        .as_deref()
        .map(parse_curlrc_loopback_proxy)
        .unwrap_or((None, false));

    let any_env_loopback = env_entries
        .iter()
        .any(|(_, v)| parse_loopback_proxy_port(v).is_some());
    let any_curlrc_managed = curlrc_info.1 || ucurlrc_info.1;
    let node_cascade_sig = snap.env_node_options.trim() == CASCADE_NODE_OPTIONS_VAL;
    let bash_cascade_sig = matches_managed_wsl_script(&snap.env_bash_env, &snap.wsl_proxy_script);
    let any_cascade_artifact =
        any_env_loopback || any_curlrc_managed || node_cascade_sig || bash_cascade_sig;
    let cascade_fingerprint =
        (node_cascade_sig && bash_cascade_sig && (any_env_loopback || any_curlrc_managed))
            || (snap.cascade_marker_active && any_cascade_artifact);
    let orphan_cascade_detected = !snap.network_profile_enabled && cascade_fingerprint;

    let dead_wininet_proxy_port = if snap.wininet_proxy_enable == 1 {
        parse_loopback_proxy_port(&snap.wininet_proxy_server)
            .filter(|p| !snap.listening_ports.contains(p))
    } else {
        None
    };
    let dead_wininet_pac_port = parse_loopback_proxy_port(&snap.wininet_autoconfig_url)
        .filter(|p| !snap.listening_ports.contains(p));

    let mut dead_env_proxy_vars = Vec::new();
    for (name, val) in env_entries {
        if let Some(p) = parse_loopback_proxy_port(val) {
            if !snap.listening_ports.contains(&p) {
                dead_env_proxy_vars.push((*name).to_owned());
            }
        }
    }

    let mut stale_curlrc_files = Vec::new();
    if let (Some(p), _) = curlrc_info {
        if !snap.listening_ports.contains(&p) {
            stale_curlrc_files.push(".curlrc".to_owned());
        }
    }
    if let (Some(p), _) = ucurlrc_info {
        if !snap.listening_ports.contains(&p) {
            stale_curlrc_files.push("_curlrc".to_owned());
        }
    }

    let mut issues = Vec::new();
    if orphan_cascade_detected {
        issues.push("orphan_cascade_state".to_owned());
    }
    if let Some(p) = dead_wininet_proxy_port {
        issues.push(format!("dead_wininet_proxy(127.0.0.1:{p})"));
    }
    if let Some(p) = dead_wininet_pac_port {
        issues.push(format!("dead_wininet_pac(127.0.0.1:{p})"));
    }
    if !dead_env_proxy_vars.is_empty() {
        issues.push(format!("dead_env_proxy({})", dead_env_proxy_vars.join(",")));
    }
    if !stale_curlrc_files.is_empty() {
        issues.push(format!("stale_curlrc({})", stale_curlrc_files.join(",")));
    }

    ProxyHygieneReport {
        ok: issues.is_empty(),
        orphan_cascade_detected,
        dead_wininet_proxy_port,
        dead_wininet_pac_port,
        dead_env_proxy_vars,
        stale_curlrc_files,
        issues,
    }
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(PathBuf::from)
}

/// Probe live `HKCU\Environment`, `WinINET`, and `%USERPROFILE%\.curlrc` proxy hygiene.
#[must_use]
pub fn probe_proxy_hygiene(
    network_profile_enabled: bool,
    wsl_proxy_script: &str,
    cascade_marker_active: bool,
    pre_listening_ports: Option<&HashSet<u16>>,
) -> ProxyHygieneReport {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut snap = ProxyHygieneSnapshot {
        network_profile_enabled,
        cascade_marker_active,
        wsl_proxy_script: wsl_proxy_script.to_owned(),
        ..Default::default()
    };

    if let Ok(env_k) = hkcu.open_subkey_with_flags(REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ) {
        snap.env_http_proxy = env_k
            .get_value::<String, _>("HTTP_PROXY")
            .unwrap_or_default();
        snap.env_https_proxy = env_k
            .get_value::<String, _>("HTTPS_PROXY")
            .unwrap_or_default();
        snap.env_all_proxy = env_k
            .get_value::<String, _>("ALL_PROXY")
            .unwrap_or_default();
        snap.env_no_proxy = env_k.get_value::<String, _>("NO_PROXY").unwrap_or_default();
        snap.env_node_options = env_k
            .get_value::<String, _>("NODE_OPTIONS")
            .unwrap_or_default();
        snap.env_bash_env = env_k.get_value::<String, _>("BASH_ENV").unwrap_or_default();
    }

    if let Ok(ie) = hkcu.open_subkey_with_flags(REG_INTERNET_SETTINGS_SUBKEY, KEY_READ) {
        snap.wininet_proxy_enable = ie.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
        snap.wininet_proxy_server = ie.get_value::<String, _>("ProxyServer").unwrap_or_default();
        snap.wininet_autoconfig_url = ie
            .get_value::<String, _>("AutoConfigURL")
            .unwrap_or_default();
    }

    if let Some(home) = user_home_dir() {
        snap.curlrc_content = fs::read_to_string(home.join(".curlrc")).ok();
        snap.underscore_curlrc_content = fs::read_to_string(home.join("_curlrc")).ok();
    }

    let has_any_loopback_proxy = snap.wininet_proxy_enable == 1
        || !snap.wininet_autoconfig_url.trim().is_empty()
        || !snap.env_http_proxy.trim().is_empty()
        || !snap.env_https_proxy.trim().is_empty()
        || !snap.env_all_proxy.trim().is_empty()
        || snap.curlrc_content.is_some()
        || snap.underscore_curlrc_content.is_some();

    if has_any_loopback_proxy {
        snap.listening_ports = match pre_listening_ports {
            Some(ports) => ports.clone(),
            None => query_listening_port_set(),
        };
    }

    evaluate_proxy_hygiene(&snap)
}

fn should_clean_proxy_var(val: &str, target_port: Option<u16>) -> bool {
    let Some(port) = parse_loopback_proxy_port(val) else {
        return false;
    };
    target_port.is_none_or(|want| want == 0 || want == port)
}

fn should_clean_no_proxy(val: &str, configured_no_proxy: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let cfg = configured_no_proxy.trim();
    (!cfg.is_empty() && t == cfg)
        || t == DEFAULT_CASCADE_NO_PROXY
        || t == maint_core::config::catalog::LOCALHOST_BYPASS_DEFAULT
}

fn clean_dead_wininet_internal(
    hkcu: &RegKey,
    env_flags: u32,
    target_port: Option<u16>,
    dry_run: bool,
    rep: &mut CascadeCleanupReport,
) {
    if let Ok(ie) = hkcu.open_subkey_with_flags(REG_INTERNET_SETTINGS_SUBKEY, env_flags) {
        let cur_en = ie.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
        let cur_srv = ie.get_value::<String, _>("ProxyServer").unwrap_or_default();
        let cur_pac = ie
            .get_value::<String, _>("AutoConfigURL")
            .unwrap_or_default();
        let srv_port = (cur_en == 1)
            .then(|| parse_loopback_proxy_port(&cur_srv))
            .flatten();
        let pac_port = parse_loopback_proxy_port(&cur_pac);
        if srv_port.is_some() || pac_port.is_some() {
            let listening = query_listening_port_set();
            if let Some(p) = srv_port {
                let targeted_or_dead = target_port.is_some_and(|want| want > 0 && want == p)
                    || !listening.contains(&p);
                if targeted_or_dead && (dry_run || ie.set_value("ProxyEnable", &0u32).is_ok()) {
                    rep.inet_changed = true;
                    rep.cleared_wininet_proxy = true;
                }
            }
            if let Some(p) = pac_port {
                let targeted_or_dead = target_port.is_some_and(|want| want > 0 && want == p)
                    || !listening.contains(&p);
                if targeted_or_dead && (dry_run || ie.delete_value("AutoConfigURL").is_ok()) {
                    rep.inet_changed = true;
                    rep.cleared_wininet_pac = true;
                }
            }
        }
    }
}

/// Safely clear only dead or targeted loopback `WinINET` `ProxyEnable` / `AutoConfigURL` overrides
/// without touching active non-loopback system proxies.
#[must_use]
pub fn cleanup_dead_wininet_entries(
    target_port: Option<u16>,
    dry_run: bool,
) -> CascadeCleanupReport {
    let mut rep = CascadeCleanupReport {
        dry_run,
        ..Default::default()
    };
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let flags = if dry_run {
        KEY_READ
    } else {
        KEY_READ | KEY_WRITE
    };
    clean_dead_wininet_internal(&hkcu, flags, target_port, dry_run, &mut rep);
    if !dry_run && rep.inet_changed {
        notify_wininet_proxy_changed();
    }
    rep
}

/// Safely remove Maint-managed cascade proxy artifacts from `HKCU\Environment`, `%USERPROFILE%\.curlrc`,
/// and (optionally) dead or targeted loopback `WinINET` settings without disturbing unrelated user settings.
#[must_use]
pub fn cleanup_cascade_proxy_artifacts(
    target_port: Option<u16>,
    wsl_proxy_script: &str,
    no_proxy: &str,
    clear_dead_wininet: bool,
    dry_run: bool,
) -> CascadeCleanupReport {
    let mut rep = CascadeCleanupReport {
        dry_run,
        ..Default::default()
    };
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let env_flags = if dry_run {
        KEY_READ
    } else {
        KEY_READ | KEY_WRITE
    };
    if let Ok(env_k) = hkcu.open_subkey_with_flags(REG_HKCU_ENVIRONMENT_SUBKEY, env_flags) {
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            if let Ok(val) = env_k.get_value::<String, _>(name) {
                if should_clean_proxy_var(&val, target_port)
                    && (dry_run || reg_del_if_present(&env_k, name))
                {
                    rep.env_changed = true;
                    rep.removed_env_vars.push(name.to_owned());
                }
            }
        }
        if let Ok(val) = env_k.get_value::<String, _>("NO_PROXY") {
            if should_clean_no_proxy(&val, no_proxy)
                && (dry_run || reg_del_if_present(&env_k, "NO_PROXY"))
            {
                rep.env_changed = true;
                rep.removed_env_vars.push("NO_PROXY".to_owned());
            }
        }
        if let Ok(val) = env_k.get_value::<String, _>("NODE_OPTIONS") {
            if val.trim() == CASCADE_NODE_OPTIONS_VAL
                && (dry_run || reg_del_if_present(&env_k, "NODE_OPTIONS"))
            {
                rep.env_changed = true;
                rep.removed_env_vars.push("NODE_OPTIONS".to_owned());
            }
        }
        if let Ok(val) = env_k.get_value::<String, _>("BASH_ENV") {
            if matches_managed_wsl_script(&val, wsl_proxy_script)
                && (dry_run || reg_del_if_present(&env_k, "BASH_ENV"))
            {
                rep.env_changed = true;
                rep.removed_env_vars.push("BASH_ENV".to_owned());
            }
        }
        if let Ok(cur_wslenv) = env_k.get_value::<String, _>("WSLENV") {
            let parts: Vec<&str> = cur_wslenv
                .split(':')
                .filter(|s| !s.is_empty() && *s != "BASH_ENV")
                .collect();
            let want = parts.join(":");
            if want != cur_wslenv {
                let applied = if dry_run {
                    true
                } else if want.is_empty() {
                    env_k.delete_value("WSLENV").is_ok()
                } else {
                    env_k.set_value("WSLENV", &want).is_ok()
                };
                if applied {
                    rep.env_changed = true;
                    rep.removed_env_vars.push("WSLENV(BASH_ENV)".to_owned());
                }
            }
        }
    }

    if let Some(home) = user_home_dir() {
        for fname in [".curlrc", "_curlrc"] {
            let p = home.join(fname);
            if let Ok(content) = fs::read_to_string(&p) {
                let (port_opt, single_managed) = parse_curlrc_loopback_proxy(&content);
                if single_managed
                    && port_opt.is_some_and(|port| {
                        target_port.is_none_or(|want| want == 0 || want == port)
                    })
                    && (dry_run || fs::remove_file(&p).is_ok())
                {
                    rep.removed_curlrc_files.push(fname.to_owned());
                }
            }
        }
    }

    if clear_dead_wininet {
        clean_dead_wininet_internal(&hkcu, env_flags, target_port, dry_run, &mut rep);
    }

    if !dry_run {
        if rep.env_changed {
            broadcast_setting_change("Environment");
        }
        if rep.inet_changed {
            notify_wininet_proxy_changed();
        }
    }

    rep
}

/// Read persisted [`CascadeProxyState`] from disk (`None` if absent/unreadable).
#[must_use]
pub fn read_cascade_proxy_state(path: &Path) -> Option<CascadeProxyState> {
    maint_core::sync::read_json_no_bom(path).ok()
}

/// Atomically persist [`CascadeProxyState`].
pub fn write_cascade_proxy_state(path: &Path, state: &CascadeProxyState) -> maint_core::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = serde_json::to_string_pretty(state)?;
    maint_core::sync::write_atomic_utf8(path, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_loopback_proxy_port_handles_urls_bare_and_wininet_lists() {
        assert_eq!(
            parse_loopback_proxy_port("http://127.0.0.1:8329"),
            Some(8329)
        );
        assert_eq!(
            parse_loopback_proxy_port("\"https://localhost:7897/\""),
            Some(7897)
        );
        assert_eq!(parse_loopback_proxy_port("127.0.0.1:8329"), Some(8329));
        assert_eq!(
            parse_loopback_proxy_port("http=127.0.0.1:8329;https=127.0.0.1:8329"),
            Some(8329)
        );
        assert_eq!(parse_loopback_proxy_port("socks5://[::1]:1080"), Some(1080));
        assert_eq!(parse_loopback_proxy_port("http://10.0.0.2:8080"), None);
        assert_eq!(parse_loopback_proxy_port("127.0.0.1"), None);
        assert_eq!(parse_loopback_proxy_port(""), None);
    }

    #[test]
    fn parse_curlrc_distinguishes_managed_single_entry_vs_custom_file() {
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://127.0.0.1:8329\"\n"),
            (Some(8329), true)
        );
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://127.0.0.1:8329\"\nsilent\n"),
            (Some(8329), false)
        );
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://proxy.corp:8080\"\n"),
            (None, false)
        );
    }

    #[test]
    fn evaluate_proxy_hygiene_flags_orphan_cascade_even_when_port_is_live() {
        let mut live = HashSet::new();
        live.insert(8329);
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            cascade_marker_active: false,
            wsl_proxy_script: "/etc/profile.d/wsl_proxy.sh".to_owned(),
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            env_http_proxy: "http://127.0.0.1:8329".to_owned(),
            env_https_proxy: "http://127.0.0.1:8329".to_owned(),
            env_all_proxy: "http://127.0.0.1:8329".to_owned(),
            env_node_options: "--use-env-proxy".to_owned(),
            env_bash_env: "/etc/profile.d/wsl_proxy.sh".to_owned(),
            curlrc_content: Some("proxy = \"http://127.0.0.1:8329\"\n".to_owned()),
            listening_ports: live,
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(!rep.ok);
        assert!(rep.orphan_cascade_detected);
        assert!(rep.dead_wininet_proxy_port.is_none());
        assert!(rep.issues.iter().any(|i| i == "orphan_cascade_state"));
    }

    #[test]
    fn evaluate_proxy_hygiene_flags_dead_wininet_env_and_curlrc_when_port_down() {
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            env_http_proxy: "http://127.0.0.1:8329".to_owned(),
            underscore_curlrc_content: Some("proxy = \"http://127.0.0.1:8329\"\n".to_owned()),
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(!rep.ok);
        assert_eq!(rep.dead_wininet_proxy_port, Some(8329));
        assert_eq!(rep.dead_env_proxy_vars, vec!["HTTP_PROXY".to_owned()]);
        assert_eq!(rep.stale_curlrc_files, vec!["_curlrc".to_owned()]);
    }

    #[test]
    fn evaluate_proxy_hygiene_passes_clean_or_user_owned_live_wininet() {
        let mut live = HashSet::new();
        live.insert(8329);
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            listening_ports: live,
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(rep.ok, "unexpected issues: {:?}", rep.issues);
    }
}
