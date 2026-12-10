use super::common::{
    append_dns_log, delete_doh_well_known_server, ensure_doh_template, find_primary_adapter,
    remove_wsl_portproxy_with, resolve_wsl_portproxy_listen_port, test_dns_resolve_udp_or_os,
    DnsAppliedState, DnsBaseline, DohPaths,
};
use crate::constants::{REG_TCPIP6_INTERFACES_PREFIX, REG_TCPIP_INTERFACES_PREFIX};
use crate::network_win::{
    adapter_dns_by_family, cleanup_cascade_proxy_artifacts, cleanup_dead_wininet_entries,
    flush_dns_resolver_cache, query_active_adapters, reset_winhttp_default_proxy,
    set_interface_dns_servers, test_doh_template_endpoint_for,
};
use crate::os_env::is_current_process_admin;
use chrono::Utc;
use maint_core::config::{DnsDohConfig, NetworkProfileCfg};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use std::collections::HashSet;
use std::fs;
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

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
            server: String::new(),
            secondary: String::new(),
            template: String::new(),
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

/// Apply DoH resolver with baseline capture, RFC8484 preflight & auto-rollback under [`NetworkProfileCfg`].
pub fn set_doh_resolver_with(
    paths: &DohPaths<'_>,
    mut opts: DohApplyOpts,
    net_cfg: &NetworkProfileCfg,
) -> Result<i32> {
    let archive_dir = paths.archive_dir;
    let baseline_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_BASELINE_JSON);
    let applied_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_APPLIED_JSON);
    let config_file = paths.config_file;
    let flag_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_DOH_DISABLED_FLAG);
    let log_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_SWITCH_LOG);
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
            .open_subkey(format!("{REG_TCPIP_INTERFACES_PREFIX}{guid_braced}"))
            .ok()
            .and_then(|k| k.get_value::<String, _>("NameServer").ok())
            .unwrap_or_default();
        let static6 = hklm
            .open_subkey(format!("{REG_TCPIP6_INTERFACES_PREFIX}{guid_braced}"))
            .ok()
            .and_then(|k| k.get_value::<String, _>("NameServer").ok())
            .unwrap_or_default();
        let (v4, v6) = adapter_dns_by_family(&adapter.dns_servers);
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
            ipv4: v4,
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

    if !opts.baseline_only && (opts.server.trim().is_empty() || opts.template.trim().is_empty()) {
        append_dns_log(
            &log_file,
            "DNS",
            "dns_switch",
            "done",
            "exit=2 reason=missing_doh_server_or_template",
            "ERROR",
        );
        return Ok(2);
    }

    let probe_domains = net_cfg.doh_policy.resolved_probe_domains();
    let probe_timeout_ms =
        (opts.probe_timeout_sec.saturating_mul(1000)).min(i32::MAX as u64) as i32;
    if !test_doh_template_endpoint_for(&opts.template, probe_domains[0], probe_timeout_ms) {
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
        && !test_doh_template_endpoint_for(&opts.ipv6_template, probe_domains[0], probe_timeout_ms)
    {
        opts.ipv6_server.clear();
    }

    ensure_doh_template(&opts.server, &opts.template, &log_file, "dns_switch");
    if !opts.secondary.is_empty() {
        ensure_doh_template(&opts.secondary, &opts.template, &log_file, "dns_switch");
    }

    let mut v4_apply = vec![opts.server.clone()];
    if !opts.secondary.is_empty() {
        v4_apply.push(opts.secondary.clone());
    }
    let _ = set_interface_dns_servers(&adapter.guid, false, &v4_apply);

    let mut v6_applied = Vec::new();
    if !opts.ipv6_server.is_empty() {
        ensure_doh_template(
            &opts.ipv6_server,
            &opts.ipv6_template,
            &log_file,
            "dns_switch",
        );
        v6_applied.push(opts.ipv6_server.clone());
        if !opts.ipv6_secondary.is_empty() {
            v6_applied.push(opts.ipv6_secondary.clone());
        }
        let _ = set_interface_dns_servers(&adapter.guid, true, &v6_applied);
    }
    let _ = flush_dns_resolver_cache();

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

    let prev_rot = if config_file
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| {
            n.eq_ignore_ascii_case(maint_core::config::catalog::FILE_NETWORK_JSON)
                || n.eq_ignore_ascii_case(maint_core::config::catalog::FILE_NETWORK_LOCAL_JSON)
        }) {
        maint_core::config::NetworkConfig::load(config_file)
            .ok()
            .map(|nc| nc.doh.rotation)
    } else {
        maint_core::cached_doh_config(config_file)
            .ok()
            .map(|s| s.rotation.clone())
    };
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
    let is_unified_network = config_file
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| {
            n.eq_ignore_ascii_case(maint_core::config::catalog::FILE_NETWORK_JSON)
                || n.eq_ignore_ascii_case(maint_core::config::catalog::FILE_NETWORK_LOCAL_JSON)
        });
    if is_unified_network {
        let base_net_p = config_file.with_file_name(maint_core::config::catalog::FILE_NETWORK_JSON);
        if let Ok(doh_val) = serde_json::to_value(&new_cfg) {
            let _ =
                maint_core::update_config_local_overlay(&base_net_p, &[("/doh", doh_val)], false);
        }
    } else if let Ok(js) = serde_json::to_string_pretty(&new_cfg) {
        if let Some(parent) = config_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = write_atomic_utf8(config_file, &format!("{js}\n"));
    }
    let _ = fs::remove_file(&flag_file);

    std::thread::sleep(std::time::Duration::from_secs(2));
    let ok = probe_domains
        .iter()
        .all(|dom| test_dns_resolve_udp_or_os(&[opts.server.clone()], dom));
    if !ok {
        let _ = restore_dns_baseline_with(
            paths,
            DohRestoreOpts {
                quiet: opts.quiet,
                full: false,
                ..Default::default()
            },
            net_cfg,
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
    pub fallback_iana_tz: Option<String>,
}

#[must_use]
fn collect_static_ipv6_restore_servers(baseline: Option<&DnsBaseline>) -> Vec<String> {
    let Some(b) = baseline else {
        return Vec::new();
    };
    if !b.ipv6_mode.eq_ignore_ascii_case("static") {
        return Vec::new();
    }
    b.ipv6
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Restore OS DNS settings back to `dns-baseline.json` (or DHCP) and opt out cleanly under [`NetworkProfileCfg`].
pub fn restore_dns_baseline_with(
    paths: &DohPaths<'_>,
    opts: DohRestoreOpts,
    net_cfg: &NetworkProfileCfg,
) -> Result<i32> {
    let setup_dir = paths.setup_dir;
    let archive_dir = paths.archive_dir;
    let baseline_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_BASELINE_JSON);
    let applied_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_APPLIED_JSON);
    let config_file = paths.config_file;
    let flag_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_DOH_DISABLED_FLAG);
    let wsl_flag_name = if net_cfg
        .supervisor_policy
        .wsl_proxy_disable_flag
        .trim()
        .is_empty()
    {
        maint_core::config::catalog::FILE_WSL_PROXY_DISABLED_FLAG
    } else {
        net_cfg.supervisor_policy.wsl_proxy_disable_flag.trim()
    };
    let wsl_flag_file = archive_dir.join(wsl_flag_name);
    let tz_iana_file = archive_dir.join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
    let log_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_RESTORE_LOG);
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

    let baseline: Option<DnsBaseline> = maint_core::sync::read_json_no_bom(&baseline_file).ok();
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

    let st4 = baseline
        .as_ref()
        .map(|b| b.static_name_server.trim().to_owned())
        .unwrap_or_default();
    let ips4: Vec<String> = st4
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let _ = set_interface_dns_servers(&adapter.guid, false, &ips4);

    let ips6 = collect_static_ipv6_restore_servers(baseline.as_ref());
    let _ = set_interface_dns_servers(&adapter.guid, true, &ips6);

    let mut servers: HashSet<String> = HashSet::new();
    if let Ok(ap) = maint_core::sync::read_json_no_bom::<DnsAppliedState>(&applied_file) {
        for s in ap.ipv4.into_iter().chain(ap.ipv6) {
            if !s.is_empty() {
                servers.insert(s);
            }
        }
    }
    if let Ok(cfg) = maint_core::cached_doh_config(config_file) {
        for s in &cfg.rotation.sets {
            if !s.server.is_empty() {
                servers.insert(s.server.clone());
            }
        }
        if !cfg.ipv6.is_empty() {
            servers.insert(cfg.ipv6.clone());
        }
    }
    if servers.is_empty() {
        for s in &net_cfg.doh_policy.stale_servers_to_purge {
            let clean = s.trim();
            if !clean.is_empty() {
                servers.insert(clean.to_owned());
            }
        }
    }
    for s in servers {
        delete_doh_well_known_server(&s);
    }

    if opts.full {
        let _ = reset_winhttp_default_proxy();
        let _ = cleanup_cascade_proxy_artifacts(
            None,
            net_cfg.resolved_wsl_proxy_script(),
            net_cfg.http_client.resolved_no_proxy(),
            true,
            false,
        );
        if let Some(wsl_port) = resolve_wsl_portproxy_listen_port(paths.ports_path).or_else(|| {
            resolve_wsl_portproxy_listen_port(setup_dir).or_else(|| {
                archive_dir
                    .parent()
                    .and_then(resolve_wsl_portproxy_listen_port)
            })
        }) {
            let _ = remove_wsl_portproxy_with(wsl_port, &net_cfg.supervisor_policy);
        }
        let stamp = format!(
            "{}Z user rollback\n",
            Utc::now().format("%Y-%m-%d %H:%M:%S")
        );
        let _ = write_atomic_utf8(&wsl_flag_file, &stamp);
        if let Some(fb_iana) = opts
            .fallback_iana_tz
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = write_atomic_utf8(&tz_iana_file, &format!("{fb_iana}\n"));
        } else {
            let _ = fs::remove_file(&tz_iana_file);
        }
    } else {
        let _ = cleanup_dead_wininet_entries(None, false);
    }

    let stamp = format!(
        "{}Z user rollback\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S")
    );
    let _ = write_atomic_utf8(&flag_file, &stamp);
    let _ = flush_dns_resolver_cache();

    std::thread::sleep(std::time::Duration::from_secs(1));
    let ok = net_cfg
        .doh_policy
        .resolved_probe_domains()
        .iter()
        .any(|dom| test_dns_resolve_udp_or_os(&[], dom));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_static_ipv6_restore_servers_preserves_all_entries() {
        let bl = DnsBaseline {
            interface_index: 1,
            interface_alias: "Ethernet".to_owned(),
            ipv4_mode: "dhcp".to_owned(),
            ipv6_mode: "static".to_owned(),
            ipv6: vec![
                "2001:4860:4860::8888".to_owned(),
                "2001:4860:4860::8844".to_owned(),
                " ".to_owned(),
            ],
            ..Default::default()
        };
        assert_eq!(
            collect_static_ipv6_restore_servers(Some(&bl)),
            vec![
                "2001:4860:4860::8888".to_owned(),
                "2001:4860:4860::8844".to_owned()
            ]
        );
        assert!(collect_static_ipv6_restore_servers(None).is_empty());
    }
}
