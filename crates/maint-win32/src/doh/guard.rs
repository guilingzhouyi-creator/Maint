use super::common::{
    append_dns_log, compact_network_logs, delete_doh_well_known_server, doh_guard_decision,
    enforce_browser_policies_with, ensure_wsl_portproxy_with, find_primary_adapter,
    read_doh_health, read_doh_registered_servers, same_str_set, save_doh_health,
    test_dns_resolve_udp_or_os, DohGuardReport, DohPaths,
};
use super::resolver::{set_doh_resolver_with, DohApplyOpts};
use crate::network_win::{
    adapter_dns_by_family, flush_dns_resolver_cache, set_interface_dns_servers,
};
use crate::os_env::is_current_process_admin;
use chrono::{Datelike, Duration, NaiveDateTime, Utc};
use maint_core::config::{DnsDohConfig, NetworkConfig, NetworkProfileCfg, PortsConfig};
use maint_core::error::Result;
use std::fs;

/// Periodic / event-driven guard driven directly by consolidated [`NetworkConfig`].
pub fn ensure_doh_tick_for_network(
    paths: &DohPaths<'_>,
    net_cfg: &NetworkConfig,
    quiet: bool,
    enforce_policies: bool,
) -> Result<DohGuardReport> {
    let ports_opt = net_cfg.is_ports_configured().then_some(&net_cfg.ports);
    let doh_opt = net_cfg.has_doh_configured().then_some(&net_cfg.doh);
    ensure_doh_tick_inner(
        paths,
        &net_cfg.profile,
        ports_opt,
        doh_opt,
        quiet,
        enforce_policies,
    )
}

/// Periodic / event-driven guard driven by [`NetworkProfileCfg`].
pub fn ensure_doh_tick_with(
    paths: &DohPaths<'_>,
    net_cfg: &NetworkProfileCfg,
    quiet: bool,
    enforce_policies: bool,
) -> Result<DohGuardReport> {
    let ports_arc = maint_core::cached_ports_config(paths.ports_path).ok();
    let doh_arc = maint_core::cached_doh_config(paths.config_file).ok();
    ensure_doh_tick_inner(
        paths,
        net_cfg,
        ports_arc.as_deref(),
        doh_arc.as_deref(),
        quiet,
        enforce_policies,
    )
}

fn ensure_doh_tick_inner(
    paths: &DohPaths<'_>,
    net_cfg: &NetworkProfileCfg,
    ports_opt: Option<&PortsConfig>,
    doh_opt: Option<&DnsDohConfig>,
    quiet: bool,
    enforce_policies: bool,
) -> Result<DohGuardReport> {
    let setup_dir = paths.setup_dir;
    let archive_dir = paths.archive_dir;
    let _config_file = paths.config_file;
    let flag_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_DOH_DISABLED_FLAG);
    let health_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_HEALTH_JSON);
    let log_file = archive_dir.join(maint_core::config::catalog::FILE_DNS_GUARD_LOG);
    let root_dir = setup_dir.parent().unwrap_or(setup_dir);
    let mut logs = Vec::new();
    let doh_pol = &net_cfg.doh_policy;
    let sup_pol = &net_cfg.supervisor_policy;

    let mut synced_policies: usize = 0;

    if enforce_policies {
        let mut policy_msgs = Vec::new();
        synced_policies =
            enforce_browser_policies_with(doh_pol, &mut |m| policy_msgs.push(m.to_owned()));
        for pm in &policy_msgs {
            append_dns_log(&log_file, "DNS", "dns_guard", "browser_guard", pm, "INFO");
            logs.push(pm.clone());
        }
        compact_network_logs(root_dir, archive_dir, sup_pol);
        let reload_name = doh_pol.restart_flag_file.trim();
        if !reload_name.is_empty() {
            let reload_flag = archive_dir.join(reload_name);
            if reload_flag.is_file() && fs::remove_file(&reload_flag).is_ok() {
                for pid in crate::memory_pdh::find_matching_process_pids_ci(
                    &net_cfg.upstream_process_names,
                    &[],
                ) {
                    let _ = crate::memory_pdh::terminate_process_pid(pid);
                }
                append_dns_log(
                    &log_file,
                    "DNS",
                    "dns_guard",
                    "core_restart",
                    "upstream restarted by elevated guard",
                    "INFO",
                );
            }
        }
    }

    let up_role = if net_cfg.upstream_role.trim().is_empty() {
        "upstream"
    } else {
        net_cfg.upstream_role.trim()
    };
    let pp_aligned = if let Some((wsl_p, up_p)) = ports_opt.and_then(|pc| {
        let wpp = pc.bridges.wsl_port_proxy.as_ref()?;
        let w = Some(wpp.port).filter(|&p| p > 0)?;
        let target_role = if wpp.target_port_role.trim().is_empty() {
            up_role
        } else {
            wpp.target_port_role.trim()
        };
        let u = pc
            .roles
            .get(target_role)
            .map(|r| r.port)
            .filter(|&p| p > 0)?;
        Some((w, u))
    }) {
        let (aligned, pp_changed) = ensure_wsl_portproxy_with(wsl_p, up_p, sup_pol);
        if pp_changed {
            let msg = format!("portproxy 0.0.0.0:{wsl_p} -> 127.0.0.1:{up_p} aligned");
            append_dns_log(&log_file, "DNS", "dns_guard", "portproxy", &msg, "INFO");
            logs.push(msg);
        }
        aligned
    } else {
        false
    };

    if flag_file.is_file() {
        let reg_srvs = read_doh_registered_servers();
        for stale in &doh_pol.stale_servers_to_purge {
            let clean = stale.trim();
            if !clean.is_empty() && reg_srvs.contains(clean) && is_current_process_admin() {
                delete_doh_well_known_server(clean);
            }
        }
        return Ok(DohGuardReport {
            action: "disabled_flag".to_owned(),
            decision: "disabled".to_owned(),
            healthy: true,
            on_doh: false,
            cooling: false,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: synced_policies,
            set_index: -1,
            logs,
        });
    }

    let Some(cfg) = doh_opt else {
        return Ok(DohGuardReport {
            action: "no_config".to_owned(),
            decision: "skip".to_owned(),
            healthy: true,
            on_doh: false,
            cooling: false,
            port_proxy_aligned: pp_aligned,
            browser_policies_synced: synced_policies,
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
                browser_policies_synced: synced_policies,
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
            browser_policies_synced: synced_policies,
            set_index: set_idx,
            logs,
        });
    };

    let (cur4, cur6) = adapter_dns_by_family(&adapter.dns_servers);
    let all_doh_srvs: Vec<String> = if cfg.rotation.enabled && !cfg.rotation.sets.is_empty() {
        cfg.rotation.sets.iter().map(|s| s.server.clone()).collect()
    } else {
        vec![cfg.server.clone()]
    };
    let on_doh = cur4.first().is_some_and(|c| all_doh_srvs.contains(c));

    let probe_domains = doh_pol.resolved_probe_domains();
    let probe_domain = probe_domains[0];
    let retry_sec = doh_pol.resolved_retry_delay_sec();
    let mut healthy = probe_domains
        .iter()
        .any(|dom| test_dns_resolve_udp_or_os(&cur4, dom));
    if !healthy {
        std::thread::sleep(std::time::Duration::from_secs(retry_sec));
        healthy = probe_domains
            .iter()
            .any(|dom| test_dns_resolve_udp_or_os(&cur4, dom));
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
            browser_policies_synced: synced_policies,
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
            browser_policies_synced: synced_policies,
            set_index: set_idx,
            logs,
        });
    }
    if decision == "failopen" {
        if h.first_fail_at.is_empty() {
            h.first_fail_at = now_iso;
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
            let _ = set_interface_dns_servers(&adapter.guid, false, &[]);
            let _ = set_interface_dns_servers(&adapter.guid, true, &[]);
            let _ = flush_dns_resolver_cache();
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        let recovered = test_dns_resolve_udp_or_os(&[], probe_domain);
        let cd_mins = doh_pol.resolved_failopen_cooldown_minutes();
        h.cooldown_until = (now_utc + Duration::minutes(cd_mins))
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
            browser_policies_synced: synced_policies,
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
            browser_policies_synced: synced_policies,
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
    let ec = set_doh_resolver_with(
        paths,
        DohApplyOpts {
            server: exp_srv,
            secondary: exp_sec,
            template: exp_tpl,
            ipv6_server: cfg.ipv6.clone(),
            ipv6_secondary: cfg.ipv6_secondary.clone(),
            ipv6_template: cfg.ipv6_template.clone(),
            probe_timeout_sec: doh_pol.resolved_probe_timeout_sec(),
            quiet,
            ..Default::default()
        },
        net_cfg,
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
        browser_policies_synced: synced_policies,
        set_index: set_idx,
        logs,
    })
}
