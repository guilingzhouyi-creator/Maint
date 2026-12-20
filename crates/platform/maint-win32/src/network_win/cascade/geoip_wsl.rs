use super::proxy_state::append_user_log;
use super::tz_reconcile::{RestoreEnvTzCtx, restore_cascade_env_and_tz};
use crate::network_win::{
    CascadeProxyState, cleanup_cascade_proxy_artifacts, probe_proxy_hygiene,
    read_cascade_proxy_state, socks5_http_get, winhttp_request, write_cascade_proxy_state,
};
use crate::os_env::write_maint_event;
use crate::tz_lookup::read_env_tz_baseline;
use maint_core::config::ProxyTransportKind;
use maint_core::config::catalog::REL_ENV_TZ_BASELINE;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id};
use maint_core::{ExitInfo, now_iso_utc, parse_geoip_json};
use std::path::Path;

pub struct InactiveCascadeCtx<'a> {
    pub cascade_state_path: &'a Path,
    pub wsl_proxy_script: &'a str,
    pub no_proxy: &'a str,
    pub fallback_iana_tz: Option<&'a str>,
    pub wsl_distro: Option<&'a str>,
    pub sys_tz_sync_event: &'a str,
    pub force_teardown: bool,
    pub archive_dir: &'a Path,
    pub log_path: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub dry_run: bool,
}

/// Reconcile and remove orphaned `Cascade UP` proxy & TZ/Locale baseline artifacts whenever `network_profile` is disabled/inactive.
pub fn reconcile_inactive_cascade_state(ctx: InactiveCascadeCtx<'_>) {
    let InactiveCascadeCtx {
        cascade_state_path,
        wsl_proxy_script,
        no_proxy,
        fallback_iana_tz,
        wsl_distro,
        sys_tz_sync_event,
        force_teardown,
        archive_dir,
        log_path,
        main_dir,
        out_dir,
        last_file_tz,
        last_live_tz,
        dry_run,
    } = ctx;
    let marker = read_cascade_proxy_state(cascade_state_path);
    let marker_active = marker.as_ref().is_some_and(|m| m.cascade_owned);
    let hygiene = probe_proxy_hygiene(false, wsl_proxy_script, marker_active, None);
    let baseline_active =
        read_env_tz_baseline(&out_dir.join(REL_ENV_TZ_BASELINE)).is_some_and(|b| b.override_active);

    if baseline_active {
        let restored = restore_cascade_env_and_tz(RestoreEnvTzCtx {
            fallback_iana_tz,
            wsl_distro,
            sys_tz_sync_event,
            archive_dir,
            main_dir,
            out_dir,
            log_path,
            last_file_tz,
            last_live_tz,
            dry_run,
        });
        if restored {
            let msg = format!("[TZ_BASELINE_ORPHAN_RESTORE] dryRun={dry_run}");
            let op_id = new_op_id("tz-restore");
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(out_dir),
                main_dir,
                component: "maintd-user",
                event: "tz_baseline_orphan_restore",
                message: &msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }
    }

    if !(force_teardown || marker_active || hygiene.orphan_cascade_detected) {
        return;
    }
    let target_port = marker.as_ref().map(|m| m.upstream_port).filter(|&p| p > 0);
    let rep =
        cleanup_cascade_proxy_artifacts(target_port, wsl_proxy_script, no_proxy, true, dry_run);
    if !dry_run {
        let _ = write_cascade_proxy_state(
            cascade_state_path,
            &CascadeProxyState {
                schema: 1,
                cascade_owned: false,
                upstream_port: 0,
                wsl_proxy_script: wsl_proxy_script.to_owned(),
                updated_utc: now_iso_utc(),
            },
        );
    }
    if rep.any_changed() || marker_active {
        let msg = format!(
            "[CASCADE_ORPHAN_CLEANUP] dryRun={dry_run} env={:?} curlrc={:?} wininetCleared={}",
            rep.removed_env_vars, rep.removed_curlrc_files, rep.cleared_wininet_proxy
        );
        append_user_log(log_path, "INFO", &msg);
        let op_id = new_op_id("cascade-clean");
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(out_dir),
            main_dir,
            component: "maintd-user",
            event: "cascade_orphan_cleanup",
            message: &msg,
            level: LogLevel::Info,
            op_id: &op_id,
            data: None,
        });
    }
}

/// Probe outbound exit IP and IANA timezone over SOCKS5, HTTP, Mixed, or direct WinHTTP transports.
#[must_use]
pub fn probe_exit_geoip(
    transport: ProxyTransportKind,
    proxy_host: &str,
    upstream_port: u16,
    endpoints: &[&str],
    timeout_ms: i32,
) -> Option<ExitInfo> {
    let bounded_ms = timeout_ms.max(500);
    let host_clean = if proxy_host.trim().is_empty() {
        maint_core::config::catalog::LOOPBACK_IPV4
    } else {
        proxy_host.trim()
    };
    let px = (upstream_port > 0).then(|| {
        if host_clean.contains(':') {
            format!("[{host_clean}]:{upstream_port}")
        } else {
            format!("{host_clean}:{upstream_port}")
        }
    });
    let ordered: Vec<&str> = if transport == ProxyTransportKind::Socks5 {
        endpoints
            .iter()
            .copied()
            .filter(|u| u.trim().starts_with("http://"))
            .collect()
    } else {
        endpoints.to_vec()
    };
    for url in ordered {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        match transport {
            ProxyTransportKind::Socks5 if upstream_port > 0 => {
                if let Some((status, body)) =
                    socks5_http_get(host_clean, upstream_port, u, bounded_ms as u64)
                    && (200..300).contains(&status)
                    && let Some(info) = parse_geoip_json(&body)
                {
                    return Some(info);
                }
            }
            ProxyTransportKind::Mixed if upstream_port > 0 => {
                if let Some(ref p) = px
                    && let Ok(resp) = winhttp_request("GET", u, Some(p), None, bounded_ms)
                    && (200..300).contains(&resp.status)
                    && let Some(info) = parse_geoip_json(&resp.body)
                {
                    return Some(info);
                }
                if u.starts_with("http://")
                    && let Some((status, body)) =
                        socks5_http_get(host_clean, upstream_port, u, bounded_ms as u64)
                    && (200..300).contains(&status)
                    && let Some(info) = parse_geoip_json(&body)
                {
                    return Some(info);
                }
            }
            ProxyTransportKind::Http if upstream_port > 0 => {
                if let Some(ref p) = px
                    && let Ok(resp) = winhttp_request("GET", u, Some(p), None, bounded_ms)
                    && (200..300).contains(&resp.status)
                    && let Some(info) = parse_geoip_json(&resp.body)
                {
                    return Some(info);
                }
            }
            _ => {
                if let Ok(resp) = winhttp_request("GET", u, None, None, bounded_ms)
                    && (200..300).contains(&resp.status)
                    && let Some(info) = parse_geoip_json(&resp.body)
                {
                    return Some(info);
                }
            }
        }
    }
    None
}
