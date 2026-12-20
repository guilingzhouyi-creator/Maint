#[cfg(not(windows))]
use super::doh_types::DohUnsupportedReply;
#[cfg(windows)]
use super::doh_types::{DohNudgeReply, DohStatusReply, WslPortProxyCleanupReply};
#[cfg(windows)]
use super::is_current_process_admin;
#[cfg(windows)]
use crate::agent_ops::resolve_setup_dir;
#[cfg(windows)]
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
#[cfg(windows)]
use maint_core::AccessTier;
use maint_core::config::NetworkConfig;
#[cfg(not(windows))]
use maint_core::error::MaintError;
use maint_core::error::Result;
#[cfg(windows)]
use maint_win32::doh::{
    DohApplyOpts, DohPaths, DohRestoreOpts, apply_proxy_hardening_with,
    ensure_doh_tick_for_network, restore_dns_baseline_with, set_doh_resolver_with,
};
#[cfg(windows)]
use maint_win32::sync::{NamedEvent, NamedMutex};
#[cfg(windows)]
use serde_json::Map;
use serde_json::Value;
#[cfg(windows)]
use std::fs;
use std::path::{Path, PathBuf};

/// Transport-neutral DoH service action request.
#[derive(Debug, Clone)]
pub enum DohServiceAction {
    Check {
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        setup_dir: Option<PathBuf>,
        quiet: bool,
    },
    Apply {
        server: Option<String>,
        secondary: Option<String>,
        template: Option<String>,
        setup_dir: Option<PathBuf>,
    },
    Restore {
        full: bool,
        quiet: bool,
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        quiet: bool,
        setup_dir: Option<PathBuf>,
    },
    Status {
        setup_dir: Option<PathBuf>,
    },
}

/// Structured result returned by [`run_doh_service_action`].
#[derive(Debug, Clone)]
pub struct DohServiceResult {
    pub exit_code: i32,
    pub payload: Option<Value>,
    pub compact_default: bool,
}

/// Execute DoH check/ensure/apply/restore/nudge/status operations cleanly inside `maint-ops`.
#[cfg(windows)]
pub fn run_doh_service_action(
    action: DohServiceAction,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&NetworkConfig>,
) -> Result<DohServiceResult> {
    match action {
        DohServiceAction::Check { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let r = ensure_doh_tick_for_network(&paths, &net_cfg, true, false)?;
            Ok(DohServiceResult {
                exit_code: 0,
                payload: Some(maint_core::to_json_value(r)?),
                compact_default: false,
            })
        }
        DohServiceAction::Ensure { setup_dir, quiet } => {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "doh.ensure",
                    required_tier: AccessTier::ElevatedSystem,
                    approve: true,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let r = ensure_doh_tick_for_network(&paths, &net_cfg, quiet, true)?;
            Ok(DohServiceResult {
                exit_code: 0,
                payload: (!quiet).then(|| maint_core::to_json_value(r)).transpose()?,
                compact_default: false,
            })
        }
        DohServiceAction::Apply {
            server,
            secondary,
            template,
            setup_dir,
        } => {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "doh.apply",
                    required_tier: AccessTier::ElevatedSystem,
                    approve: true,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let dd = net_cfg.profile.doh_defaults.clone();
            let cfg_srv = net_cfg.doh.server.trim().to_owned();
            let cfg_sec = net_cfg.doh.secondary.trim().to_owned();
            let cfg_tpl = net_cfg.doh.template.trim().to_owned();
            let resolved_srv = server
                .or_else(|| (!cfg_srv.is_empty()).then_some(cfg_srv))
                .unwrap_or(dd.server);
            let resolved_sec = secondary
                .or_else(|| (!cfg_sec.is_empty()).then_some(cfg_sec))
                .unwrap_or(dd.secondary);
            let resolved_tpl = template
                .or_else(|| (!cfg_tpl.is_empty()).then_some(cfg_tpl))
                .unwrap_or(dd.template);
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let rc = set_doh_resolver_with(
                &paths,
                DohApplyOpts {
                    server: resolved_srv,
                    secondary: resolved_sec,
                    template: resolved_tpl,
                    probe_timeout_sec: net_cfg.profile.doh_policy.resolved_probe_timeout_sec(),
                    ..Default::default()
                },
                &net_cfg.profile,
            )?;
            Ok(DohServiceResult {
                exit_code: if rc == 0 { 0 } else { 1 },
                payload: None,
                compact_default: false,
            })
        }
        DohServiceAction::Restore {
            full,
            quiet,
            setup_dir,
        } => {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "doh.restore",
                    required_tier: AccessTier::ElevatedSystem,
                    approve: true,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let rc = restore_dns_baseline_with(
                &paths,
                DohRestoreOpts {
                    quiet,
                    full,
                    fallback_iana_tz: net_cfg.profile.fallback_iana_tz.clone(),
                },
                &net_cfg.profile,
            )?;
            if full && rc != 2 {
                let _ = maint_win32::write_cascade_proxy_state(
                    &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
                    &maint_win32::CascadeProxyState {
                        schema: 1,
                        cascade_owned: false,
                        upstream_port: 0,
                        wsl_proxy_script: net_cfg.profile.resolved_wsl_proxy_script().to_owned(),
                        updated_utc: maint_core::now_iso_utc(),
                    },
                );
                let _ = maint_win32::restore_env_tz_from_baseline(
                    &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
                    Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
                    Some(net_cfg.profile.resolved_sys_tz_sync_event()),
                );
            }
            Ok(DohServiceResult {
                exit_code: if rc == 0 { 0 } else { 1 },
                payload: None,
                compact_default: false,
            })
        }
        DohServiceAction::Nudge { quiet, setup_dir } => {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "doh.nudge",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: &[],
                    requires_safelist: false,
                },
            )?;
            let admin = is_current_process_admin();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let signaled = NamedEvent::signal_existing(net_cfg.profile.resolved_sys_wake_event());
            let mut fallback_ran = false;
            if !signaled && admin {
                let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
                let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
                let net_p = maint_core::HomePaths::new(main_dir).network();
                let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
                fallback_ran = ensure_doh_tick_for_network(&paths, &net_cfg, quiet, false).is_ok();
            }
            Ok(DohServiceResult {
                exit_code: 0,
                payload: (!quiet)
                    .then(|| {
                        maint_core::to_json_value(DohNudgeReply {
                            nudged: signaled,
                            admin,
                            fallback_applied: fallback_ran,
                        })
                    })
                    .transpose()?,
                compact_default: true,
            })
        }
        DohServiceAction::Status { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let health_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
            let st: Value = fs::read_to_string(&health_p)
                .ok()
                .and_then(|s| {
                    maint_core::from_json_bytes(maint_core::strip_utf8_bom(&s).as_bytes()).ok()
                })
                .unwrap_or_else(|| Value::Object(Map::new()));
            let default_sup = maint_core::platform_ports()
                .profile
                .default_supervisor_mutex();
            let sup_mutex = net_opt.map_or(default_sup, |n| n.profile.resolved_supervisor_mutex());
            Ok(DohServiceResult {
                exit_code: 0,
                payload: Some(maint_core::to_json_value(DohStatusReply {
                    supervisor_alive: NamedMutex::is_existing(sup_mutex),
                    dns_health: st,
                })?),
                compact_default: false,
            })
        }
    }
}

/// Execute DoH check/ensure/apply/restore/nudge/status operations cleanly inside `maint-ops`.
#[cfg(not(windows))]
pub fn run_doh_service_action(
    action: DohServiceAction,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&NetworkConfig>,
) -> Result<DohServiceResult> {
    let _ = (action, main_dir, out_dir, net_opt);
    Ok(DohServiceResult {
        exit_code: 0,
        payload: Some(maint_core::to_json_value(DohUnsupportedReply {
            ok: true,
            supported: false,
            platform: maint_core::platform_ports().identity.id,
            reason: "OS DoH guard requires native Windows network adapter",
        })?),
        compact_default: false,
    })
}

/// Apply proxy hardening baseline for the configured network profile.
pub fn run_harden_service(net_opt: Option<&NetworkConfig>) -> Result<Vec<String>> {
    #[cfg(windows)]
    {
        let profile = net_opt.map(|n| n.profile.clone()).unwrap_or_default();
        apply_proxy_hardening_with(&profile)
    }
    #[cfg(not(windows))]
    {
        let _ = net_opt;
        Err(MaintError::InvalidConfig(format!(
            "proxy hardening requires native Windows adapter (active platform: `{}`)",
            maint_core::platform_ports().identity.id
        )))
    }
}

/// Service-layer facade for cleaning up disabled network cascade/port-proxy artifacts.
#[cfg(windows)]
#[must_use]
pub fn cleanup_disabled_network_artifacts(
    simulated: &NetworkConfig,
    out_dir: &Path,
) -> (Value, Value, bool) {
    let mut proxy_cleanup_val = Value::Null;
    let mut port_proxy_cleanup_val = Value::Null;
    let tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
        &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
        Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
        Some(simulated.profile.resolved_sys_tz_sync_event()),
    )
    .unwrap_or(false);
    let cascade_state_p = out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
    let marker_active =
        maint_win32::read_cascade_proxy_state(&cascade_state_p).is_some_and(|st| st.cascade_owned);
    let wsl_script = simulated.profile.resolved_wsl_proxy_script();
    let hygiene = maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
    if marker_active || hygiene.orphan_cascade_detected {
        let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
            None,
            wsl_script,
            simulated.profile.http_client.resolved_no_proxy(),
            true,
            false,
        );
        let _ = maint_win32::write_cascade_proxy_state(
            &cascade_state_p,
            &maint_win32::CascadeProxyState {
                schema: 1,
                cascade_owned: false,
                upstream_port: 0,
                wsl_proxy_script: wsl_script.to_owned(),
                updated_utc: maint_core::now_iso_utc(),
            },
        );
        if let Ok(v) = maint_core::to_json_value(cleaned) {
            proxy_cleanup_val = v;
        }
    }
    if let Some(wsl_port) = simulated
        .ports
        .bridges
        .wsl_port_proxy
        .as_ref()
        .map(|w| w.port)
        .filter(|&p| p > 0)
    {
        let admin = maint_win32::os_env::is_current_process_admin();
        if admin {
            let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                wsl_port,
                &simulated.profile.supervisor_policy,
            );
            port_proxy_cleanup_val = maint_core::to_json_value(WslPortProxyCleanupReply {
                port: wsl_port,
                elevated: true,
                clean_or_removed: Some(ok),
                changed: Some(changed),
                delegated_to_sys_hot_reload: None,
                manual_fallback: None,
            })
            .unwrap_or(Value::Null);
        } else {
            port_proxy_cleanup_val = maint_core::to_json_value(WslPortProxyCleanupReply {
                port: wsl_port,
                elevated: false,
                clean_or_removed: None,
                changed: None,
                delegated_to_sys_hot_reload: Some(true),
                manual_fallback: Some("maint doh restore --full (Admin)"),
            })
            .unwrap_or(Value::Null);
        }
    }
    (
        proxy_cleanup_val,
        port_proxy_cleanup_val,
        tz_baseline_restored,
    )
}

#[cfg(not(windows))]
#[must_use]
pub fn cleanup_disabled_network_artifacts(
    _simulated: &NetworkConfig,
    _out_dir: &Path,
) -> (Value, Value, bool) {
    (Value::Null, Value::Null, false)
}
