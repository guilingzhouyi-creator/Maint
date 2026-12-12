use super::should_nudge_supervisor_on_boot;
use super::state::DaemonRuntimeState;
use maint_core::config::catalog::{
    DEFAULT_USER_PROXY_WARMUP_SEC, DEFAULT_USER_TZ_RECONCILE_INTERVAL_SEC,
};
use maint_core::logging::LogLevel;
use maint_core::TzSwitchDecision;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_win32::network_win::{
    append_user_log_cfg, apply_exit_timezone_and_toolchain, apply_user_proxy_state_with_opts,
    discover_active_proxy_runtime_with_overrides, emit_user_transition_event,
    invalidate_winhttp_sessions, probe_exit_geoip, reconcile_toolchain_tz_conflicts,
    restore_cascade_env_and_tz, tcp_connect_probe, teardown_stale_upstream_port,
    ActiveProxyRuntime, ExitTzApplyCtx, ProxyStateCtx, RestoreEnvTzCtx, TzConflictReconcileCtx,
};
use maint_win32::sync::NamedMutex;
use maint_win32::tasks::run_scheduled_task;
use maint_win32::tz_lookup::{query_current_windows_tz, resolve_iana_to_windows_tz};
use std::time::Instant;

pub(crate) fn tick_proxy_and_tz(
    st: &mut DaemonRuntimeState,
    now_wall: UtcTimestamp,
    power_resumed: bool,
    net_changed: bool,
    state_changed: &mut bool,
) -> bool {
    if !st.proxy_active {
        return false;
    }
    let ports_opt = st
        .network
        .is_ports_configured()
        .then_some(&st.network.ports);
    let proxy_overrides = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(&st.main_dir)
        .ok()
        .and_then(|s| s.catalog_overrides.proxy_stacks.clone());
    let active_rt = discover_active_proxy_runtime_with_overrides(
        &st.network.profile,
        ports_opt,
        proxy_overrides.as_ref(),
    );
    let proxy_proc_alive = active_rt.process_name.is_some();
    let alive_now = active_rt.detected;
    if alive_now && st.last_runtime_transport != active_rt.transport {
        st.last_runtime_transport = active_rt.transport;
        invalidate_winhttp_sessions();
    }

    let effective_up: Option<bool> = if alive_now {
        st.down_count = 0;
        Some(true)
    } else {
        st.down_count = st.down_count.saturating_add(1);
        let thresh = if proxy_proc_alive {
            st.policy
                .daemon_schedule
                .resolved_upstream_down_thresh_proc()
        } else {
            st.policy
                .daemon_schedule
                .resolved_upstream_down_thresh_no_proc()
        };
        if st.last_proxy_state.is_none()
            && st.started_at.elapsed().as_secs() < DEFAULT_USER_PROXY_WARMUP_SEC
        {
            None
        } else if st.down_count >= thresh {
            Some(false)
        } else {
            st.last_proxy_state
        }
    };

    if let Some(up_now) = effective_up {
        handle_proxy_up_down_transition(st, now_wall, up_now, &active_rt, state_changed);
    }

    if st.bridge_port > 0
        && should_nudge_supervisor_on_boot(
            proxy_proc_alive,
            st.started_at.elapsed().as_secs(),
            st.last_sup_poke.map_or(u64::MAX, |t| t.elapsed().as_secs()),
            st.dry_run,
            || {
                tcp_connect_probe(
                    maint_core::config::catalog::LOOPBACK_IPV4,
                    st.bridge_port,
                    st.network.profile.resolved_probe_timeout_ms(),
                )
                .0
            },
            || NamedMutex::is_existing(&st.sup_mutex_name),
        )
    {
        let _ = run_scheduled_task(&st.sup_task_name);
        st.last_sup_poke = Some(Instant::now());
        append_user_log_cfg(
            &st.tz_log,
            "INFO",
            &format!("Poked {} because bridge mutex absent", st.sup_task_name),
            st.observability.resolved_daemon_log_rotate_bytes(),
            st.observability.resolved_daemon_log_keep_files(),
        );
    }

    if st.last_proxy_state == Some(true) && st.tz_cascade_enabled {
        tick_active_tz_cascade(
            st,
            now_wall,
            &active_rt,
            power_resumed,
            net_changed,
            *state_changed,
        );
    }
    alive_now
}

fn apply_cascade_state(st: &DaemonRuntimeState, enable: bool, upstream_port: u16) {
    let curlrc_refs: Vec<&str> = st
        .network
        .profile
        .cascade_curlrc_files
        .iter()
        .map(String::as_str)
        .collect();
    apply_user_proxy_state_with_opts(
        ProxyStateCtx {
            enable,
            upstream_port,
            wsl_proxy_script: &st.wsl_proxy_script,
            no_proxy: st.network.profile.http_client.resolved_no_proxy(),
            log_path: &st.tz_log,
            cascade_state_path: &st.cascade_state_path,
        },
        &st.network.profile.cascade_node_options,
        &curlrc_refs,
    );
}

fn handle_proxy_up_down_transition(
    st: &mut DaemonRuntimeState,
    now_wall: UtcTimestamp,
    up_now: bool,
    active_rt: &ActiveProxyRuntime,
    state_changed: &mut bool,
) {
    if st.last_proxy_state != Some(up_now) {
        st.last_proxy_state = Some(up_now);
        *state_changed = true;
        if up_now {
            if st.env_cascade_enabled && active_rt.port > 0 && !st.dry_run {
                apply_cascade_state(st, true, active_rt.port);
                st.active_cascade_port = active_rt.port;
            }
            st.tz_stabilizer.reset();
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            st.last_geo = None;
            st.last_geo_wall = now_wall - TimeDelta::seconds((st.geo_poll_sec * 2) as i64);
            let msg = format!(
                "proxy_runtime_up source={} stack={:?} proc={:?} transport={} port={} tun={:?}",
                active_rt.source,
                active_rt.stack_id,
                active_rt.process_name,
                active_rt.transport.as_str(),
                active_rt.port,
                active_rt.tunnel_adapter
            );
            append_user_log_cfg(
                &st.tz_log,
                "INFO",
                &msg,
                st.observability.resolved_daemon_log_rotate_bytes(),
                st.observability.resolved_daemon_log_keep_files(),
            );
            if !st.dry_run {
                emit_user_transition_event(
                    &st.main_dir,
                    &st.out_dir,
                    "proxy_runtime_up",
                    LogLevel::Info,
                    &msg,
                    Some(serde_json::json!({
                        "source": active_rt.source,
                        "stack": active_rt.stack_id,
                        "proc": active_rt.process_name,
                        "transport": active_rt.transport.as_str(),
                        "port": active_rt.port,
                        "tun": active_rt.tunnel_adapter,
                    })),
                );
            }
        } else {
            if !st.dry_run {
                if st.env_cascade_enabled || st.active_cascade_port > 0 {
                    apply_cascade_state(st, false, st.active_cascade_port.max(st.upstream_port));
                }
                let _ = restore_cascade_env_and_tz(RestoreEnvTzCtx {
                    fallback_iana_tz: st.network.profile.fallback_iana_tz.as_deref(),
                    wsl_distro: st.wsl_distro.as_deref(),
                    sys_tz_sync_event: &st.sys_tz_sync_event,
                    archive_dir: &st.archive_dir,
                    main_dir: &st.main_dir,
                    out_dir: &st.out_dir,
                    log_path: &st.tz_log,
                    last_file_tz: &mut st.last_wsl_file_tz,
                    last_live_tz: &mut st.last_wsl_live_tz,
                    dry_run: false,
                });
                emit_user_transition_event(
                    &st.main_dir,
                    &st.out_dir,
                    "proxy_runtime_down",
                    LogLevel::Info,
                    &format!("proxy_runtime_down prev_port={}", st.active_cascade_port),
                    Some(serde_json::json!({ "prevPort": st.active_cascade_port })),
                );
            }
            st.active_cascade_port = 0;
            st.target_win_tz = None;
            st.last_exit_ip.clear();
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            st.tz_stabilizer.reset();
        }
    } else if up_now
        && st.env_cascade_enabled
        && active_rt.port > 0
        && active_rt.port != st.active_cascade_port
        && !st.dry_run
    {
        if st.active_cascade_port > 0 {
            teardown_stale_upstream_port(
                st.active_cascade_port,
                &st.wsl_proxy_script,
                st.network.profile.http_client.resolved_no_proxy(),
                &st.tz_log,
                false,
            );
        }
        apply_cascade_state(st, true, active_rt.port);
        st.active_cascade_port = active_rt.port;
        st.last_geo = None;
        st.last_geo_wall = now_wall - TimeDelta::seconds((st.geo_poll_sec * 2) as i64);
    }
}

fn tick_active_tz_cascade(
    st: &mut DaemonRuntimeState,
    now_wall: UtcTimestamp,
    active_rt: &ActiveProxyRuntime,
    power_resumed: bool,
    net_changed: bool,
    state_changed: bool,
) {
    if let Some(active_iana) = st.tz_stabilizer.active_iana().map(str::to_owned) {
        let need_reconcile = state_changed
            || st.last_tz_reconcile_iana.as_deref() != Some(active_iana.as_str())
            || st
                .last_tz_reconcile
                .is_none_or(|t| t.elapsed().as_secs() >= DEFAULT_USER_TZ_RECONCILE_INTERVAL_SEC);
        if need_reconcile {
            reconcile_toolchain_tz_conflicts(TzConflictReconcileCtx {
                expected_exit_iana: &active_iana,
                toolchain_tz_override: st.network.profile.toolchain_tz_override,
                wsl_distro: st.wsl_distro.as_deref(),
                sys_tz_sync_event: &st.sys_tz_sync_event,
                archive_dir: &st.archive_dir,
                main_dir: &st.main_dir,
                out_dir: &st.out_dir,
                log_path: &st.tz_log,
                last_file_tz: &mut st.last_wsl_file_tz,
                last_live_tz: &mut st.last_wsl_live_tz,
                dry_run: st.dry_run,
            });
            st.last_tz_reconcile = Some(Instant::now());
            st.last_tz_reconcile_iana = Some(active_iana);
        }
    }

    // Drain any completed non-blocking GeoIP probe before checking whether a new probe is due.
    let pending_geo = st.geo_result_slot.lock().ok().and_then(|mut g| g.take());
    if let Some(exit_opt) = pending_geo {
        if let Some(exit_info) = exit_opt {
            handle_exit_geoip_observation(st, exit_info);
        }
        st.last_geo = Some(Instant::now());
        st.last_geo_wall = UtcTimestamp::now();
    }

    let confirm_iv = st.network.profile.resolved_tz_confirm_interval_sec();
    let geo_elapsed = st.last_geo.map_or(u64::MAX, |t| t.elapsed().as_secs());
    let geo_due = net_changed
        || power_resumed
        || (st.pending_tz_stabilizing && geo_elapsed >= confirm_iv)
        || geo_elapsed >= st.geo_poll_sec
        || (now_wall - st.last_geo_wall).num_seconds() >= st.geo_poll_sec as i64;
    if !geo_due || st.geo_in_flight.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }

    let probe_port = if active_rt.port > 0 {
        active_rt.port
    } else {
        st.upstream_port
    };
    let transport = active_rt.transport;
    let host = active_rt.host.clone();
    let geoip_endpoints = st.geoip_endpoints.clone();
    let timeout_ms = st.network.profile.resolved_geoip_timeout_ms();
    if st
        .geo_in_flight
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let in_flight = std::sync::Arc::clone(&st.geo_in_flight);
    let slot = std::sync::Arc::clone(&st.geo_result_slot);
    let wake_name = st.wake_ev_name.clone();
    if std::thread::Builder::new()
        .name("maint-geoip-bg".to_owned())
        .spawn(move || {
            let refs: Vec<&str> = geoip_endpoints.iter().map(String::as_str).collect();
            let res = probe_exit_geoip(transport, &host, probe_port, &refs, timeout_ms);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(res);
            }
            in_flight.store(false, std::sync::atomic::Ordering::Release);
            let _ = maint_win32::sync::NamedEvent::signal_existing(&wake_name);
        })
        .is_err()
    {
        st.geo_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

fn handle_exit_geoip_observation(st: &mut DaemonRuntimeState, exit_info: maint_core::ExitInfo) {
    let now_epoch = u64::try_from(UtcTimestamp::now().timestamp()).unwrap_or(0);
    match st.tz_stabilizer.observe(now_epoch, &exit_info) {
        TzSwitchDecision::Commit(exit) => {
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            st.target_win_tz = resolve_iana_to_windows_tz(&exit.iana);
            st.last_exit_ip = exit.ip.clone();
            apply_exit_timezone_and_toolchain(ExitTzApplyCtx {
                exit: &exit,
                toolchain_tz_override: st.network.profile.toolchain_tz_override,
                dynamic_locale_from_exit: st.network.profile.dynamic_locale_from_exit,
                locale_up: &st.network.profile.locale_up,
                wsl_distro: st.wsl_distro.as_deref(),
                sys_tz_sync_event: &st.sys_tz_sync_event,
                archive_dir: &st.archive_dir,
                main_dir: &st.main_dir,
                out_dir: &st.out_dir,
                log_path: &st.tz_log,
                last_file_tz: &mut st.last_wsl_file_tz,
                last_live_tz: &mut st.last_wsl_live_tz,
                dry_run: st.dry_run,
            });
        }
        TzSwitchDecision::Stabilizing {
            target_iana,
            hits,
            required_hits,
            remaining_sec,
        } => {
            st.pending_tz_stabilizing = true;
            let sig = (target_iana.clone(), hits);
            if st.last_stabilize_log.as_ref() != Some(&sig) {
                st.last_stabilize_log = Some(sig);
                append_user_log_cfg(
                    &st.tz_log,
                    "INFO",
                    &format!(
                        "tz_stabilizing ip={} target={target_iana} hits={hits}/{required_hits} remaining_sec={remaining_sec}",
                        exit_info.ip
                    ),
                    st.observability.resolved_daemon_log_rotate_bytes(),
                    st.observability.resolved_daemon_log_keep_files(),
                );
            }
        }
        TzSwitchDecision::CircuitOpen {
            target_iana,
            cooldown_remaining_sec,
        } => {
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            let msg = format!(
                "[TZ_FLAP_CIRCUIT_OPEN] suppressed target={target_iana} cooldown_remaining_sec={cooldown_remaining_sec}"
            );
            append_user_log_cfg(
                &st.tz_log,
                "WARN",
                &msg,
                st.observability.resolved_daemon_log_rotate_bytes(),
                st.observability.resolved_daemon_log_keep_files(),
            );
            if !st.dry_run {
                emit_user_transition_event(
                    &st.main_dir,
                    &st.out_dir,
                    "tz_flap_circuit_open",
                    LogLevel::Warn,
                    &msg,
                    Some(serde_json::json!({
                        "target": target_iana,
                        "cooldownSec": cooldown_remaining_sec,
                    })),
                );
            }
        }
        TzSwitchDecision::SameAsActive => {
            st.pending_tz_stabilizing = false;
            if st.last_exit_ip != exit_info.ip {
                append_user_log_cfg(
                    &st.tz_log,
                    "INFO",
                    &format!(
                        "node_alive ip={} iana={} tz={}",
                        exit_info.ip,
                        exit_info.iana,
                        query_current_windows_tz()
                    ),
                    st.observability.resolved_daemon_log_rotate_bytes(),
                    st.observability.resolved_daemon_log_keep_files(),
                );
                st.last_exit_ip = exit_info.ip;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_proxy_and_tz_returns_early_when_inactive_and_handles_dry_transition() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let mut st = crate::state::init_sandbox_state_for_test(sb.path());
        let mut changed = false;
        st.proxy_active = false;
        assert!(!tick_proxy_and_tz(
            &mut st,
            UtcTimestamp::now(),
            false,
            false,
            &mut changed
        ));
        assert!(!changed);

        st.env_cascade_enabled = false;
        let rt = ActiveProxyRuntime::default();
        handle_proxy_up_down_transition(&mut st, UtcTimestamp::now(), true, &rt, &mut changed);
        assert!(changed);
        assert_eq!(st.last_proxy_state, Some(true));
        handle_proxy_up_down_transition(&mut st, UtcTimestamp::now(), false, &rt, &mut changed);
        assert_eq!(st.last_proxy_state, Some(false));
    }
}
