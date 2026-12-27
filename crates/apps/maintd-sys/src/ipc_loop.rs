use crate::elevation::ElevatedIpcGuards;
use crate::policy_reload::{SysPolicyState, poll_and_reload_policy};
use crate::rescue::{maybe_handle_standby_rescue, maybe_handle_sys_tz_sync};
use crate::state::{
    SysEventHandles, SysStateSnap, wait_sys_events_with_watchers, write_sys_state_snapshot,
};
use crate::watchdog::{BridgeWatchdogState, WatchdogTickOutcome, tick_bridge_watchdog};
use maint_core::now_iso_utc;
use maint_win32::network_win::{append_svc_log, tcp_connect_probe, test_socks5_upstream};
use maint_win32::sync::DirChangeWatcher;
use maint_win32::sys_info::{request_stop, stop_requested, take_wake_requested};
use maint_win32::usn_journal::{UsnDirtyTracker, UsnTelemetryBatch};
use std::path::Path;
use std::sync::atomic::AtomicU32;
use std::time::Instant;

const USN_MICRO_POLL_SEC: u64 = maint_core::config::catalog::DEFAULT_SYS_USN_MICRO_POLL_SEC;
const DIRTY_SNAP_MIN_INTERVAL_SEC: u64 = 30;

pub(crate) struct SysLoopRuntime<'a> {
    pub cfg: SysPolicyState,
    pub wd: BridgeWatchdogState,
    pub ipc: &'a ElevatedIpcGuards,
    pub doh_wait_ms_cfg: &'a AtomicU32,
    pub state_path: &'a Path,
    pub started_at: Instant,
    pub boot_time_utc: &'a str,
    pub last_clean_shutdown_utc: Option<&'a str>,
}

fn wait_sys_cycle(
    handles: SysEventHandles<'_>,
    dir_watch: &mut Option<DirChangeWatcher>,
    refs_handles: &[isize],
    wait_ms: u32,
    out_flags: (&mut bool, &mut bool, &mut bool, &mut bool),
) -> bool {
    let wait_out = wait_sys_events_with_watchers(handles, dir_watch, refs_handles, wait_ms);
    if wait_out.stop {
        request_stop();
        return true;
    }
    *out_flags.0 = wait_out.reload;
    *out_flags.1 = wait_out.mem_rescue;
    *out_flags.2 = wait_out.tz_sync;
    *out_flags.3 = wait_out.usn_dirty;
    false
}

fn maybe_trim_sys_idle_memory(last_mem_trim: &mut Instant, force: bool) {
    if force || last_mem_trim.elapsed().as_secs() >= 600 {
        let _ = maint_core::pool::shrink_idle_caches_aggressive();
        let _ = maint_win32::drop_idle_dfs_scratch();
        let _ = maint_win32::trim_current_process_idle_memory();
        *last_mem_trim = Instant::now();
    }
}

struct SnapDynamicMeta<'a> {
    status: &'static str,
    port_ready: Option<bool>,
    last_wake_utc: Option<&'a str>,
    last_mem_rescue_utc: Option<&'a str>,
    mem_rescue_count: u32,
    circuit_state: maint_core::CircuitStateKind,
    observed_profile_sha256: Option<&'a str>,
}

fn emit_sys_snap(rt: &SysLoopRuntime<'_>, meta: SnapDynamicMeta<'_>, telem: &UsnTelemetryBatch) {
    write_sys_state_snapshot(
        rt.state_path,
        &SysStateSnap {
            uptime_sec: rt.started_at.elapsed().as_secs(),
            status: meta.status,
            bridge_enabled: rt.wd.bridge_enabled,
            bridge_port: rt.wd.bridge_port,
            upstream_port: rt.wd.upstream_port,
            port_ready: meta.port_ready,
            rapid_fails: if rt.wd.bridge_enabled {
                rt.wd.rapid_fails
            } else {
                0
            },
            fault_notified: rt.wd.bridge_enabled && rt.wd.fault_notified,
            boot_time_utc: rt.boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: rt.last_clean_shutdown_utc,
            last_wake_utc: meta.last_wake_utc,
            last_mem_rescue_utc: meta.last_mem_rescue_utc,
            mem_rescue_count: meta.mem_rescue_count,
            config_generation: rt.cfg.cfg_generation,
            ports_generation: rt.cfg.ports_generation,
            aux_generation: rt.cfg.aux_generation,
            hot_reload_lkg: rt.cfg.hot_reload_lkg,
            last_reload_error: rt.cfg.last_reload_err.as_deref(),
            circuit_state: meta.circuit_state,
            observed_profile_sha256: meta.observed_profile_sha256,
            telemetry: telem,
        },
    );
}

pub(crate) fn run_event_loop(
    rt: &mut SysLoopRuntime<'_>,
    usn_tracker: &mut UsnDirtyTracker,
    dir_watch: &mut Option<DirChangeWatcher>,
) -> (Option<String>, Option<String>, u32) {
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut last_mem_trim = Instant::now();
    let mut last_usn_micro = Instant::now();
    let mut reload_requested = false;
    let mut mem_rescue_requested = false;
    let mut tz_sync_requested = false;
    let mut usn_wake_requested = false;
    let mut last_mem_rescue_at: Option<Instant> = None;
    let mut last_mem_rescue_utc: Option<String> = None;
    let mut mem_rescue_count = 0u32;
    let mut last_wake_utc: Option<String> = None;

    while !stop_requested() {
        let mut state_changed = false;
        let explicit_reload = std::mem::take(&mut reload_requested);
        rt.cfg.has_dir_watch = dir_watch.is_some();
        poll_and_reload_policy(
            &mut rt.cfg,
            &mut rt.wd,
            usn_tracker,
            &rt.ipc.doh_wake_ev,
            rt.doh_wait_ms_cfg,
            explicit_reload,
            &mut state_changed,
        );

        if take_wake_requested() {
            let w_iso = now_iso_utc();
            last_wake_utc = Some(w_iso.clone());
            append_svc_log(
                &rt.cfg.svc_log,
                "INFO",
                &format!("power_resume wake_ts={w_iso}"),
            );
        }
        if std::mem::take(&mut mem_rescue_requested)
            && maybe_handle_standby_rescue(
                &rt.cfg.policy,
                &rt.cfg.main_dir,
                &rt.cfg.svc_log,
                &mut last_mem_rescue_at,
                &mut last_mem_rescue_utc,
                &mut mem_rescue_count,
            )
        {
            maybe_trim_sys_idle_memory(&mut last_mem_trim, true);
            state_changed = true;
        }
        if std::mem::take(&mut tz_sync_requested)
            && maybe_handle_sys_tz_sync(&rt.cfg.main_dir, &rt.cfg.out_dir, &rt.cfg.svc_log)
        {
            state_changed = true;
        }

        let wait_ms = if !rt.wd.bridge_enabled {
            let idle_usn_sec = rt.wd.snap_interval_sec.max(USN_MICRO_POLL_SEC);
            let need_micro_usn = std::mem::take(&mut usn_wake_requested)
                || last_usn_micro.elapsed().as_secs() >= idle_usn_sec;
            if state_changed
                || last_snap.elapsed().as_secs() >= rt.wd.snap_interval_sec
                || need_micro_usn
            {
                let (telem, dirty_hit) =
                    usn_tracker.collect_with_delta(&rt.cfg.policy.resolved_system_drive());
                last_usn_micro = Instant::now();
                if state_changed
                    || last_snap.elapsed().as_secs() >= rt.wd.snap_interval_sec
                    || (dirty_hit && last_snap.elapsed().as_secs() >= DIRTY_SNAP_MIN_INTERVAL_SEC)
                {
                    emit_sys_snap(
                        rt,
                        SnapDynamicMeta {
                            status: "idle_disabled",
                            port_ready: None,
                            last_wake_utc: last_wake_utc.as_deref(),
                            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                            mem_rescue_count,
                            circuit_state: maint_core::CircuitStateKind::Closed,
                            observed_profile_sha256: None,
                        },
                        &telem,
                    );
                    last_snap = Instant::now();
                }
            }
            if last_hb.elapsed().as_secs() >= rt.wd.hb_sec {
                append_svc_log(
                    &rt.cfg.svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} proxy_supervision=SKIPPED",
                        rt.started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            rt.wd
                .stable_poll_ms
                .min(idle_usn_sec.saturating_mul(1000).min(u32::MAX as u64) as u32)
        } else {
            match tick_bridge_watchdog(
                &rt.cfg,
                &mut rt.wd,
                usn_tracker,
                &rt.ipc.stop_ev,
                &mut state_changed,
            ) {
                WatchdogTickOutcome::UpstreamAbsent => {
                    if state_changed
                        || std::mem::take(&mut usn_wake_requested)
                        || last_snap.elapsed().as_secs() >= rt.wd.snap_interval_sec
                    {
                        let telem = usn_tracker.collect(&rt.cfg.policy.resolved_system_drive());
                        emit_sys_snap(
                            rt,
                            SnapDynamicMeta {
                                status: "online",
                                port_ready: rt.wd.last_port_ready,
                                last_wake_utc: last_wake_utc.as_deref(),
                                last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                                mem_rescue_count,
                                circuit_state: rt.wd.bridge_cb.state,
                                observed_profile_sha256: rt.wd.last_profile_sha256.as_deref(),
                            },
                            &telem,
                        );
                        last_snap = Instant::now();
                    }
                    if last_hb.elapsed().as_secs() >= rt.wd.hb_sec {
                        append_svc_log(
                            &rt.cfg.svc_log,
                            "INFO",
                            &format!(
                                "event=heartbeat uptime_min={} bridge_port={} upstream_gui_running=false",
                                rt.started_at.elapsed().as_secs() / 60,
                                rt.wd.bridge_port
                            ),
                        );
                        last_hb = Instant::now();
                    }
                    rt.wd
                        .stable_poll_ms
                        .max(maint_core::config::catalog::DEFAULT_IDLE_POLL_FLOOR_MS as u32)
                }
                WatchdogTickOutcome::ContinueWith {
                    next_wait_ms,
                    bridge_pids_len,
                    port_ready,
                } => {
                    let need_micro_usn = std::mem::take(&mut usn_wake_requested)
                        || last_usn_micro.elapsed().as_secs() >= USN_MICRO_POLL_SEC;
                    if state_changed
                        || last_snap.elapsed().as_secs() >= rt.wd.snap_interval_sec
                        || need_micro_usn
                    {
                        let (telem, dirty_hit) =
                            usn_tracker.collect_with_delta(&rt.cfg.policy.resolved_system_drive());
                        last_usn_micro = Instant::now();
                        if state_changed
                            || last_snap.elapsed().as_secs() >= rt.wd.snap_interval_sec
                            || (dirty_hit
                                && last_snap.elapsed().as_secs() >= DIRTY_SNAP_MIN_INTERVAL_SEC)
                        {
                            emit_sys_snap(
                                rt,
                                SnapDynamicMeta {
                                    status: "online",
                                    port_ready: rt.wd.last_port_ready,
                                    last_wake_utc: last_wake_utc.as_deref(),
                                    last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                                    mem_rescue_count,
                                    circuit_state: rt.wd.bridge_cb.state,
                                    observed_profile_sha256: rt.wd.last_profile_sha256.as_deref(),
                                },
                                &telem,
                            );
                            last_snap = Instant::now();
                        }
                    }
                    if last_hb.elapsed().as_secs() >= rt.wd.hb_sec {
                        let probe_timeout = rt.cfg.network.profile.resolved_probe_timeout_ms();
                        let up_ok = test_socks5_upstream(
                            maint_core::config::catalog::LOOPBACK_IPV4,
                            rt.wd.upstream_port,
                            probe_timeout,
                        );
                        append_svc_log(
                            &rt.cfg.svc_log,
                            "INFO",
                            &format!(
                                "event=heartbeat uptime_min={} bridge_port={} bridge_ready={port_ready} upstream_port={} upstream_ok={up_ok} inst={bridge_pids_len} rapid_fails={}",
                                rt.started_at.elapsed().as_secs() / 60,
                                rt.wd.bridge_port,
                                rt.wd.upstream_port,
                                rt.wd.rapid_fails,
                            ),
                        );
                        last_hb = Instant::now();
                    }
                    let _ = tcp_connect_probe;
                    next_wait_ms.min((USN_MICRO_POLL_SEC * 1000) as u32)
                }
            }
        };

        maybe_trim_sys_idle_memory(&mut last_mem_trim, false);
        let refs_handles = usn_tracker.refs_wait_handles();
        if wait_sys_cycle(
            SysEventHandles {
                stop_ev: &rt.ipc.stop_ev,
                wake_ev: &rt.ipc.wake_ev,
                reload_ev: &rt.ipc.reload_ev,
                mem_rescue_ev: &rt.ipc.mem_rescue_ev,
                tz_sync_ev: &rt.ipc.tz_sync_ev,
            },
            dir_watch,
            &refs_handles,
            wait_ms,
            (
                &mut reload_requested,
                &mut mem_rescue_requested,
                &mut tz_sync_requested,
                &mut usn_wake_requested,
            ),
        ) {
            break;
        }
    }
    (last_wake_utc, last_mem_rescue_utc, mem_rescue_count)
}
