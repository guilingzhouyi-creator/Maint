#![windows_subsystem = "windows"]

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cascade;

use cascade::{
    append_user_log_cfg, apply_user_proxy_state, is_configured_upstream_proc, probe_exit_geoip,
    sync_wsl_timezone, ProxyStateCtx,
};
use maint_analytics::discovery::resolve_wsl_distro;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_core::config::{expand_env_vars, or_pos_u64, Policy, PortsConfig};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_core::pool::global_policy_pool;
use maint_core::sync::write_atomic_utf8;
use maint_win32::network_win::{
    invalidate_winhttp_sessions, set_winhttp_session_pool_max_entries, tcp_connect_probe,
    test_socks5_upstream,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::snapshot_process_names;
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::{
    enable_ctrl_c_handler, install_lifecycle_message_pump, mark_shutdown_flushed,
    query_os_boot_and_uptime, stop_requested, take_wake_requested,
};
use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz, set_windows_tz};
use maint_win32::win_tasks::run_scheduled_task;
use serde::Deserialize;
#[cfg(feature = "testing")]
use serde::Serialize;
#[cfg(feature = "testing")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};

fn ports_file_sig(setup_dir: &Path) -> u128 {
    std::fs::metadata(setup_dir.join("ports.json"))
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

#[derive(Debug, Default)]
struct Args {
    #[cfg(feature = "testing")]
    self_test: bool,
    once: bool,
    dry_run: bool,
    skip_governor: bool,
    root_dir: Option<PathBuf>,
    main_dir: Option<PathBuf>,
    /// Execute sibling `maint.exe` completely windowless (`CREATE_NO_WINDOW`) for Scheduled Tasks.
    bg_exec: bool,
    bg_args: Vec<String>,
}

impl Args {
    fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            if out.bg_exec {
                out.bg_args.push(arg);
                continue;
            }
            match arg.as_str() {
                #[cfg(feature = "testing")]
                "--self-test" => out.self_test = true,
                "--once" => out.once = true,
                "--dry-run" => out.dry_run = true,
                "--skip-governor" => out.skip_governor = true,
                "--bg-exec" => out.bg_exec = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--main-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --main-dir value".to_owned())?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-user {}", env!("CARGO_PKG_VERSION")))
                }
                "-h" | "--help" => {
                    return Err("maintd-user [--once] [--dry-run] [--skip-governor] [--root-dir PATH] [--main-dir PATH] [--bg-exec ...]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
struct UserSelfTest {
    ok: bool,
    clash_upstream: bool,
    bridge_port_open: bool,
    current_tz: String,
    supervisor_alive: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PrevUserStateMeta {
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: String,
    #[serde(rename = "cleanShutdown")]
    clean_shutdown: Option<bool>,
    #[serde(rename = "lastCleanShutdownUtc")]
    last_clean_shutdown_utc: Option<String>,
    ts: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AutoGcActiveLockMeta {
    pid: u32,
}

struct UserStateSnap<'a> {
    uptime_sec: u64,
    status: &'a str,
    proxy_active: bool,
    clash_online: Option<bool>,
    last_exit_ip: &'a str,
    target_win_tz: Option<&'a str>,
    boot_time_utc: &'a str,
    clean_shutdown: bool,
    last_clean_shutdown_utc: Option<&'a str>,
    last_wake_utc: Option<&'a str>,
    unclean_restart_detected: bool,
    config_generation: u64,
    hot_reload_lkg: bool,
}

fn write_user_state_snapshot(path: &Path, snap: &UserStateSnap<'_>) {
    let val = serde_json::json!({
        "schema": 2,
        "daemon": "maintd-user",
        "version": env!("CARGO_PKG_VERSION"),
        "il": "Medium",
        "pid": std::process::id(),
        "ts": now_iso_utc(),
        "uptimeSec": snap.uptime_sec,
        "status": snap.status,
        "proxyActive": snap.proxy_active,
        "clashOnline": snap.clash_online,
        "lastExitIp": snap.last_exit_ip,
        "targetWinTz": snap.target_win_tz,
        "currentWinTz": query_current_windows_tz(),
        "bootTimeUtc": snap.boot_time_utc,
        "cleanShutdown": snap.clean_shutdown,
        "lastCleanShutdownUtc": snap.last_clean_shutdown_utc,
        "lastWakeUtc": snap.last_wake_utc,
        "uncleanRestartDetected": snap.unclean_restart_detected,
        "configGeneration": snap.config_generation,
        "hotReloadLkg": snap.hot_reload_lkg,
    });
    if let Ok(js) = serde_json::to_string_pretty(&val) {
        let _ = write_atomic_utf8(path, &format!("{js}\n"));
    }
}

fn run_windowless_maint_exec(exe_p: Option<&Path>, main_dir: &Path, bg_args: &[String]) -> i32 {
    if bg_args.is_empty() {
        return 30;
    }
    let Some(maint_exe) = exe_p
        .and_then(Path::parent)
        .map(|d| d.join("maint.exe"))
        .filter(|p| p.is_file())
    else {
        return 1;
    };
    let has_home_flag = bg_args.iter().any(|a| {
        a == "--home"
            || a == "--main-dir"
            || a.starts_with("--home=")
            || a.starts_with("--main-dir=")
    });
    let mut cmd = maint_win32::hidden_command(&maint_exe);
    if !has_home_flag {
        cmd.arg("--home").arg(main_dir);
    }
    cmd.args(bg_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 1,
    }
}

fn main() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let exe_p = std::env::current_exe().ok();
    let main_dir = resolve_maint_home(args.main_dir.as_deref(), exe_p.as_deref()).main_dir;
    if args.bg_exec {
        let code = run_windowless_maint_exec(exe_p.as_deref(), &main_dir, &args.bg_args);
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    let initial_snap = global_policy_pool().snapshot_for(&main_dir).ok();
    let mut policy = initial_snap
        .as_ref()
        .map_or_else(|| Arc::new(Policy::default()), |s| Arc::clone(&s.policy));
    let mut cfg_generation = initial_snap.as_ref().map_or(0, |s| s.generation);
    let mut hot_reload_lkg = false;
    let root = args
        .root_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(expand_env_vars(&policy.network_profile.proxy_root)));
    let setup_dir = if args.root_dir.is_some() || policy.network_ssot_path.trim().is_empty() {
        root.join("setup")
    } else {
        policy.resolved_proxy_setup_dir()
    };
    let archive_dir = setup_dir.join("archive");
    let tz_log = root.join("timezone-cascade.log");

    let mut ports_sig = ports_file_sig(&setup_dir);
    let mut ports_cfg_opt = PortsConfig::load(&setup_dir.join("ports.json")).ok();
    let (mut upstream_port, mut bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
        c.resolve_proxy_ports(
            &policy.network_profile.upstream_role,
            &policy.network_profile.bridge_role,
        )
    });
    let mut proxy_active = policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
    let sup_mutex_name = policy
        .network_profile
        .resolved_supervisor_mutex()
        .to_owned();
    let tz_mutex_name = policy.network_profile.resolved_tz_mutex().to_owned();
    let user_mutex_name = policy
        .network_profile
        .resolved_user_daemon_mutex()
        .to_owned();
    let wake_ev_name = policy.network_profile.resolved_user_wake_event().to_owned();
    let stop_ev_name = policy.network_profile.resolved_user_stop_event().to_owned();
    let reload_ev_name = policy.hot_reload.resolved_user_reload_event().to_owned();
    let mut sup_task_name = policy
        .network_profile
        .resolved_supervisor_task_name()
        .to_owned();
    let mut wsl_proxy_script = policy
        .network_profile
        .resolved_wsl_proxy_script()
        .to_owned();
    let mut wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);
    set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

    #[cfg(feature = "testing")]
    if args.self_test {
        let out = UserSelfTest {
            ok: true,
            clash_upstream: upstream_port > 0
                && test_socks5_upstream("127.0.0.1", upstream_port, 400),
            bridge_port_open: bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
            current_tz: query_current_windows_tz(),
            supervisor_alive: NamedMutex::is_existing(&sup_mutex_name),
        };
        if let Ok(js) = serde_json::to_string(&out) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let Ok(Some(_tz_mtx)) = NamedMutex::acquire_single_instance(&tz_mutex_name) else {
        return;
    };
    let Ok(Some(_usr_mtx)) = NamedMutex::acquire_single_instance(&user_mutex_name) else {
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = Arc::new(
        NamedEvent::create_auto_reset(&stop_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset(
                maint_core::config::catalog::EVENT_USER_STOP_FALLBACK,
            ) {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );

    let wake_ev = Arc::new(
        NamedEvent::create_auto_reset(&wake_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset(
                maint_core::config::catalog::EVENT_USER_WAKE_FALLBACK,
            ) {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );
    let reload_ev = Arc::new(
        NamedEvent::create_auto_reset(&reload_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset(
                maint_core::config::catalog::EVENT_USER_RELOAD_FALLBACK,
            ) {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );
    install_lifecycle_message_pump(Arc::clone(&stop_ev), Some(Arc::clone(&wake_ev)));

    if args.once {
        if !args.skip_governor && maint_core::HomePaths::new(&main_dir).policy().is_file() {
            let _ = run_runtime_governor(&GovernorOpts {
                main_dir: &main_dir,
                out_dir_override: None,
                reason: "daemon_once",
                dry_run: args.dry_run,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
        }
        return;
    }

    let op_id = new_op_id("usrd");
    let _ = write_maint_event(MaintEvent {
        out_dir: None,
        main_dir: &main_dir,
        component: "maintd-user",
        event: "daemon_start",
        message: "Medium-IL Cascade + RuntimeGovernor daemon online",
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });
    append_user_log_cfg(
        &tz_log,
        "INFO",
        &format!(
            "maintd-user online upstream={upstream_port} bridge={bridge_port} gen={cfg_generation}"
        ),
        policy.network_profile.resolved_user_log_rotate_bytes(),
        policy.network_profile.resolved_user_log_keep_files(),
    );

    let started_at = Instant::now();
    let out_dir = resolve_out_dir_from_home(&main_dir, None);
    let state_path = out_dir.join(maint_core::config::catalog::REL_DAEMON_USER_STATE);
    let (boot_dt, _, _) = query_os_boot_and_uptime();
    let boot_time_utc = boot_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let prev_state: PrevUserStateMeta =
        maint_core::sync::read_json_no_bom(&state_path).unwrap_or_default();
    let unclean_restart_detected = prev_state.clean_shutdown == Some(false);
    let last_clean_shutdown_utc = prev_state.last_clean_shutdown_utc;
    if unclean_restart_detected {
        let active_gc_lock = out_dir.join(maint_core::config::catalog::REL_AUTOGC_ACTIVE_LOCK);
        if active_gc_lock.is_file() {
            let lock_meta: AutoGcActiveLockMeta =
                maint_core::sync::read_json_no_bom(&active_gc_lock).unwrap_or_default();
            let alive = lock_meta.pid > 4
                && snapshot_process_names()
                    .iter()
                    .any(|p| p.pid == lock_meta.pid);
            if !alive {
                let _ = std::fs::remove_file(&active_gc_lock);
            }
        }
        let msg = format!(
            "previous daemon exit was ungraceful (prevBoot={} prevTs={} curBoot={boot_time_utc})",
            prev_state.boot_time_utc, prev_state.ts
        );
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(&out_dir),
            main_dir: &main_dir,
            component: "maintd-user",
            event: "daemon_unclean_restart",
            message: &msg,
            level: LogLevel::Warn,
            op_id: &op_id,
            data: None,
        });
        append_user_log_cfg(
            &tz_log,
            "WARN",
            &msg,
            policy.network_profile.resolved_user_log_rotate_bytes(),
            policy.network_profile.resolved_user_log_keep_files(),
        );
    }

    let mut last_clash_state: Option<bool> = None;
    let mut last_wake_utc: Option<String> = None;
    write_user_state_snapshot(
        &state_path,
        &UserStateSnap {
            uptime_sec: 0,
            status: "online",
            proxy_active,
            clash_online: None,
            last_exit_ip: "",
            target_win_tz: None,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
            last_wake_utc: None,
            unclean_restart_detected,
            config_generation: cfg_generation,
            hot_reload_lkg,
        },
    );
    let mut down_count = 0u32;
    let mut target_win_tz: Option<String> = None;
    let mut last_exit_ip = String::new();
    let mut last_wsl_file_tz = String::new();
    let mut last_wsl_live_tz = String::new();
    let mut last_geo = Instant::now() - std::time::Duration::from_secs(180);
    let mut last_geo_wall = chrono::Utc::now() - chrono::Duration::seconds(180);
    let mut last_sup_poke = Instant::now() - std::time::Duration::from_secs(120);
    let mut next_gov_at = Instant::now();
    let mut wall_next_gov_at = chrono::Utc::now();
    let mut last_loop_wall = chrono::Utc::now();
    let mut active_gov_iv_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut last_cfg_poll = Instant::now();
    let mut reload_requested = false;
    let mut last_reload_err: Option<String> = None;
    let mut steady_polls = 0u32;

    let mut geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
    let mut gov_interval_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let mut hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
    let mut poll_sleep_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
    let mut stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
    let mut snap_interval_sec = policy
        .daemon_schedule
        .resolved_state_snapshot_interval_sec();
    let mut stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
    let mut boot_spike_win_sec = policy
        .daemon_schedule
        .boot_spike_window_min
        .saturating_mul(60);
    let mut boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);
    let _eco_qos = maint_win32::ProcessEcoQosGuard::enter(policy.runtime_monitoring.worker_eco_qos);

    while !stop_requested() {
        let now_wall = chrono::Utc::now();
        let wall_jump_sec = (now_wall - last_loop_wall).num_seconds();
        last_loop_wall = now_wall;
        let power_resumed = take_wake_requested()
            || wall_jump_sec >= policy.daemon_schedule.resolved_power_resume_wall_jump_sec();
        let mut state_changed = power_resumed;

        let reload_iv = policy.hot_reload.resolved_check_interval_sec();
        if policy.hot_reload.enabled
            && (reload_requested || last_cfg_poll.elapsed().as_secs() >= reload_iv)
        {
            last_cfg_poll = Instant::now();
            let snap_res = if reload_requested {
                reload_requested = false;
                global_policy_pool().force_reload(&main_dir)
            } else {
                global_policy_pool().snapshot_for(&main_dir)
            };
            let cur_ports_sig = if policy.hot_reload.watch_ports_json {
                ports_file_sig(&setup_dir)
            } else {
                ports_sig
            };
            if let Ok(snap) = snap_res {
                hot_reload_lkg = snap.loaded_from_lkg;
                if let Some(ref err_s) = snap.last_error {
                    if last_reload_err.as_deref() != Some(err_s.as_str()) {
                        append_user_log_cfg(
                            &tz_log,
                            "WARN",
                            &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generation),
                            policy.network_profile.resolved_user_log_rotate_bytes(),
                            policy.network_profile.resolved_user_log_keep_files(),
                        );
                        last_reload_err = Some(err_s.clone());
                    }
                } else {
                    last_reload_err = None;
                }
                if snap.generation != cfg_generation || cur_ports_sig != ports_sig {
                    let prev_up = upstream_port;
                    let prev_active = proxy_active;
                    policy = snap.policy;
                    cfg_generation = snap.generation;
                    if cur_ports_sig != ports_sig {
                        ports_cfg_opt = PortsConfig::load(&setup_dir.join("ports.json")).ok();
                        ports_sig = cur_ports_sig;
                    }
                    (upstream_port, bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
                        c.resolve_proxy_ports(
                            &policy.network_profile.upstream_role,
                            &policy.network_profile.bridge_role,
                        )
                    });
                    proxy_active =
                        policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
                    sup_task_name = policy
                        .network_profile
                        .resolved_supervisor_task_name()
                        .to_owned();
                    wsl_proxy_script = policy
                        .network_profile
                        .resolved_wsl_proxy_script()
                        .to_owned();
                    wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);
                    geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
                    gov_interval_sec =
                        or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
                    hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
                    poll_sleep_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
                    stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
                    snap_interval_sec = policy
                        .daemon_schedule
                        .resolved_state_snapshot_interval_sec();
                    stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
                    boot_spike_win_sec = policy
                        .daemon_schedule
                        .boot_spike_window_min
                        .saturating_mul(60);
                    boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);
                    set_winhttp_session_pool_max_entries(
                        policy.runtime_pools.http_session_pool_max_entries,
                    );
                    maint_core::global_io_buffer_pool()
                        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);
                    if prev_up != upstream_port || prev_active != proxy_active {
                        invalidate_winhttp_sessions();
                        last_clash_state = None;
                    }
                    state_changed = true;
                    append_user_log_cfg(
                        &tz_log,
                        "INFO",
                        &format!(
                            "[HOT_RELOAD] gen={cfg_generation} proxy_active={proxy_active} upstream={upstream_port} bridge={bridge_port}"
                        ),
                        policy.network_profile.resolved_user_log_rotate_bytes(),
                        policy.network_profile.resolved_user_log_keep_files(),
                    );
                }
            }
        }
        if power_resumed {
            let w_iso = now_iso_utc();
            last_wake_utc = Some(w_iso.clone());
            append_user_log_cfg(
                &tz_log,
                "INFO",
                &format!("power_resume reconciled jump_sec={wall_jump_sec} wake_ts={w_iso}"),
                policy.network_profile.resolved_user_log_rotate_bytes(),
                policy.network_profile.resolved_user_log_keep_files(),
            );
            last_geo_wall = now_wall - chrono::Duration::seconds(geo_poll_sec as i64 + 1);
            wall_next_gov_at = now_wall + chrono::Duration::seconds(15);
            next_gov_at = Instant::now() + std::time::Duration::from_secs(15);
        }
        let port_alive = if proxy_active {
            let clash_proc = snapshot_process_names().iter().any(|p| {
                is_configured_upstream_proc(
                    &p.name_lower,
                    &policy.network_profile.upstream_process_names,
                )
            });
            let probe_ms = policy.network_profile.resolved_probe_timeout_ms();
            let alive_now =
                clash_proc && test_socks5_upstream("127.0.0.1", upstream_port, probe_ms);

            let effective_up: Option<bool> = if alive_now {
                down_count = 0;
                Some(true)
            } else {
                down_count = down_count.saturating_add(1);
                let thresh = if clash_proc {
                    policy.daemon_schedule.resolved_upstream_down_thresh_proc()
                } else {
                    policy
                        .daemon_schedule
                        .resolved_upstream_down_thresh_no_proc()
                };
                if last_clash_state.is_none() && started_at.elapsed().as_secs() < 30 {
                    None
                } else if down_count >= thresh {
                    Some(false)
                } else {
                    last_clash_state
                }
            };

            if let Some(up_now) = effective_up {
                if last_clash_state != Some(up_now) {
                    last_clash_state = Some(up_now);
                    state_changed = true;
                    if !args.dry_run {
                        apply_user_proxy_state(ProxyStateCtx {
                            enable: up_now,
                            upstream_port,
                            wsl_proxy_script: &wsl_proxy_script,
                            no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
                            fallback_iana_tz: policy.network_profile.fallback_iana_tz.as_deref(),
                            wsl_distro: wsl_distro.as_deref(),
                            archive_dir: &archive_dir,
                            log_path: &tz_log,
                            last_file_tz: &mut last_wsl_file_tz,
                            last_live_tz: &mut last_wsl_live_tz,
                            locale_up: &policy.network_profile.locale_up,
                            locale_down: &policy.network_profile.locale_down,
                        });
                    }
                    if up_now {
                        last_geo =
                            Instant::now() - std::time::Duration::from_secs(geo_poll_sec * 2);
                        last_geo_wall =
                            now_wall - chrono::Duration::seconds((geo_poll_sec * 2) as i64);
                    } else {
                        target_win_tz = None;
                        last_exit_ip.clear();
                    }
                }
            }

            if should_nudge_supervisor_on_boot(
                clash_proc,
                started_at.elapsed().as_secs(),
                last_sup_poke.elapsed().as_secs(),
                args.dry_run,
                || tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
                || NamedMutex::is_existing(&sup_mutex_name),
            ) {
                let _ = run_scheduled_task(&sup_task_name);
                last_sup_poke = Instant::now();
                append_user_log_cfg(
                    &tz_log,
                    "INFO",
                    &format!("Poked {sup_task_name} because bridge mutex absent"),
                    policy.network_profile.resolved_user_log_rotate_bytes(),
                    policy.network_profile.resolved_user_log_keep_files(),
                );
            }

            if last_clash_state == Some(true) {
                if let Some(ref want_tz) = target_win_tz {
                    let cur_tz = query_current_windows_tz();
                    if !cur_tz.eq_ignore_ascii_case(want_tz) && !args.dry_run {
                        let ok = set_windows_tz(want_tz);
                        append_user_log_cfg(
                            &tz_log,
                            "WARN",
                            &format!("timezone_drift {cur_tz} -> {want_tz} ok={ok}"),
                            policy.network_profile.resolved_user_log_rotate_bytes(),
                            policy.network_profile.resolved_user_log_keep_files(),
                        );
                    }
                }

                if power_resumed
                    || last_geo.elapsed().as_secs() >= geo_poll_sec
                    || (now_wall - last_geo_wall).num_seconds() >= geo_poll_sec as i64
                {
                    if let Some((exit_ip, iana)) = probe_exit_geoip(
                        upstream_port,
                        &policy.network_profile.geoip_endpoints,
                        policy.network_profile.resolved_geoip_timeout_ms(),
                    ) {
                        sync_wsl_timezone(
                            &iana,
                            wsl_distro.as_deref(),
                            &archive_dir,
                            &tz_log,
                            &mut last_wsl_file_tz,
                            &mut last_wsl_live_tz,
                            args.dry_run,
                        );
                        if let Some(win_tz) = iana_to_windows_tz(&iana) {
                            target_win_tz = Some(win_tz.to_owned());
                            let cur_tz = query_current_windows_tz();
                            if !cur_tz.eq_ignore_ascii_case(win_tz) && !args.dry_run {
                                let ok = set_windows_tz(win_tz);
                                append_user_log_cfg(
                                    &tz_log,
                                    "INFO",
                                    &format!(
                                        "node_tz_sync ip={exit_ip} iana={iana} {cur_tz} -> {win_tz} ok={ok}"
                                    ),
                                    policy.network_profile.resolved_user_log_rotate_bytes(),
                                    policy.network_profile.resolved_user_log_keep_files(),
                                );
                            } else if last_exit_ip != exit_ip {
                                append_user_log_cfg(
                                    &tz_log,
                                    "INFO",
                                    &format!("node_alive ip={exit_ip} iana={iana} tz={cur_tz}"),
                                    policy.network_profile.resolved_user_log_rotate_bytes(),
                                    policy.network_profile.resolved_user_log_keep_files(),
                                );
                            }
                        }
                        last_exit_ip = exit_ip;
                    }
                    last_geo = Instant::now();
                    last_geo_wall = chrono::Utc::now();
                }
            }
            alive_now
        } else {
            false
        };

        let wake_triggered = wake_ev.wait(0);
        let now_tick = Instant::now();
        let now_gov_wall = chrono::Utc::now();
        if !args.skip_governor
            && (wake_triggered || now_tick >= next_gov_at || now_gov_wall >= wall_next_gov_at)
            && main_dir.join(r"config\policy.json").is_file()
        {
            let gov_reason = if wake_triggered {
                "wake"
            } else if power_resumed {
                "power_resume"
            } else {
                "scheduled"
            };
            let rep_res = run_runtime_governor(&GovernorOpts {
                main_dir: &main_dir,
                out_dir_override: None,
                reason: gov_reason,
                dry_run: args.dry_run,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
            let (_, up_min_now, _) = maint_win32::sys_info::query_os_boot_and_uptime();
            let up_sec_now = (up_min_now * 60.0).max(0.0) as u64;
            let rec_sec = rep_res
                .as_ref()
                .map_or(gov_interval_sec, |r| r.recommended_next_sec.max(30));
            active_gov_iv_sec = compute_boot_adaptive_interval_sec(
                boot_spike_win_sec,
                up_sec_now,
                boot_spike_iv,
                rec_sec,
            );
            let step = std::time::Duration::from_secs(active_gov_iv_sec);
            let after_tick = Instant::now();
            next_gov_at = if wake_triggered
                || power_resumed
                || after_tick.saturating_duration_since(next_gov_at) >= step
            {
                after_tick + step
            } else {
                next_gov_at + step
            };
            wall_next_gov_at =
                chrono::Utc::now() + chrono::Duration::seconds(active_gov_iv_sec as i64);
            state_changed = true;
        }

        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec {
            write_user_state_snapshot(
                &state_path,
                &UserStateSnap {
                    uptime_sec: started_at.elapsed().as_secs(),
                    status: "online",
                    proxy_active,
                    clash_online: last_clash_state,
                    last_exit_ip: &last_exit_ip,
                    target_win_tz: target_win_tz.as_deref(),
                    boot_time_utc: &boot_time_utc,
                    clean_shutdown: false,
                    last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                    last_wake_utc: last_wake_utc.as_deref(),
                    unclean_restart_detected,
                    config_generation: cfg_generation,
                    hot_reload_lkg,
                },
            );
            last_snap = Instant::now();
        }

        if last_hb.elapsed().as_secs() >= hb_interval_sec {
            let bridge_ok = bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 300).0;
            append_user_log_cfg(
                &tz_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} proxy_active={proxy_active} clash_up={port_alive} bridge={bridge_ok} gov_iv_sec={active_gov_iv_sec} gen={cfg_generation} exit_ip='{last_exit_ip}' tz={}",
                    started_at.elapsed().as_secs() / 60,
                    query_current_windows_tz()
                ),
                policy.network_profile.resolved_user_log_rotate_bytes(),
                policy.network_profile.resolved_user_log_keep_files(),
            );
            last_hb = Instant::now();
        }

        if state_changed || down_count > 0 || !port_alive {
            steady_polls = 0;
        } else {
            steady_polls = steady_polls.saturating_add(1);
        }
        let wait_ms = if !proxy_active || steady_polls >= stable_req {
            stable_poll_ms
        } else {
            poll_sleep_ms
        };
        let wait_rc = NamedEvent::wait_any(&[&stop_ev, &wake_ev, &reload_ev], wait_ms);
        if wait_rc == Some(1) {
            let _ = wake_ev.signal();
        } else if wait_rc == Some(2) {
            reload_requested = true;
        }
    }

    let clean_ts = now_iso_utc();
    write_user_state_snapshot(
        &state_path,
        &UserStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            proxy_active,
            clash_online: Some(false),
            last_exit_ip: &last_exit_ip,
            target_win_tz: target_win_tz.as_deref(),
            boot_time_utc: &boot_time_utc,
            clean_shutdown: true,
            last_clean_shutdown_utc: Some(&clean_ts),
            last_wake_utc: last_wake_utc.as_deref(),
            unclean_restart_detected,
            config_generation: cfg_generation,
            hot_reload_lkg,
        },
    );
    append_user_log_cfg(
        &tz_log,
        "INFO",
        "maintd-user shutdown complete",
        policy.network_profile.resolved_user_log_rotate_bytes(),
        policy.network_profile.resolved_user_log_keep_files(),
    );
    mark_shutdown_flushed();
}

fn should_nudge_supervisor_on_boot<FReach, FMutex>(
    clash_proc: bool,
    started_elapsed_sec: u64,
    last_poke_elapsed_sec: u64,
    dry_run: bool,
    bridge_reachable: FReach,
    sup_mutex_alive: FMutex,
) -> bool
where
    FReach: FnOnce() -> bool,
    FMutex: FnOnce() -> bool,
{
    clash_proc
        && started_elapsed_sec >= 30
        && last_poke_elapsed_sec >= 30
        && !dry_run
        && !bridge_reachable()
        && !sup_mutex_alive()
}

fn compute_boot_adaptive_interval_sec(
    boot_spike_win_sec: u64,
    up_sec_now: u64,
    boot_spike_iv: u64,
    recommended_sec: u64,
) -> u64 {
    if boot_spike_win_sec > 0 && up_sec_now <= boot_spike_win_sec {
        if up_sec_now <= 300 {
            boot_spike_iv.min(recommended_sec)
        } else {
            boot_spike_iv.saturating_mul(3).min(recommended_sec)
        }
    } else {
        recommended_sec
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_boot_nudge_enforces_30s_startup_grace_and_cooldown() {
        assert!(!should_nudge_supervisor_on_boot(
            true,
            29,
            60,
            false,
            || false,
            || false
        ));
        assert!(should_nudge_supervisor_on_boot(
            true,
            30,
            30,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            29,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || true,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || false,
            || true
        ));
        assert!(!should_nudge_supervisor_on_boot(
            false,
            45,
            45,
            false,
            || false,
            || false
        ));
    }

    #[test]
    fn boot_adaptive_interval_steps_from_60s_to_180s_to_normal() {
        assert_eq!(compute_boot_adaptive_interval_sec(900, 120, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 300, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 301, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 900, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 901, 60, 300), 300);
        assert_eq!(compute_boot_adaptive_interval_sec(0, 60, 60, 300), 300);
    }

    #[test]
    fn iana_lookup_integrates_with_cascade_mapper() {
        assert_eq!(
            iana_to_windows_tz("Asia/Tokyo"),
            Some("Tokyo Standard Time")
        );
        assert!(!query_current_windows_tz().is_empty());
        assert_eq!(cascade::dedup_semicolon_list("a;b;a;c;b"), "a;b;c");
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-user", "--self-test"]);
        #[cfg(feature = "testing")]
        assert!(parsed.is_ok());
        #[cfg(not(feature = "testing"))]
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_windowless_bg_exec_trailing_args() {
        let parsed = Args::try_parse_from([
            "maintd-user",
            "--bg-exec",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--quiet",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_exec);
            assert_eq!(
                a.bg_args,
                vec!["audit", "--scope", "Quick", "--no-wsl", "--quiet"]
            );
        }
    }
}
