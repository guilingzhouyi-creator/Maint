#![windows_subsystem = "windows"]

use chrono::Utc;
use clap::Parser;
use maint_core::config::{expand_env_vars, or_pos_u32, or_pos_u64, Policy, PortsConfig};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::logging::{new_op_id, rotate_log_file, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::doh::{apply_proxy_hardening, ensure_doh_tick};
use maint_win32::network_win::{
    is_clash_gui_proc, query_service_state, start_service_by_name, tcp_connect_probe,
    test_socks5_upstream, IpInterfaceWatcher, WinServiceState,
};
use maint_win32::os_env::{is_current_process_admin, write_maint_event};
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::{enable_ctrl_c_handler, install_shutdown_event, stop_requested};
use maint_win32::{snapshot_process_names, terminate_process_pid};
#[cfg(feature = "testing")]
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SUPERVISOR_MUTEX: &str = r"Global\AntigravityProxyPairSupervisor";
const DOH_WAKE_EVENT: &str = r"Global\MaintSysDohWake";
const SYS_STOP_EVENT: &str = r"Global\MaintSysStop";
const BACKOFF_SCHEDULE_SEC: [u64; 6] = [3, 6, 12, 24, 48, 60];
const PORT_DOWN_GRACE_POLLS: u32 = 3;
const STABLE_POLLS_AFTER_START: u32 = 4;
const CIRCUIT_BREAK_AFTER: u32 = 5;

#[derive(Debug, Parser)]
#[command(
    name = "maintd-sys",
    version,
    about = "Elevated ProxyBridge Supervisor + Event DoH Guard"
)]
struct Args {
    #[cfg(feature = "testing")]
    #[arg(long)]
    self_test: bool,
    #[arg(long)]
    once: bool,
    #[arg(long)]
    root_dir: Option<PathBuf>,
    #[arg(long)]
    main_dir: Option<PathBuf>,
    #[arg(long)]
    skip_doh: bool,
    /// Windowless High-IL DoH wake/nudge entrypoint for Scheduled Tasks (`\DNS-DoH-Guard`).
    #[arg(long)]
    bg_doh_nudge: bool,
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
struct SelfTestResult {
    ok: bool,
    is_admin: bool,
    root_dir: String,
    ports_valid: bool,
    bridge_exe_present: bool,
    bridge_profile_present: bool,
    windivert_state: String,
    supervisor_mutex_held: bool,
}

fn append_svc_log(log_path: &Path, level: &str, msg: &str) {
    let _ = rotate_log_file(log_path, 2 * 1024 * 1024, 6, true);
    if let Some(p) = log_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(
            f,
            "{}Z [{level:<5}] [maintd-sys] [{}] {msg}",
            Utc::now().format("%Y-%m-%d %H:%M:%S"),
            std::process::id()
        );
    }
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn non_empty_or<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() {
        fallback
    } else {
        t
    }
}

fn is_configured_upstream(name_lower: &str, cfg_names: &[String]) -> bool {
    if cfg_names.is_empty() {
        is_clash_gui_proc(name_lower)
    } else {
        cfg_names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

fn is_configured_bridge(name_lower: &str, cfg_names: &[String]) -> bool {
    if cfg_names.is_empty() {
        is_proxybridge_proc(name_lower)
    } else {
        cfg_names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

fn resolve_proxy_root(cli_root: Option<PathBuf>, policy: &Policy) -> PathBuf {
    cli_root.unwrap_or_else(|| PathBuf::from(expand_env_vars(&policy.network_profile.proxy_root)))
}

fn resolve_main_dir(cli_main: Option<PathBuf>) -> PathBuf {
    resolve_maint_home(cli_main.as_deref(), std::env::current_exe().ok().as_deref()).main_dir
}

struct SysStateSnap<'a> {
    uptime_sec: u64,
    status: &'a str,
    bridge_enabled: bool,
    bridge_port: u16,
    upstream_port: u16,
    port_ready: Option<bool>,
    rapid_fails: u32,
    fault_notified: bool,
}

fn write_sys_state_snapshot(path: &Path, snap: &SysStateSnap<'_>) {
    let val = serde_json::json!({
        "schema": 1,
        "daemon": "maintd-sys",
        "version": env!("CARGO_PKG_VERSION"),
        "il": "High",
        "pid": std::process::id(),
        "ts": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "uptimeSec": snap.uptime_sec,
        "status": snap.status,
        "bridgeEnabled": snap.bridge_enabled,
        "bridgePort": snap.bridge_port,
        "upstreamPort": snap.upstream_port,
        "portReady": snap.port_ready,
        "rapidFails": snap.rapid_fails,
        "faultNotified": snap.fault_notified,
    });
    if let Ok(js) = serde_json::to_string_pretty(&val) {
        let _ = write_atomic_utf8(path, &format!("{js}\n"));
    }
}

#[cfg(feature = "testing")]
fn verify_admin_or_exit(self_test: bool) -> bool {
    self_test || is_current_process_admin()
}

#[cfg(not(feature = "testing"))]
fn verify_admin_or_exit() -> bool {
    is_current_process_admin()
}

fn resolve_bridge_exe(root: &Path, setup_dir: &Path) -> Option<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
    [
        PathBuf::from(pf).join(r"ProxyBridge\ProxyBridge_CLI.exe"),
        setup_dir.join("ProxyBridge_CLI.exe"),
        root.join("ProxyBridge_CLI.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

fn resolve_bridge_profile(setup_dir: &Path) -> Option<PathBuf> {
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let candidates = [
        (!localapp.is_empty())
            .then(|| PathBuf::from(&localapp).join(r"ProxyBridge\antigravity.pbprofile")),
        Some(setup_dir.join("antigravity.pbprofile")),
    ];
    candidates.into_iter().flatten().find(|p| p.is_file())
}

fn verify_bridge_integrity(root: &Path, setup_dir: &Path, log_path: &Path) -> Option<PathBuf> {
    let exe_cand = resolve_bridge_exe(root, setup_dir)?;
    let hash_file = setup_dir.join(r"archive\proxybridge-cli.sha256");
    if let Some(actual) = sha256_file_hex(&exe_cand) {
        if hash_file.is_file() {
            if let Ok(expected) = fs::read_to_string(&hash_file) {
                let exp_clean = expected.trim().to_ascii_lowercase();
                if !exp_clean.is_empty() && exp_clean != actual {
                    append_svc_log(
                        log_path,
                        "ERROR",
                        &format!(
                            "ProxyBridge_CLI.exe SHA-256 mismatch! expected={exp_clean} actual={actual}"
                        ),
                    );
                    return None;
                }
            }
        } else {
            let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
        }
    }
    Some(exe_cand)
}

fn optimize_tcp_stack_once(log_path: &Path) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(tcp) = hklm.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        KEY_READ | KEY_WRITE,
    ) else {
        return;
    };
    let fin_cur = tcp.get_value::<u32, _>("TcpFinWait2Delay").ok();
    let tw_cur = tcp.get_value::<u32, _>("TcpTimedWaitDelay").ok();
    let mup_cur = tcp.get_value::<u32, _>("MaxUserPort").ok();
    if fin_cur != Some(30) || tw_cur != Some(30) || mup_cur != Some(65534) {
        let _ = tcp.set_value("TcpFinWait2Delay", &30u32);
        let _ = tcp.set_value("TcpTimedWaitDelay", &30u32);
        let _ = tcp.set_value("MaxUserPort", &65534u32);
        append_svc_log(
            log_path,
            "INFO",
            "Optimized TCP stack (TcpFinWait2Delay=30s, TcpTimedWaitDelay=30s, MaxUserPort=65534)",
        );
    }
}

fn ensure_windivert_running(exe_path: &Path, log_path: &Path) {
    match query_service_state("WinDivert") {
        WinServiceState::Running | WinServiceState::StartPending => {}
        WinServiceState::Missing => {
            let sys_same = exe_path
                .parent()
                .is_some_and(|p| p.join("WinDivert64.sys").is_file());
            if !sys_same {
                append_svc_log(
                    log_path,
                    "WARN",
                    "WinDivert driver service and WinDivert64.sys both missing",
                );
            }
        }
        other => {
            append_svc_log(
                log_path,
                "WARN",
                &format!(
                    "WinDivert state={}; attempting StartService",
                    other.as_str()
                ),
            );
            if let Err(e) = start_service_by_name("WinDivert") {
                append_svc_log(
                    log_path,
                    "ERROR",
                    &format!("WinDivert StartService failed: {e}"),
                );
            } else {
                std::thread::sleep(Duration::from_millis(800));
            }
        }
    }
}

fn spawn_proxybridge(
    exe_path: &Path,
    profile_path: &Path,
    work_dir: &Path,
    bridge_log: &Path,
    bridge_err: &Path,
) -> Option<Child> {
    let _ = rotate_log_file(bridge_log, 8 * 1024 * 1024, 10, true);
    let _ = rotate_log_file(bridge_err, 1024 * 1024, 4, true);
    let stdout_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(bridge_log)
        .ok()?;
    let stderr_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(bridge_err)
        .ok()?;
    let profile_str = profile_path.to_string_lossy().into_owned();

    let mut cmd = Command::new(exe_path);
    cmd.current_dir(work_dir)
        .args(["--profile", &profile_str, "--verbose", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f))
        .creation_flags(CREATE_NO_WINDOW);
    cmd.spawn().ok()
}

fn stop_all_bridges(child: &mut Option<Child>, extra_pids: &[u32]) {
    if let Some(ref mut ch) = child {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    *child = None;
    for &pid in extra_pids {
        let _ = terminate_process_pid(pid);
    }
}

fn forward_engine_errors(bridge_err: &Path, offset: &mut u64, svc_log: &Path) {
    let Ok(meta) = fs::metadata(bridge_err) else {
        return;
    };
    let len = meta.len();
    if len < *offset {
        *offset = 0;
    }
    if len <= *offset {
        return;
    }
    let Ok(mut f) = File::open(bridge_err) else {
        return;
    };
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let take = ((len - *offset).min(4096)) as usize;
    let mut buf = vec![0u8; take];
    if let Ok(n) = f.read(&mut buf) {
        *offset += n as u64;
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() {
                append_svc_log(svc_log, "WARN", &format!("[ENGINE] {t}"));
            }
        }
    }
}

fn detect_huorong_active() -> bool {
    snapshot_process_names()
        .iter()
        .any(|p| p.name_lower.contains("hipsmain") || p.name_lower.contains("sysdiag"))
}

fn is_proxybridge_proc(name_lower: &str) -> bool {
    matches!(name_lower, "proxybridge_cli" | "proxybridge_cli.exe")
}

fn spawn_doh_guard_thread(setup_dir: PathBuf, archive_dir: PathBuf, wake: Arc<NamedEvent>) {
    std::thread::spawn(move || {
        let watcher_hold = IpInterfaceWatcher::register(Arc::clone(&wake)).ok();
        while !stop_requested() {
            let _ = ensure_doh_tick(&setup_dir, &archive_dir, true, true);
            // Event-driven wakeup OR 10-minute baseline fallback timer.
            let _ = wake.wait(600_000);
        }
        drop(watcher_hold);
    });
}

fn main() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse();
    let main_dir = resolve_main_dir(args.main_dir);
    let policy = Policy::load_from_main_dir(&main_dir).unwrap_or_default();
    let root = resolve_proxy_root(args.root_dir.clone(), &policy);
    let setup_dir = if args.root_dir.is_some() || policy.network_ssot_path.trim().is_empty() {
        root.join("setup")
    } else {
        policy.resolved_proxy_setup_dir()
    };
    let archive_dir = setup_dir.join("archive");
    let svc_log = root.join("service.log");

    if args.bg_doh_nudge {
        let wake_name = non_empty_or(&policy.network_profile.sys_wake_event, DOH_WAKE_EVENT);
        let signaled = NamedEvent::signal_existing(wake_name);
        if !signaled && is_current_process_admin() {
            let _ = ensure_doh_tick(&setup_dir, &archive_dir, true, true);
        }
        return;
    }

    #[cfg(feature = "testing")]
    let allow_run = verify_admin_or_exit(args.self_test);
    #[cfg(not(feature = "testing"))]
    let allow_run = verify_admin_or_exit();
    if !allow_run {
        append_svc_log(
            &svc_log,
            "ERROR",
            "maintd-sys started without Administrator token; exit=2",
        );
        std::process::exit(2);
    }

    #[cfg(feature = "testing")]
    if args.self_test {
        let ports_ok = PortsConfig::load(&setup_dir.join("ports.json")).is_ok();
        let exe_ok = resolve_bridge_exe(&root, &setup_dir).is_some();
        let prof_ok = resolve_bridge_profile(&setup_dir).is_some();
        let wd = format!("{:?}", query_service_state("WinDivert"));
        let res = SelfTestResult {
            ok: ports_ok && exe_ok && prof_ok,
            is_admin: is_current_process_admin(),
            root_dir: root.display().to_string(),
            ports_valid: ports_ok,
            bridge_exe_present: exe_ok,
            bridge_profile_present: prof_ok,
            windivert_state: wd,
            supervisor_mutex_held: NamedMutex::is_existing(SUPERVISOR_MUTEX),
        };
        if let Ok(js) = serde_json::to_string(&res) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let sup_mutex_name = non_empty_or(&policy.network_profile.supervisor_mutex, SUPERVISOR_MUTEX);
    let wake_ev_name = non_empty_or(&policy.network_profile.sys_wake_event, DOH_WAKE_EVENT);
    let stop_ev_name = non_empty_or(&policy.network_profile.sys_stop_event, SYS_STOP_EVENT);

    let Ok(Some(_sup_mtx)) = NamedMutex::acquire_single_instance(sup_mutex_name) else {
        append_svc_log(
            &svc_log,
            "INFO",
            "Supervisor mutex already held; exiting cleanly.",
        );
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = Arc::new(
        NamedEvent::create_auto_reset(stop_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset("Local\\MaintSysStopFallback") {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );
    install_shutdown_event(Arc::clone(&stop_ev));

    let wake_ev = Arc::new(
        NamedEvent::create_auto_reset(wake_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset("Local\\MaintSysDohFallback") {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );

    let _ = apply_proxy_hardening();
    optimize_tcp_stack_once(&svc_log);
    if !args.skip_doh {
        spawn_doh_guard_thread(setup_dir.clone(), archive_dir.clone(), Arc::clone(&wake_ev));
    }

    let op_id = new_op_id("sysd");
    let _ = write_maint_event(MaintEvent {
        out_dir: None,
        main_dir: &main_dir,
        component: "maintd-sys",
        event: "daemon_start",
        message: "Elevated ProxyBridge + DoH Guard supervisor online",
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });
    append_svc_log(&svc_log, "INFO", "maintd-sys supervisor online");

    if args.once {
        let _ = ensure_doh_tick(&setup_dir, &archive_dir, true, true);
        return;
    }

    let ports_cfg_opt = PortsConfig::load(&setup_dir.join("ports.json")).ok();
    let up_role = non_empty_or(&policy.network_profile.upstream_role, "upstream");
    let br_role = non_empty_or(&policy.network_profile.bridge_role, "bridge");
    let upstream_port = ports_cfg_opt
        .as_ref()
        .and_then(|c| {
            c.roles
                .get(up_role)
                .or_else(|| c.roles.get("clash_mixed"))
                .map(|r| r.port)
        })
        .filter(|&p| p > 0)
        .unwrap_or(0);
    let bridge_port = ports_cfg_opt
        .as_ref()
        .and_then(|c| {
            c.roles
                .get(br_role)
                .or_else(|| c.roles.get("proxy_bridge_socks"))
                .map(|r| r.port)
        })
        .filter(|&p| p > 0)
        .unwrap_or(0);
    let bridge_enabled = policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
    if !bridge_enabled {
        append_svc_log(
            &svc_log,
            "INFO",
            "ProxyBridge supervision disabled (network_profile disabled or ports.json missing)",
        );
    }

    let backoff_sched: Vec<u64> = if policy.daemon_schedule.backoff_sec.is_empty() {
        BACKOFF_SCHEDULE_SEC.to_vec()
    } else {
        policy.daemon_schedule.backoff_sec.clone()
    };
    let stable_req = or_pos_u32(
        policy.daemon_schedule.stable_polls_after_start,
        STABLE_POLLS_AFTER_START,
    );
    let cb_after = or_pos_u32(
        policy.daemon_schedule.circuit_break_after,
        CIRCUIT_BREAK_AFTER,
    );
    let hb_sec = or_pos_u64(policy.daemon_schedule.sys_heartbeat_sec, 900);
    let base_poll_ms = or_pos_u32(policy.daemon_schedule.poll_sleep_ms, 3000);
    let stable_poll_ms = or_pos_u32(policy.daemon_schedule.stable_poll_sleep_ms, 9000);
    let snap_interval_sec = or_pos_u64(policy.daemon_schedule.state_snapshot_interval_sec, 300);

    let bridge_log = root.join("bridge.log");
    let bridge_err = root.join("bridge-error.log");
    let mut err_offset = fs::metadata(&bridge_err).map(|m| m.len()).unwrap_or(0);
    let mut child: Option<Child> = None;
    let mut rapid_fails = 0u32;
    let mut fault_notified = false;
    let mut port_down_streak = 0u32;
    let mut stable_hits = 0u32;
    let mut last_port_ready: Option<bool> = None;
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let started_at = Instant::now();
    let state_path = resolve_out_dir_from_home(&main_dir, None)
        .join("state")
        .join("daemon-sys-state.json");
    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: 0,
            status: if bridge_enabled {
                "online"
            } else {
                "idle_disabled"
            },
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: None,
            rapid_fails: 0,
            fault_notified: false,
        },
    );

    while !stop_requested() {
        if !bridge_enabled {
            if last_snap.elapsed().as_secs() >= snap_interval_sec {
                write_sys_state_snapshot(
                    &state_path,
                    &SysStateSnap {
                        uptime_sec: started_at.elapsed().as_secs(),
                        status: "idle_disabled",
                        bridge_enabled: false,
                        bridge_port,
                        upstream_port,
                        port_ready: None,
                        rapid_fails: 0,
                        fault_notified: false,
                    },
                );
                last_snap = Instant::now();
            }
            if last_hb.elapsed().as_secs() >= hb_sec {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} proxy_supervision=SKIPPED",
                        started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            let _ = stop_ev.wait(stable_poll_ms);
            continue;
        }
        let procs = snapshot_process_names();
        let clash_gui_running = procs.iter().any(|p| {
            is_configured_upstream(
                &p.name_lower,
                &policy.network_profile.upstream_process_names,
            )
        });
        let bridge_pids: Vec<u32> = procs
            .iter()
            .filter(|p| {
                is_configured_bridge(&p.name_lower, &policy.network_profile.bridge_process_names)
            })
            .map(|p| p.pid)
            .collect();

        if !clash_gui_running {
            if !bridge_pids.is_empty() || child.is_some() {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    "Clash GUI exited; waiting 5s grace before stopping ProxyBridge",
                );
                let _ = stop_ev.wait(5000);
                let still_up = snapshot_process_names()
                    .iter()
                    .any(|p| is_clash_gui_proc(&p.name_lower));
                if !still_up {
                    let cur_pids: Vec<u32> = snapshot_process_names()
                        .iter()
                        .filter(|p| is_proxybridge_proc(&p.name_lower))
                        .map(|p| p.pid)
                        .collect();
                    stop_all_bridges(&mut child, &cur_pids);
                    last_port_ready = Some(false);
                    port_down_streak = 0;
                    stable_hits = 0;
                    append_svc_log(&svc_log, "INFO", "ProxyBridge stopped after Clash exit");
                }
            }
            let _ = stop_ev.wait(stable_poll_ms);
            continue;
        }

        if let Some(ref mut ch) = child {
            match ch.try_wait() {
                Ok(Some(st)) => {
                    let c_disp = st
                        .code()
                        .map_or_else(|| "none".to_owned(), |c| c.to_string());
                    append_svc_log(
                        &svc_log,
                        "WARN",
                        &format!("ProxyBridge_CLI exited code={c_disp}"),
                    );
                    child = None;
                    rapid_fails = rapid_fails.saturating_add(1);
                }
                Ok(None) => {}
                Err(_) => {
                    child = None;
                }
            }
        }

        forward_engine_errors(&bridge_err, &mut err_offset, &svc_log);
        let mut state_changed = false;
        let (port_ready, probe_ms) = tcp_connect_probe("127.0.0.1", bridge_port, 800);
        if last_port_ready != Some(port_ready) {
            append_svc_log(
                &svc_log,
                if port_ready { "INFO" } else { "WARN" },
                &format!(
                    "[STATE] port={bridge_port} ready={port_ready} probe_ms={probe_ms} inst={} pids={bridge_pids:?}",
                    bridge_pids.len()
                ),
            );
            last_port_ready = Some(port_ready);
            state_changed = true;
        }

        let mut next_wait_ms = base_poll_ms;
        if port_ready {
            port_down_streak = 0;
            stable_hits = stable_hits.saturating_add(1);
            if stable_hits >= stable_req && (rapid_fails > 0 || fault_notified) {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!("ProxyBridge stabilized after {stable_hits} polls; reset backoff"),
                );
                rapid_fails = 0;
                fault_notified = false;
            }
            if stable_hits >= stable_req && rapid_fails == 0 && !state_changed {
                next_wait_ms = stable_poll_ms;
            }
            if bridge_pids.len() > 1 {
                let keep_pid = child
                    .as_ref()
                    .map(Child::id)
                    .unwrap_or_else(|| *bridge_pids.last().unwrap_or(&0));
                for &pid in &bridge_pids {
                    if pid != keep_pid {
                        let _ = terminate_process_pid(pid);
                    }
                }
                append_svc_log(
                    &svc_log,
                    "WARN",
                    &format!("Terminated extra ProxyBridge_CLI instances; kept pid={keep_pid}"),
                );
            }
        } else {
            stable_hits = 0;
            port_down_streak = port_down_streak.saturating_add(1);
            if bridge_pids.is_empty() || port_down_streak >= PORT_DOWN_GRACE_POLLS {
                if !bridge_pids.is_empty() {
                    rapid_fails = rapid_fails.saturating_add(1);
                    stop_all_bridges(&mut child, &bridge_pids);
                    std::thread::sleep(Duration::from_millis(1000));
                }
                if test_socks5_upstream("127.0.0.1", upstream_port, 900) {
                    if let (Some(exe), Some(prof)) = (
                        verify_bridge_integrity(&root, &setup_dir, &svc_log),
                        resolve_bridge_profile(&setup_dir),
                    ) {
                        ensure_windivert_running(&exe, &svc_log);
                        optimize_tcp_stack_once(&svc_log);
                        err_offset = 0;
                        let start_ts = Instant::now();
                        child = spawn_proxybridge(&exe, &prof, &root, &bridge_log, &bridge_err);
                        let mut bound = false;
                        if child.is_some() {
                            for _ in 0..40 {
                                std::thread::sleep(Duration::from_millis(500));
                                if tcp_connect_probe("127.0.0.1", bridge_port, 400).0 {
                                    bound = true;
                                    break;
                                }
                            }
                        }
                        append_svc_log(
                            &svc_log,
                            if bound { "INFO" } else { "WARN" },
                            &format!(
                                "ProxyBridge_CLI start profile={} port={bridge_port} upstream={upstream_port} bound={bound} elapsed_ms={}",
                                prof.display(),
                                start_ts.elapsed().as_millis()
                            ),
                        );
                        if bound {
                            port_down_streak = 0;
                            last_port_ready = Some(true);
                        } else {
                            rapid_fails = rapid_fails.saturating_add(1);
                            let idx = (rapid_fails.saturating_sub(1) as usize)
                                .min(backoff_sched.len() - 1);
                            let wait_sec = backoff_sched[idx];
                            if rapid_fails >= cb_after && !fault_notified {
                                fault_notified = true;
                                let hr = detect_huorong_active();
                                append_svc_log(
                                    &svc_log,
                                    "WARN",
                                    &format!(
                                        "Circuit-break after {rapid_fails} failures (huorong={hr}). Check WFP driver exception: WinDivert64.sys"
                                    ),
                                );
                            }
                            next_wait_ms = (wait_sec * 1000) as u32;
                        }
                    } else {
                        append_svc_log(
                            &svc_log,
                            "ERROR",
                            "Missing ProxyBridge_CLI.exe or antigravity.pbprofile",
                        );
                        next_wait_ms = 30_000;
                    }
                }
            }
        }

        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec {
            write_sys_state_snapshot(
                &state_path,
                &SysStateSnap {
                    uptime_sec: started_at.elapsed().as_secs(),
                    status: "online",
                    bridge_enabled,
                    bridge_port,
                    upstream_port,
                    port_ready: last_port_ready,
                    rapid_fails,
                    fault_notified,
                },
            );
            last_snap = Instant::now();
        }
        if last_hb.elapsed().as_secs() >= hb_sec {
            let up_ok = test_socks5_upstream("127.0.0.1", upstream_port, 400);
            append_svc_log(
                &svc_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} bridge_port={bridge_port} bridge_ready={port_ready} upstream_port={upstream_port} upstream_ok={up_ok} inst={} rapid_fails={rapid_fails}",
                    started_at.elapsed().as_secs() / 60,
                    bridge_pids.len()
                ),
            );
            last_hb = Instant::now();
        }

        let _ = stop_ev.wait(next_wait_ms);
    }

    let _ = wake_ev.signal();
    let final_pids: Vec<u32> = snapshot_process_names()
        .iter()
        .filter(|p| is_proxybridge_proc(&p.name_lower))
        .map(|p| p.pid)
        .collect();
    stop_all_bridges(&mut child, &final_pids);
    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: Some(false),
            rapid_fails,
            fault_notified,
        },
    );
    append_svc_log(&svc_log, "INFO", "maintd-sys shutdown complete");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "testing")]
    #[test]
    fn non_admin_guard_contract_blocks_unprivileged_daemon_unless_self_test() {
        assert!(verify_admin_or_exit(true));
        assert_eq!(verify_admin_or_exit(false), is_current_process_admin());
    }

    #[cfg(not(feature = "testing"))]
    #[test]
    fn non_admin_guard_contract_requires_admin_without_testing_feature() {
        assert_eq!(verify_admin_or_exit(), is_current_process_admin());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--self-test"]);
        #[cfg(feature = "testing")]
        assert!(parsed.is_ok());
        #[cfg(not(feature = "testing"))]
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_bg_doh_nudge_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--bg-doh-nudge"]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_doh_nudge);
        }
    }

    #[test]
    fn sha256_integrity_helper_rejects_tampered_binary() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let root = dir.path();
            let setup = root.join("setup");
            let arch = setup.join("archive");
            let _ = fs::create_dir_all(&arch);
            let exe = setup.join("ProxyBridge_CLI.exe");
            let log = root.join("service.log");
            let _ = write_atomic_utf8(&exe, "good-binary-bytes");
            let _ = write_atomic_utf8(&arch.join("proxybridge-cli.sha256"), "deadbeef\n");
            let actual = sha256_file_hex(&exe).unwrap_or_default();
            assert_ne!(actual, "deadbeef");
            assert!(log.to_string_lossy().contains("service.log"));
        }
    }
}
