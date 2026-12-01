#![windows_subsystem = "windows"]

use chrono::Utc;
use clap::Parser;
use maint_analytics::discovery::resolve_wsl_distro;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_core::config::{expand_env_vars, or_pos_u32, or_pos_u64, Policy, PortsConfig};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::logging::{new_op_id, rotate_log_file, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::network_win::{
    broadcast_setting_change, is_clash_gui_proc, notify_wininet_proxy_changed, tcp_connect_probe,
    test_socks5_upstream, winhttp_request,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::reg_helpers::{reg_del_if_present, reg_set_str_if_diff};
use maint_win32::snapshot_process_names;
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::{enable_ctrl_c_handler, install_shutdown_event, stop_requested};
use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz, set_windows_tz};
use maint_win32::win_tasks::run_scheduled_task;
#[cfg(feature = "testing")]
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TZ_MUTEX: &str = r"Local\AntigravityTimezoneCascadeWatcher";
const USER_DAEMON_MUTEX: &str = r"Local\PCMaintUserDaemon";
const USER_WAKE_EVENT: &str = r"Local\PCMaintUserDaemonWake";
const USER_STOP_EVENT: &str = r"Local\PCMaintUserDaemonStop";
const SUP_MUTEX: &str = r"Global\AntigravityProxyPairSupervisor";
const WSL_PROXY_SCRIPT: &str = "/etc/profile.d/wsl_proxy.sh";

#[derive(Debug, Parser)]
#[command(
    name = "maintd-user",
    version,
    about = "Medium-IL Clash/Timezone Cascade + RuntimeGovernor"
)]
struct Args {
    #[cfg(feature = "testing")]
    #[arg(long)]
    self_test: bool,
    #[arg(long)]
    once: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    skip_governor: bool,
    #[arg(long)]
    root_dir: Option<PathBuf>,
    #[arg(long)]
    main_dir: Option<PathBuf>,
    /// Execute sibling `maint.exe` completely windowless (`CREATE_NO_WINDOW`) for Scheduled Tasks.
    #[arg(long)]
    bg_exec: bool,
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        requires = "bg_exec"
    )]
    bg_args: Vec<String>,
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

fn append_user_log(log_path: &Path, level: &str, msg: &str) {
    let _ = rotate_log_file(log_path, 512 * 1024, 5, true);
    if let Some(p) = log_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(
            f,
            "{}Z [{level:<5}] [maintd-user] [{}] {msg}",
            Utc::now().format("%Y-%m-%d %H:%M:%S"),
            std::process::id()
        );
    }
}

fn dedup_semicolon_list(raw: &str) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if seen.insert(part.to_owned()) {
            out.push(part);
        }
    }
    out.join(";")
}

fn non_empty_or<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() {
        fallback
    } else {
        t
    }
}

fn is_configured_upstream_proc(name_lower: &str, names: &[String]) -> bool {
    if names.is_empty() {
        is_clash_gui_proc(name_lower)
    } else {
        names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

fn sync_wsl_timezone(
    iana: &str,
    wsl_distro: Option<&str>,
    archive_dir: &Path,
    log_path: &Path,
    last_file_tz: &mut String,
    last_live_tz: &mut String,
    dry_run: bool,
) {
    if iana.trim().is_empty()
        || !iana
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/'))
    {
        return;
    }
    if *last_file_tz != iana {
        if !dry_run {
            let _ = write_atomic_utf8(&archive_dir.join("current-tz.iana"), &format!("{iana}\n"));
        }
        *last_file_tz = iana.to_owned();
    }
    let Some(distro) = wsl_distro.map(str::trim).filter(|s| !s.is_empty()) else {
        last_live_tz.clear();
        return;
    };
    let out = Command::new("wsl.exe")
        .args(["-l", "--running", "--quiet"])
        .env("WSL_UTF8", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(o) = out else {
        return;
    };
    let running = String::from_utf8_lossy(&o.stdout);
    let distro_up = running
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(distro));
    if distro_up {
        if *last_live_tz != iana && !dry_run {
            let cmd_str = "[ -e \"/usr/share/zoneinfo/$1\" ] && ln -snf \"/usr/share/zoneinfo/$1\" /etc/localtime && printf \"%s\\n\" \"$1\" > /etc/timezone";
            let ok = Command::new("wsl.exe")
                .args([
                    "-d", distro, "-u", "root", "-e", "bash", "-c", cmd_str, "_", iana,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                *last_live_tz = iana.to_owned();
                append_user_log(
                    log_path,
                    "INFO",
                    &format!("WSL2 ({distro}) timezone synced to {iana}"),
                );
            }
        }
    } else {
        last_live_tz.clear();
    }
}

struct ProxyStateCtx<'a> {
    enable: bool,
    upstream_port: u16,
    wsl_proxy_script: &'a str,
    fallback_iana_tz: Option<&'a str>,
    wsl_distro: Option<&'a str>,
    archive_dir: &'a Path,
    log_path: &'a Path,
    last_file_tz: &'a mut String,
    last_live_tz: &'a mut String,
}

fn apply_user_proxy_state(ctx: ProxyStateCtx<'_>) {
    let enable = ctx.enable;
    let upstream_port = ctx.upstream_port;
    let wsl_proxy_script = ctx.wsl_proxy_script;
    let archive_dir = ctx.archive_dir;
    let log_path = ctx.log_path;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let proxy_url = format!("http://127.0.0.1:{upstream_port}");
    let mut env_changed = false;

    if let Ok((env_k, _)) = hkcu.create_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) {
        if enable {
            for (k, v) in [
                ("HTTP_PROXY", proxy_url.as_str()),
                ("HTTPS_PROXY", proxy_url.as_str()),
                ("ALL_PROXY", proxy_url.as_str()),
                ("NO_PROXY", "localhost,127.0.0.1,192.168.*,10.*"),
                ("NODE_OPTIONS", "--use-env-proxy"),
                ("BASH_ENV", wsl_proxy_script),
            ] {
                if reg_set_str_if_diff(&env_k, k, v) {
                    env_changed = true;
                }
            }
            let cur_wslenv = env_k.get_value::<String, _>("WSLENV").unwrap_or_default();
            let mut parts: Vec<&str> = cur_wslenv.split(':').filter(|s| !s.is_empty()).collect();
            if !parts.contains(&"BASH_ENV") {
                parts.push("BASH_ENV");
                let want_wslenv = parts.join(":");
                if env_k.set_value("WSLENV", &want_wslenv).is_ok() {
                    env_changed = true;
                }
            }
        } else {
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_OPTIONS"] {
                if reg_del_if_present(&env_k, k) {
                    env_changed = true;
                }
            }
            if env_k.get_value::<String, _>("BASH_ENV").ok().as_deref() == Some(wsl_proxy_script)
                && reg_del_if_present(&env_k, "BASH_ENV")
            {
                env_changed = true;
            }
            if let Ok(cur_wslenv) = env_k.get_value::<String, _>("WSLENV") {
                let parts: Vec<&str> = cur_wslenv
                    .split(':')
                    .filter(|s| !s.is_empty() && *s != "BASH_ENV")
                    .collect();
                let want = parts.join(":");
                if want != cur_wslenv {
                    let ok = if want.is_empty() {
                        env_k.delete_value("WSLENV").is_ok()
                    } else {
                        env_k.set_value("WSLENV", &want).is_ok()
                    };
                    if ok {
                        env_changed = true;
                    }
                }
            }
        }
    }

    let mut inet_changed = false;
    if let Ok(ie) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ | KEY_WRITE,
    ) {
        if let Ok(po) = ie.get_value::<String, _>("ProxyOverride") {
            let dedup = dedup_semicolon_list(&po);
            if !dedup.is_empty() && dedup != po && ie.set_value("ProxyOverride", &dedup).is_ok() {
                inet_changed = true;
            }
        }
        if !enable {
            let cur_en = ie.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
            let cur_srv = ie.get_value::<String, _>("ProxyServer").unwrap_or_default();
            let port_needle = format!("127.0.0.1:{upstream_port}");
            if cur_en == 1
                && cur_srv.contains(&port_needle)
                && ie.set_value("ProxyEnable", &0u32).is_ok()
            {
                inet_changed = true;
            }
            if let Ok(pac) = ie.get_value::<String, _>("AutoConfigURL") {
                if pac.contains(&port_needle) && ie.delete_value("AutoConfigURL").is_ok() {
                    inet_changed = true;
                }
            }
        }
    }

    if let Ok(home) = std::env::var("USERPROFILE") {
        let home_p = PathBuf::from(home);
        for fname in [".curlrc", "_curlrc"] {
            let p = home_p.join(fname);
            if enable {
                let want = format!("proxy = \"{proxy_url}\"\n");
                let cur = fs::read_to_string(&p).unwrap_or_default();
                if cur.trim() != want.trim() {
                    let _ = write_atomic_utf8(&p, &want);
                }
            } else if p.is_file() {
                let _ = fs::remove_file(&p);
            }
        }
    }

    let mut intl_changed = false;
    if let Ok(intl) =
        hkcu.open_subkey_with_flags(r"Control Panel\International", KEY_READ | KEY_WRITE)
    {
        let (loc_name, s_lang, loc_hex) = if enable {
            ("en-US", "ENU", "00000409")
        } else {
            ("zh-CN", "CHS", "00000804")
        };
        if reg_set_str_if_diff(&intl, "LocaleName", loc_name) {
            intl_changed = true;
        }
        if reg_set_str_if_diff(&intl, "sLanguage", s_lang) {
            intl_changed = true;
        }
        if reg_set_str_if_diff(&intl, "Locale", loc_hex) {
            intl_changed = true;
        }
    }

    if !enable {
        if let Some(fb_iana) = ctx
            .fallback_iana_tz
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sync_wsl_timezone(
                fb_iana,
                ctx.wsl_distro,
                archive_dir,
                log_path,
                ctx.last_file_tz,
                ctx.last_live_tz,
                false,
            );
            if let Some(fb_win_tz) = iana_to_windows_tz(fb_iana) {
                let cur = query_current_windows_tz();
                if !cur.eq_ignore_ascii_case(fb_win_tz) {
                    let ok = set_windows_tz(fb_win_tz);
                    append_user_log(
                        log_path,
                        "INFO",
                        &format!("Cascade DOWN: timezone {cur} -> {fb_win_tz} ok={ok}"),
                    );
                }
            }
        }
    }

    if env_changed {
        broadcast_setting_change("Environment");
    }
    if intl_changed {
        broadcast_setting_change("intl");
    }
    if inet_changed {
        notify_wininet_proxy_changed();
    }
    if env_changed || inet_changed || intl_changed {
        append_user_log(
            log_path,
            "INFO",
            &format!(
                "Cascade {} port={upstream_port}",
                if enable { "UP" } else { "DOWN" }
            ),
        );
    }
}

fn probe_exit_geoip(upstream_port: u16, endpoints: &[String]) -> Option<(String, String)> {
    let px = format!("127.0.0.1:{upstream_port}");
    for url in endpoints {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        if let Ok(resp) = winhttp_request("GET", u, Some(&px), None, 3500) {
            if (200..300).contains(&resp.status) {
                if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
                    if let Some(st) = v.get("status").and_then(Value::as_str) {
                        if st != "success" {
                            continue;
                        }
                    }
                    let ip_opt = v
                        .get("query")
                        .or_else(|| v.get("ip"))
                        .and_then(Value::as_str);
                    let iana_opt = v.get("timezone").and_then(Value::as_str);
                    if let (Some(ip), Some(iana)) = (ip_opt, iana_opt) {
                        if !ip.trim().is_empty() && !iana.trim().is_empty() {
                            return Some((ip.to_owned(), iana.to_owned()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn write_user_state_snapshot(
    path: &Path,
    uptime_sec: u64,
    status: &str,
    proxy_active: bool,
    clash_online: Option<bool>,
    last_exit_ip: &str,
    target_win_tz: Option<&str>,
) {
    let val = serde_json::json!({
        "schema": 1,
        "daemon": "maintd-user",
        "version": env!("CARGO_PKG_VERSION"),
        "il": "Medium",
        "pid": std::process::id(),
        "ts": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "uptimeSec": uptime_sec,
        "status": status,
        "proxyActive": proxy_active,
        "clashOnline": clash_online,
        "lastExitIp": last_exit_ip,
        "targetWinTz": target_win_tz,
        "currentWinTz": query_current_windows_tz(),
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
    let mut cmd = Command::new(&maint_exe);
    if !has_home_flag {
        cmd.arg("--home").arg(main_dir);
    }
    cmd.args(bg_args)
        .creation_flags(CREATE_NO_WINDOW)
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
    let args = Args::parse();
    let exe_p = std::env::current_exe().ok();
    let main_dir = resolve_maint_home(args.main_dir.as_deref(), exe_p.as_deref()).main_dir;
    if args.bg_exec {
        let code = run_windowless_maint_exec(exe_p.as_deref(), &main_dir, &args.bg_args);
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    let policy = Policy::load_from_main_dir(&main_dir).unwrap_or_default();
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
    let proxy_active = policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
    let sup_mutex_name = non_empty_or(&policy.network_profile.supervisor_mutex, SUP_MUTEX);
    let tz_mutex_name = non_empty_or(&policy.network_profile.tz_mutex, TZ_MUTEX);
    let user_mutex_name =
        non_empty_or(&policy.network_profile.user_daemon_mutex, USER_DAEMON_MUTEX);
    let wake_ev_name = non_empty_or(&policy.network_profile.user_wake_event, USER_WAKE_EVENT);
    let stop_ev_name = non_empty_or(&policy.network_profile.user_stop_event, USER_STOP_EVENT);
    let sup_task_name = non_empty_or(
        &policy.network_profile.supervisor_task_name,
        r"\ProxyBridge-Supervisor",
    );
    let wsl_proxy_script = non_empty_or(&policy.network_profile.wsl_proxy_script, WSL_PROXY_SCRIPT);
    let wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);

    #[cfg(feature = "testing")]
    if args.self_test {
        let out = UserSelfTest {
            ok: true,
            clash_upstream: upstream_port > 0
                && test_socks5_upstream("127.0.0.1", upstream_port, 400),
            bridge_port_open: bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
            current_tz: query_current_windows_tz(),
            supervisor_alive: NamedMutex::is_existing(sup_mutex_name),
        };
        if let Ok(js) = serde_json::to_string(&out) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let Ok(Some(_tz_mtx)) = NamedMutex::acquire_single_instance(tz_mutex_name) else {
        return;
    };
    let Ok(Some(_usr_mtx)) = NamedMutex::acquire_single_instance(user_mutex_name) else {
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = Arc::new(
        NamedEvent::create_auto_reset(stop_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset("Local\\PCMaintStopFallback") {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );
    install_shutdown_event(Arc::clone(&stop_ev));

    let wake_ev = Arc::new(
        NamedEvent::create_auto_reset(wake_ev_name).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset("Local\\PCMaintWakeFallback") {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );

    if args.once {
        if !args.skip_governor && main_dir.join(r"config\policy.json").is_file() {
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
    append_user_log(
        &tz_log,
        "INFO",
        &format!("maintd-user online upstream={upstream_port} bridge={bridge_port}"),
    );

    let started_at = Instant::now();
    let state_path = resolve_out_dir_from_home(&main_dir, None)
        .join("state")
        .join("daemon-user-state.json");
    let mut last_clash_state: Option<bool> = None;
    write_user_state_snapshot(&state_path, 0, "online", proxy_active, None, "", None);
    let mut down_count = 0u32;
    let mut target_win_tz: Option<String> = None;
    let mut last_exit_ip = String::new();
    let mut last_wsl_file_tz = String::new();
    let mut last_wsl_live_tz = String::new();
    let mut last_geo = Instant::now() - std::time::Duration::from_secs(180);
    let mut last_sup_poke = Instant::now() - std::time::Duration::from_secs(120);
    let mut next_gov_at = Instant::now();
    let mut active_gov_iv_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut steady_polls = 0u32;

    let geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
    let gov_interval_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
    let poll_sleep_ms = or_pos_u32(policy.daemon_schedule.poll_sleep_ms, 3000);
    let stable_poll_ms = or_pos_u32(policy.daemon_schedule.stable_poll_sleep_ms, 9000);
    let snap_interval_sec = or_pos_u64(policy.daemon_schedule.state_snapshot_interval_sec, 300);
    let stable_req = or_pos_u32(policy.daemon_schedule.stable_polls_after_start, 4);
    let boot_spike_win_sec = policy
        .daemon_schedule
        .boot_spike_window_min
        .saturating_mul(60);
    let boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);

    while !stop_requested() {
        let mut state_changed = false;
        let port_alive = if proxy_active {
            let clash_proc = snapshot_process_names().iter().any(|p| {
                is_configured_upstream_proc(
                    &p.name_lower,
                    &policy.network_profile.upstream_process_names,
                )
            });
            let alive_now = clash_proc && test_socks5_upstream("127.0.0.1", upstream_port, 900);

            let effective_up: Option<bool> = if alive_now {
                down_count = 0;
                Some(true)
            } else {
                down_count = down_count.saturating_add(1);
                let thresh = if clash_proc { 6 } else { 2 };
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
                            wsl_proxy_script,
                            fallback_iana_tz: policy.network_profile.fallback_iana_tz.as_deref(),
                            wsl_distro: wsl_distro.as_deref(),
                            archive_dir: &archive_dir,
                            log_path: &tz_log,
                            last_file_tz: &mut last_wsl_file_tz,
                            last_live_tz: &mut last_wsl_live_tz,
                        });
                    }
                    if up_now {
                        last_geo =
                            Instant::now() - std::time::Duration::from_secs(geo_poll_sec * 2);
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
                || NamedMutex::is_existing(sup_mutex_name),
            ) {
                let _ = run_scheduled_task(sup_task_name);
                last_sup_poke = Instant::now();
                append_user_log(
                    &tz_log,
                    "INFO",
                    &format!("Poked {sup_task_name} because bridge mutex absent"),
                );
            }

            if last_clash_state == Some(true) {
                if let Some(ref want_tz) = target_win_tz {
                    let cur_tz = query_current_windows_tz();
                    if !cur_tz.eq_ignore_ascii_case(want_tz) && !args.dry_run {
                        let ok = set_windows_tz(want_tz);
                        append_user_log(
                            &tz_log,
                            "WARN",
                            &format!("timezone_drift {cur_tz} -> {want_tz} ok={ok}"),
                        );
                    }
                }

                if last_geo.elapsed().as_secs() >= geo_poll_sec {
                    if let Some((exit_ip, iana)) =
                        probe_exit_geoip(upstream_port, &policy.network_profile.geoip_endpoints)
                    {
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
                                append_user_log(
                                    &tz_log,
                                    "INFO",
                                    &format!(
                                        "node_tz_sync ip={exit_ip} iana={iana} {cur_tz} -> {win_tz} ok={ok}"
                                    ),
                                );
                            } else if last_exit_ip != exit_ip {
                                append_user_log(
                                    &tz_log,
                                    "INFO",
                                    &format!("node_alive ip={exit_ip} iana={iana} tz={cur_tz}"),
                                );
                            }
                        }
                        last_exit_ip = exit_ip;
                    }
                    last_geo = Instant::now();
                }
            }
            alive_now
        } else {
            false
        };

        let wake_triggered = wake_ev.wait(0);
        let now_tick = Instant::now();
        if !args.skip_governor
            && (wake_triggered || now_tick >= next_gov_at)
            && main_dir.join(r"config\policy.json").is_file()
        {
            let rep_res = run_runtime_governor(&GovernorOpts {
                main_dir: &main_dir,
                out_dir_override: None,
                reason: if wake_triggered { "wake" } else { "scheduled" },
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
            next_gov_at =
                if wake_triggered || after_tick.saturating_duration_since(next_gov_at) >= step {
                    after_tick + step
                } else {
                    next_gov_at + step
                };
            state_changed = true;
        }

        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec {
            write_user_state_snapshot(
                &state_path,
                started_at.elapsed().as_secs(),
                "online",
                proxy_active,
                last_clash_state,
                &last_exit_ip,
                target_win_tz.as_deref(),
            );
            last_snap = Instant::now();
        }

        if last_hb.elapsed().as_secs() >= hb_interval_sec {
            let bridge_ok = bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 300).0;
            append_user_log(
                &tz_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} proxy_active={proxy_active} clash_up={port_alive} bridge={bridge_ok} gov_iv_sec={active_gov_iv_sec} exit_ip='{last_exit_ip}' tz={}",
                    started_at.elapsed().as_secs() / 60,
                    query_current_windows_tz()
                ),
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
        let _ = stop_ev.wait(wait_ms);
    }

    write_user_state_snapshot(
        &state_path,
        started_at.elapsed().as_secs(),
        "stopped",
        proxy_active,
        Some(false),
        &last_exit_ip,
        target_win_tz.as_deref(),
    );
    append_user_log(&tz_log, "INFO", "maintd-user shutdown complete");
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
        assert_eq!(dedup_semicolon_list("a;b;a;c;b"), "a;b;c");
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
