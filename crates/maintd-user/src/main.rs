#![windows_subsystem = "windows"]

use chrono::Utc;
use clap::Parser;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_core::config::{expand_env_vars, PortsConfig};
use maint_core::logging::{new_op_id, rotate_log_file, write_maint_event, LogLevel, MaintEvent};
use maint_core::sync::{write_atomic_utf8, NamedEvent, NamedMutex};
use maint_win32::network_win::{
    broadcast_setting_change, notify_wininet_proxy_changed, tcp_connect_probe,
    test_socks5_upstream, winhttp_request,
};
use maint_win32::snapshot_processes;
use maint_win32::sys_info::{enable_ctrl_c_handler, install_shutdown_event, stop_requested};
use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    about = "Medium-IL Clash/Timezone Cascade + RuntimeGovernor"
)]
struct Args {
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
}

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

fn reg_set_str_if_diff(key: &RegKey, name: &str, want: &str) -> bool {
    if key.get_value::<String, _>(name).ok().as_deref() == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

fn reg_del_if_present(key: &RegKey, name: &str) -> bool {
    if key.get_value::<String, _>(name).is_ok() {
        return key.delete_value(name).is_ok();
    }
    false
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

fn sync_wsl_timezone(
    iana: &str,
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
    let out = Command::new("wsl.exe")
        .args(["-l", "--running", "--quiet"])
        .env("WSL_UTF8", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(o) = out else {
        return;
    };
    let running = String::from_utf8_lossy(&o.stdout);
    let ubuntu_up = running
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("Ubuntu"));
    if ubuntu_up {
        if *last_live_tz != iana && !dry_run {
            let cmd_str = "[ -e \"/usr/share/zoneinfo/$1\" ] && ln -snf \"/usr/share/zoneinfo/$1\" /etc/localtime && printf \"%s\\n\" \"$1\" > /etc/timezone";
            let ok = Command::new("wsl.exe")
                .args([
                    "-d", "Ubuntu", "-u", "root", "-e", "bash", "-c", cmd_str, "_", iana,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                *last_live_tz = iana.to_owned();
                append_user_log(log_path, "INFO", &format!("WSL2 timezone synced to {iana}"));
            }
        }
    } else {
        last_live_tz.clear();
    }
}

fn apply_user_proxy_state(
    enable: bool,
    upstream_port: u16,
    archive_dir: &Path,
    log_path: &Path,
    last_file_tz: &mut String,
    last_live_tz: &mut String,
) {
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
                ("BASH_ENV", WSL_PROXY_SCRIPT),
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
            if env_k.get_value::<String, _>("BASH_ENV").ok().as_deref() == Some(WSL_PROXY_SCRIPT)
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
        sync_wsl_timezone(
            "Asia/Shanghai",
            archive_dir,
            log_path,
            last_file_tz,
            last_live_tz,
            false,
        );
        let cur = query_current_windows_tz();
        if !cur.eq_ignore_ascii_case("China Standard Time") {
            let _ = Command::new("tzutil.exe")
                .args(["/s", "China Standard Time"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            append_user_log(
                log_path,
                "INFO",
                &format!("Cascade DOWN: timezone {cur} -> China Standard Time"),
            );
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

fn probe_exit_geoip(upstream_port: u16) -> Option<(String, String)> {
    let px = format!("127.0.0.1:{upstream_port}");
    if let Ok(resp) = winhttp_request(
        "GET",
        "http://ip-api.com/json/?fields=status,country,city,timezone,query",
        Some(&px),
        None,
        3000,
    ) {
        if (200..300).contains(&resp.status) {
            if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
                if v.get("status").and_then(Value::as_str) == Some("success") {
                    if let (Some(ip), Some(iana)) = (
                        v.get("query").and_then(Value::as_str),
                        v.get("timezone").and_then(Value::as_str),
                    ) {
                        return Some((ip.to_owned(), iana.to_owned()));
                    }
                }
            }
        }
    }
    if let Ok(resp) = winhttp_request("GET", "https://ipinfo.io/json", Some(&px), None, 3500) {
        if (200..300).contains(&resp.status) {
            if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
                if let (Some(ip), Some(iana)) = (
                    v.get("ip").and_then(Value::as_str),
                    v.get("timezone").and_then(Value::as_str),
                ) {
                    return Some((ip.to_owned(), iana.to_owned()));
                }
            }
        }
    }
    None
}

fn is_clash_gui_proc(name_lower: &str) -> bool {
    matches!(name_lower, "clash-verge" | "clash-verge.exe" | "clash.exe")
}

fn main() {
    let args = Args::parse();
    let root = args
        .root_dir
        .unwrap_or_else(|| PathBuf::from(expand_env_vars(r"%LOCALAPPDATA%\AntigravityProxyPair")));
    let setup_dir = root.join("setup");
    let archive_dir = setup_dir.join("archive");
    let main_dir = args
        .main_dir
        .unwrap_or_else(|| PathBuf::from(r"C:\Maintenance"));
    let tz_log = root.join("timezone-cascade.log");

    let ports_cfg = PortsConfig::load(&setup_dir.join("ports.json")).unwrap_or_default();
    let upstream_port = ports_cfg
        .roles
        .get("upstream")
        .or_else(|| ports_cfg.roles.get("clash_mixed"))
        .map(|r| r.port)
        .filter(|&p| p > 0)
        .unwrap_or(8329);
    let bridge_port = ports_cfg
        .roles
        .get("bridge")
        .or_else(|| ports_cfg.roles.get("proxy_bridge_socks"))
        .map(|r| r.port)
        .filter(|&p| p > 0)
        .unwrap_or(34010);

    if args.self_test {
        let out = UserSelfTest {
            ok: true,
            clash_upstream: test_socks5_upstream("127.0.0.1", upstream_port, 400),
            bridge_port_open: tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
            current_tz: query_current_windows_tz(),
            supervisor_alive: NamedMutex::is_existing(SUP_MUTEX),
        };
        if let Ok(js) = serde_json::to_string(&out) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let Ok(Some(_tz_mtx)) = NamedMutex::acquire_single_instance(TZ_MUTEX) else {
        return;
    };
    let Ok(Some(_usr_mtx)) = NamedMutex::acquire_single_instance(USER_DAEMON_MUTEX) else {
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = Arc::new(
        NamedEvent::create_auto_reset(USER_STOP_EVENT).unwrap_or_else(|_| {
            match NamedEvent::create_auto_reset("Local\\PCMaintStopFallback") {
                Ok(e) => e,
                Err(_) => std::process::exit(3),
            }
        }),
    );
    install_shutdown_event(Arc::clone(&stop_ev));

    let wake_ev = Arc::new(
        NamedEvent::create_auto_reset(USER_WAKE_EVENT).unwrap_or_else(|_| {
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
    let mut last_clash_state: Option<bool> = None;
    let mut down_count = 0u32;
    let mut target_win_tz: Option<String> = None;
    let mut last_exit_ip = String::new();
    let mut last_wsl_file_tz = String::new();
    let mut last_wsl_live_tz = String::new();
    let mut last_geo = Instant::now() - std::time::Duration::from_secs(120);
    let mut last_sup_poke = Instant::now() - std::time::Duration::from_secs(120);
    let mut last_gov = Instant::now() - std::time::Duration::from_secs(600);
    let mut last_hb = Instant::now();

    while !stop_requested() {
        let clash_proc = snapshot_processes(false)
            .iter()
            .any(|p| is_clash_gui_proc(&p.name_lower));
        let port_alive = clash_proc && test_socks5_upstream("127.0.0.1", upstream_port, 900);

        let effective_up: Option<bool> = if port_alive {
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
                if !args.dry_run {
                    apply_user_proxy_state(
                        up_now,
                        upstream_port,
                        &archive_dir,
                        &tz_log,
                        &mut last_wsl_file_tz,
                        &mut last_wsl_live_tz,
                    );
                }
                if up_now {
                    last_geo = Instant::now() - std::time::Duration::from_secs(120);
                } else {
                    target_win_tz = None;
                    last_exit_ip.clear();
                }
            }
        }

        if clash_proc
            && !tcp_connect_probe("127.0.0.1", bridge_port, 400).0
            && !NamedMutex::is_existing(SUP_MUTEX)
            && last_sup_poke.elapsed().as_secs() >= 15
            && !args.dry_run
        {
            let _ = Command::new("schtasks.exe")
                .args(["/Run", "/TN", r"\ProxyBridge-Supervisor"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            last_sup_poke = Instant::now();
            append_user_log(
                &tz_log,
                "INFO",
                "Poked \\ProxyBridge-Supervisor because bridge mutex absent",
            );
        }

        if last_clash_state == Some(true) {
            if let Some(ref want_tz) = target_win_tz {
                let cur_tz = query_current_windows_tz();
                if !cur_tz.eq_ignore_ascii_case(want_tz) && !args.dry_run {
                    let _ = Command::new("tzutil.exe")
                        .args(["/s", want_tz])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                    append_user_log(
                        &tz_log,
                        "WARN",
                        &format!("timezone_drift {cur_tz} -> {want_tz}"),
                    );
                }
            }

            if last_geo.elapsed().as_secs() >= 60 {
                if let Some((exit_ip, iana)) = probe_exit_geoip(upstream_port) {
                    sync_wsl_timezone(
                        &iana,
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
                            let _ = Command::new("tzutil.exe")
                                .args(["/s", win_tz])
                                .creation_flags(CREATE_NO_WINDOW)
                                .output();
                            append_user_log(
                                &tz_log,
                                "INFO",
                                &format!(
                                    "node_tz_sync ip={exit_ip} iana={iana} {cur_tz} -> {win_tz}"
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

        let wake_triggered = wake_ev.wait(0);
        if !args.skip_governor
            && (wake_triggered || last_gov.elapsed().as_secs() >= 300)
            && main_dir.join(r"config\policy.json").is_file()
        {
            let _ = run_runtime_governor(&GovernorOpts {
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
            last_gov = Instant::now();
        }

        if last_hb.elapsed().as_secs() >= 1800 {
            let bridge_ok = tcp_connect_probe("127.0.0.1", bridge_port, 300).0;
            append_user_log(
                &tz_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} clash_up={port_alive} bridge={bridge_ok} exit_ip='{last_exit_ip}' tz={}",
                    started_at.elapsed().as_secs() / 60,
                    query_current_windows_tz()
                ),
            );
            last_hb = Instant::now();
        }

        let _ = stop_ev.wait(3000);
    }

    append_user_log(&tz_log, "INFO", "maintd-user shutdown complete");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iana_lookup_integrates_with_cascade_mapper() {
        assert_eq!(
            iana_to_windows_tz("Asia/Tokyo"),
            Some("Tokyo Standard Time")
        );
        assert!(!query_current_windows_tz().is_empty());
        assert_eq!(dedup_semicolon_list("a;b;a;c;b"), "a;b;c");
    }
}
