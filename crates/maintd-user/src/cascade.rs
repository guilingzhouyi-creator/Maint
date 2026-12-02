use maint_core::config::LocaleTriplet;
use maint_core::logging::rotate_log_file;
use maint_core::now_iso_utc;
use maint_core::sync::write_atomic_utf8;
use maint_win32::network_win::{
    broadcast_setting_change, is_clash_gui_proc, notify_wininet_proxy_changed, winhttp_request,
};
use maint_win32::reg_helpers::{reg_del_if_present, reg_set_str_if_diff};
use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz, set_windows_tz};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub(crate) fn append_user_log(log_path: &Path, level: &str, msg: &str) {
    append_user_log_cfg(log_path, level, msg, 512 * 1024, 5);
}

pub(crate) fn append_user_log_cfg(
    log_path: &Path,
    level: &str,
    msg: &str,
    rotate_bytes: u64,
    keep_files: usize,
) {
    let _ = rotate_log_file(log_path, rotate_bytes.max(4096), keep_files.max(1), true);
    if let Some(p) = log_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(
            f,
            "{} [{level:<5}] [maintd-user] [{}] {msg}",
            now_iso_utc().replace('T', " "),
            std::process::id()
        );
    }
}

pub(crate) fn dedup_semicolon_list(raw: &str) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if seen.insert(part.to_owned()) {
            out.push(part);
        }
    }
    out.join(";")
}

pub(crate) fn is_configured_upstream_proc(name_lower: &str, names: &[String]) -> bool {
    if names.is_empty() {
        is_clash_gui_proc(name_lower)
    } else {
        names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

pub(crate) fn sync_wsl_timezone(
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
    let out = maint_win32::hidden_command("wsl.exe")
        .args(["-l", "--running", "--quiet"])
        .env("WSL_UTF8", "1")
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
            let ok = maint_win32::hidden_command("wsl.exe")
                .args([
                    "-d", distro, "-u", "root", "-e", "bash", "-c", cmd_str, "_", iana,
                ])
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

pub(crate) struct ProxyStateCtx<'a> {
    pub enable: bool,
    pub upstream_port: u16,
    pub wsl_proxy_script: &'a str,
    pub no_proxy: &'a str,
    pub fallback_iana_tz: Option<&'a str>,
    pub wsl_distro: Option<&'a str>,
    pub archive_dir: &'a Path,
    pub log_path: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub locale_up: &'a LocaleTriplet,
    pub locale_down: &'a LocaleTriplet,
}

pub(crate) fn apply_user_proxy_state(ctx: ProxyStateCtx<'_>) {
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
                ("NO_PROXY", ctx.no_proxy),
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
        let trip = if enable {
            ctx.locale_up
        } else {
            ctx.locale_down
        };
        if reg_set_str_if_diff(&intl, "LocaleName", &trip.locale_name) {
            intl_changed = true;
        }
        if reg_set_str_if_diff(&intl, "sLanguage", &trip.s_language) {
            intl_changed = true;
        }
        if reg_set_str_if_diff(&intl, "Locale", &trip.locale_hex) {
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

pub(crate) fn probe_exit_geoip(
    upstream_port: u16,
    endpoints: &[String],
    timeout_ms: i32,
) -> Option<(String, String)> {
    let px = format!("127.0.0.1:{upstream_port}");
    for url in endpoints {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        if let Ok(resp) = winhttp_request("GET", u, Some(&px), None, timeout_ms.max(500)) {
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
