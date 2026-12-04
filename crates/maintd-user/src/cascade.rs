use maint_core::config::LocaleTriplet;
use maint_core::logging::{append_rotating_component_log, new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_core::sync::write_atomic_utf8;
use maint_win32::network_win::{
    broadcast_setting_change, cleanup_cascade_proxy_artifacts, notify_wininet_proxy_changed,
    parse_curlrc_loopback_proxy, probe_proxy_hygiene, read_cascade_proxy_state, winhttp_request,
    write_cascade_proxy_state, CascadeProxyState,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::reg_helpers::reg_set_str_if_diff;
use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz, set_windows_tz};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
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
    append_rotating_component_log(
        log_path,
        "maintd-user",
        level,
        msg,
        rotate_bytes,
        keep_files,
    );
}

pub(crate) fn dedup_semicolon_list(raw: &str) -> String {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if seen.insert(part) {
            out.push(part);
        }
    }
    out.join(";")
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
    let out = maint_win32::run_command_capture_bounded(
        "wsl.exe",
        &["-l", "--running", "--quiet"],
        None,
        std::time::Duration::from_secs(5),
    );
    let Some((ok_list, stdout)) = out else {
        return;
    };
    if !ok_list {
        return;
    }
    let running = maint_win32::decode_win_cli_bytes(&stdout);
    let distro_up = running
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(distro));
    if distro_up {
        if *last_live_tz != iana && !dry_run {
            let cmd_str = "[ -e \"/usr/share/zoneinfo/$1\" ] && ln -snf \"/usr/share/zoneinfo/$1\" /etc/localtime && printf \"%s\\n\" \"$1\" > /etc/timezone";
            let ok = maint_win32::run_command_capture_bounded(
                "wsl.exe",
                &[
                    "-d", distro, "-u", "root", "-e", "bash", "-c", cmd_str, "_", iana,
                ],
                None,
                std::time::Duration::from_secs(5),
            )
            .is_some_and(|(s, _)| s);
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

/// Decide whether to write a managed single-line `proxy = "..."` `.curlrc` / `_curlrc` file.
///
/// Returns `(should_write, custom_user_file_preserved)`. Multi-line or user-customized files are never overwritten.
#[must_use]
pub(crate) fn plan_curlrc_write(existing: Option<&str>, want: &str) -> (bool, bool) {
    let Some(raw) = existing else {
        return (true, false);
    };
    if raw.trim().is_empty() {
        return (true, false);
    }
    let (_port, single_managed) = parse_curlrc_loopback_proxy(raw);
    if single_managed {
        (raw.trim() != want.trim(), false)
    } else {
        (false, true)
    }
}

pub(crate) fn teardown_stale_upstream_port(
    old_port: u16,
    wsl_proxy_script: &str,
    no_proxy: &str,
    log_path: &Path,
    dry_run: bool,
) {
    if old_port == 0 {
        return;
    }
    let cleaned =
        cleanup_cascade_proxy_artifacts(Some(old_port), wsl_proxy_script, no_proxy, true, dry_run);
    if cleaned.any_changed() {
        append_user_log(
            log_path,
            "INFO",
            &format!(
                "[CASCADE_PORT_SWITCH_CLEANUP] oldPort={old_port} dryRun={dry_run} env={:?} curlrc={:?} wininetCleared={}",
                cleaned.removed_env_vars, cleaned.removed_curlrc_files, cleaned.cleared_wininet_proxy
            ),
        );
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
    pub cascade_state_path: &'a Path,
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
    let mut inet_changed = false;
    let mut curlrc_changed = false;
    let mut cleanup_inet_broadcasted = false;

    if enable {
        if let Ok((env_k, _)) = hkcu.create_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) {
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
        }
        if let Ok(ie) = hkcu.open_subkey_with_flags(
            maint_win32::constants::REG_INTERNET_SETTINGS_SUBKEY,
            KEY_READ | KEY_WRITE,
        ) {
            if let Ok(po) = ie.get_value::<String, _>("ProxyOverride") {
                let dedup = dedup_semicolon_list(&po);
                if !dedup.is_empty() && dedup != po && ie.set_value("ProxyOverride", &dedup).is_ok()
                {
                    inet_changed = true;
                }
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let home_p = PathBuf::from(home);
            let want = format!("proxy = \"{proxy_url}\"\n");
            for fname in [".curlrc", "_curlrc"] {
                let p = home_p.join(fname);
                let existing = fs::read_to_string(&p).ok();
                let (should_write, preserved) = plan_curlrc_write(existing.as_deref(), &want);
                if should_write {
                    if write_atomic_utf8(&p, &want).is_ok() {
                        curlrc_changed = true;
                    }
                } else if preserved {
                    append_user_log(
                        log_path,
                        "WARN",
                        &format!("Cascade UP: preserved custom user {fname} (non-managed directives present)"),
                    );
                }
            }
        }
    } else {
        let mut override_changed = false;
        if let Ok(ie) = hkcu.open_subkey_with_flags(
            maint_win32::constants::REG_INTERNET_SETTINGS_SUBKEY,
            KEY_READ | KEY_WRITE,
        ) {
            if let Ok(po) = ie.get_value::<String, _>("ProxyOverride") {
                let dedup = dedup_semicolon_list(&po);
                if !dedup.is_empty() && dedup != po && ie.set_value("ProxyOverride", &dedup).is_ok()
                {
                    override_changed = true;
                }
            }
        }
        let recorded_port = read_cascade_proxy_state(ctx.cascade_state_path)
            .filter(|s| s.cascade_owned && s.upstream_port > 0)
            .map(|s| s.upstream_port);
        let cleanup_port = recorded_port.or((upstream_port > 0).then_some(upstream_port));
        let cleaned = cleanup_cascade_proxy_artifacts(
            cleanup_port,
            wsl_proxy_script,
            ctx.no_proxy,
            true,
            false,
        );
        env_changed |= cleaned.env_changed;
        cleanup_inet_broadcasted = cleaned.inet_changed;
        inet_changed |= cleaned.inet_changed || override_changed;
        curlrc_changed |= !cleaned.removed_curlrc_files.is_empty();
        if let Some(old_p) = recorded_port {
            if upstream_port > 0 && old_p != upstream_port {
                let cleaned_cur = cleanup_cascade_proxy_artifacts(
                    Some(upstream_port),
                    wsl_proxy_script,
                    ctx.no_proxy,
                    true,
                    false,
                );
                env_changed |= cleaned_cur.env_changed;
                cleanup_inet_broadcasted |= cleaned_cur.inet_changed;
                inet_changed |= cleaned_cur.inet_changed;
                curlrc_changed |= !cleaned_cur.removed_curlrc_files.is_empty();
            }
        }
    }

    let _ = write_cascade_proxy_state(
        ctx.cascade_state_path,
        &CascadeProxyState {
            schema: 1,
            cascade_owned: enable,
            upstream_port: if enable { upstream_port } else { 0 },
            wsl_proxy_script: wsl_proxy_script.to_owned(),
            updated_utc: now_iso_utc(),
        },
    );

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

    // `cleanup_cascade_proxy_artifacts(..., dry_run = false)` already broadcasts on env/inet edits;
    // only broadcast here when `enable == true` or `ProxyOverride` changed independently.
    if enable && env_changed {
        broadcast_setting_change("Environment");
    }
    if intl_changed {
        broadcast_setting_change("intl");
    }
    if inet_changed && (enable || !cleanup_inet_broadcasted) {
        notify_wininet_proxy_changed();
    }
    if env_changed || inet_changed || intl_changed || curlrc_changed {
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

pub(crate) struct InactiveCascadeCtx<'a> {
    pub cascade_state_path: &'a Path,
    pub wsl_proxy_script: &'a str,
    pub no_proxy: &'a str,
    pub force_teardown: bool,
    pub log_path: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub dry_run: bool,
}

/// Reconcile and remove orphaned `Cascade UP` artifacts whenever `network_profile` is disabled/inactive.
pub(crate) fn reconcile_inactive_cascade_state(ctx: InactiveCascadeCtx<'_>) {
    let InactiveCascadeCtx {
        cascade_state_path,
        wsl_proxy_script,
        no_proxy,
        force_teardown,
        log_path,
        main_dir,
        out_dir,
        dry_run,
    } = ctx;
    let marker = read_cascade_proxy_state(cascade_state_path);
    let marker_active = marker.as_ref().is_some_and(|m| m.cascade_owned);
    let hygiene = probe_proxy_hygiene(false, wsl_proxy_script, marker_active, None);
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

#[cfg(test)]
mod tests {
    use super::plan_curlrc_write;

    #[test]
    fn plan_curlrc_write_preserves_custom_user_directives() {
        let want = "proxy = \"http://127.0.0.1:8329\"\n";
        assert_eq!(plan_curlrc_write(None, want), (true, false));
        assert_eq!(plan_curlrc_write(Some("  \n"), want), (true, false));
        assert_eq!(plan_curlrc_write(Some(want), want), (false, false));
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://127.0.0.1:7897\"\n"), want),
            (true, false)
        );
        assert_eq!(
            plan_curlrc_write(
                Some("proxy = \"http://127.0.0.1:8329\"\ninsecure\nconnect-timeout = 10\n"),
                want
            ),
            (false, true)
        );
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://corp-proxy.internal:8080\"\n"), want),
            (false, true)
        );
    }
}
