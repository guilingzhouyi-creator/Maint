use crate::network_win::{
    CascadeProxyState, broadcast_setting_change, cleanup_cascade_proxy_artifacts,
    notify_wininet_proxy_changed, parse_curlrc_loopback_proxy, read_cascade_proxy_state,
    write_cascade_proxy_state,
};
use crate::os_env::write_maint_event;
use crate::reg_helpers::reg_set_str_if_diff;
use maint_core::config::catalog::FILE_CURRENT_TZ_IANA;
use maint_core::logging::{
    AppendComponentLogOpts, LogLevel, MaintEvent, append_rotating_component_lines_locked,
    append_rotating_component_lines_with, new_op_id,
};
use maint_core::sync::write_atomic_utf8;
use maint_core::{dedup_semicolon_list, now_iso_utc};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

pub fn append_user_log(log_path: &Path, level: &str, msg: &str) {
    append_user_log_cfg(
        log_path,
        level,
        msg,
        maint_core::config::catalog::DEFAULT_USER_DAEMON_LOG_MAX_BYTES,
        maint_core::config::catalog::DEFAULT_USER_DAEMON_LOG_KEEP_FILES,
    );
}

pub fn append_user_log_cfg(
    log_path: &Path,
    level: &str,
    msg: &str,
    rotate_bytes: u64,
    keep_files: usize,
) {
    append_rotating_component_lines_locked(
        log_path,
        "maintd-user",
        level,
        std::iter::once(msg),
        rotate_bytes,
        keep_files,
        &crate::sync::Win32LockPort,
    );
}

/// Write guarded, redacted, `LoggingPolicy`-bound `maintd-user` log entry with optional `WARN+` central mirroring.
pub fn append_user_log_for_home(
    main_dir: &Path,
    out_dir: Option<&Path>,
    log_path: &Path,
    level: &str,
    msg: &str,
) {
    append_rotating_component_lines_with(
        AppendComponentLogOpts {
            main_dir,
            out_dir,
            log_path,
            component: "maintd-user",
            level,
            msgs: std::iter::once(msg),
            elevated: false,
        },
        &crate::sync::Win32LockPort,
    );
}

pub fn sync_wsl_timezone(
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
            let _ = write_atomic_utf8(
                &archive_dir.join(FILE_CURRENT_TZ_IANA),
                &format!("{iana}\n"),
            );
        }
        *last_file_tz = iana.to_owned();
    }
    let Some(distro) = wsl_distro.map(str::trim).filter(|s| !s.is_empty()) else {
        last_live_tz.clear();
        return;
    };
    let out = crate::os_env::run_command_capture_bounded(
        maint_core::config::catalog::EXE_WSL,
        &["-l", "--running", "--quiet"],
        None,
        std::time::Duration::from_secs(maint_core::config::catalog::DEFAULT_WSL_TZ_TIMEOUT_SEC),
    );
    let Some((ok_list, stdout)) = out else {
        return;
    };
    if !ok_list {
        return;
    }
    let running = crate::os_env::decode_win_cli_bytes(&stdout);
    let distro_up = running
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(distro));
    if distro_up {
        if *last_live_tz != iana && !dry_run {
            let cmd_str = "[ -e \"/usr/share/zoneinfo/$1\" ] && ln -snf \"/usr/share/zoneinfo/$1\" /etc/localtime && printf \"%s\\n\" \"$1\" > /etc/timezone";
            let ok = crate::os_env::run_command_capture_bounded(
                maint_core::config::catalog::EXE_WSL,
                &[
                    "-d", distro, "-u", "root", "-e", "bash", "-c", cmd_str, "_", iana,
                ],
                None,
                std::time::Duration::from_secs(
                    maint_core::config::catalog::DEFAULT_WSL_TZ_TIMEOUT_SEC,
                ),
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
pub fn dedup_ie_proxy_override(hkcu: &RegKey) -> bool {
    if let Ok(ie) = hkcu.open_subkey_with_flags(
        crate::constants::REG_INTERNET_SETTINGS_SUBKEY,
        KEY_READ | KEY_WRITE,
    ) && let Ok(po) = ie.get_value::<String, _>("ProxyOverride")
    {
        let dedup = dedup_semicolon_list(&po);
        if !dedup.is_empty() && dedup != po && ie.set_value("ProxyOverride", &dedup).is_ok() {
            return true;
        }
    }
    false
}

pub fn plan_curlrc_write(existing: Option<&str>, want: &str) -> (bool, bool) {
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

pub fn teardown_stale_upstream_port(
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
                cleaned.removed_env_vars,
                cleaned.removed_curlrc_files,
                cleaned.cleared_wininet_proxy
            ),
        );
    }
}

pub struct ProxyStateCtx<'a> {
    pub enable: bool,
    pub upstream_port: u16,
    pub wsl_proxy_script: &'a str,
    pub no_proxy: &'a str,
    pub log_path: &'a Path,
    pub cascade_state_path: &'a Path,
}

/// Apply or tear down loopback proxy cascade environment variables, `.curlrc`/`_curlrc`, and state marker.
pub fn apply_user_proxy_state(ctx: ProxyStateCtx<'_>) {
    apply_user_proxy_state_with_opts(ctx, "--use-env-proxy", &[".curlrc", "_curlrc"]);
}

/// Apply or tear down loopback proxy cascade with configured `NODE_OPTIONS` and curlrc target names.
pub fn apply_user_proxy_state_with_opts(
    ctx: ProxyStateCtx<'_>,
    node_options_val: &str,
    curlrc_files: &[&str],
) {
    let enable = ctx.enable && ctx.upstream_port > 0;
    let upstream_port = ctx.upstream_port;
    let wsl_proxy_script = ctx.wsl_proxy_script;
    let log_path = ctx.log_path;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let proxy_url = format!(
        "http://{}:{upstream_port}",
        maint_core::config::catalog::LOOPBACK_IPV4
    );
    let mut env_changed = false;
    let mut inet_changed = false;
    let mut curlrc_changed = false;
    let mut cleanup_inet_broadcasted = false;

    if enable {
        let node_opts = if node_options_val.trim().is_empty() {
            "--use-env-proxy"
        } else {
            node_options_val.trim()
        };
        if let Ok((env_k, _)) = hkcu.create_subkey_with_flags(
            crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY,
            KEY_READ | KEY_WRITE,
        ) {
            for (k, v) in [
                ("HTTP_PROXY", proxy_url.as_str()),
                ("HTTPS_PROXY", proxy_url.as_str()),
                ("ALL_PROXY", proxy_url.as_str()),
                ("NO_PROXY", ctx.no_proxy),
                ("NODE_OPTIONS", node_opts),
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
        inet_changed |= dedup_ie_proxy_override(&hkcu);
        if let Ok(home) = std::env::var("USERPROFILE") {
            let home_p = PathBuf::from(home);
            let want = format!("proxy = \"{proxy_url}\"\n");
            let rc_targets: &[&str] = if curlrc_files.is_empty() {
                &[".curlrc", "_curlrc"]
            } else {
                curlrc_files
            };
            for fname in rc_targets {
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
                        &format!(
                            "Cascade UP: preserved custom user {fname} (non-managed directives present)"
                        ),
                    );
                }
            }
        }
    } else {
        let override_changed = dedup_ie_proxy_override(&hkcu);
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
        if let Some(old_p) = recorded_port
            && upstream_port > 0
            && old_p != upstream_port
        {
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

    if enable && env_changed {
        broadcast_setting_change("Environment");
    }
    if inet_changed && (enable || !cleanup_inet_broadcasted) {
        notify_wininet_proxy_changed();
    }
    if env_changed || inet_changed || curlrc_changed {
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

pub fn emit_user_transition_event(
    main_dir: &Path,
    out_dir: &Path,
    event: &str,
    level: LogLevel,
    message: &str,
    data: Option<Value>,
) {
    let op_id = new_op_id("usr");
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maintd-user",
        event,
        message,
        level,
        op_id: &op_id,
        data: data.as_ref(),
    });
}
