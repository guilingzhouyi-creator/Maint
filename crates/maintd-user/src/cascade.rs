use maint_core::config::catalog::{REL_ENV_TZ_BASELINE, REL_TZ_SYNC_REQUEST};
use maint_core::config::{LocaleTriplet, ProxyTransportKind};
use maint_core::logging::{append_rotating_component_log, new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_core::sync::write_atomic_utf8;
use maint_win32::network_win::{
    broadcast_setting_change, cleanup_cascade_proxy_artifacts, notify_wininet_proxy_changed,
    parse_curlrc_loopback_proxy, probe_proxy_hygiene, read_cascade_proxy_state, socks5_http_get,
    winhttp_request, write_cascade_proxy_state, CascadeProxyState,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::reg_helpers::reg_set_str_if_diff;
use maint_win32::sync::NamedEvent;
use maint_win32::tz_lookup::{
    apply_hkcu_env_tz, apply_locale_and_geo, country_code_to_region_info,
    evaluate_tz_conflicts_for_mode, probe_toolchain_timezone, query_current_windows_tz,
    read_env_tz_baseline, read_tz_sync_request, resolve_iana_to_windows_tz,
    restore_env_tz_from_baseline, set_windows_tz, snapshot_current_env_tz_baseline,
    windows_tz_to_iana, write_env_tz_baseline, write_tz_sync_request, TzSyncRequest,
};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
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
    pub log_path: &'a Path,
    pub cascade_state_path: &'a Path,
}

/// Apply or tear down loopback proxy cascade environment variables, `.curlrc`/`_curlrc`, and state marker.
/// Timezone, Locale, GeoID, and `HKCU\Environment\TZ` lifecycle are managed separately via `EnvTzBaseline`.
pub(crate) fn apply_user_proxy_state(ctx: ProxyStateCtx<'_>) {
    let enable = ctx.enable && ctx.upstream_port > 0;
    let upstream_port = ctx.upstream_port;
    let wsl_proxy_script = ctx.wsl_proxy_script;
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

    // `cleanup_cascade_proxy_artifacts(..., dry_run = false)` already broadcasts on env/inet edits;
    // only broadcast here when `enable == true` or `ProxyOverride` changed independently.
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

/// Verified outbound exit identity returned by GeoIP probes across HTTP/SOCKS5/Direct transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExitInfo {
    pub ip: String,
    pub iana: String,
    pub country_code: Option<String>,
}

/// Hysteresis + sliding-window circuit breaker state preventing rapid timezone/locale flapping on node switches.
#[derive(Debug, Clone)]
pub(crate) struct TzSwitchStabilizer {
    stabilize_sec: u64,
    min_confirm_hits: u32,
    flap_max_switches: u32,
    flap_window_sec: u64,
    flap_cooldown_sec: u64,
    active_iana: Option<String>,
    pending_iana: Option<String>,
    pending_since_epoch: u64,
    pending_hits: u32,
    switch_timestamps: VecDeque<u64>,
    circuit_open_until_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TzSwitchDecision {
    SameAsActive,
    Stabilizing {
        target_iana: String,
        hits: u32,
        required_hits: u32,
        remaining_sec: u64,
    },
    CircuitOpen {
        target_iana: String,
        cooldown_remaining_sec: u64,
    },
    Commit(ExitInfo),
}

impl TzSwitchStabilizer {
    pub(crate) fn new(
        stabilize_sec: u64,
        min_confirm_hits: u32,
        flap_max_switches: u32,
        flap_window_sec: u64,
        flap_cooldown_sec: u64,
    ) -> Self {
        Self {
            stabilize_sec,
            min_confirm_hits: min_confirm_hits.max(1),
            flap_max_switches: flap_max_switches.max(1),
            flap_window_sec: flap_window_sec.max(10),
            flap_cooldown_sec: flap_cooldown_sec.max(10),
            active_iana: None,
            pending_iana: None,
            pending_since_epoch: 0,
            pending_hits: 0,
            switch_timestamps: VecDeque::new(),
            circuit_open_until_epoch: 0,
        }
    }

    pub(crate) fn update_tuning(
        &mut self,
        stabilize_sec: u64,
        min_confirm_hits: u32,
        flap_max_switches: u32,
        flap_window_sec: u64,
        flap_cooldown_sec: u64,
    ) {
        self.stabilize_sec = stabilize_sec;
        self.min_confirm_hits = min_confirm_hits.max(1);
        self.flap_max_switches = flap_max_switches.max(1);
        self.flap_window_sec = flap_window_sec.max(10);
        self.flap_cooldown_sec = flap_cooldown_sec.max(10);
    }

    pub(crate) fn reset(&mut self) {
        self.active_iana = None;
        self.pending_iana = None;
        self.pending_since_epoch = 0;
        self.pending_hits = 0;
    }

    #[must_use]
    pub(crate) fn active_iana(&self) -> Option<&str> {
        self.active_iana.as_deref()
    }

    pub(crate) fn observe(&mut self, now_epoch: u64, exit: &ExitInfo) -> TzSwitchDecision {
        let target = exit.iana.trim();
        let cutoff = now_epoch.saturating_sub(self.flap_window_sec);
        while self
            .switch_timestamps
            .front()
            .is_some_and(|&ts| ts < cutoff)
        {
            self.switch_timestamps.pop_front();
        }
        if self
            .active_iana
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(target))
        {
            self.pending_iana = None;
            self.pending_hits = 0;
            return TzSwitchDecision::SameAsActive;
        }
        if now_epoch < self.circuit_open_until_epoch {
            self.pending_iana = None;
            self.pending_hits = 0;
            return TzSwitchDecision::CircuitOpen {
                target_iana: target.to_owned(),
                cooldown_remaining_sec: self.circuit_open_until_epoch - now_epoch,
            };
        }
        if self
            .pending_iana
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(target))
        {
            self.pending_hits = self.pending_hits.saturating_add(1);
        } else {
            self.pending_iana = Some(target.to_owned());
            self.pending_since_epoch = now_epoch;
            self.pending_hits = 1;
        }
        let elapsed = now_epoch.saturating_sub(self.pending_since_epoch);
        if self.pending_hits < self.min_confirm_hits || elapsed < self.stabilize_sec {
            return TzSwitchDecision::Stabilizing {
                target_iana: target.to_owned(),
                hits: self.pending_hits,
                required_hits: self.min_confirm_hits,
                remaining_sec: self.stabilize_sec.saturating_sub(elapsed),
            };
        }
        if self.active_iana.is_some() {
            if self.switch_timestamps.len() >= self.flap_max_switches as usize {
                self.circuit_open_until_epoch = now_epoch.saturating_add(self.flap_cooldown_sec);
                self.pending_iana = None;
                self.pending_hits = 0;
                return TzSwitchDecision::CircuitOpen {
                    target_iana: target.to_owned(),
                    cooldown_remaining_sec: self.flap_cooldown_sec,
                };
            }
            self.switch_timestamps.push_back(now_epoch);
        }
        self.active_iana = Some(target.to_owned());
        self.pending_iana = None;
        self.pending_hits = 0;
        TzSwitchDecision::Commit(exit.clone())
    }
}

pub(crate) fn emit_user_transition_event(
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

pub(crate) struct ExitTzApplyCtx<'a> {
    pub exit: &'a ExitInfo,
    pub toolchain_tz_override: bool,
    pub dynamic_locale_from_exit: bool,
    pub locale_up: &'a LocaleTriplet,
    pub wsl_distro: Option<&'a str>,
    pub sys_tz_sync_event: &'a str,
    pub archive_dir: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub log_path: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub dry_run: bool,
}

/// Apply exit-derived OS timezone, toolchain `HKCU\Environment\TZ`, Locale/Geo, and WSL timezone after capturing baseline once.
pub(crate) fn apply_exit_timezone_and_toolchain(ctx: ExitTzApplyCtx<'_>) {
    let baseline_path = ctx.out_dir.join(REL_ENV_TZ_BASELINE);
    let tz_req_path = ctx.out_dir.join(REL_TZ_SYNC_REQUEST);

    if !ctx.dry_run {
        let mut baseline = read_env_tz_baseline(&baseline_path).unwrap_or_else(|| {
            let cur_wsl = fs::read_to_string(ctx.archive_dir.join("current-tz.iana"))
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            snapshot_current_env_tz_baseline(cur_wsl)
        });
        baseline.override_active = true;
        baseline.managed_exit_iana = Some(ctx.exit.iana.clone());
        baseline.managed_exit_country = ctx.exit.country_code.clone();
        baseline.updated_utc = now_iso_utc();
        let _ = write_env_tz_baseline(&baseline_path, &baseline);
    }

    let resolved_win_tz = resolve_iana_to_windows_tz(&ctx.exit.iana);
    if let Some(ref win_tz) = resolved_win_tz {
        let cur = query_current_windows_tz();
        if !cur.eq_ignore_ascii_case(win_tz) && !ctx.dry_run {
            let direct_ok = set_windows_tz(win_tz);
            if direct_ok {
                append_user_log(
                    ctx.log_path,
                    "INFO",
                    &format!(
                        "GeoIP exit {} ({}) -> OS timezone {cur} -> {win_tz}",
                        ctx.exit.ip, ctx.exit.iana
                    ),
                );
            } else {
                let _ = write_tz_sync_request(
                    &tz_req_path,
                    &TzSyncRequest {
                        schema: 1,
                        target_win_tz: win_tz.clone(),
                        target_iana: ctx.exit.iana.clone(),
                        reason: format!("exit_ip:{}", ctx.exit.ip),
                        requested_utc: now_iso_utc(),
                        applied_utc: None,
                        applied_ok: None,
                    },
                );
                let signaled = NamedEvent::signal_existing(ctx.sys_tz_sync_event);
                append_user_log(
                    ctx.log_path,
                    "INFO",
                    &format!(
                        "GeoIP exit {} ({}) -> delegated OS timezone {cur} -> {win_tz} to maintd-sys signaled={signaled}",
                        ctx.exit.ip, ctx.exit.iana
                    ),
                );
            }
        }
    }

    if ctx.toolchain_tz_override {
        let env_changed = apply_hkcu_env_tz(Some(&ctx.exit.iana), true, ctx.dry_run);
        if env_changed {
            append_user_log(
                ctx.log_path,
                "INFO",
                &format!("Toolchain TZ probe override -> {}", ctx.exit.iana),
            );
        }
    }

    let cc = ctx.exit.country_code.as_deref().unwrap_or("");
    let reg_spec = country_code_to_region_info(cc);
    let target_locale = if ctx.dynamic_locale_from_exit {
        reg_spec
            .map(|r| LocaleTriplet {
                locale_name: r.locale_name.to_owned(),
                s_language: r.s_language.to_owned(),
                locale_hex: r.locale_hex.to_owned(),
            })
            .unwrap_or_else(|| ctx.locale_up.clone())
    } else {
        ctx.locale_up.clone()
    };
    if !ctx.dry_run {
        let geo_id_str = reg_spec.map(|r| r.geo_nation_id.to_string());
        let s_country = reg_spec.map(|r| r.country_name);
        let _ = apply_locale_and_geo(&target_locale, s_country, geo_id_str.as_deref());
    }

    sync_wsl_timezone(
        &ctx.exit.iana,
        ctx.wsl_distro,
        ctx.archive_dir,
        ctx.log_path,
        ctx.last_file_tz,
        ctx.last_live_tz,
        ctx.dry_run,
    );
    if !ctx.dry_run {
        let msg = format!(
            "tz_commit ip={} iana={} winTz={} cc={}",
            ctx.exit.ip,
            ctx.exit.iana,
            resolved_win_tz.as_deref().unwrap_or(""),
            ctx.exit.country_code.as_deref().unwrap_or("")
        );
        emit_user_transition_event(
            ctx.main_dir,
            ctx.out_dir,
            "tz_commit",
            LogLevel::Info,
            &msg,
            Some(json!({
                "ip": ctx.exit.ip,
                "iana": ctx.exit.iana,
                "winTz": resolved_win_tz,
                "cc": ctx.exit.country_code,
                "toolchainTz": ctx.toolchain_tz_override,
                "dynamicLocale": ctx.dynamic_locale_from_exit,
            })),
        );
    }
}

pub(crate) struct TzConflictReconcileCtx<'a> {
    pub expected_exit_iana: &'a str,
    pub toolchain_tz_override: bool,
    pub wsl_distro: Option<&'a str>,
    pub sys_tz_sync_event: &'a str,
    pub archive_dir: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub log_path: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub dry_run: bool,
}

/// Layer-1 zero-cost daemon heartbeat probe checking OS TZ <-> HKCU TZ <-> WSL TZ <-> active exit IANA drift.
pub(crate) fn reconcile_toolchain_tz_conflicts(ctx: TzConflictReconcileCtx<'_>) {
    let expected_exit_iana = ctx.expected_exit_iana;
    let baseline_path = ctx.out_dir.join(REL_ENV_TZ_BASELINE);
    let wsl_file = ctx.archive_dir.join("current-tz.iana");
    let rep = probe_toolchain_timezone(
        Some(expected_exit_iana),
        Some(&baseline_path),
        Some(&wsl_file),
    );
    let exp_win = resolve_iana_to_windows_tz(expected_exit_iana);
    // Ignore inherited parent-shell `TZ` and skip HKCU TZ check when `toolchain_tz_override` is false.
    let action_conflicts = evaluate_tz_conflicts_for_mode(
        Some(expected_exit_iana),
        exp_win.as_deref(),
        &rep.os_win_tz,
        rep.os_inferred_iana.as_deref(),
        rep.hkcu_env_tz.as_deref(),
        rep.process_env_tz.as_deref(),
        rep.wsl_tz.as_deref(),
        ctx.toolchain_tz_override,
        false,
    );
    if action_conflicts.is_empty() {
        return;
    }

    let mut mutated_or_signaled = false;
    let os_win = query_current_windows_tz();
    if let Some(ref want_win) = exp_win {
        if !os_win.eq_ignore_ascii_case(want_win) && !ctx.dry_run {
            if set_windows_tz(want_win) {
                mutated_or_signaled = true;
            } else {
                let req_path = ctx.out_dir.join(REL_TZ_SYNC_REQUEST);
                let already_queued = read_tz_sync_request(&req_path).is_some_and(|r| {
                    r.applied_utc.is_none() && r.target_win_tz.eq_ignore_ascii_case(want_win)
                });
                if !already_queued {
                    let _ = write_tz_sync_request(
                        &req_path,
                        &TzSyncRequest {
                            schema: 1,
                            target_win_tz: want_win.clone(),
                            target_iana: expected_exit_iana.to_owned(),
                            reason: "drift_repair".to_owned(),
                            requested_utc: now_iso_utc(),
                            applied_utc: None,
                            applied_ok: None,
                        },
                    );
                    let _ = NamedEvent::signal_existing(ctx.sys_tz_sync_event);
                    mutated_or_signaled = true;
                }
            }
        }
    }
    if ctx.toolchain_tz_override {
        let hkcu_mismatch = rep
            .hkcu_env_tz
            .as_deref()
            .is_none_or(|tz| !tz.eq_ignore_ascii_case(expected_exit_iana));
        if hkcu_mismatch && apply_hkcu_env_tz(Some(expected_exit_iana), true, ctx.dry_run) {
            mutated_or_signaled = true;
        }
    }
    if rep
        .wsl_tz
        .as_deref()
        .is_some_and(|wtz| !wtz.eq_ignore_ascii_case(expected_exit_iana))
    {
        sync_wsl_timezone(
            expected_exit_iana,
            ctx.wsl_distro,
            ctx.archive_dir,
            ctx.log_path,
            ctx.last_file_tz,
            ctx.last_live_tz,
            ctx.dry_run,
        );
        mutated_or_signaled = true;
    }
    if mutated_or_signaled {
        let msg = format!(
            "[TOOLCHAIN_TZ_CONFLICT_REPAIRED] expected={expected_exit_iana} reasons={action_conflicts:?}"
        );
        append_user_log(ctx.log_path, "WARN", &msg);
        emit_user_transition_event(
            ctx.main_dir,
            ctx.out_dir,
            "toolchain_tz_conflict_repaired",
            LogLevel::Warn,
            &msg,
            Some(json!({
                "expected": expected_exit_iana,
                "reasons": action_conflicts,
            })),
        );
    }
}

pub(crate) struct RestoreEnvTzCtx<'a> {
    pub fallback_iana_tz: Option<&'a str>,
    pub wsl_distro: Option<&'a str>,
    pub sys_tz_sync_event: &'a str,
    pub archive_dir: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub log_path: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub dry_run: bool,
}

/// Restore original OS TZ, Locale/Geo, `HKCU\Environment\TZ`, and WSL TZ from `env-tz-baseline.json`.
pub(crate) fn restore_cascade_env_and_tz(ctx: RestoreEnvTzCtx<'_>) -> bool {
    let baseline_path = ctx.out_dir.join(REL_ENV_TZ_BASELINE);
    let Some(bl) = read_env_tz_baseline(&baseline_path) else {
        return false;
    };
    if !bl.override_active {
        return false;
    }
    let wsl_restore_iana = bl
        .original_wsl_tz
        .clone()
        .or_else(|| windows_tz_to_iana(&bl.original_win_tz))
        .or_else(|| {
            ctx.fallback_iana_tz
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    if let Some(ref iana) = wsl_restore_iana {
        sync_wsl_timezone(
            iana,
            ctx.wsl_distro,
            ctx.archive_dir,
            ctx.log_path,
            ctx.last_file_tz,
            ctx.last_live_tz,
            ctx.dry_run,
        );
    }
    if ctx.dry_run {
        return true;
    }
    let tz_req_path = ctx.out_dir.join(REL_TZ_SYNC_REQUEST);
    let restored = restore_env_tz_from_baseline(
        &baseline_path,
        Some(&tz_req_path),
        Some(ctx.sys_tz_sync_event),
    )
    .unwrap_or(false);
    let msg = format!(
        "Cascade DOWN: restored env/tz baseline winTz={} locale={} restored={restored}",
        bl.original_win_tz, bl.original_locale_name
    );
    append_user_log(ctx.log_path, "INFO", &msg);
    emit_user_transition_event(
        ctx.main_dir,
        ctx.out_dir,
        "tz_baseline_restored",
        LogLevel::Info,
        &msg,
        Some(json!({
            "winTz": bl.original_win_tz,
            "locale": bl.original_locale_name,
            "restored": restored,
        })),
    );
    restored
}

pub(crate) struct InactiveCascadeCtx<'a> {
    pub cascade_state_path: &'a Path,
    pub wsl_proxy_script: &'a str,
    pub no_proxy: &'a str,
    pub fallback_iana_tz: Option<&'a str>,
    pub wsl_distro: Option<&'a str>,
    pub sys_tz_sync_event: &'a str,
    pub force_teardown: bool,
    pub archive_dir: &'a Path,
    pub log_path: &'a Path,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub last_file_tz: &'a mut String,
    pub last_live_tz: &'a mut String,
    pub dry_run: bool,
}

/// Reconcile and remove orphaned `Cascade UP` proxy & TZ/Locale baseline artifacts whenever `network_profile` is disabled/inactive.
pub(crate) fn reconcile_inactive_cascade_state(ctx: InactiveCascadeCtx<'_>) {
    let InactiveCascadeCtx {
        cascade_state_path,
        wsl_proxy_script,
        no_proxy,
        fallback_iana_tz,
        wsl_distro,
        sys_tz_sync_event,
        force_teardown,
        archive_dir,
        log_path,
        main_dir,
        out_dir,
        last_file_tz,
        last_live_tz,
        dry_run,
    } = ctx;
    let marker = read_cascade_proxy_state(cascade_state_path);
    let marker_active = marker.as_ref().is_some_and(|m| m.cascade_owned);
    let hygiene = probe_proxy_hygiene(false, wsl_proxy_script, marker_active, None);
    let baseline_active =
        read_env_tz_baseline(&out_dir.join(REL_ENV_TZ_BASELINE)).is_some_and(|b| b.override_active);

    if baseline_active {
        let restored = restore_cascade_env_and_tz(RestoreEnvTzCtx {
            fallback_iana_tz,
            wsl_distro,
            sys_tz_sync_event,
            archive_dir,
            main_dir,
            out_dir,
            log_path,
            last_file_tz,
            last_live_tz,
            dry_run,
        });
        if restored {
            let msg = format!("[TZ_BASELINE_ORPHAN_RESTORE] dryRun={dry_run}");
            let op_id = new_op_id("tz-restore");
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(out_dir),
                main_dir,
                component: "maintd-user",
                event: "tz_baseline_orphan_restore",
                message: &msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }
    }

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

pub(crate) fn parse_geoip_json(body: &[u8]) -> Option<ExitInfo> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if let Some(st) = v.get("status").and_then(Value::as_str) {
        if st != "success" {
            return None;
        }
    }
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let ip = v
        .get("query")
        .or_else(|| v.get("ip"))
        .and_then(Value::as_str)?
        .trim();
    let iana = v
        .get("timezone")
        .and_then(|tz| tz.as_str().or_else(|| tz.get("id").and_then(Value::as_str)))?
        .trim();
    if ip.is_empty() || iana.is_empty() {
        return None;
    }
    let country_code = v
        .get("countryCode")
        .or_else(|| v.get("country_code"))
        .or_else(|| v.get("country"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);
    Some(ExitInfo {
        ip: ip.to_owned(),
        iana: iana.to_owned(),
        country_code,
    })
}

pub(crate) fn probe_exit_geoip(
    transport: ProxyTransportKind,
    proxy_host: &str,
    upstream_port: u16,
    endpoints: &[&str],
    timeout_ms: i32,
) -> Option<ExitInfo> {
    let bounded_ms = timeout_ms.max(500);
    let host_clean = if proxy_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        proxy_host.trim()
    };
    let px = (upstream_port > 0).then(|| {
        if host_clean.contains(':') {
            format!("[{host_clean}]:{upstream_port}")
        } else {
            format!("{host_clean}:{upstream_port}")
        }
    });
    // Raw TCP SOCKS5 client supports plain `http://` only; try HTTP endpoints first to avoid wasted RTT.
    let ordered: Vec<&str> = if transport == ProxyTransportKind::Socks5 {
        endpoints
            .iter()
            .copied()
            .filter(|u| u.trim().starts_with("http://"))
            .collect()
    } else {
        endpoints.to_vec()
    };
    for url in ordered {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        match transport {
            ProxyTransportKind::Socks5 if upstream_port > 0 => {
                if let Some((status, body)) =
                    socks5_http_get(host_clean, upstream_port, u, bounded_ms as u64)
                {
                    if (200..300).contains(&status) {
                        if let Some(info) = parse_geoip_json(&body) {
                            return Some(info);
                        }
                    }
                }
            }
            ProxyTransportKind::Mixed if upstream_port > 0 => {
                if let Some(ref p) = px {
                    if let Ok(resp) = winhttp_request("GET", u, Some(p), None, bounded_ms) {
                        if (200..300).contains(&resp.status) {
                            if let Some(info) = parse_geoip_json(&resp.body) {
                                return Some(info);
                            }
                        }
                    }
                }
                if u.starts_with("http://") {
                    if let Some((status, body)) =
                        socks5_http_get(host_clean, upstream_port, u, bounded_ms as u64)
                    {
                        if (200..300).contains(&status) {
                            if let Some(info) = parse_geoip_json(&body) {
                                return Some(info);
                            }
                        }
                    }
                }
            }
            ProxyTransportKind::Http if upstream_port > 0 => {
                if let Some(ref p) = px {
                    if let Ok(resp) = winhttp_request("GET", u, Some(p), None, bounded_ms) {
                        if (200..300).contains(&resp.status) {
                            if let Some(info) = parse_geoip_json(&resp.body) {
                                return Some(info);
                            }
                        }
                    }
                }
            }
            _ => {
                if let Ok(resp) = winhttp_request("GET", u, None, None, bounded_ms) {
                    if (200..300).contains(&resp.status) {
                        if let Some(info) = parse_geoip_json(&resp.body) {
                            return Some(info);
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
    use super::{
        parse_geoip_json, plan_curlrc_write, ExitInfo, TzSwitchDecision, TzSwitchStabilizer,
    };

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

    #[test]
    fn parse_geoip_json_supports_multiple_provider_schemas() {
        let ipwho = br#"{"ip":"1.2.3.4","success":true,"country_code":"JP","timezone":{"id":"Asia/Tokyo"}}"#;
        assert_eq!(
            parse_geoip_json(ipwho),
            Some(ExitInfo {
                ip: "1.2.3.4".to_owned(),
                iana: "Asia/Tokyo".to_owned(),
                country_code: Some("JP".to_owned()),
            })
        );
        let ipapi = br#"{"status":"success","query":"5.6.7.8","countryCode":"us","timezone":"America/Los_Angeles"}"#;
        assert_eq!(
            parse_geoip_json(ipapi),
            Some(ExitInfo {
                ip: "5.6.7.8".to_owned(),
                iana: "America/Los_Angeles".to_owned(),
                country_code: Some("US".to_owned()),
            })
        );
    }

    #[test]
    fn tz_switch_stabilizer_enforces_hysteresis_and_circuit_breaker() {
        let mut st = TzSwitchStabilizer::new(12, 2, 2, 180, 120);
        let jp = ExitInfo {
            ip: "1.1.1.1".to_owned(),
            iana: "Asia/Tokyo".to_owned(),
            country_code: Some("JP".to_owned()),
        };
        let us = ExitInfo {
            ip: "2.2.2.2".to_owned(),
            iana: "America/New_York".to_owned(),
            country_code: Some("US".to_owned()),
        };
        let uk = ExitInfo {
            ip: "3.3.3.3".to_owned(),
            iana: "Europe/London".to_owned(),
            country_code: Some("GB".to_owned()),
        };
        // Initial entry requires both min_confirm_hits (2) and dwell (12s)
        assert!(matches!(
            st.observe(100, &jp),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert!(matches!(
            st.observe(108, &jp),
            TzSwitchDecision::Stabilizing { hits: 2, .. }
        ));
        assert_eq!(st.observe(113, &jp), TzSwitchDecision::Commit(jp.clone()));
        assert_eq!(st.observe(120, &jp), TzSwitchDecision::SameAsActive);

        // Quick flip US -> back to JP resets US pending without switching!
        assert!(matches!(
            st.observe(130, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert_eq!(st.observe(134, &jp), TzSwitchDecision::SameAsActive);

        // Switch 1: JP -> US
        assert!(matches!(
            st.observe(140, &us),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(155, &us), TzSwitchDecision::Commit(us.clone()));

        // Switch 2: US -> UK
        assert!(matches!(
            st.observe(170, &uk),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(185, &uk), TzSwitchDecision::Commit(uk));

        // 3rd switch within 180s window trips circuit breaker after stabilization!
        assert!(matches!(
            st.observe(195, &jp),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert!(matches!(
            st.observe(210, &jp),
            TzSwitchDecision::CircuitOpen {
                cooldown_remaining_sec: 120,
                ..
            }
        ));
        // Cooldown holds until epoch 330
        assert!(matches!(
            st.observe(250, &us),
            TzSwitchDecision::CircuitOpen { .. }
        ));
        assert!(matches!(
            st.observe(340, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
    }
}
