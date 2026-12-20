use super::proxy_state::{append_user_log, emit_user_transition_event, sync_wsl_timezone};
use crate::sync::NamedEvent;
use crate::tz_lookup::{
    TzConflictInput, TzSyncRequest, apply_hkcu_env_tz, apply_locale_and_geo,
    evaluate_tz_conflicts_for_mode, probe_toolchain_timezone, query_current_windows_tz,
    read_env_tz_baseline, read_tz_sync_request, resolve_country_region_info,
    resolve_iana_to_windows_tz, restore_env_tz_from_baseline, set_windows_tz,
    snapshot_current_env_tz_baseline, windows_tz_to_iana, write_env_tz_baseline,
    write_tz_sync_request,
};
use maint_core::config::LocaleTriplet;
use maint_core::config::catalog::{FILE_CURRENT_TZ_IANA, REL_ENV_TZ_BASELINE, REL_TZ_SYNC_REQUEST};
use maint_core::logging::LogLevel;
use maint_core::{ExitInfo, now_iso_utc};
use serde_json::json;
use std::fs;
use std::path::Path;

pub struct ExitTzApplyCtx<'a> {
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
pub fn apply_exit_timezone_and_toolchain(ctx: ExitTzApplyCtx<'_>) {
    let baseline_path = ctx.out_dir.join(REL_ENV_TZ_BASELINE);
    let tz_req_path = ctx.out_dir.join(REL_TZ_SYNC_REQUEST);

    if !ctx.dry_run {
        let mut baseline = read_env_tz_baseline(&baseline_path).unwrap_or_else(|| {
            let cur_wsl = fs::read_to_string(ctx.archive_dir.join(FILE_CURRENT_TZ_IANA))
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
    let reg_spec = resolve_country_region_info(cc);
    let target_locale = if ctx.dynamic_locale_from_exit {
        reg_spec
            .as_ref()
            .map(|r| LocaleTriplet {
                locale_name: r.locale_name.clone(),
                s_language: r.s_language.clone(),
                locale_hex: r.locale_hex.clone(),
            })
            .unwrap_or_else(|| ctx.locale_up.clone())
    } else {
        ctx.locale_up.clone()
    };
    if !ctx.dry_run {
        let geo_id_str = reg_spec.as_ref().map(|r| r.geo_nation_id.to_string());
        let s_country = reg_spec.as_ref().map(|r| r.country_name.as_str());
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

pub struct TzConflictReconcileCtx<'a> {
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

/// Zero-cost daemon heartbeat probe checking OS TZ <-> HKCU TZ <-> WSL TZ <-> active exit IANA drift.
pub fn reconcile_toolchain_tz_conflicts(ctx: TzConflictReconcileCtx<'_>) {
    let expected_exit_iana = ctx.expected_exit_iana;
    let baseline_path = ctx.out_dir.join(REL_ENV_TZ_BASELINE);
    let wsl_file = ctx.archive_dir.join(FILE_CURRENT_TZ_IANA);
    let rep = probe_toolchain_timezone(
        Some(expected_exit_iana),
        Some(&baseline_path),
        Some(&wsl_file),
    );
    let exp_win = resolve_iana_to_windows_tz(expected_exit_iana);
    let action_conflicts = evaluate_tz_conflicts_for_mode(&TzConflictInput {
        expected_exit_iana: Some(expected_exit_iana),
        expected_win_tz: exp_win.as_deref(),
        os_win_tz: &rep.os_win_tz,
        os_inferred_iana: rep.os_inferred_iana.as_deref(),
        hkcu_env_tz: rep.hkcu_env_tz.as_deref(),
        process_env_tz: rep.process_env_tz.as_deref(),
        wsl_tz: rep.wsl_tz.as_deref(),
        require_hkcu_tz: ctx.toolchain_tz_override,
        include_process_env: false,
    });
    if action_conflicts.is_empty() {
        return;
    }

    let mut mutated_or_signaled = false;
    let os_win = query_current_windows_tz();
    if let Some(ref want_win) = exp_win
        && !os_win.eq_ignore_ascii_case(want_win)
        && !ctx.dry_run
    {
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

pub struct RestoreEnvTzCtx<'a> {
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
pub fn restore_cascade_env_and_tz(ctx: RestoreEnvTzCtx<'_>) -> bool {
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
