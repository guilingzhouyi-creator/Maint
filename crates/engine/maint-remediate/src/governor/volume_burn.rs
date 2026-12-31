use super::runtime_guards::{GovernorOpts, GovernorState, hours_since};
#[cfg(feature = "full-scanners")]
use crate::autogc::{AutoGcOpts, run_auto_gc};
use maint_core::config::{Policy, or_pos_f64};
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::ProcessTableSoA;
use std::path::Path;

pub(super) struct VolumeBurnInput<'a> {
    pub opts: &'a GovernorOpts<'a>,
    pub policy: &'a Policy,
    pub out_dir: &'a Path,
    pub procs_soa: &'a ProcessTableSoA,
    pub fixed_vols: &'a [VolumeSpaceInfo],
    pub c_free: Option<f64>,
    pub r_free: Option<f64>,
    pub data_watermark: &'a str,
    pub defer_autogc: bool,
    pub now_iso: &'a str,
}

pub(super) fn evaluate_volume_burn_and_autogc_trigger(
    inp: &VolumeBurnInput<'_>,
    state: &mut GovernorState,
) -> bool {
    let VolumeBurnInput {
        opts,
        policy,
        out_dir,
        procs_soa,
        fixed_vols,
        c_free,
        r_free,
        data_watermark,
        defer_autogc,
        now_iso,
    } = *inp;
    let sys_drv_key = policy.resolved_system_drive();
    let update_vol_ema = |st: &mut GovernorState, key: &str, cur_free: f64| -> Option<f64> {
        match st.last_volume_free_gb.get(key).cloned() {
            Some((prev_free, prev_ts)) => {
                if let Some(dh) = hours_since(Some(prev_ts.as_str()))
                    && dh >= (10.0 / 60.0)
                {
                    let inst_burn = (((prev_free - cur_free) / dh) * 24.0).clamp(0.0, 500.0);
                    let next_ema = match st.volume_burn_emas.get(key).copied() {
                        Some(old) => 0.35 * inst_burn + 0.65 * old,
                        None => inst_burn,
                    };
                    let rounded = (next_ema * 100.0).round() / 100.0;
                    st.volume_burn_emas.insert(key.to_owned(), rounded);
                    st.last_volume_free_gb
                        .insert(key.to_owned(), (cur_free, now_iso.to_owned()));
                    return Some(rounded);
                }
                st.volume_burn_emas.get(key).copied()
            }
            None => {
                st.last_volume_free_gb
                    .insert(key.to_owned(), (cur_free, now_iso.to_owned()));
                st.volume_burn_emas.get(key).copied()
            }
        }
    };
    let c_burn_gb_day = c_free.and_then(|cf| update_vol_ema(state, &sys_drv_key, cf));
    let mut projected_data = false;
    for wd in policy.autogc.resolved_watched_data_drives() {
        if let Some(vol) = fixed_vols.iter().find(|v| {
            v.drive
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(&wd)
        }) && let (Some(gc), Some(rate)) =
            (policy.resource_gc, update_vol_ema(state, &wd, vol.free_gb))
        {
            projected_data |= gc.projects_low(
                vol.free_gb,
                policy.autogc.resolved_data_drive_yellow_gb(),
                rate,
            );
        }
    }

    if let Some(cur_r) = r_free {
        if let Some(dd_key) = policy.resolved_dev_drive_prefix() {
            let _ = update_vol_ema(state, &dd_key, cur_r);
        }
        match (
            state.last_dev_free_gb,
            hours_since(state.last_dev_free_ts_utc.as_deref()),
        ) {
            (Some(prev_r), Some(dh)) if dh >= (10.0 / 60.0) => {
                let inst_burn = (((prev_r - cur_r) / dh) * 24.0).clamp(0.0, 500.0);
                let next_ema = match state.dev_burn_ema_gb_day {
                    Some(old) => 0.35 * inst_burn + 0.65 * old,
                    None => inst_burn,
                };
                state.dev_burn_ema_gb_day = Some((next_ema * 100.0).round() / 100.0);
                state.last_dev_free_gb = Some(cur_r);
                state.last_dev_free_ts_utc = Some(now_iso.to_owned());
            }
            (None, _) => {
                state.last_dev_free_gb = Some(cur_r);
                state.last_dev_free_ts_utc = Some(now_iso.to_owned());
            }
            _ => {}
        }
    }
    let r_burn_gb_day = state.dev_burn_ema_gb_day;
    let build_busy_now = maint_observe::compute_guard::is_active_build_workload_soa(procs_soa);
    let mut auto_gc_triggered = false;
    if !opts.dry_run && policy.autogc.governor_auto_trigger && !defer_autogc {
        let c_free_val = c_free.unwrap_or(999.0);
        let r_size_opt = if policy.autogc.normalized_watermark_mode() == "pct" {
            policy.resolved_dev_drive_prefix().and_then(|dd| {
                let want = dd.trim_end_matches(['\\', '/']);
                fixed_vols
                    .iter()
                    .find(|v| {
                        v.drive
                            .trim_end_matches(['\\', '/'])
                            .eq_ignore_ascii_case(want)
                    })
                    .map(|v| v.size_gb)
            })
        } else {
            None
        };
        let r_yellow_gb = if policy.autogc.normalized_watermark_mode() == "pct" {
            if let Some(sz) = r_size_opt.filter(|&s| s > 0.0) {
                sz * (policy.autogc.resolved_watermark_yellow_pct() / 100.0)
            } else {
                policy.autogc.resolved_watermark_yellow_gb()
            }
        } else {
            policy.autogc.resolved_watermark_yellow_gb()
        };
        let r_yellow_lim = or_pos_f64(policy.autogc.auto_prune_dev_drive_below_gb, r_yellow_gb);
        let r_below_yellow =
            maint_observe::json_extract::evaluate_dev_watermark(r_free, r_size_opt, &policy.autogc)
                != "GREEN"
                || r_free.is_some_and(|r| r < r_yellow_lim);
        let r_burn_projected = match (r_free, r_burn_gb_day) {
            (Some(r), Some(burn)) if burn >= 12.0 => ((r - r_yellow_lim).max(0.0) / burn) <= 0.5,
            _ => false,
        };
        let c_healthy = policy.thresholds.resolved_system_volume_free_healthy_gib();
        let c_burn_projected = match (c_free, c_burn_gb_day) {
            (Some(cf), Some(burn)) if burn >= 8.0 => ((cf - c_healthy).max(0.0) / burn) <= 0.5,
            _ => false,
        };
        let r_trig = r_below_yellow || r_burn_projected;
        let c_trig = c_free_val < c_healthy || c_burn_projected;
        // Forecast alone may only schedule the data-cache zone.
        let forecast_only = projected_data && data_watermark == "GREEN" && !r_trig && !c_trig;
        let data_trig = data_watermark != "GREEN" || forecast_only;
        let is_red_emergency =
            maint_observe::json_extract::evaluate_dev_watermark(r_free, r_size_opt, &policy.autogc)
                == "RED"
                || c_free_val < policy.thresholds.resolved_system_volume_free_critical_gib()
                || data_watermark == "RED";
        let cool_h = if r_trig || data_trig {
            policy.autogc.resolved_gov_dev_yellow_cooldown_hours()
        } else {
            policy.autogc.resolved_gov_system_low_cooldown_hours()
        };
        let cooled = hours_since(state.last_auto_gc_utc.as_deref()).is_none_or(|h| h >= cool_h);
        if (r_trig || c_trig || data_trig) && cooled && (!build_busy_now || is_red_emergency) {
            let proactive_dev_only = r_burn_projected && !r_below_yellow && !c_trig && !data_trig;
            let data_only = data_trig && !r_trig && !c_trig;
            #[cfg(feature = "full-scanners")]
            {
                let mut ag_opts = AutoGcOpts::new(opts.main_dir);
                ag_opts.out_dir_override = Some(out_dir);
                ag_opts.auto_safe_tier1 = true;
                ag_opts.include_git = !data_only && policy.autogc.git_gc.enabled;
                ag_opts.auto_compact_cold = !proactive_dev_only && !forecast_only;
                ag_opts.interleaved = !r_below_yellow && !proactive_dev_only && !data_only;
                if proactive_dev_only {
                    ag_opts.only_zones = vec![maint_observe::scan_zones::ScanZone::DevDrive];
                } else if data_only {
                    ag_opts.only_zones = vec![maint_observe::scan_zones::ScanZone::CachesBlindspot];
                }
                let _ = run_auto_gc(&ag_opts);
            }
            #[cfg(not(feature = "full-scanners"))]
            {
                if let Some(maint_exe) = std::env::current_exe()
                    .ok()
                    .and_then(|p| {
                        p.parent()
                            .map(|d| d.join(maint_core::config::catalog::BIN_MAINT_EXE))
                    })
                    .filter(|p| p.is_file())
                {
                    let mut cmd = maint_win32::os_env::hidden_command(&maint_exe);
                    cmd.arg("--home")
                        .arg(opts.main_dir)
                        .arg("--out")
                        .arg(out_dir)
                        .arg("autogc")
                        .arg("--auto-safe-tier1")
                        .arg("--quiet");
                    if !proactive_dev_only && !forecast_only {
                        cmd.arg("--auto-compact-cold");
                    }
                    if !data_only && policy.autogc.git_gc.enabled {
                        cmd.arg("--include-git");
                    }
                    if !r_below_yellow && !proactive_dev_only && !data_only {
                        cmd.arg("--interleaved");
                    }
                    if proactive_dev_only {
                        cmd.args(["--only-zones", maint_core::rules::ZONE_DEV_DRIVE]);
                    } else if data_only {
                        cmd.args(["--only-zones", maint_core::rules::ZONE_CACHES_BLINDSPOT]);
                    }
                    let _ = cmd
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
            }
            state.last_auto_gc_utc = Some(now_iso.to_owned());
            auto_gc_triggered = true;
        }
    }
    auto_gc_triggered
}
