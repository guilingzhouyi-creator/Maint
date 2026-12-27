//! Hardware-safe compute scheduler: bounds Rayon concurrency, toggles background thread I/O mode,
//! and enforces AC/battery, fullscreen, and NVMe thermal deferrals.

use maint_core::config::HardwareGuardCfg;
use maint_win32::{
    PowerAndIdleStatus, query_max_nvme_temp_c_cached_with_allowlist, query_power_and_idle_status,
    set_global_simd_mode, snapshot_processes_soa, update_win32_scan_hints,
};

#[derive(Debug, Clone)]
pub struct HardwareGuardEval {
    pub effective_threads: usize,
    pub background_io_priority: bool,
    pub defer_autogc: bool,
    pub defer_reason: Option<String>,
    pub throttled_reason: Option<String>,
    pub nvme_max_c: Option<i64>,
    pub on_ac_power: bool,
    pub power_saver: bool,
    pub fullscreen: bool,
    pub active_build: bool,
    pub active_user_input: bool,
}

#[must_use]
pub fn decide_guard_from_inputs(
    cfg: &HardwareGuardCfg,
    pwr: &PowerAndIdleStatus,
    nvme_max_c: Option<i64>,
    logical_cores: usize,
    active_build: bool,
    force_ignore: bool,
    is_emergency_red: bool,
) -> HardwareGuardEval {
    let hw_ceiling = (logical_cores / 2).clamp(1, 8);
    let max_threads = cfg.max_scan_threads.max(1).min(hw_ceiling);
    let bat_threads = cfg.battery_scan_threads.clamp(1, max_threads);
    let build_threads = cfg.active_build_scan_threads.clamp(1, max_threads);

    if !cfg.enabled || force_ignore {
        return HardwareGuardEval {
            effective_threads: max_threads,
            background_io_priority: cfg.background_io_priority && !force_ignore,
            defer_autogc: false,
            defer_reason: None,
            throttled_reason: None,
            nvme_max_c,
            on_ac_power: pwr.on_ac_power,
            power_saver: pwr.power_saver,
            fullscreen: pwr.foreground_fullscreen,
            active_build: false,
            active_user_input: false,
        };
    }

    let on_battery_or_saver = !pwr.on_ac_power || pwr.power_saver;
    let nvme_over_defer = nvme_max_c.is_some_and(|t| t >= cfg.nvme_temp_defer_c);
    let nvme_over_throttle = nvme_max_c.is_some_and(|t| t >= cfg.nvme_temp_throttle_c);
    let active_user_input = cfg.active_input_throttle_sec > 0
        && pwr
            .user_idle_sec
            .is_some_and(|idle| idle <= cfg.active_input_throttle_sec);
    let build_yielding = cfg.defer_autogc_on_active_build && active_build;

    let mut eff_threads = max_threads;
    let mut throttles = Vec::new();
    if on_battery_or_saver {
        eff_threads = eff_threads.min(bat_threads);
        throttles.push(if pwr.power_saver {
            "power_saver"
        } else {
            "battery"
        });
    }
    if pwr.foreground_fullscreen {
        eff_threads = eff_threads.min(2);
        throttles.push("fullscreen");
    }
    if build_yielding {
        eff_threads = eff_threads.min(build_threads);
        throttles.push("active_build");
    }
    if active_user_input {
        eff_threads = eff_threads.min(2);
        throttles.push("active_input");
    }
    if nvme_over_defer {
        eff_threads = 1;
        throttles.push("nvme_hot_defer");
    } else if nvme_over_throttle {
        eff_threads = eff_threads.min(2);
        throttles.push("nvme_warm");
    }

    let mut defer_reason = None;
    let mut defer_autogc = false;
    if !is_emergency_red {
        if nvme_over_defer {
            defer_autogc = true;
            defer_reason = Some(format!(
                "nvme_thermal_guard(max={}C>={}C)",
                nvme_max_c.unwrap_or(0),
                cfg.nvme_temp_defer_c
            ));
        } else if cfg.defer_autogc_on_battery && on_battery_or_saver {
            defer_autogc = true;
            defer_reason = Some(if pwr.power_saver {
                "power_saver_active".to_owned()
            } else {
                format!("on_battery(pct={:?})", pwr.battery_pct)
            });
        } else if cfg.defer_autogc_on_fullscreen && pwr.foreground_fullscreen {
            defer_autogc = true;
            defer_reason = Some("foreground_fullscreen".to_owned());
        } else if build_yielding {
            defer_autogc = true;
            defer_reason = Some("active_build_workload".to_owned());
        }
    }

    HardwareGuardEval {
        effective_threads: eff_threads.max(1),
        background_io_priority: cfg.background_io_priority,
        defer_autogc,
        defer_reason,
        throttled_reason: (!throttles.is_empty()).then(|| throttles.join("+")),
        nvme_max_c,
        on_ac_power: pwr.on_ac_power,
        power_saver: pwr.power_saver,
        fullscreen: pwr.foreground_fullscreen,
        active_build: build_yielding,
        active_user_input,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareGuardMode {
    /// Full thermal + power + fullscreen checks (for heavy daemons, dedup, and Auto-GC).
    FullThermal,
    /// Skip cold WMI NVMe temperature queries in short-lived read-only CLI probes (`audit`, `plan`).
    ReadOnlyFast,
}

/// Evaluate live power, fullscreen, and optional cached NVMe thermal sensors, updating shared SIMD & pool limits.
#[must_use]
pub fn evaluate_hardware_guard_with_mode(
    cfg: &HardwareGuardCfg,
    force_ignore: bool,
    is_emergency_red: bool,
    mode: HardwareGuardMode,
) -> HardwareGuardEval {
    evaluate_hardware_guard_with_build(cfg, force_ignore, is_emergency_red, mode, None)
}

/// Variant of [`evaluate_hardware_guard_with_mode`] accepting a pre-computed `active_build` flag
/// so callers that already hold a process snapshot skip a redundant `NtQuerySystemInformation(5)`.
#[must_use]
pub fn evaluate_hardware_guard_with_build(
    cfg: &HardwareGuardCfg,
    force_ignore: bool,
    is_emergency_red: bool,
    mode: HardwareGuardMode,
    active_build_override: Option<bool>,
) -> HardwareGuardEval {
    set_global_simd_mode(&cfg.simd_mode);
    let pwr = query_power_and_idle_status();
    let nvme_max_c = if cfg.enabled
        && !force_ignore
        && cfg.nvme_temp_throttle_c > 0
        && mode == HardwareGuardMode::FullThermal
    {
        let temp_allowlist = cfg.resolved_storage_temp_drivers();
        query_max_nvme_temp_c_cached_with_allowlist(cfg.nvme_temp_cache_ttl_sec, &temp_allowlist)
    } else {
        None
    };
    let active_build = if let Some(known) = active_build_override {
        cfg.enabled && !force_ignore && cfg.defer_autogc_on_active_build && known
    } else if cfg.enabled
        && !force_ignore
        && cfg.defer_autogc_on_active_build
        && mode == HardwareGuardMode::FullThermal
    {
        let procs = snapshot_processes_soa();
        is_active_build_workload_soa(&procs)
    } else {
        false
    };
    let logical = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let eval = decide_guard_from_inputs(
        cfg,
        &pwr,
        nvme_max_c,
        logical,
        active_build,
        force_ignore,
        is_emergency_red,
    );
    maint_core::set_guard_pool_hints(eval.effective_threads, eval.background_io_priority);
    update_win32_scan_hints(eval.effective_threads, eval.background_io_priority);
    eval
}

#[inline]
fn is_build_tool_name(name_lower: &str) -> bool {
    let stem = name_lower.trim_end_matches(".exe");
    maint_core::config::catalog::DEFAULT_BUILD_TOOL_NAMES.contains(&stem)
}

#[inline]
#[cfg(feature = "full-scanners")]
pub fn is_rust_compiler_or_cargo(name_lower: &str) -> bool {
    matches!(
        name_lower.trim_end_matches(".exe"),
        "cargo" | "rustc" | "cargo-clippy" | "clippy-driver"
    )
}

/// Return `true` when active compiler, linker, or bundler workloads are present in [`maint_win32::ProcessTableSoA`].
#[must_use]
pub fn is_active_build_workload_soa(procs: &maint_win32::ProcessTableSoA) -> bool {
    procs
        .names_lower
        .iter()
        .any(|nm| is_build_tool_name(nm.as_str()))
}

/// Evaluate live power, fullscreen, and cached NVMe thermal sensors, updating shared SIMD & pool limits.
#[must_use]
pub fn evaluate_hardware_guard(
    cfg: &HardwareGuardCfg,
    force_ignore: bool,
    is_emergency_red: bool,
) -> HardwareGuardEval {
    evaluate_hardware_guard_with_mode(
        cfg,
        force_ignore,
        is_emergency_red,
        HardwareGuardMode::FullThermal,
    )
}
