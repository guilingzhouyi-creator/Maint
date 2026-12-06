//! Hardware-safe compute scheduler: bounds Rayon concurrency, toggles background thread I/O mode,
//! and enforces AC/battery, fullscreen, and NVMe thermal deferrals.

use maint_core::config::HardwareGuardCfg;
use maint_win32::{
    query_max_nvme_temp_c_cached, query_power_and_idle_status, set_global_simd_mode,
    snapshot_process_names, update_win32_scan_hints, BackgroundThreadPriorityGuard,
    PowerAndIdleStatus,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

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

static ACTIVE_SCAN_THREADS: AtomicUsize = AtomicUsize::new(4);
static ACTIVE_BG_PRIORITY: AtomicBool = AtomicBool::new(true);

#[must_use]
pub fn active_guard_pool_hints() -> (usize, bool) {
    (
        ACTIVE_SCAN_THREADS.load(Ordering::Relaxed).max(1),
        ACTIVE_BG_PRIORITY.load(Ordering::Relaxed),
    )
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
    set_global_simd_mode(&cfg.simd_mode);
    let pwr = query_power_and_idle_status();
    let nvme_max_c = if cfg.enabled
        && !force_ignore
        && cfg.nvme_temp_throttle_c > 0
        && mode == HardwareGuardMode::FullThermal
    {
        query_max_nvme_temp_c_cached(cfg.nvme_temp_cache_ttl_sec)
    } else {
        None
    };
    let active_build = if cfg.enabled
        && !force_ignore
        && cfg.defer_autogc_on_active_build
        && mode == HardwareGuardMode::FullThermal
    {
        let procs = snapshot_process_names();
        is_active_build_workload(&procs)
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
    ACTIVE_SCAN_THREADS.store(eval.effective_threads, Ordering::Relaxed);
    ACTIVE_BG_PRIORITY.store(eval.background_io_priority, Ordering::Relaxed);
    update_win32_scan_hints(eval.effective_threads, eval.background_io_priority);
    eval
}

#[inline]
fn is_build_tool_name(name_lower: &str) -> bool {
    matches!(
        name_lower.trim_end_matches(".exe"),
        "cargo"
            | "rustc"
            | "cargo-clippy"
            | "clippy-driver"
            | "cl"
            | "link"
            | "lld-link"
            | "msbuild"
            | "ninja"
            | "vite"
            | "tsc"
            | "webpack"
    )
}

/// Return `true` when active compiler, linker, or bundler workloads are running in the foreground/background.
#[must_use]
pub fn is_active_build_workload(procs: &[maint_win32::WinProcessName]) -> bool {
    procs.iter().any(|p| is_build_tool_name(&p.name_lower))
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

type PoolCacheMap = Mutex<maint_core::FastHashMap<(usize, bool), Arc<rayon::ThreadPool>>>;

fn bounded_pools() -> &'static PoolCacheMap {
    static POOLS: OnceLock<PoolCacheMap> = OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(Default::default()))
}

/// Run parallel Rayon work inside a cached bounded worker pool (`1..=8` threads), optionally setting `THREAD_MODE_BACKGROUND_BEGIN`.
pub fn run_in_bounded_pool<R: Send>(
    threads: usize,
    bg_priority: bool,
    f: impl FnOnce() -> R + Send,
) -> R {
    let clamped = threads.clamp(1, 8);
    if clamped <= 1 {
        let _bg = BackgroundThreadPriorityGuard::enter(bg_priority);
        return f();
    }
    let cached = bounded_pools()
        .lock()
        .ok()
        .and_then(|g| g.get(&(clamped, bg_priority)).cloned());
    let pool_opt = if let Some(p) = cached {
        Some(p)
    } else {
        let mut builder = rayon::ThreadPoolBuilder::new()
            .num_threads(clamped)
            .thread_name(move |idx| format!("maint-hwg-{clamped}-{idx}"));
        if bg_priority {
            builder = builder.start_handler(|_| {
                // Keep dedicated background pool worker threads in `THREAD_MODE_BACKGROUND_BEGIN` across their lifetime.
                std::mem::forget(BackgroundThreadPriorityGuard::enter(true));
            });
        }
        builder.build().ok().map(|built| {
            let arc = Arc::new(built);
            if let Ok(mut g) = bounded_pools().lock() {
                if g.len() < 16 {
                    g.insert((clamped, bg_priority), Arc::clone(&arc));
                }
            }
            arc
        })
    };
    if let Some(pool) = pool_opt {
        pool.install(f)
    } else {
        let _bg = BackgroundThreadPriorityGuard::enter(bg_priority);
        f()
    }
}

/// Run parallel Rayon work using the most recently evaluated `HardwareGuard` pool limits (`4` threads, background I/O by default).
pub fn run_in_default_bounded_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    let (threads, bg_priority) = active_guard_pool_hints();
    run_in_bounded_pool(threads, bg_priority, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_throttles_on_battery_fullscreen_and_nvme_heat_unless_red_or_ignored() {
        let cfg = HardwareGuardCfg::default();
        let ac_ok = PowerAndIdleStatus {
            on_ac_power: true,
            battery_pct: Some(100),
            power_saver: false,
            user_idle_sec: Some(30),
            foreground_fullscreen: false,
            foreground_pid: None,
        };
        let eval_ac = decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, false, false, false);
        assert_eq!(eval_ac.effective_threads, 4);
        assert!(!eval_ac.defer_autogc);
        assert!(eval_ac.background_io_priority);

        let bat = PowerAndIdleStatus {
            on_ac_power: false,
            battery_pct: Some(62),
            ..ac_ok.clone()
        };
        let eval_bat = decide_guard_from_inputs(&cfg, &bat, Some(45), 32, false, false, false);
        assert_eq!(eval_bat.effective_threads, 2);
        assert!(eval_bat.defer_autogc);

        let eval_bat_red = decide_guard_from_inputs(&cfg, &bat, Some(45), 32, false, false, true);
        assert_eq!(eval_bat_red.effective_threads, 2);
        assert!(!eval_bat_red.defer_autogc);

        let eval_hot = decide_guard_from_inputs(&cfg, &ac_ok, Some(74), 32, false, false, false);
        assert_eq!(eval_hot.effective_threads, 1);
        assert!(eval_hot.defer_autogc);

        let eval_ignored = decide_guard_from_inputs(&cfg, &bat, Some(74), 32, true, true, false);
        assert_eq!(eval_ignored.effective_threads, 4);
        assert!(!eval_ignored.defer_autogc);
        assert!(!eval_ignored.background_io_priority);

        // Active build throttles down to 1 thread and defers AutoGC unless disk hit RED.
        let eval_build = decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, true, false, false);
        assert_eq!(eval_build.effective_threads, 1);
        assert!(eval_build.defer_autogc);
        assert!(eval_build.active_build);
        assert_eq!(
            eval_build.defer_reason.as_deref(),
            Some("active_build_workload")
        );

        let eval_build_red =
            decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, true, false, true);
        assert_eq!(eval_build_red.effective_threads, 1);
        assert!(!eval_build_red.defer_autogc);

        // Recent foreground user input throttles scan concurrency to <= 2 threads.
        let active_user = PowerAndIdleStatus {
            user_idle_sec: Some(2),
            ..ac_ok
        };
        let eval_input =
            decide_guard_from_inputs(&cfg, &active_user, Some(42), 32, false, false, false);
        assert_eq!(eval_input.effective_threads, 2);
        assert!(eval_input.active_user_input);
        assert!(!eval_input.defer_autogc);
    }
}
