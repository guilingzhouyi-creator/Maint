mod declarative;
mod network_rules;
mod runtime_rules;

use super::hw_probe::{GhostCommitRow, HandleLeakRow};
use super::rules::{ConstraintRegistry, severity_rank};
use super::runner::{AuditConstraintRow, AuditScope};
use crate::logs::LogAnalyticsReport;
use crate::memory_file_cache::BuiltMemoryFileCacheReport;
use maint_core::Severity;
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::{CpuHwInfo, MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus};
use runtime_rules::{
    evaluate_agent_and_runtime_constraints, evaluate_logging_and_context_constraints,
    evaluate_security_constraints,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub use network_rules::evaluate_network_constraints;

/// Determine overall audit verdict and exit code from evaluated constraint rows.
#[must_use]
pub fn classify_constraints(rows: &[AuditConstraintRow]) -> (&'static str, i32) {
    let mut worst = 0u8;
    for r in rows {
        if !r.pass {
            worst = worst.max(severity_rank(&r.sev));
        }
    }
    match worst {
        4 => ("BLOCKED", 10),
        3 => ("ACTION_REQUIRED", 10),
        2 => ("ATTENTION", 10),
        _ => ("HEALTHY", 0),
    }
}

pub(super) struct AuditEvalInput<'a> {
    pub registry: &'a ConstraintRegistry,
    pub scope: AuditScope,
    pub policy: &'a maint_core::config::Policy,
    pub main_dir: &'a Path,
    pub log_dir: &'a Path,
    pub rep_dir: &'a Path,
    pub now_utc: UtcTimestamp,
    pub sys_drv: &'a str,
    pub c_free: f64,
    pub wsl_vhdx_info: Option<&'a (PathBuf, f64, f64)>,
    pub wsl_guest_used: Option<f64>,
    pub wsl_dev_used: Option<f64>,
    pub os_mem: &'a OsMemoryQuick,
    pub hiberboot: u32,
    pub core_boot_gb: f64,
    pub early_app_gb: f64,
    pub ghost_commits: &'a [GhostCommitRow],
    pub handle_leaks: &'a [HandleLeakRow],
    pub mc_delta: &'a MemCacheDelta,
    pub proc_priv_sum: f64,
    pub mc_built: Option<&'a BuiltMemoryFileCacheReport>,
    pub cpu_hw: &'a CpuHwInfo,
    pub q_len: i64,
    pub intr_pct: f64,
    pub dpc_pct: f64,
    pub load_pct: f64,
    pub clk_ratio: f64,
    pub cur_mhz: u32,
    pub adapters_v: &'a [VideoAdapterStatus],
    pub nv: Option<&'a NvidiaTelemetry>,
    pub phys_disks: &'a [PhysicalDiskHealth],
    pub volumes: &'a [VolumeSpaceInfo],
    pub max_busy: f64,
    pub max_q: u32,
    pub max_lat: f64,
    pub agent_phys_gb: Option<f64>,
    pub uncomp_cold_mb: f64,
    pub safe_recl_mb: f64,
    pub sess_v: Option<&'a Value>,
    pub procs: &'a ProcessTableSoA,
    pub inf_health: Option<&'a Value>,
    pub cache_db_mb: f64,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
    pub vmmem_running: bool,
    pub vmmem_priv_mb: f64,
    pub net_val: Option<&'a Value>,
    pub sec_val: Option<&'a Value>,
    pub ctx_val: Option<&'a Value>,
    pub log_an: &'a LogAnalyticsReport,
}

pub(super) fn evaluate_audit_constraints(input: &AuditEvalInput<'_>) -> Vec<AuditConstraintRow> {
    let mut constraints: Vec<AuditConstraintRow> = Vec::new();
    let mut emit = |id: &str, pass: bool, escalated_sev: Option<&str>, detail: String| {
        constraints.push(input.registry.resolve_row(id, pass, escalated_sev, detail));
    };

    if !matches!(
        input.scope,
        AuditScope::Network | AuditScope::Security | AuditScope::Context
    ) {
        evaluate_system_constraints(input, &mut emit);
    }
    if let Some(nv_val) = input.net_val {
        evaluate_network_constraints(nv_val, &mut emit);
    }
    if let Some(sv_val) = input.sec_val {
        evaluate_security_constraints(sv_val, &mut emit);
    }
    evaluate_logging_and_context_constraints(input, &mut emit);

    declarative::evaluate_declarative_constraints(
        input.registry.declarative_rules(),
        &declarative::DeclarativeMetricInput {
            c_free: input.c_free,
            os_mem: input.os_mem,
            mc_delta: input.mc_delta,
            ghost_count: input.ghost_commits.len(),
            handle_leak_count: input.handle_leaks.len(),
            mcp_cnt: input.mcp_cnt,
            llm_cnt: input.llm_cnt,
            vmmem_priv_mb: input.vmmem_priv_mb,
            log_an: input.log_an,
        },
        &mut constraints,
    );

    constraints
}

fn evaluate_system_constraints(
    input: &AuditEvalInput<'_>,
    emit: &mut impl FnMut(&str, bool, Option<&str>, String),
) {
    let t = &input.policy.thresholds;
    let sys_healthy = t.resolved_system_volume_free_healthy_gib();
    let sys_critical = t.resolved_system_volume_free_critical_gib();
    let sys_ok = input.c_free >= sys_healthy;
    let sys_esc = (input.c_free < sys_critical).then_some(Severity::High.as_str());
    let drv_tag = input.sys_drv.trim_end_matches(':');
    emit(
        "storage.system_volume_free",
        sys_ok,
        sys_esc,
        format!(
            "{drv_tag}_free={:.2} GiB (healthy>={sys_healthy:.1} GiB)",
            input.c_free
        ),
    );

    let vhdx_lim = t.resolved_wsl_vhdx_healthy_gib();
    let guest_lim = t.resolved_wsl_guest_healthy_gib();
    let dev_lim = t.resolved_wsl_dev_healthy_gib();
    let vhdx_phys = input.wsl_vhdx_info.as_ref().map(|(_, _, ph)| *ph);
    let wsl_ok = vhdx_phys.is_none_or(|ph| ph <= vhdx_lim)
        && input.wsl_guest_used.is_none_or(|u| u <= guest_lim)
        && input.wsl_dev_used.is_none_or(|d| d <= dev_lim);
    emit(
        "storage.wsl_footprint",
        wsl_ok,
        None,
        format!(
            "vhdx={} GiB (<={vhdx_lim}), wslGuest={}, wslDev={}",
            vhdx_phys.map_or_else(|| "n/a".to_owned(), |v| v.to_string()),
            input.wsl_guest_used.map_or_else(
                || format!("stopped (<={guest_lim} GiB)"),
                |v| format!("{v} GiB (<={guest_lim})")
            ),
            input.wsl_dev_used.map_or_else(
                || format!("stopped (<={dev_lim} GiB)"),
                |v| format!("{v} GiB (<={dev_lim})")
            )
        ),
    );

    let np_warn = t.resolved_nonpaged_pool_warn_gib();
    let np_high = t.resolved_nonpaged_pool_high_gib();
    let commit_warn = t.resolved_commit_warn_percent();
    let np_esc = (input.os_mem.non_paged_gb >= np_high).then_some(Severity::High.as_str());
    let mem1_ok = input.os_mem.commit_pct <= commit_warn
        && input.os_mem.non_paged_gb < np_warn
        && input.hiberboot == 0;
    emit(
        "memory.pool_and_commit",
        mem1_ok,
        np_esc,
        format!(
            "Used={}/{} GiB, Commit={}%, NonPaged={} GiB, Hiberboot={}",
            input.os_mem.used_gb,
            input.os_mem.total_gb,
            input.os_mem.commit_pct,
            input.os_mem.non_paged_gb,
            input.hiberboot
        ),
    );

    let core_win = t.resolved_memory_commit_window_minutes();
    let core_boot_lim = t.resolved_boot_core_priv_healthy_gib();
    let mem2_ok = input.core_boot_gb <= core_boot_lim;
    emit(
        "memory.boot_baseline",
        mem2_ok,
        None,
        format!(
            "CoreBoot(<={core_win}m)={} GiB, EarlyApp={} GiB",
            input.core_boot_gb, input.early_app_gb
        ),
    );

    let format_ghosts = |items: &[GhostCommitRow]| -> String {
        if items.is_empty() {
            return String::new();
        }
        let top: Vec<String> = items
            .iter()
            .take(2)
            .map(|g| format!("{}({}:{:.1} MiB/{:.2}x)", g.name, g.pid, g.priv_mb, g.ratio))
            .collect();
        format!("[{}]", top.join(", "))
    };
    let format_leaks = |items: &[HandleLeakRow]| -> String {
        if items.is_empty() {
            return String::new();
        }
        let top: Vec<String> = items
            .iter()
            .take(2)
            .map(|h| format!("{}({}:{})", h.name, h.pid, h.handles))
            .collect();
        format!("[{}]", top.join(", "))
    };
    let mem3_ok = input.ghost_commits.is_empty() && input.handle_leaks.is_empty();
    emit(
        "memory.process_anomalies",
        mem3_ok,
        None,
        format!(
            "Ghost={}{}, HandleLeak={}{}, Standby={} GiB, ProcPriv={} GiB",
            input.ghost_commits.len(),
            format_ghosts(input.ghost_commits),
            input.handle_leaks.len(),
            format_leaks(input.handle_leaks),
            input.mc_delta.standby_gb,
            round_n(input.proc_priv_sum / 1024.0, 2)
        ),
    );

    let mc_ok = input.mc_built.as_ref().is_none_or(|b| {
        b.analytics.verdict == "HEALTHY" || b.analytics.summary.recent_2h_thrash == 0
    });
    let ch_disp = input
        .mc_delta
        .copy_read_hit_delta_pct
        .map(|v| format!("{v:.1}%"))
        .unwrap_or_else(|| "idle".to_owned());
    emit(
        "memory.file_cache_efficiency",
        mc_ok,
        None,
        format!(
            "Regime={}, Standby={} GiB, CopyHitDelta={ch_disp}",
            input.mc_delta.cache_regime, input.mc_delta.standby_gb
        ),
    );

    evaluate_compute_and_disk_constraints(input, emit);
    evaluate_agent_and_runtime_constraints(input, emit);
}

fn evaluate_compute_and_disk_constraints(
    input: &AuditEvalInput<'_>,
    emit: &mut impl FnMut(&str, bool, Option<&str>, String),
) {
    let t = &input.policy.thresholds;
    let q_per_core = t.resolved_cpu_queue_per_core_warn();
    let cpu_lim = f64::from(input.cpu_hw.logical_procs) * q_per_core;
    let dpc_lim = t.resolved_dpc_warn_percent();
    let cpu_warn = t.resolved_cpu_warn_percent();
    let clk_floor = t.resolved_clock_throttle_ratio();
    let cpu_ok = (input.q_len as f64) < cpu_lim
        && (input.intr_pct + input.dpc_pct) < dpc_lim
        && (input.load_pct < cpu_warn || input.clk_ratio >= clk_floor);
    emit(
        "compute.cpu_pressure",
        cpu_ok,
        None,
        format!(
            "Load={}%, Q={}/{}T, Clk={}/{}MHz",
            input.load_pct,
            input.q_len,
            input.cpu_hw.logical_procs,
            input.cur_mhz,
            input.cpu_hw.max_mhz
        ),
    );

    let gpu_warn_c = t.resolved_gpu_temp_warn_celsius();
    let gpu_high_c = t.resolved_gpu_temp_high_celsius();
    let vram_warn = t.resolved_vram_warn_percent();
    let bad_adp = input
        .adapters_v
        .iter()
        .filter(|a| !a.status.eq_ignore_ascii_case("OK"))
        .count();
    let dxgi_max_vram_pct = input
        .adapters_v
        .iter()
        .filter_map(|a| match (a.vram_used_mb, a.vram_budget_mb) {
            (Some(used), Some(budget)) if budget > 0 => Some((used as f64 / budget as f64) * 100.0),
            _ => None,
        })
        .fold(None::<f64>, |acc, pct| {
            Some(acc.map_or(pct, |prev| prev.max(pct)))
        });
    let gpu_ok = bad_adp == 0
        && if let Some(n) = input.nv.as_ref() {
            f64::from(n.temp_c) < gpu_warn_c && n.vram_used_pct < vram_warn
        } else {
            dxgi_max_vram_pct.is_none_or(|pct| pct < vram_warn)
        };
    let gpu_esc = input
        .nv
        .as_ref()
        .is_some_and(|n| f64::from(n.temp_c) >= gpu_high_c)
        .then_some(Severity::High.as_str());
    let temp_disp = input
        .nv
        .as_ref()
        .map(|n| n.temp_c.to_string())
        .unwrap_or_else(|| "n/a".to_owned());
    let gpu_eng_suffix = input
        .mc_delta
        .gpu_engine_max_pct
        .map(|g| format!(", GpuEng={g:.0}%"))
        .unwrap_or_default();
    let detail = if input.nv.is_none()
        && let Some(pct) = dxgi_max_vram_pct
    {
        format!("Temp={temp_disp}C, Vram={pct:.0}%{gpu_eng_suffix}, BadAdp={bad_adp}")
    } else {
        format!("Temp={temp_disp}C{gpu_eng_suffix}, BadAdp={bad_adp}")
    };
    emit("compute.gpu_health", gpu_ok, gpu_esc, detail);

    let disk_q_lim = t.resolved_disk_queue_warn();
    let disk_lat_lim = t.resolved_disk_latency_warn_ms();
    let disk_busy_lim = t.resolved_disk_busy_warn_percent();
    let vol_pct_lim = t.resolved_volume_free_warn_percent();
    let vol_gb_lim = t.resolved_volume_free_min_gib();
    let low_vol = input.volumes.iter().any(|v| {
        v.size_gb > 0.0 && (v.free_gb / v.size_gb * 100.0) < vol_pct_lim && v.free_gb < vol_gb_lim
    });
    let bad_disks = input
        .phys_disks
        .iter()
        .filter(|d| {
            !d.health.eq_ignore_ascii_case("Healthy")
                || d.read_errors_uncorrected.is_some_and(|e| e > 0)
        })
        .count();
    let disk_hot_c = input.policy.hardware_guard.nvme_temp_defer_c;
    let max_disk_c = input
        .phys_disks
        .iter()
        .filter_map(|d| d.temperature_c)
        .max();
    let disk_thermal_bad = max_disk_c.is_some_and(|temp| temp >= disk_hot_c);
    // Physical disk health tracks hardware/controller health only; logical volume free-space
    // pressure is reported by dedicated volume watermark checks (`LowVol` remains informational).
    let disk3_ok = bad_disks == 0
        && !disk_thermal_bad
        && input.max_q < disk_q_lim
        && input.max_lat < disk_lat_lim
        && input.max_busy <= disk_busy_lim;
    let disk3_esc = (bad_disks > 0).then_some(Severity::High.as_str());
    let temp_note = max_disk_c
        .map(|temp| format!(", MaxDiskC={temp}C"))
        .unwrap_or_default();
    emit(
        "storage.physical_disk_health",
        disk3_ok,
        disk3_esc,
        format!(
            "Phys={}/{}, MaxBusy={}%, MaxQ={}, MaxLat={}ms{temp_note}, LowVol={low_vol}",
            input.phys_disks.len() - bad_disks,
            input.phys_disks.len(),
            input.max_busy,
            input.max_q,
            input.max_lat
        ),
    );
}
