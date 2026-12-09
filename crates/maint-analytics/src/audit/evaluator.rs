use super::rules::{severity_rank, ConstraintRegistry};
use super::runner::{AuditConstraintRow, AuditScope};
use crate::logs::LogAnalyticsReport;
use crate::memcache::BuiltMemCacheReport;
use chrono::{DateTime, Utc};
use maint_core::config::{expand_env_vars, or_pos_u32, LoggingPolicy, Policy};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::memory_pdh::{CpuHwInfo, MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Determine overall audit verdict and exit code from evaluated `CON-*` rows.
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
    pub policy: &'a Policy,
    pub main_dir: &'a Path,
    pub log_dir: &'a Path,
    pub rep_dir: &'a Path,
    pub now_utc: DateTime<Utc>,
    pub sys_drv: &'a str,
    pub c_free: f64,
    pub m2_info: Option<&'a (PathBuf, f64, f64)>,
    pub m3_used: Option<f64>,
    pub m4_dev: Option<f64>,
    pub os_mem: &'a OsMemoryQuick,
    pub hiberboot: u32,
    pub core_boot_gb: f64,
    pub early_app_gb: f64,
    pub ghost_commits: &'a [Value],
    pub handle_leaks: &'a [Value],
    pub mc_delta: &'a MemCacheDelta,
    pub proc_priv_sum: f64,
    pub mc_built: Option<&'a BuiltMemCacheReport>,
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

pub(super) fn evaluate_network_constraints<F>(nv_val: &Value, mut emit: F)
where
    F: FnMut(&str, bool, Option<&str>, String),
{
    let hygiene_ok = nv_val
        .pointer("/proxyHygiene/ok")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let hygiene_issues: Vec<&str> = nv_val
        .pointer("/proxyHygiene/issues")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let tz_conflict_active = nv_val
        .pointer("/toolchainTzProbe/baselineOverrideActive")
        .and_then(Value::as_bool)
        == Some(true)
        && nv_val
            .pointer("/toolchainTzProbe/conflictDetected")
            .and_then(Value::as_bool)
            == Some(true);
    let tz_reasons: Vec<&str> = if tz_conflict_active {
        nv_val
            .pointer("/toolchainTzProbe/conflictReasons")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let tz_ok = !tz_conflict_active;
    if nv_val.get("quickHygieneOnly").and_then(Value::as_bool) == Some(true) {
        let detail = if hygiene_ok && tz_ok {
            "proxyHygiene=OK (scope=Quick)".to_owned()
        } else if !hygiene_ok && !tz_ok {
            format!(
                "proxyHygiene=[{}] tzConflict=[{}] (scope=Quick)",
                hygiene_issues.join(", "),
                tz_reasons.join(", ")
            )
        } else if !tz_ok {
            format!(
                "proxyHygiene=OK tzConflict=[{}] (scope=Quick)",
                tz_reasons.join(", ")
            )
        } else {
            format!("proxyHygiene=[{}] (scope=Quick)", hygiene_issues.join(", "))
        };
        emit("CON-PORT-04", hygiene_ok && tz_ok, None, detail);
        return;
    }
    if nv_val.get("skipped").and_then(Value::as_bool) == Some(true) {
        let reason = nv_val
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("network profile disabled or ports.json missing");
        for id in ["CON-PORT-01", "CON-PORT-02", "CON-PORT-03"] {
            emit(id, true, None, format!("SKIPPED: {reason}"));
        }
        if hygiene_ok && tz_ok {
            emit(
                "CON-PORT-04",
                true,
                None,
                format!("SKIPPED: {reason} (proxyHygiene=OK)"),
            );
        } else {
            emit(
                "CON-PORT-04",
                false,
                None,
                format!(
                    "proxyHygiene=[{}] tzConflict=[{}] ({reason})",
                    hygiene_issues.join(", "),
                    tz_reasons.join(", ")
                ),
            );
        }
        return;
    }

    let checks_arr = nv_val
        .pointer("/verifyPorts/checks")
        .and_then(Value::as_array);
    let mut port_plan_ok = nv_val
        .pointer("/verifyPorts/failedCount")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        == 0;
    let mut excl_ok = true;
    if let Some(items) = checks_arr {
        let mut non_excl_ok = true;
        for item in items {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let ok = item.get("ok").and_then(Value::as_bool).unwrap_or(true);
            if name.contains("excluded range") || name.contains("clear of exclusions") {
                excl_ok &= ok;
            } else {
                non_excl_ok &= ok;
            }
        }
        port_plan_ok = non_excl_ok;
    }
    emit(
        "CON-PORT-01",
        port_plan_ok,
        None,
        format!("verifyPorts={port_plan_ok}"),
    );
    emit(
        "CON-PORT-02",
        excl_ok,
        None,
        format!("excludedPortRangesClear={excl_ok}"),
    );
    let wild_ok = nv_val
        .get("wildcardViolations")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    emit(
        "CON-PORT-03",
        wild_ok,
        None,
        format!("wildcardViolationsEmpty={wild_ok}"),
    );
    let proxy_on = nv_val
        .get("proxyOnline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let bridge_expected = nv_val
        .get("proxyBridgeExpected")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let pb_ok = !bridge_expected
        || !proxy_on
        || (nv_val
            .get("supervisorMutexAlive")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && nv_val
                .get("winDivertRunning")
                .and_then(Value::as_bool)
                .unwrap_or(false));
    let tz_suffix = if tz_ok {
        String::new()
    } else {
        format!(" tzConflict=[{}]", tz_reasons.join(", "))
    };
    let detail = if hygiene_ok {
        format!(
            "upstreamProxy={proxy_on} bridgeExpected={bridge_expected} supervisorAlive={} winDivert={} proxyHygiene=OK{tz_suffix}",
            nv_val["supervisorMutexAlive"], nv_val["winDivertRunning"]
        )
    } else {
        format!(
            "upstreamProxy={proxy_on} bridgeExpected={bridge_expected} supervisorAlive={} winDivert={} proxyHygiene=[{}]{tz_suffix}",
            nv_val["supervisorMutexAlive"],
            nv_val["winDivertRunning"],
            hygiene_issues.join(", ")
        )
    };
    emit("CON-PORT-04", pb_ok && hygiene_ok && tz_ok, None, detail);
}

pub(super) fn evaluate_audit_constraints(input: &AuditEvalInput<'_>) -> Vec<AuditConstraintRow> {
    let AuditEvalInput {
        registry,
        scope,
        policy,
        main_dir,
        log_dir,
        rep_dir,
        now_utc,
        sys_drv,
        c_free,
        m2_info,
        m3_used,
        m4_dev,
        os_mem,
        hiberboot,
        core_boot_gb,
        early_app_gb,
        ghost_commits,
        handle_leaks,
        mc_delta,
        proc_priv_sum,
        mc_built,
        cpu_hw,
        q_len,
        intr_pct,
        dpc_pct,
        load_pct,
        clk_ratio,
        cur_mhz,
        adapters_v,
        nv,
        phys_disks,
        volumes,
        max_busy,
        max_q,
        max_lat,
        agent_phys_gb,
        uncomp_cold_mb,
        safe_recl_mb,
        sess_v,
        procs,
        inf_health,
        cache_db_mb,
        mcp_cnt,
        llm_cnt,
        vmmem_running,
        vmmem_priv_mb,
        net_val,
        sec_val,
        ctx_val,
        log_an,
    } = *input;
    let mut constraints: Vec<AuditConstraintRow> = Vec::new();
    let mut emit = |id: &str, pass: bool, escalated_sev: Option<&str>, detail: String| {
        constraints.push(registry.resolve_row(id, pass, escalated_sev, detail));
    };

    if !matches!(
        scope,
        AuditScope::Network | AuditScope::Security | AuditScope::Context
    ) {
        let m1_healthy = policy.thresholds.resolved_m1_healthy_gb();
        let m1_full = policy.thresholds.resolved_m1_full_gb();
        let m1_ok = c_free >= m1_healthy;
        let m1_esc = (c_free < m1_full).then_some("S3_HIGH");
        let drv_tag = sys_drv.trim_end_matches(':');
        emit(
            "CON-DISK-01",
            m1_ok,
            m1_esc,
            format!("{drv_tag}_Free={c_free}GB (healthy>={m1_healthy})"),
        );

        let m2_lim = policy.thresholds.resolved_m2_healthy_gb();
        let m3_lim = policy.thresholds.resolved_m3_healthy_gb();
        let m4_lim = policy.thresholds.resolved_m4_healthy_gb();
        let m2_phys = m2_info.as_ref().map(|(_, _, ph)| *ph);
        let disk2_ok = m2_phys.is_none_or(|ph| ph <= m2_lim)
            && m3_used.is_none_or(|u| u <= m3_lim)
            && m4_dev.is_none_or(|d| d <= m4_lim);
        emit(
            "CON-DISK-02",
            disk2_ok,
            None,
            format!(
                "vhdx={}GB(<={m2_lim}), m3Wsl={}GB(<={m3_lim}), m4Dev={}GB(<={m4_lim})",
                m2_phys.map_or_else(|| "n/a".to_owned(), |v| v.to_string()),
                m3_used.map_or_else(|| "stopped".to_owned(), |v| v.to_string()),
                m4_dev.map_or_else(|| "stopped".to_owned(), |v| v.to_string())
            ),
        );

        let np_warn = policy.thresholds.resolved_m6_nonpaged_warn_gb();
        let np_high = policy.thresholds.resolved_m6_nonpaged_high_gb();
        let commit_warn = policy.thresholds.resolved_m6_commit_warn_pct();
        let np_esc = (os_mem.non_paged_gb >= np_high).then_some("S3_HIGH");
        let mem1_ok =
            os_mem.commit_pct <= commit_warn && os_mem.non_paged_gb < np_warn && hiberboot == 0;
        emit(
            "CON-MEM-01",
            mem1_ok,
            np_esc,
            format!(
                "Used={}/{}GB, Commit={}%, NonPaged={}GB, Hiberboot={hiberboot}",
                os_mem.used_gb, os_mem.total_gb, os_mem.commit_pct, os_mem.non_paged_gb
            ),
        );

        let core_win = policy.thresholds.resolved_m6_core_window_minutes();
        let core_boot_lim = policy.thresholds.resolved_m6_core_boot_priv_healthy_gb();
        let mem2_ok = core_boot_gb <= core_boot_lim;
        emit(
            "CON-MEM-02",
            mem2_ok,
            None,
            format!("CoreBoot(<={core_win}m)={core_boot_gb}GB, EarlyApp={early_app_gb}GB"),
        );

        let format_ghosts = |items: &[Value]| -> String {
            if items.is_empty() {
                return String::new();
            }
            let top: Vec<String> = items
                .iter()
                .take(2)
                .map(|g| {
                    let name = g.get("name").and_then(Value::as_str).unwrap_or("?");
                    let pid = g.get("pid").and_then(Value::as_u64).unwrap_or(0);
                    let mb = g.get("privMb").and_then(Value::as_f64).unwrap_or(0.0);
                    let ratio = g.get("ratio").and_then(Value::as_f64).unwrap_or(0.0);
                    format!("{name}({pid}:{mb:.1}MB/{ratio:.2}x)")
                })
                .collect();
            format!("[{}]", top.join(", "))
        };
        let format_leaks = |items: &[Value]| -> String {
            if items.is_empty() {
                return String::new();
            }
            let top: Vec<String> = items
                .iter()
                .take(2)
                .map(|h| {
                    let name = h.get("name").and_then(Value::as_str).unwrap_or("?");
                    let pid = h.get("pid").and_then(Value::as_u64).unwrap_or(0);
                    let handles = h.get("handles").and_then(Value::as_u64).unwrap_or(0);
                    format!("{name}({pid}:{handles})")
                })
                .collect();
            format!("[{}]", top.join(", "))
        };
        let mem3_ok = ghost_commits.is_empty() && handle_leaks.is_empty();
        emit(
            "CON-MEM-03",
            mem3_ok,
            None,
            format!(
                "Ghost={}{}, HandleLeak={}{}, Standby={}GB, ProcPriv={}GB",
                ghost_commits.len(),
                format_ghosts(ghost_commits),
                handle_leaks.len(),
                format_leaks(handle_leaks),
                mc_delta.standby_gb,
                round_n(proc_priv_sum / 1024.0, 2)
            ),
        );

        let mc_ok = mc_built.as_ref().is_none_or(|b| {
            b.analytics.verdict == "HEALTHY" || b.analytics.summary.recent_2h_thrash == 0
        });
        let ch_disp = mc_delta
            .copy_read_hit_delta_pct
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "idle".to_owned());
        emit(
            "CON-MEM-04",
            mc_ok,
            None,
            format!(
                "Regime={}, Standby={}GB, CopyHitDelta={ch_disp}",
                mc_delta.cache_regime, mc_delta.standby_gb
            ),
        );

        let q_per_core = policy.thresholds.resolved_m7_queue_per_core_warn();
        let cpu_lim = f64::from(cpu_hw.logical_procs) * q_per_core;
        let dpc_lim = policy.thresholds.resolved_m7_dpc_warn_pct();
        let cpu_warn = policy.thresholds.resolved_m7_cpu_warn_pct();
        let clk_floor = policy.thresholds.resolved_m7_clock_throttle_ratio();
        let cpu_ok = (q_len as f64) < cpu_lim
            && (intr_pct + dpc_pct) < dpc_lim
            && (load_pct < cpu_warn || clk_ratio >= clk_floor);
        emit(
            "CON-CPU-01",
            cpu_ok,
            None,
            format!(
                "Load={load_pct}%, Q={q_len}/{}T, Clk={cur_mhz}/{}MHz",
                cpu_hw.logical_procs, cpu_hw.max_mhz
            ),
        );

        let gpu_warn_c = policy.thresholds.resolved_m8_temp_warn_c();
        let gpu_high_c = policy.thresholds.resolved_m8_temp_high_c();
        let vram_warn = policy.thresholds.resolved_m8_vram_warn_pct();
        let bad_adp = adapters_v
            .iter()
            .filter(|a| !a.status.eq_ignore_ascii_case("OK"))
            .count();
        let dxgi_max_vram_pct = adapters_v
            .iter()
            .filter_map(|a| match (a.vram_used_mb, a.vram_budget_mb) {
                (Some(used), Some(budget)) if budget > 0 => {
                    Some((used as f64 / budget as f64) * 100.0)
                }
                _ => None,
            })
            .fold(None::<f64>, |acc, pct| {
                Some(acc.map_or(pct, |prev| prev.max(pct)))
            });
        let gpu_ok = bad_adp == 0
            && if let Some(n) = nv.as_ref() {
                f64::from(n.temp_c) < gpu_warn_c && n.vram_used_pct < vram_warn
            } else {
                dxgi_max_vram_pct.is_none_or(|pct| pct < vram_warn)
            };
        let gpu_esc = nv
            .as_ref()
            .is_some_and(|n| f64::from(n.temp_c) >= gpu_high_c)
            .then_some("S3_HIGH");
        let temp_disp = nv
            .as_ref()
            .map(|n| n.temp_c.to_string())
            .unwrap_or_else(|| "n/a".to_owned());
        let gpu_eng_suffix = mc_delta
            .gpu_engine_max_pct
            .map(|g| format!(", GpuEng={g:.0}%"))
            .unwrap_or_default();
        let detail = if nv.is_none() {
            if let Some(pct) = dxgi_max_vram_pct {
                format!("Temp={temp_disp}C, Vram={pct:.0}%{gpu_eng_suffix}, BadAdp={bad_adp}")
            } else {
                format!("Temp={temp_disp}C{gpu_eng_suffix}, BadAdp={bad_adp}")
            }
        } else {
            format!("Temp={temp_disp}C{gpu_eng_suffix}, BadAdp={bad_adp}")
        };
        emit("CON-GPU-01", gpu_ok, gpu_esc, detail);

        let disk_q_lim = policy.thresholds.resolved_m9_disk_queue_warn();
        let disk_lat_lim = policy.thresholds.resolved_m9_disk_latency_warn_ms();
        let disk_busy_lim = policy.thresholds.resolved_m9_disk_busy_warn_pct();
        let vol_pct_lim = policy.thresholds.resolved_m9_vol_free_warn_pct();
        let vol_gb_lim = policy.thresholds.resolved_m9_vol_free_min_gb();
        let low_vol = volumes.iter().any(|v| {
            v.size_gb > 0.0
                && (v.free_gb / v.size_gb * 100.0) < vol_pct_lim
                && v.free_gb < vol_gb_lim
        });
        let bad_disks = phys_disks
            .iter()
            .filter(|d| {
                !d.health.eq_ignore_ascii_case("Healthy")
                    || d.read_errors_uncorrected.is_some_and(|e| e > 0)
            })
            .count();
        let disk_hot_c = policy.hardware_guard.nvme_temp_defer_c.max(65);
        let max_disk_c = phys_disks.iter().filter_map(|d| d.temperature_c).max();
        let disk_thermal_bad = max_disk_c.is_some_and(|t| t >= disk_hot_c);
        let disk3_ok = bad_disks == 0
            && !disk_thermal_bad
            && !low_vol
            && max_q < disk_q_lim
            && max_lat < disk_lat_lim
            && max_busy <= disk_busy_lim;
        let disk3_esc = (bad_disks > 0).then_some("S3_HIGH");
        let temp_note = max_disk_c
            .map(|t| format!(", MaxDiskC={t}C"))
            .unwrap_or_default();
        emit(
            "CON-DISK-03",
            disk3_ok,
            disk3_esc,
            format!(
                "Phys={}/{}, MaxBusy={max_busy}%, MaxQ={max_q}, MaxLat={max_lat}ms{temp_note}, LowVol={low_vol}",
                phys_disks.len() - bad_disks,
                phys_disks.len()
            ),
        );

        let ag_disk_lim = policy
            .agent_storage_governance
            .resolved_healthy_all_agents_disk_gb();
        let ag_uncomp_lim = policy
            .agent_storage_governance
            .resolved_healthy_uncompressed_cold_mb();
        let ag_recl_lim = policy
            .agent_storage_governance
            .resolved_healthy_reclaimable_safe_mb();
        let ag_ok = agent_phys_gb.unwrap_or(0.0) <= ag_disk_lim
            && uncomp_cold_mb <= ag_uncomp_lim
            && safe_recl_mb <= ag_recl_lim;
        let phy_disp = agent_phys_gb
            .map(|g| format!("{g:.2}"))
            .unwrap_or_else(|| "n/a".to_owned());
        emit(
            "CON-AGENT-01",
            ag_ok,
            None,
            format!(
                "phy={phy_disp}GB, safeReclaim={safe_recl_mb}MB, uncompCold={uncomp_cold_mb}MB"
            ),
        );
        let dist_tot = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/distilledTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let sess_tot = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/sessionsTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let hs_roots = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/totals/highSignalRoots").and_then(Value::as_u64))
            .unwrap_or(0);
        let dm_act = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/devMemory/activeTotal").and_then(Value::as_u64))
            .unwrap_or(0);
        let dm_dbs = sess_v
            .as_ref()
            .and_then(|v| v.pointer("/devMemory/projectDbs").and_then(Value::as_array))
            .map_or(0, Vec::len);
        let ag2_ok = sess_tot == 0 || dist_tot > 0;
        emit(
            "CON-AGENT-02",
            ag2_ok,
            None,
            format!("distilled={dist_tot}/{sess_tot}, highSigRoots={hs_roots}, devMemActive={dm_act}(dbs={dm_dbs})"),
        );
        let inf_pid_file = if policy.inference_governance.pid_file.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(expand_env_vars(
                &policy.inference_governance.pid_file,
            )))
        };
        let zombie_pid = inf_pid_file
            .as_ref()
            .filter(|pf| pf.is_file())
            .and_then(|pf| fs::read_to_string(pf).ok())
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|pid| !procs.contains_pid(pid) && inf_health.is_none());
        let unload_ttl = policy.inference_governance.resolved_max_idle_unload_sec();
        let inf_stalled = inf_health.as_ref().is_some_and(|hv| {
            // INTEROP_EXTERNAL: external local inference server /health payload accepts snake_case and camelCase keys.
            let active = hv
                .get("active_requests")
                .or_else(|| hv.get("activeRequests"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            // INTEROP_EXTERNAL: external inference server loaded model list.
            let loaded = hv
                .get("loaded_models")
                .or_else(|| hv.get("loadedModels"))
                .and_then(Value::as_array)
                .map_or_else(
                    || {
                        usize::from(
                            hv.get("embed_ready")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        ) + usize::from(
                            hv.get("rerank_ready")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        )
                    },
                    Vec::len,
                );
            // INTEROP_EXTERNAL: external inference server idle duration.
            let idle_s = hv
                .get("idle_sec")
                .or_else(|| hv.get("idleSec"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            loaded > 0 && active == 0 && idle_s > unload_ttl
        });
        let inf_ok = !zombie_pid && !inf_stalled;
        emit(
            "CON-INF-01",
            inf_ok,
            None,
            format!(
                "endpointAlive={}, zombiePid={zombie_pid}, stalledUnload={inf_stalled}, cacheDb={cache_db_mb}MB, mcp={mcp_cnt}, llm={llm_cnt}",
                inf_health.is_some()
            ),
        );
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct GovWslState {
            #[serde(rename = "wslIdleStreak")]
            wsl_idle_streak: u64,
        }
        let wsl_streak = fs::read_to_string(
            log_dir.join(maint_core::config::catalog::FILE_RUNTIME_GOVERNOR_STATE_JSON),
        )
        .ok()
        .and_then(|s| serde_json::from_str::<GovWslState>(maint_core::strip_utf8_bom(&s)).ok())
        .map_or(0, |st| st.wsl_idle_streak);
        let idle_probes = or_pos_u32(policy.wsl_governor.min_consecutive_idle_probes, 3);
        let max_idle_streak = u64::from(idle_probes) * 2;
        let wsl_ok = !vmmem_running || wsl_streak < max_idle_streak;
        emit(
            "CON-WSL-01",
            wsl_ok,
            None,
            format!(
                "vmmemRunning={vmmem_running}({}MB), idleStreak={wsl_streak}/{max_idle_streak}",
                round_n(vmmem_priv_mb, 0)
            ),
        );
    }
    if let Some(nv_val) = net_val {
        evaluate_network_constraints(nv_val, &mut emit);
    }
    if let Some(sv_val) = sec_val {
        let unreg_cnt = sv_val
            .get("unregisteredHighestTasks")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let rtp_disp = sv_val
            .get("defenderRtpEnabled")
            .and_then(Value::as_bool)
            .map_or_else(|| "unknown".to_owned(), |b| b.to_string());
        emit(
            "CON-ELEV-01",
            unreg_cnt == 0,
            None,
            format!("unregisteredHighest={unreg_cnt}, defenderRtp={rtp_disp}"),
        );
        let bad_scripts = sv_val
            .get("adminScriptsBad")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let tmp_left = sv_val
            .get("tempUacLeftovers")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        emit(
            "CON-ELEV-02",
            bad_scripts == 0 && tmp_left == 0,
            None,
            format!("adminScriptsBad={bad_scripts}, tempUacLeftovers={tmp_left}"),
        );
    }
    let inc_cnt = log_an.recent_incidents.len();
    if scope == AuditScope::Full {
        use maint_core::config::catalog::{
            FILE_AUDIT_LATEST_PREFIX, FILE_AUDIT_LOG, FILE_AUTOGC_LATEST_PREFIX,
            FILE_BOOT_OPT_BACKUP_PREFIX, FILE_DEVDRIVE_SETUP_LOG, FILE_MAINTENANCE_LOG,
        };
        let warn_days =
            LoggingPolicy::load_or_default(main_dir).resolved_uncompressed_log_warn_days();
        let cut_warn = now_utc - chrono::Duration::days(warn_days);
        let stale_unc: usize = [log_dir, rep_dir]
            .into_iter()
            .flat_map(|d| fs::read_dir(d).into_iter().flatten().flatten())
            .filter(|e| {
                let p = e.path();
                p.is_file()
                    && p.extension().is_some_and(|x| x == "log" || x == "md")
                    && !p.file_name().is_some_and(|n| {
                        let s = n.to_string_lossy();
                        s.starts_with(FILE_AUDIT_LATEST_PREFIX)
                            || s.starts_with(FILE_AUTOGC_LATEST_PREFIX)
                            || s.ends_with("-latest.md")
                            || s == FILE_DEVDRIVE_SETUP_LOG
                            || s == FILE_MAINTENANCE_LOG
                            || s == FILE_AUDIT_LOG
                            || s.starts_with(FILE_BOOT_OPT_BACKUP_PREFIX)
                    })
                    && e.metadata()
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| DateTime::<Utc>::from(t) < cut_warn)
            })
            .count();
        emit(
            "CON-LOG-01",
            stale_unc == 0,
            None,
            format!("uncompressedGt{warn_days}d={stale_unc}, incidentBundles={inc_cnt}"),
        );
    }
    if let Some(cv) = ctx_val {
        let rules_ok = cv.get("rulesOk").and_then(Value::as_bool).unwrap_or(false);
        emit(
            "CON-CTX-01",
            rules_ok,
            None,
            format!(
                "verdict={}, rulesOk={rules_ok}",
                cv.get("verdict").and_then(Value::as_str).unwrap_or("?")
            ),
        );
        let cache_ok = cv
            .get("contextCacheOk")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        emit(
            "CON-CTX-02",
            cache_ok,
            None,
            format!(
                "cacheHitPct30d={}%, coldSkills={}",
                cv.get("cacheHitPct30d")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                cv.get("coldSkills")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            ),
        );
    }

    constraints
}

#[cfg(test)]
mod tests {
    use super::evaluate_network_constraints;
    use serde_json::json;

    #[test]
    fn con_port_04_avoids_proxybridge_false_positive_and_surfaces_tz_conflict() {
        let eval_one = |nv: serde_json::Value| -> Vec<(String, bool, String)> {
            let mut rows: Vec<(String, bool, String)> = Vec::new();
            let mut emit = |id: &str, ok: bool, _t: Option<&str>, detail: String| {
                rows.push((id.to_owned(), ok, detail));
            };
            evaluate_network_constraints(&nv, &mut emit);
            rows
        };

        // Case 1: Generic proxy without ProxyBridge (`proxyBridgeExpected=false`) passes CON-PORT-04.
        let r1 = eval_one(json!({
            "proxyOnline": true,
            "proxyBridgeExpected": false,
            "supervisorMutexAlive": false,
            "winDivertRunning": false,
            "wildcardViolations": [],
            "proxyHygiene": { "ok": true, "issues": [] },
            "toolchainTzProbe": { "baselineOverrideActive": false, "conflictDetected": false }
        }));
        assert!(r1.iter().all(|(_, passed, _)| *passed));

        // Case 2: ProxyBridge expected (`proxyBridgeExpected=true`) with WinDivert down fails CON-PORT-04.
        let r2 = eval_one(json!({
            "proxyOnline": true,
            "proxyBridgeExpected": true,
            "supervisorMutexAlive": false,
            "winDivertRunning": false,
            "wildcardViolations": [],
            "proxyHygiene": { "ok": true, "issues": [] }
        }));
        assert!(r2
            .iter()
            .any(|(id, passed, _)| id == "CON-PORT-04" && !*passed));

        // Case 3: Active TZ override conflict fails CON-PORT-04 even in Quick hygiene mode.
        let r3 = eval_one(json!({
            "quickHygieneOnly": true,
            "proxyHygiene": { "ok": true, "issues": [] },
            "toolchainTzProbe": {
                "baselineOverrideActive": true,
                "conflictDetected": true,
                "conflictReasons": ["hkcu_env_tz_conflict(Asia/Shanghai != America/New_York)"]
            }
        }));
        let c4 = r3.iter().find(|(id, _, _)| id == "CON-PORT-04");
        assert!(c4.is_some_and(|(_, passed, detail)| !*passed && detail.contains("tzConflict=")));
    }
}
