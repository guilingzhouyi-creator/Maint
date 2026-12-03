use super::runner::AuditScope;
use crate::charts::val_f64;
use chrono::{DateTime, Utc};
use maint_core::config::{or_pos_f64, Policy};
use maint_core::math::round_n;
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, query_cpu_hardware_info, query_os_memory_quick, snapshot_processes,
    CpuHwInfo, MemCacheDelta, OsMemoryQuick, PdhSampler, PerfSnapshot, WinProcessInfo,
};
use maint_win32::nvml::{query_nvidia_nvml, NvidiaTelemetry};
use maint_win32::query_video_adapters_fast;
use maint_win32::sys_info::{
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
};
use maint_win32::wmi_storage::{
    query_physical_disks_health, PhysicalDiskHealth, VideoAdapterStatus,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Raw + sampled hardware and PDH counter snapshot collected concurrently.
pub(super) struct HardwareSample {
    pub procs: Vec<WinProcessInfo>,
    pub cpu_hw: CpuHwInfo,
    pub adapters_v: Vec<VideoAdapterStatus>,
    pub phys_disks: Vec<PhysicalDiskHealth>,
    pub nv: Option<NvidiaTelemetry>,
    pub metrics: CpuDiskMetrics,
    pub os_mem: OsMemoryQuick,
    pub boot_utc: DateTime<Utc>,
    pub up_hr: f64,
    pub pf_used_mb: u64,
    pub pf_peak_mb: u64,
    pub hiberboot: u32,
    pub sysmain: String,
    pub mc_delta: MemCacheDelta,
}

/// CPU, DPC/interrupt, context-switch, and disk latency summary computed from PDH deltas.
pub(super) struct CpuDiskMetrics {
    pub load_pct: f64,
    pub kernel_pct: f64,
    pub intr_pct: f64,
    pub dpc_pct: f64,
    pub q_len: i64,
    pub ctx_s: u64,
    pub cur_mhz: u32,
    pub clk_ratio: f64,
    pub max_busy: f64,
    pub max_q: u32,
    pub max_lat: f64,
}

/// Boot-window attribution, memory anomalies, and process-family rollup across live processes.
pub(super) struct ProcessTelemetrySummary {
    pub core_boot_gb: f64,
    pub early_app_gb: f64,
    pub boot_ws: f64,
    pub boot_cnt: usize,
    pub proc_priv_sum: f64,
    pub proc_ws_sum: f64,
    pub comp_mb: f64,
    pub ghost_commits: Vec<Value>,
    pub handle_leaks: Vec<Value>,
    pub rt_families: Vec<Value>,
    pub heavy_worker_families: Vec<Value>,
    pub heavy_worker_details: Vec<Value>,
    pub vmmem_priv_mb: f64,
    pub vmmem_running: bool,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
}

/// Collect live PDH baseline and WMI/NVML hardware probes concurrently during the `sample_ms` window.
struct RawProbeBundle {
    t0: Option<PerfSnapshot>,
    t1: Option<PerfSnapshot>,
    procs: Vec<WinProcessInfo>,
    cpu_hw: CpuHwInfo,
    adapters_v: Vec<VideoAdapterStatus>,
    phys_disks: Vec<PhysicalDiskHealth>,
    nv: Option<NvidiaTelemetry>,
}

pub(super) fn collect_hardware_telemetry(
    scope: AuditScope,
    is_focused_domain: bool,
    policy: &Policy,
) -> maint_core::error::Result<HardwareSample> {
    let probe = if is_focused_domain {
        let p = if scope == AuditScope::Network {
            snapshot_processes(false)
        } else {
            Vec::new()
        };
        RawProbeBundle {
            t0: None,
            t1: None,
            procs: p,
            cpu_hw: CpuHwInfo::default(),
            adapters_v: Vec::new(),
            phys_disks: Vec::new(),
            nv: None,
        }
    } else {
        sample_full_or_quick_parallel(scope == AuditScope::Full)
    };

    let os_mem = query_os_memory_quick()?;
    let (boot_utc, _up_min, up_hr) = query_os_boot_and_uptime();
    let (pf_used_mb, pf_peak_mb, hiberboot, sysmain) = if is_focused_domain {
        (0u64, 0u64, 0u32, String::new())
    } else {
        let (pu, pp) = query_pagefile_usage();
        (
            pu,
            pp,
            query_hiberboot_enabled().unwrap_or(0),
            query_sysmain_state(),
        )
    };

    let mc_delta = match (&probe.t0, &probe.t1) {
        (Some(s0), Some(s1)) => compute_mem_cache_delta(
            s0,
            s1,
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
        _ => compute_mem_cache_delta(
            &PerfSnapshot::default(),
            &PerfSnapshot::default(),
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
    };
    let metrics = compute_cpu_disk_metrics(probe.t0.as_ref(), probe.t1.as_ref(), &probe.cpu_hw);

    Ok(HardwareSample {
        procs: probe.procs,
        cpu_hw: probe.cpu_hw,
        adapters_v: probe.adapters_v,
        phys_disks: probe.phys_disks,
        nv: probe.nv,
        metrics,
        os_mem,
        boot_utc,
        up_hr,
        pf_used_mb,
        pf_peak_mb,
        hiberboot,
        sysmain,
        mc_delta,
    })
}

fn sample_full_or_quick_parallel(is_full: bool) -> RawProbeBundle {
    let sample_ms = if is_full { 2000 } else { 500 };
    let sampler = PdhSampler::open_system_monitor(true).ok();
    let t0 = sampler.as_ref().and_then(|s| s.collect().ok());
    let window_start = Instant::now();

    // Overlap process enumeration + WMI/NVML probes with the PDH delta sleep window.
    let (procs, cpu_hw, adapters_v, phys_disks, nv) = std::thread::scope(|scope| {
        let h_procs = scope.spawn(move || snapshot_processes(is_full));
        let h_cpu = scope.spawn(query_cpu_hardware_info);
        let h_vid = scope.spawn(query_video_adapters_fast);
        let h_disk = scope.spawn(query_physical_disks_health);
        let h_nv = scope.spawn(query_nvidia_nvml);
        (
            h_procs.join().unwrap_or_default(),
            h_cpu.join().unwrap_or_default(),
            h_vid.join().unwrap_or_default(),
            h_disk.join().unwrap_or_default(),
            h_nv.join().unwrap_or(None),
        )
    });

    if t0.is_some() {
        let target = Duration::from_millis(sample_ms);
        let elapsed = window_start.elapsed();
        if elapsed < target {
            std::thread::sleep(target - elapsed);
        }
    }
    let t1 = sampler.as_ref().and_then(|s| s.collect().ok());
    RawProbeBundle {
        t0,
        t1,
        procs,
        cpu_hw,
        adapters_v,
        phys_disks,
        nv,
    }
}

fn compute_cpu_disk_metrics(
    t0: Option<&PerfSnapshot>,
    t1: Option<&PerfSnapshot>,
    cpu_hw: &CpuHwInfo,
) -> CpuDiskMetrics {
    let (Some(s0), Some(s1)) = (t0, t1) else {
        return CpuDiskMetrics {
            load_pct: 0.0,
            kernel_pct: 0.0,
            intr_pct: 0.0,
            dpc_pct: 0.0,
            q_len: 0,
            ctx_s: 0,
            cur_mhz: cpu_hw.max_mhz,
            clk_ratio: round_n(
                f64::from(cpu_hw.max_mhz) / f64::from(cpu_hw.max_mhz.max(1)),
                2,
            ),
            max_busy: 0.0,
            max_q: 0,
            max_lat: 0.0,
        };
    };
    if s1.cpu_ts_100ns <= s0.cpu_ts_100ns {
        return CpuDiskMetrics {
            load_pct: 0.0,
            kernel_pct: 0.0,
            intr_pct: 0.0,
            dpc_pct: 0.0,
            q_len: 0,
            ctx_s: 0,
            cur_mhz: cpu_hw.max_mhz,
            clk_ratio: 1.0,
            max_busy: 0.0,
            max_q: 0,
            max_lat: 0.0,
        };
    }

    let dt_100ns = (s1.cpu_ts_100ns - s0.cpu_ts_100ns) as f64;
    let dt_s = dt_100ns / 10_000_000.0;
    let load_pct = round_n(
        (100.0 * (1.0 - (s1.proc_time - s0.proc_time).max(0) as f64 / dt_100ns)).clamp(0.0, 100.0),
        1,
    );
    let kernel_pct = round_n(
        ((s1.priv_time - s0.priv_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let intr_pct = round_n(
        ((s1.int_time - s0.int_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let dpc_pct = round_n(
        ((s1.dpc_time - s0.dpc_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let perf_b = (s1.proc_perf_base - s0.proc_perf_base).max(0) as f64;
    let perf_n = (s1.proc_perf - s0.proc_perf).max(0) as f64;
    let cur_mhz = if perf_b > 0.0 {
        ((perf_n / perf_b / 100.0) * f64::from(cpu_hw.max_mhz)) as u32
    } else {
        cpu_hw.max_mhz
    };
    let ctx_s =
        ((s1.ctx_switches.max(s0.ctx_switches) - s0.ctx_switches) as f64 / dt_s.max(0.05)) as u64;

    let mut max_busy = 0.0_f64;
    let mut max_q = 0u32;
    let mut max_lat = 0.0_f64;
    for (dname, d1) in &s1.disks {
        if let Some(d0) = s0.disks.get(dname) {
            let d_ts = d1.ts_100ns.saturating_sub(d0.ts_100ns) as f64;
            if d_ts > 0.0 {
                let idle_d = (d1.idle_100ns - d0.idle_100ns).max(0) as f64;
                let busy = round_n((100.0 * (1.0 - idle_d / d_ts)).clamp(0.0, 100.0), 1);
                max_busy = max_busy.max(busy);
            }
            let rb = (d1.avg_read_base - d0.avg_read_base).max(0) as f64;
            let wb = (d1.avg_write_base - d0.avg_write_base).max(0) as f64;
            let r_ms = if rb > 0.0 {
                (d1.avg_read_ticks - d0.avg_read_ticks).max(0) as f64 / rb / 10_000.0
            } else {
                0.0
            };
            let w_ms = if wb > 0.0 {
                (d1.avg_write_ticks - d0.avg_write_ticks).max(0) as f64 / wb / 10_000.0
            } else {
                0.0
            };
            max_lat = max_lat.max(round_n(r_ms.max(w_ms), 2));
        }
        max_q = max_q.max(d1.queue_len.max(0) as u32);
    }

    CpuDiskMetrics {
        load_pct,
        kernel_pct,
        intr_pct,
        dpc_pct,
        q_len: s1.proc_queue_len.max(0),
        ctx_s,
        cur_mhz,
        clk_ratio: round_n(f64::from(cur_mhz) / f64::from(cpu_hw.max_mhz.max(1)), 2),
        max_busy,
        max_q,
        max_lat,
    }
}

/// Attribute live processes to boot phases, ghost commits, handle leaks, and runtime families.
pub(super) fn summarize_process_telemetry(
    procs: &[WinProcessInfo],
    boot_utc: DateTime<Utc>,
    policy: &Policy,
) -> ProcessTelemetrySummary {
    let core_win = or_pos_f64(policy.thresholds.m6_core_window_minutes, 1.5);
    let boot_win = or_pos_f64(policy.thresholds.m6_boot_window_minutes, 5.0);
    let mut core_priv = 0.0_f64;
    let mut early_priv = 0.0_f64;
    let mut boot_ws = 0.0_f64;
    let mut boot_cnt = 0usize;
    let mut proc_priv_sum = 0.0_f64;
    let mut proc_ws_sum = 0.0_f64;
    let mut comp_mb = 0.0_f64;
    let mut ghost_commits: Vec<Value> = Vec::new();
    let mut handle_leaks: Vec<Value> = Vec::new();
    let mut fam_priv: HashMap<String, (usize, f64, f64, f64, u32)> = HashMap::new();
    let proc_parent_map: HashMap<u32, (u32, &str)> = procs
        .iter()
        .map(|p| (p.pid, (p.ppid, p.name.trim_end_matches(".exe"))))
        .collect();
    let summarize_proc_attr =
        |p: &WinProcessInfo| -> (Option<String>, Option<String>, Option<String>) {
            let cur_stem = p.name.trim_end_matches(".exe");
            let parent_name = proc_parent_map.get(&p.ppid).map(|(_, nm)| (*nm).to_owned());
            let mut anc_pid = p.ppid;
            let mut root_host: Option<String> = None;
            for _ in 0..5 {
                let Some(&(next_ppid, nm)) = proc_parent_map.get(&anc_pid) else {
                    break;
                };
                if !nm.eq_ignore_ascii_case(cur_stem) {
                    root_host = Some(format!("{nm}#{anc_pid}"));
                    break;
                }
                if next_ppid == 0 || next_ppid == anc_pid {
                    break;
                }
                anc_pid = next_ppid;
            }
            let cmd_sum = maint_win32::memory_pdh::query_process_command_line(p.pid).map(|raw| {
                let red = maint_core::redaction::redact_text(&raw);
                if red.chars().count() > 220 {
                    let mut s: String = red.chars().take(217).collect();
                    s.push_str("...");
                    s
                } else {
                    red
                }
            });
            (parent_name, root_host, cmd_sum)
        };
    let mut heavy_worker_cands: Vec<&WinProcessInfo> = Vec::new();
    let mut vmmem_priv_mb = 0.0_f64;
    let mut vmmem_running = false;
    let mut mcp_cnt = 0usize;
    let mut llm_cnt = 0usize;

    let static_names: HashSet<String> = policy
        .runtime_monitoring
        .static_reserver_names
        .iter()
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .trim_end_matches(".exe")
                .to_owned()
        })
        .collect();

    for p in procs {
        proc_priv_sum += p.private_mb;
        proc_ws_sum += p.working_set_mb;
        if p.name_lower.starts_with("memory compression") {
            comp_mb = round_n(p.working_set_mb, 1);
        }
        let f_name = crate::shared::classify_process_family_with(&p.name, &policy.process_families)
            .to_owned();
        let ent = fam_priv.entry(f_name).or_insert((0, 0.0, 0.0, 0.0, 0));
        ent.0 += 1;
        ent.1 += p.private_mb;
        ent.2 += p.working_set_mb;
        ent.3 += p.peak_ws_mb;
        ent.4 = ent.4.saturating_add(p.handle_count);

        if p.create_filetime_100ns > 0 {
            let dt = crate::charts::filetime_to_utc(p.create_filetime_100ns);
            let off_min = (dt - boot_utc).num_seconds() as f64 / 60.0;
            if (-1.0..=boot_win).contains(&off_min) {
                boot_cnt += 1;
                boot_ws += p.working_set_mb;
                if off_min <= core_win {
                    core_priv += p.private_mb;
                } else {
                    early_priv += p.private_mb;
                }
            }
        }
        let ratio = if p.peak_ws_mb > 1.0 {
            p.private_mb / p.peak_ws_mb
        } else {
            1.0
        };
        let base_lower = p.name_lower.trim_end_matches(".exe");
        let is_static = static_names.contains(base_lower)
            || static_names.contains(&p.name_lower)
            || base_lower.contains("pf-serve")
            || base_lower.contains("dwm");
        if !is_static
            && p.private_mb >= policy.thresholds.m6_ghost_commit_min_mb.max(300.0)
            && ratio >= policy.thresholds.m6_ghost_commit_ratio.max(3.2)
        {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(p);
            ghost_commits.push(json!({
                "pid": p.pid,
                "ppid": p.ppid,
                "parentName": parent_name,
                "rootHost": root_host,
                "name": p.name,
                "privMb": round_n(p.private_mb, 1),
                "ratio": round_n(ratio, 2),
                "cmdSummary": cmd_sum,
            }));
        }
        if p.private_mb >= 200.0
            && (p.name_lower.contains("msedgewebview2")
                || p.name_lower.contains("webviewhost")
                || matches!(
                    base_lower,
                    "node" | "cargo" | "rustc" | "conhost" | "python"
                ))
        {
            heavy_worker_cands.push(p);
        }
        let is_sys =
            p.name_lower == "system" || p.name_lower == "svchost" || p.name_lower == "explorer";
        let h_lim = if is_sys {
            policy.thresholds.m6_handle_warn_sys.max(15000)
        } else {
            policy.thresholds.m6_handle_warn_user.max(8000)
        };
        if p.handle_count >= h_lim {
            handle_leaks.push(json!({ "pid": p.pid, "name": p.name, "handles": p.handle_count }));
        }
        if p.name_lower.contains("vmmem") {
            vmmem_running = true;
            vmmem_priv_mb += p.private_mb;
        }
        if p.name_lower == "python" || p.name_lower == "python.exe" {
            mcp_cnt += 1;
        }
        if p.name_lower.contains("ollama") || p.name_lower.contains("llama-server") {
            llm_cnt += 1;
        }
    }

    let mut rt_families: Vec<Value> = fam_priv
        .into_iter()
        .map(|(f, (cnt, priv_m, ws_m, pk_m, h))| {
            json!({
                "family": f,
                "cnt": cnt,
                "privMb": round_n(priv_m, 1),
                "wsMb": round_n(ws_m, 1),
                "peakSumMb": round_n(pk_m, 1),
                "handles": h,
            })
        })
        .collect();
    maint_core::sort_by_f64_key(&mut rt_families, true, |v| {
        val_f64(v, "privMb").unwrap_or(0.0)
    });
    let dup_min = or_pos_f64(policy.thresholds.m6_dup_worker_min_mb, 500.0);
    let dup_fail = or_pos_f64(policy.thresholds.m6_dup_worker_fail_mb, 1500.0);
    let mut heavy_worker_families: Vec<Value> = rt_families
        .iter()
        .filter_map(|v| {
            let cnt = v.get("cnt").and_then(Value::as_u64).unwrap_or(0);
            let priv_mb = val_f64(v, "privMb").unwrap_or(0.0);
            if cnt >= 2 && priv_mb >= dup_min {
                let mut obj = v.clone();
                if let Some(m) = obj.as_object_mut() {
                    m.insert("overLimit".to_owned(), json!(priv_mb >= dup_fail));
                }
                Some(obj)
            } else {
                None
            }
        })
        .collect();
    heavy_worker_families.truncate(8);
    rt_families.truncate(8);
    maint_core::sort_by_f64_key(&mut heavy_worker_cands, true, |p| p.private_mb);
    let heavy_worker_details: Vec<Value> = heavy_worker_cands
        .into_iter()
        .take(12)
        .map(|p| {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(p);
            json!({
                "pid": p.pid,
                "name": p.name,
                "privMb": round_n(p.private_mb, 1),
                "wsMb": round_n(p.working_set_mb, 1),
                "ppid": p.ppid,
                "parentName": parent_name,
                "rootHost": root_host,
                "cmdSummary": cmd_sum,
            })
        })
        .collect();

    ProcessTelemetrySummary {
        core_boot_gb: round_n(core_priv / 1024.0, 2),
        early_app_gb: round_n(early_priv / 1024.0, 2),
        boot_ws,
        boot_cnt,
        proc_priv_sum,
        proc_ws_sum,
        comp_mb,
        ghost_commits,
        handle_leaks,
        rt_families,
        heavy_worker_families,
        heavy_worker_details,
        vmmem_priv_mb,
        vmmem_running,
        mcp_cnt,
        llm_cnt,
    }
}

/// Build the `m6` memory/boot telemetry JSON object for the audit report.
pub(super) fn build_m6_value(
    hw: &HardwareSample,
    pt: &ProcessTelemetrySummary,
    total_procs: usize,
) -> Value {
    let mut m6_map = serde_json::Map::new();
    let m6_part1 = json!({
        "bootTimeUtc": hw.boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "uptimeHours": hw.up_hr,
        "totalGb": hw.os_mem.total_gb,
        "usedGb": hw.os_mem.used_gb,
        "freeGb": hw.os_mem.available_gb,
        "availableGb": hw.mc_delta.available_gb,
        "standbyGb": hw.mc_delta.standby_gb,
        "standbyCoreMb": hw.mc_delta.standby_core_mb,
        "standbySqueezed": hw.mc_delta.standby_squeezed,
        "freeZeroGb": hw.mc_delta.free_zero_gb,
        "modifiedMb": hw.mc_delta.modified_mb,
        "sysCacheMb": hw.mc_delta.sys_cache_mb,
        "compMb": pt.comp_mb,
        "pagesInputPerSec": hw.mc_delta.pages_input_per_sec,
        "pagesOutputPerSec": hw.mc_delta.pages_output_per_sec,
        "pageReadsPerSec": hw.mc_delta.page_reads_per_sec,
        "transFaultsPerSec": hw.mc_delta.trans_faults_per_sec,
        "repurposedPerSec": hw.mc_delta.repurposed_per_sec,
        "softFaultHitPct": hw.mc_delta.soft_fault_hit_pct,
        "softFaultBootPct": hw.mc_delta.soft_fault_boot_pct,
        "copyReadHitPct": hw.mc_delta.copy_read_hit_pct,
        "copyReadHitDeltaPct": hw.mc_delta.copy_read_hit_delta_pct,
        "copyReadBootPct": hw.mc_delta.copy_read_boot_pct,
        "copyReadActive": hw.mc_delta.copy_read_active,
        "copyReadOpsPerSec": hw.mc_delta.copy_read_ops_per_sec,
    });
    let m6_part2 = json!({
        "cacheRegime": hw.mc_delta.cache_regime,
        "pagefileUsedMb": hw.pf_used_mb,
        "pagefilePeakMb": hw.pf_peak_mb,
        "sysMainState": hw.sysmain,
        "commitGb": hw.os_mem.commit_gb,
        "commitLimitGb": hw.os_mem.commit_limit_gb,
        "commitPct": hw.os_mem.commit_pct,
        "nonPagedGb": hw.os_mem.non_paged_gb,
        "pagedGb": hw.os_mem.paged_gb,
        "procPrivSumGb": round_n(pt.proc_priv_sum / 1024.0, 2),
        "procWsSumGb": round_n(pt.proc_ws_sum / 1024.0, 2),
        "hiberbootEnabled": hw.hiberboot,
        "totalProcs": total_procs,
        "bootWinProcs": pt.boot_cnt,
        "coreBootPrivGb": pt.core_boot_gb,
        "earlyAppPrivGb": pt.early_app_gb,
        "bootWinPrivGb": round_n(pt.core_boot_gb + pt.early_app_gb, 2),
        "bootWinWsGb": round_n(pt.boot_ws / 1024.0, 2),
        "runtimeTopFamilies": pt.rt_families,
        "heavyWorkerFamilies": pt.heavy_worker_families,
        "heavyWorkerDetails": pt.heavy_worker_details,
        "ghostCommits": pt.ghost_commits,
        "handleLeaks": pt.handle_leaks,
        "healthy": true,
    });
    for part in [m6_part1, m6_part2] {
        if let Value::Object(obj) = part {
            m6_map.extend(obj);
        }
    }
    Value::Object(m6_map)
}
