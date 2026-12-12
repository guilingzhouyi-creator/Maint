use super::runner::AuditScope;
use maint_core::config::{or_pos_f64, Policy};
use maint_core::math::round_n;
use maint_core::FastHashMap;
use maint_core::FastHashSet;
use maint_core::UtcTimestamp;
use maint_win32::filesystem_ntfs::filetime_to_datetime_utc;
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, query_cpu_hardware_info, query_os_memory_quick,
    query_system_memory_lists, snapshot_processes_soa, CpuHwInfo, MemCacheDelta, OsMemoryQuick,
    PdhSampler, PerfSnapshot, ProcessTableSoA, SystemMemoryListStats,
};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::query_video_adapters_fast;
use maint_win32::sys_info::{
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
};
use maint_win32::wmi_storage::{
    query_physical_disks_health, PhysicalDiskHealth, VideoAdapterStatus,
};
use serde::Serialize;
use serde_json::Value;
use std::time::{Duration, Instant};

/// Raw + sampled hardware and PDH counter snapshot collected concurrently.
pub(super) struct HardwareSample {
    pub procs_soa: ProcessTableSoA,
    pub cpu_hw: CpuHwInfo,
    pub adapters_v: Vec<VideoAdapterStatus>,
    pub phys_disks: Vec<PhysicalDiskHealth>,
    pub nv: Option<NvidiaTelemetry>,
    pub metrics: CpuDiskMetrics,
    pub os_mem: OsMemoryQuick,
    pub mem_lists: Option<SystemMemoryListStats>,
    pub boot_utc: UtcTimestamp,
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

#[derive(Debug, Clone, Serialize)]
pub(super) struct RuntimeFamilyRow {
    pub family: String,
    pub cnt: usize,
    #[serde(rename = "privMb")]
    pub priv_mb: f64,
    #[serde(rename = "wsMb")]
    pub ws_mb: f64,
    #[serde(rename = "peakSumMb")]
    pub peak_sum_mb: f64,
    pub handles: u32,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct HeavyWorkerFamilyRow {
    pub family: String,
    pub cnt: usize,
    #[serde(rename = "privMb")]
    pub priv_mb: f64,
    #[serde(rename = "wsMb")]
    pub ws_mb: f64,
    #[serde(rename = "peakSumMb")]
    pub peak_sum_mb: f64,
    pub handles: u32,
    #[serde(rename = "overLimit")]
    pub over_limit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct HeavyWorkerDetailRow {
    pub pid: u32,
    pub name: String,
    #[serde(rename = "privMb")]
    pub priv_mb: f64,
    #[serde(rename = "wsMb")]
    pub ws_mb: f64,
    pub ppid: u32,
    #[serde(rename = "parentName")]
    pub parent_name: Option<String>,
    #[serde(rename = "rootHost")]
    pub root_host: Option<String>,
    #[serde(rename = "cmdSummary")]
    pub cmd_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GhostCommitRow {
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: Option<String>,
    pub root_host: Option<String>,
    pub name: String,
    pub priv_mb: f64,
    pub ratio: f64,
    pub cmd_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandleLeakRow {
    pub pid: u32,
    pub name: String,
    pub handles: u32,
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
    pub ghost_commits: Vec<GhostCommitRow>,
    pub handle_leaks: Vec<HandleLeakRow>,
    pub rt_families: Vec<RuntimeFamilyRow>,
    pub heavy_worker_families: Vec<HeavyWorkerFamilyRow>,
    pub heavy_worker_details: Vec<HeavyWorkerDetailRow>,
    pub vmmem_priv_mb: f64,
    pub vmmem_running: bool,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
}

/// Collect live PDH baseline and WMI/NVML hardware probes concurrently during the `sample_ms` window.
struct RawProbeBundle {
    t0: Option<PerfSnapshot>,
    t1: Option<PerfSnapshot>,
    procs_soa: ProcessTableSoA,
    cpu_hw: CpuHwInfo,
    adapters_v: Vec<VideoAdapterStatus>,
    phys_disks: Vec<PhysicalDiskHealth>,
    nv: Option<NvidiaTelemetry>,
    mem_lists: Option<SystemMemoryListStats>,
}

pub(super) fn collect_hardware_telemetry(
    scope: AuditScope,
    is_focused_domain: bool,
    policy: &Policy,
) -> maint_core::error::Result<HardwareSample> {
    let probe = if is_focused_domain {
        let p = if scope == AuditScope::Network {
            snapshot_processes_soa()
        } else {
            ProcessTableSoA::default()
        };
        RawProbeBundle {
            t0: None,
            t1: None,
            procs_soa: p,
            cpu_hw: CpuHwInfo::default(),
            adapters_v: Vec::new(),
            phys_disks: Vec::new(),
            nv: None,
            mem_lists: None,
        }
    } else {
        sample_full_or_quick_parallel(
            scope == AuditScope::Full,
            policy.thresholds.resolved_m8_temp_warn_c().max(1.0) as u32,
            policy.thresholds.resolved_m8_vram_warn_pct(),
        )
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
        procs_soa: probe.procs_soa,
        cpu_hw: probe.cpu_hw,
        adapters_v: probe.adapters_v,
        phys_disks: probe.phys_disks,
        nv: probe.nv,
        metrics,
        os_mem,
        mem_lists: probe.mem_lists,
        boot_utc,
        up_hr,
        pf_used_mb,
        pf_peak_mb,
        hiberboot,
        sysmain,
        mc_delta,
    })
}

fn sample_full_or_quick_parallel(
    is_full: bool,
    nvml_warn_temp_c: u32,
    nvml_warn_vram_pct: f64,
) -> RawProbeBundle {
    let sample_ms = if is_full {
        maint_core::config::catalog::DEFAULT_PDH_SAMPLE_WINDOW_MS
    } else {
        maint_core::config::catalog::DEFAULT_PDH_FAST_SAMPLE_WINDOW_MS
    };
    let sys_dir = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(maint_win32::constants::DEFAULT_SYSTEM_ROOT));
    let nvml_present = sys_dir
        .join(maint_win32::constants::DLL_SYSTEM32_NVML)
        .is_file();
    let sampler = PdhSampler::open_system_monitor_with_opts(true, is_full || !nvml_present).ok();
    let t0 = sampler.as_ref().and_then(|s| s.collect().ok());
    let window_start = Instant::now();

    // Overlap SoA process enumeration + Standby list + WMI/NVML probes with the PDH delta sleep window.
    let (procs_soa, cpu_hw, adapters_v, phys_disks, nv, mem_lists) = std::thread::scope(|scope| {
        let h_procs = scope.spawn(snapshot_processes_soa);
        let h_cpu = scope.spawn(query_cpu_hardware_info);
        let h_vid = scope.spawn(query_video_adapters_fast);
        let h_disk = scope.spawn(query_physical_disks_health);
        let h_nv = scope.spawn(move || {
            maint_win32::nvml::query_nvidia_nvml_with_thresholds(
                nvml_warn_temp_c,
                nvml_warn_vram_pct,
            )
        });
        let h_lists = scope.spawn(query_system_memory_lists);
        (
            h_procs.join().unwrap_or_default(),
            h_cpu.join().unwrap_or_default(),
            h_vid.join().unwrap_or_default(),
            h_disk.join().unwrap_or_default(),
            h_nv.join().unwrap_or(None),
            h_lists.join().unwrap_or(None),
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
        procs_soa,
        cpu_hw,
        adapters_v,
        phys_disks,
        nv,
        mem_lists,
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

/// Attribute live processes to boot phases, ghost commits, handle leaks, and runtime families directly over SoA columns.
pub(super) fn summarize_process_telemetry(
    soa: &ProcessTableSoA,
    boot_utc: UtcTimestamp,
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
    let mut ghost_commits: Vec<GhostCommitRow> = Vec::new();
    let mut handle_leaks: Vec<HandleLeakRow> = Vec::new();
    let mut fam_priv: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let pid_index = soa.build_pid_index();
    let summarize_proc_attr = |idx: usize| -> (Option<String>, Option<String>, Option<String>) {
        let pid = soa.pids[idx];
        let ppid = soa.ppids[idx];
        let cur_stem = soa.names[idx].as_str().trim_end_matches(".exe");
        let parent_name = pid_index
            .get(&ppid)
            .map(|&pi| soa.names[pi].as_str().trim_end_matches(".exe").to_owned());
        let mut anc_pid = ppid;
        let mut root_host: Option<String> = None;
        for _ in 0..5 {
            let Some(&pi) = pid_index.get(&anc_pid) else {
                break;
            };
            let nm = soa.names[pi].as_str().trim_end_matches(".exe");
            if !nm.eq_ignore_ascii_case(cur_stem) {
                root_host = Some(format!("{nm}#{anc_pid}"));
                break;
            }
            let next_ppid = soa.ppids[pi];
            if next_ppid == 0 || next_ppid == anc_pid {
                break;
            }
            anc_pid = next_ppid;
        }
        let cmd_sum = maint_win32::memory_pdh::query_process_command_line(pid).map(|raw| {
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
    let mut heavy_worker_cands: Vec<(usize, f64)> = Vec::new();
    let mut vmmem_priv_mb = 0.0_f64;
    let mut vmmem_running = false;
    let mut mcp_cnt = 0usize;
    let mut llm_cnt = 0usize;

    let static_names: FastHashSet<String> = policy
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

    for i in 0..soa.len() {
        let pid = soa.pids[i];
        let ppid = soa.ppids[i];
        let name = soa.names[i].as_str();
        let name_lower = soa.names_lower[i].as_str();
        let private_mb = f64::from(soa.private_kb[i]) / 1024.0;
        let working_set_mb = f64::from(soa.working_set_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(soa.peak_ws_kb[i]) / 1024.0;
        let handle_count = soa.handle_counts[i];
        let create_ft = soa.create_filetime_100ns[i];

        proc_priv_sum += private_mb;
        proc_ws_sum += working_set_mb;
        if name_lower.starts_with("memory compression") {
            comp_mb = round_n(working_set_mb, 1);
        }
        let f_name =
            crate::shared::classify_process_family_with(name, &policy.process_families).to_owned();
        let ent = fam_priv.entry(f_name).or_insert((0, 0.0, 0.0, 0.0, 0));
        ent.0 += 1;
        ent.1 += private_mb;
        ent.2 += working_set_mb;
        ent.3 += peak_ws_mb;
        ent.4 = ent.4.saturating_add(handle_count);

        if create_ft > 0 {
            let dt = filetime_to_datetime_utc(create_ft);
            let off_min = (dt - boot_utc).num_seconds() as f64 / 60.0;
            if (-1.0..=boot_win).contains(&off_min) {
                boot_cnt += 1;
                boot_ws += working_set_mb;
                if off_min <= core_win {
                    core_priv += private_mb;
                } else {
                    early_priv += private_mb;
                }
            }
        }
        let ratio = if peak_ws_mb > 1.0 {
            private_mb / peak_ws_mb
        } else {
            1.0
        };
        let base_lower = name_lower.trim_end_matches(".exe");
        let is_static = static_names.contains(base_lower)
            || static_names.contains(name_lower)
            || base_lower.contains("dwm");
        if !is_static
            && private_mb >= policy.thresholds.resolved_m6_ghost_commit_min_mb()
            && ratio >= policy.thresholds.resolved_m6_ghost_commit_ratio()
        {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(i);
            ghost_commits.push(GhostCommitRow {
                pid,
                ppid,
                parent_name,
                root_host,
                name: name.to_owned(),
                priv_mb: round_n(private_mb, 1),
                ratio: round_n(ratio, 2),
                cmd_summary: cmd_sum,
            });
        }
        if private_mb >= 200.0
            && (name_lower.contains("msedgewebview2")
                || name_lower.contains("webviewhost")
                || matches!(
                    base_lower,
                    "node" | "cargo" | "rustc" | "conhost" | "python"
                ))
        {
            heavy_worker_cands.push((i, private_mb));
        }
        let is_sys = name_lower == "system" || name_lower == "svchost" || name_lower == "explorer";
        let h_lim = if is_sys {
            policy.thresholds.resolved_m6_handle_warn_sys()
        } else {
            policy.thresholds.resolved_m6_handle_warn_user()
        };
        if handle_count >= h_lim {
            handle_leaks.push(HandleLeakRow {
                pid,
                name: name.to_owned(),
                handles: handle_count,
            });
        }
        if name_lower.contains("vmmem") {
            vmmem_running = true;
            vmmem_priv_mb += private_mb;
        }
        if name_lower == maint_core::strip_exe_suffix(maint_core::config::catalog::EXE_PYTHON)
            || name_lower == maint_core::config::catalog::EXE_PYTHON
        {
            mcp_cnt += 1;
        }
        if name_lower.contains("ollama") || name_lower.contains("llama-server") {
            llm_cnt += 1;
        }
    }

    let mut rt_families: Vec<RuntimeFamilyRow> = fam_priv
        .into_iter()
        .map(|(f, (cnt, priv_m, ws_m, pk_m, h))| RuntimeFamilyRow {
            family: f,
            cnt,
            priv_mb: round_n(priv_m, 1),
            ws_mb: round_n(ws_m, 1),
            peak_sum_mb: round_n(pk_m, 1),
            handles: h,
        })
        .collect();
    maint_core::sort_by_f64_key(&mut rt_families, true, |v| v.priv_mb);
    let dup_min = or_pos_f64(policy.thresholds.m6_dup_worker_min_mb, 500.0);
    let dup_fail = or_pos_f64(policy.thresholds.m6_dup_worker_fail_mb, 1500.0);
    let heavy_worker_families: Vec<HeavyWorkerFamilyRow> = rt_families
        .iter()
        .filter(|v| v.cnt >= 2 && v.priv_mb >= dup_min)
        .take(8)
        .map(|v| HeavyWorkerFamilyRow {
            family: v.family.clone(),
            cnt: v.cnt,
            priv_mb: v.priv_mb,
            ws_mb: v.ws_mb,
            peak_sum_mb: v.peak_sum_mb,
            handles: v.handles,
            over_limit: v.priv_mb >= dup_fail,
        })
        .collect();
    rt_families.truncate(8);
    let top_worker_cands =
        maint_core::select_top_k_unstable_by(heavy_worker_cands, 12, |a, b| b.1.total_cmp(&a.1));
    let heavy_worker_details: Vec<HeavyWorkerDetailRow> = top_worker_cands
        .into_iter()
        .map(|(idx, priv_mb)| {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(idx);
            let ws_mb = f64::from(soa.working_set_kb[idx]) / 1024.0;
            HeavyWorkerDetailRow {
                pid: soa.pids[idx],
                name: soa.names[idx].as_str().to_owned(),
                priv_mb: round_n(priv_mb, 1),
                ws_mb: round_n(ws_mb, 1),
                ppid: soa.ppids[idx],
                parent_name,
                root_host,
                cmd_summary: cmd_sum,
            }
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

#[derive(Serialize)]
struct M6StandbyLists {
    #[serde(rename = "standbyPriorityMb")]
    standby_priority_mb: [f64; 8],
    #[serde(rename = "lowPriorityStandbyGb")]
    low_priority_standby_gb: f64,
    #[serde(rename = "highPriorityStandbyGb")]
    high_priority_standby_gb: f64,
}

#[derive(Serialize)]
struct M6AuditTelemetry<'a> {
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: String,
    #[serde(rename = "uptimeHours")]
    uptime_hours: f64,
    #[serde(rename = "totalGb")]
    total_gb: f64,
    #[serde(rename = "usedGb")]
    used_gb: f64,
    #[serde(rename = "freeGb")]
    free_gb: f64,
    #[serde(rename = "availableGb")]
    available_gb: f64,
    #[serde(rename = "standbyGb")]
    standby_gb: f64,
    #[serde(rename = "standbyCoreMb")]
    standby_core_mb: f64,
    #[serde(rename = "standbySqueezed")]
    standby_squeezed: bool,
    #[serde(rename = "freeZeroGb")]
    free_zero_gb: f64,
    #[serde(rename = "modifiedMb")]
    modified_mb: f64,
    #[serde(rename = "sysCacheMb")]
    sys_cache_mb: f64,
    #[serde(rename = "compMb")]
    comp_mb: f64,
    #[serde(rename = "pagesInputPerSec")]
    pages_input_per_sec: f64,
    #[serde(rename = "pagesOutputPerSec")]
    pages_output_per_sec: f64,
    #[serde(rename = "pageReadsPerSec")]
    page_reads_per_sec: f64,
    #[serde(rename = "transFaultsPerSec")]
    trans_faults_per_sec: f64,
    #[serde(rename = "repurposedPerSec")]
    repurposed_per_sec: f64,
    #[serde(rename = "softFaultHitPct")]
    soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "softFaultBootPct")]
    soft_fault_boot_pct: Option<f64>,
    #[serde(rename = "copyReadHitPct")]
    copy_read_hit_pct: Option<f64>,
    #[serde(rename = "copyReadHitDeltaPct")]
    copy_read_hit_delta_pct: Option<f64>,
    #[serde(rename = "copyReadBootPct")]
    copy_read_boot_pct: Option<f64>,
    #[serde(rename = "copyReadActive")]
    copy_read_active: bool,
    #[serde(rename = "copyReadOpsPerSec")]
    copy_read_ops_per_sec: f64,
    #[serde(rename = "cacheRegime")]
    cache_regime: &'a str,
    #[serde(rename = "pagefileUsedMb")]
    pagefile_used_mb: u64,
    #[serde(rename = "pagefilePeakMb")]
    pagefile_peak_mb: u64,
    #[serde(rename = "sysMainState")]
    sys_main_state: &'a str,
    #[serde(rename = "commitGb")]
    commit_gb: f64,
    #[serde(rename = "commitLimitGb")]
    commit_limit_gb: f64,
    #[serde(rename = "commitPct")]
    commit_pct: f64,
    #[serde(rename = "nonPagedGb")]
    non_paged_gb: f64,
    #[serde(rename = "pagedGb")]
    paged_gb: f64,
    #[serde(rename = "procPrivSumGb")]
    proc_priv_sum_gb: f64,
    #[serde(rename = "procWsSumGb")]
    proc_ws_sum_gb: f64,
    #[serde(rename = "hiberbootEnabled")]
    hiberboot_enabled: u32,
    #[serde(rename = "totalProcs")]
    total_procs: usize,
    #[serde(rename = "bootWinProcs")]
    boot_win_procs: usize,
    #[serde(rename = "coreBootPrivGb")]
    core_boot_priv_gb: f64,
    #[serde(rename = "earlyAppPrivGb")]
    early_app_priv_gb: f64,
    #[serde(rename = "bootWinPrivGb")]
    boot_win_priv_gb: f64,
    #[serde(rename = "bootWinWsGb")]
    boot_win_ws_gb: f64,
    #[serde(rename = "runtimeTopFamilies")]
    runtime_top_families: &'a [RuntimeFamilyRow],
    #[serde(rename = "heavyWorkerFamilies")]
    heavy_worker_families: &'a [HeavyWorkerFamilyRow],
    #[serde(rename = "heavyWorkerDetails")]
    heavy_worker_details: &'a [HeavyWorkerDetailRow],
    #[serde(rename = "ghostCommits")]
    ghost_commits: &'a [GhostCommitRow],
    #[serde(rename = "handleLeaks")]
    handle_leaks: &'a [HandleLeakRow],
    healthy: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    standby_lists: Option<M6StandbyLists>,
}

/// Build the `m6` memory/boot telemetry JSON object for the audit report.
pub(super) fn build_m6_value(
    hw: &HardwareSample,
    pt: &ProcessTelemetrySummary,
    total_procs: usize,
) -> Value {
    let m6 = M6AuditTelemetry {
        boot_time_utc: hw.boot_utc.to_iso_z(),
        uptime_hours: hw.up_hr,
        total_gb: hw.os_mem.total_gb,
        used_gb: hw.os_mem.used_gb,
        free_gb: hw.os_mem.available_gb,
        available_gb: hw.mc_delta.available_gb,
        standby_gb: hw.mc_delta.standby_gb,
        standby_core_mb: hw.mc_delta.standby_core_mb,
        standby_squeezed: hw.mc_delta.standby_squeezed,
        free_zero_gb: hw.mc_delta.free_zero_gb,
        modified_mb: hw.mc_delta.modified_mb,
        sys_cache_mb: hw.mc_delta.sys_cache_mb,
        comp_mb: pt.comp_mb,
        pages_input_per_sec: hw.mc_delta.pages_input_per_sec,
        pages_output_per_sec: hw.mc_delta.pages_output_per_sec,
        page_reads_per_sec: hw.mc_delta.page_reads_per_sec,
        trans_faults_per_sec: hw.mc_delta.trans_faults_per_sec,
        repurposed_per_sec: hw.mc_delta.repurposed_per_sec,
        soft_fault_hit_pct: hw.mc_delta.soft_fault_hit_pct,
        soft_fault_boot_pct: hw.mc_delta.soft_fault_boot_pct,
        copy_read_hit_pct: hw.mc_delta.copy_read_hit_pct,
        copy_read_hit_delta_pct: hw.mc_delta.copy_read_hit_delta_pct,
        copy_read_boot_pct: hw.mc_delta.copy_read_boot_pct,
        copy_read_active: hw.mc_delta.copy_read_active,
        copy_read_ops_per_sec: hw.mc_delta.copy_read_ops_per_sec,
        cache_regime: &hw.mc_delta.cache_regime,
        pagefile_used_mb: hw.pf_used_mb,
        pagefile_peak_mb: hw.pf_peak_mb,
        sys_main_state: &hw.sysmain,
        commit_gb: hw.os_mem.commit_gb,
        commit_limit_gb: hw.os_mem.commit_limit_gb,
        commit_pct: hw.os_mem.commit_pct,
        non_paged_gb: hw.os_mem.non_paged_gb,
        paged_gb: hw.os_mem.paged_gb,
        proc_priv_sum_gb: round_n(pt.proc_priv_sum / 1024.0, 2),
        proc_ws_sum_gb: round_n(pt.proc_ws_sum / 1024.0, 2),
        hiberboot_enabled: hw.hiberboot,
        total_procs,
        boot_win_procs: pt.boot_cnt,
        core_boot_priv_gb: pt.core_boot_gb,
        early_app_priv_gb: pt.early_app_gb,
        boot_win_priv_gb: round_n(pt.core_boot_gb + pt.early_app_gb, 2),
        boot_win_ws_gb: round_n(pt.boot_ws / 1024.0, 2),
        runtime_top_families: &pt.rt_families,
        heavy_worker_families: &pt.heavy_worker_families,
        heavy_worker_details: &pt.heavy_worker_details,
        ghost_commits: &pt.ghost_commits,
        handle_leaks: &pt.handle_leaks,
        healthy: true,
        standby_lists: hw.mem_lists.as_ref().map(|ml| M6StandbyLists {
            standby_priority_mb: ml.standby_priority_mb,
            low_priority_standby_gb: ml.low_priority_standby_gb,
            high_priority_standby_gb: ml.high_priority_standby_gb,
        }),
    };
    serde_json::to_value(m6).unwrap_or(Value::Null)
}
