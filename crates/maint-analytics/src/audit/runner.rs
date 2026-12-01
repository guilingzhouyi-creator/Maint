use super::evaluator::classify_constraints;
use super::net_sec::{
    build_network_section, build_security_section, find_largest_wsl_vhdx, run_wsl_audit_script,
};
use crate::audit_findings::{scan_audit_findings_zoned, summarize_audit_findings, AuditFinding};
use crate::charts::{parse_utc_flex, val_f64, val_str};
use crate::context_telemetry::invoke_context_audit;
use crate::gc::build_maint_gc_trend_report;
use crate::logs::{get_maint_log_analytics, save_maint_boot_snapshot_entry, LogFilterOpts};
use crate::memcache::build_maint_mem_cache_report;
use crate::scan_zones::{
    select_interleaved_zones, ScanZone, ScanZoneCacheStore, ZoneAuditCacheEntry, ZoneProbeInput,
};
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::Utc;
use maint_core::config::{or_pos_f64, Policy};
use maint_core::error::Result;
use maint_core::logging::new_op_id;
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, query_cpu_hardware_info, query_os_memory_quick,
    query_power_and_idle_status, snapshot_processes, PdhSampler,
};
use maint_win32::network_win::winhttp_request;
use maint_win32::nvml::query_nvidia_nvml;
use maint_win32::sys_info::{
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
};
use maint_win32::wmi_storage::{query_physical_disks_health, query_video_controllers};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl AuditScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "Quick",
            Self::Full => "Full",
            Self::Security => "Security",
            Self::Network => "Network",
            Self::Context => "Context",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub scope: AuditScope,
    pub no_wsl: bool,
    pub quiet: bool,
    pub agent_summary: bool,
    pub include_context: bool,
    pub all_zones: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditConstraintRow {
    pub id: String,
    pub pass: bool,
    pub sev: String,
    pub tier: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRunResult {
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    pub verdict: String,
    #[serde(rename = "reportJsonPath")]
    pub report_json_path: PathBuf,
    #[serde(rename = "reportMdPath")]
    pub report_md_path: PathBuf,
    #[serde(rename = "agentSummaryJson")]
    pub agent_summary_json: String,
    pub report: Value,
}

/// Complete Rust equivalent of `Invoke-Audit.ps1` across `Quick|Full|Security|Network|Context`.
#[allow(clippy::too_many_lines)]
pub fn run_audit(opts: &AuditOpts<'_>) -> Result<AuditRunResult> {
    let sw = Instant::now();
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    let rep_dir = out_dir.join("reports");
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let op_id = new_op_id("audit");
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);

    // 1. Live baseline telemetry (skip PDH 500ms sleep & WMI hardware probes on Security/Network/Context scopes)
    let is_focused_domain = matches!(
        opts.scope,
        AuditScope::Security | AuditScope::Network | AuditScope::Context
    );
    let (t0, t1, procs, cpu_hw, adapters_v, phys_disks, nv) = if is_focused_domain {
        let p = if opts.scope == AuditScope::Network {
            snapshot_processes(false)
        } else {
            Vec::new()
        };
        (
            None,
            None,
            p,
            maint_win32::CpuHwInfo::default(),
            Vec::new(),
            Vec::new(),
            None,
        )
    } else {
        let sample_ms = if opts.scope == AuditScope::Full {
            2000
        } else {
            500
        };
        let sampler = PdhSampler::open_system_monitor(true).ok();
        let s0 = sampler.as_ref().and_then(|s| s.collect().ok());
        if s0.is_some() {
            std::thread::sleep(std::time::Duration::from_millis(sample_ms));
        }
        let p = snapshot_processes(opts.scope == AuditScope::Full);
        let s1 = sampler.as_ref().and_then(|s| s.collect().ok());
        (
            s0,
            s1,
            p,
            query_cpu_hardware_info(),
            query_video_controllers(),
            query_physical_disks_health(),
            query_nvidia_nvml(),
        )
    };

    let os_mem = query_os_memory_quick()?;
    let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
    let _ = up_min;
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
    let volumes = if is_focused_domain {
        Vec::new()
    } else {
        query_fixed_volumes()
    };
    let sys_drv = policy.resolved_system_drive();
    let dev_drv_path = policy.resolved_dev_drive();
    let dev_drv_prefix = dev_drv_path.as_ref().and_then(|p| {
        let s = p.to_string_lossy();
        let b = s.as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    });
    let c_vol = volumes
        .iter()
        .find(|v| v.drive.eq_ignore_ascii_case(&sys_drv));
    let r_vol = dev_drv_prefix
        .as_deref()
        .and_then(|drv| volumes.iter().find(|v| v.drive.eq_ignore_ascii_case(drv)));
    let c_free = c_vol
        .map(|v| v.free_gb)
        .unwrap_or_else(|| query_drive_free_gb(&sys_drv).unwrap_or(0.0));
    let c_used = c_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let r_free = r_vol
        .map(|v| v.free_gb)
        .or_else(|| dev_drv_prefix.as_deref().and_then(query_drive_free_gb))
        .unwrap_or(0.0);
    let r_used = r_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);

    let mc_delta = match (&t0, &t1) {
        (Some(s0), Some(s1)) => compute_mem_cache_delta(
            s0,
            s1,
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
        _ => compute_mem_cache_delta(
            &Default::default(),
            &Default::default(),
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
    };

    // Process window attribution & anomalies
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
    let mut vmmem_priv_mb = 0.0_f64;
    let mut vmmem_running = false;
    let mut mcp_cnt = 0usize;
    let mut mcp_max_mb = 0.0_f64;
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

    for p in &procs {
        proc_priv_sum += p.private_mb;
        proc_ws_sum += p.working_set_mb;
        if p.name_lower.starts_with("memory compression") {
            comp_mb = round_n(p.working_set_mb, 1);
        }
        let f_name = crate::shared::classify_process_family(&p.name).to_owned();
        let ent = fam_priv.entry(f_name).or_insert((0, 0.0, 0.0, 0.0, 0));
        ent.0 += 1;
        ent.1 += p.private_mb;
        ent.2 += p.working_set_mb;
        ent.3 += p.peak_ws_mb;
        ent.4 = ent.4.saturating_add(p.handle_count);

        if p.create_filetime_100ns > 0 {
            let dt = crate::charts::filetime_to_utc(p.create_filetime_100ns);
            let off_min = (dt - boot_utc).num_seconds() as f64 / 60.0;
            if off_min >= -1.0 && off_min <= boot_win {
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
            ghost_commits.push(json!({ "pid": p.pid, "name": p.name, "privMb": round_n(p.private_mb, 1), "ratio": round_n(ratio, 2) }));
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
            mcp_max_mb = mcp_max_mb.max(p.private_mb);
        }
        if p.name_lower.contains("ollama") || p.name_lower.contains("llama-server") {
            llm_cnt += 1;
        }
    }

    let core_boot_gb = round_n(core_priv / 1024.0, 2);
    let early_app_gb = round_n(early_priv / 1024.0, 2);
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
    rt_families.sort_by(|a, b| {
        val_f64(b, "privMb")
            .unwrap_or(0.0)
            .total_cmp(&val_f64(a, "privMb").unwrap_or(0.0))
    });
    rt_families.truncate(8);

    // M2/M3/M5
    let m2_info = if is_focused_domain {
        None
    } else {
        find_largest_wsl_vhdx(&localapp)
    };
    let wsl_snap = if !opts.no_wsl && opts.scope == AuditScope::Full && vmmem_running {
        crate::discovery::resolve_wsl_distro(&policy.wsl_governor.distro)
            .and_then(|d| run_wsl_audit_script(&d))
    } else {
        None
    };
    let m3_used = wsl_snap.as_ref().map(|w| w.used_gb);
    let m4_dev = wsl_snap.as_ref().map(|w| w.dev_gb);
    let m5_wsl_mb = wsl_snap.as_ref().and_then(|w| w.oc_mb);
    let m5_wsl_events = wsl_snap.as_ref().and_then(|w| w.oc_events);
    let oc_mb = if is_focused_domain {
        0.0
    } else {
        round_n(
            home.join(r".local\share\opencode\opencode.db")
                .metadata()
                .map(|m| m.len())
                .unwrap_or(0) as f64
                / 1_048_576.0,
            1,
        )
    };

    // CPU & Disk summary from PDH raw counter delta
    let (load_pct, kernel_pct, intr_pct, dpc_pct, q_len, ctx_s, cur_mhz, max_busy, max_q, max_lat) =
        match (&t0, &t1) {
            (Some(s0), Some(s1)) if s1.cpu_ts_100ns > s0.cpu_ts_100ns => {
                let dt_100ns = (s1.cpu_ts_100ns - s0.cpu_ts_100ns) as f64;
                let dt_s = dt_100ns / 10_000_000.0;
                let cpu = round_n(
                    (100.0 * (1.0 - (s1.proc_time - s0.proc_time).max(0) as f64 / dt_100ns))
                        .clamp(0.0, 100.0),
                    1,
                );
                let kern = round_n(
                    ((s1.priv_time - s0.priv_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let intr = round_n(
                    ((s1.int_time - s0.int_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let dpc = round_n(
                    ((s1.dpc_time - s0.dpc_time).max(0) as f64 / dt_100ns * 100.0)
                        .clamp(0.0, 100.0),
                    1,
                );
                let perf_b = (s1.proc_perf_base - s0.proc_perf_base).max(0) as f64;
                let perf_n = (s1.proc_perf - s0.proc_perf).max(0) as f64;
                let mhz_now = if perf_b > 0.0 {
                    ((perf_n / perf_b / 100.0) * f64::from(cpu_hw.max_mhz)) as u32
                } else {
                    cpu_hw.max_mhz
                };
                let csw = ((s1.ctx_switches.max(s0.ctx_switches) - s0.ctx_switches) as f64
                    / dt_s.max(0.05)) as u64;
                let mut mb = 0.0_f64;
                let mut mq = 0u32;
                let mut ml = 0.0_f64;
                for (dname, d1) in &s1.disks {
                    if let Some(d0) = s0.disks.get(dname) {
                        let d_ts = d1.ts_100ns.saturating_sub(d0.ts_100ns) as f64;
                        if d_ts > 0.0 {
                            let idle_d = (d1.idle_100ns - d0.idle_100ns).max(0) as f64;
                            let busy =
                                round_n((100.0 * (1.0 - idle_d / d_ts)).clamp(0.0, 100.0), 1);
                            mb = mb.max(busy);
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
                        ml = ml.max(round_n(r_ms.max(w_ms), 2));
                    }
                    mq = mq.max(d1.queue_len.max(0) as u32);
                }
                (
                    cpu,
                    kern,
                    intr,
                    dpc,
                    s1.proc_queue_len.max(0),
                    csw,
                    mhz_now,
                    mb,
                    mq,
                    ml,
                )
            }
            _ => (0.0, 0.0, 0.0, 0.0, 0, 0, cpu_hw.max_mhz, 0.0, 0, 0.0),
        };
    let clk_ratio = round_n(f64::from(cur_mhz) / f64::from(cpu_hw.max_mhz.max(1)), 2);

    // Findings & domains (skipped when focused scope excludes filesystem findings; Quick uses interleaved zoning)
    let findings_sum = if is_focused_domain {
        crate::audit_findings::FindingsSummary {
            totals: json!({
                "cleanableBytes": 0u64,
                "cleanableGb": 0.0,
                "r1Gb": 0.0,
                "r1DevDriveGb": 0.0,
                "approvalGb": 0.0,
                "totalFindingsCount": 0usize,
            }),
            findings: Vec::new(),
        }
    } else {
        let mut zone_store = ScanZoneCacheStore::load(&out_dir);
        let pwr_idle = query_power_and_idle_status();
        let defer_heavy = (policy.scan_zones.defer_on_battery && !pwr_idle.on_ac_power)
            || (policy.scan_zones.defer_on_active_fullscreen && pwr_idle.foreground_fullscreen);
        let r_yellow = or_pos_f64(policy.autogc.watermark_yellow_gb, 35.0);
        let c_healthy = or_pos_f64(policy.thresholds.m1_healthy_gb, 100.0);
        let emergency = c_free < c_healthy || (dev_drv_prefix.is_some() && r_free < r_yellow);
        let force_all = opts.scope == AuditScope::Full || opts.all_zones;
        let sel = select_interleaved_zones(
            &zone_store.audit,
            &mut zone_store.next_audit_cursor,
            &ZoneProbeInput {
                cfg: &policy.scan_zones,
                now_utc,
                c_free_gb: c_free,
                r_free_gb: dev_drv_prefix.as_ref().map(|_| r_free),
                force_all,
                emergency,
                defer_heavy,
                has_dev_drive: dev_drv_prefix.is_some(),
            },
        );
        let active_set = sel.scan_set();
        let zone_sw = Instant::now();
        let (_, scanned_map) = if active_set.is_empty() {
            (
                crate::audit_findings::FindingsSummary {
                    totals: json!({}),
                    findings: Vec::new(),
                },
                std::collections::BTreeMap::new(),
            )
        } else {
            scan_audit_findings_zoned(
                &policy,
                &procs,
                opts.scope == AuditScope::Full,
                Some(&active_set),
            )
        };
        let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
        for z in &sel.scan_zones {
            let z_items = scanned_map.get(z).cloned().unwrap_or_default();
            zone_store.audit.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: now_iso.clone(),
                    duration_ms: z_dur_ms,
                    c_free_gb: Some(c_free),
                    r_free_gb: dev_drv_prefix.as_ref().map(|_| r_free),
                    findings: z_items,
                },
            );
        }
        if !sel.scan_zones.is_empty() {
            let _ = zone_store.save_atomic(&out_dir);
        }
        let mut merged_items: Vec<AuditFinding> = Vec::new();
        for z in ScanZone::all() {
            if z.uses_dev_drive() && dev_drv_prefix.is_none() {
                continue;
            }
            if let Some(ent) = zone_store.audit.get(z.as_str()) {
                merged_items.extend(ent.findings.clone());
            } else if let Some(z_items) = scanned_map.get(&z) {
                merged_items.extend(z_items.clone());
            }
        }
        let mut summary = summarize_audit_findings(&policy, merged_items);
        if let Some(m) = summary.totals.as_object_mut() {
            m.insert(
                "zonesScanned".to_owned(),
                json!(sel
                    .scan_zones
                    .iter()
                    .map(|z| z.as_str())
                    .collect::<Vec<_>>()),
            );
            m.insert(
                "zonesCached".to_owned(),
                json!(sel
                    .cached_zones
                    .iter()
                    .map(|z| z.as_str())
                    .collect::<Vec<_>>()),
            );
            m.insert(
                "zonesDeferred".to_owned(),
                json!(sel
                    .deferred_zones
                    .iter()
                    .map(|z| z.as_str())
                    .collect::<Vec<_>>()),
            );
        }
        summary
    };
    let cleanable_gb = val_f64(&findings_sum.totals, "cleanableGb").unwrap_or(0.0);
    let cleanable_bytes = findings_sum
        .totals
        .get("cleanableBytes")
        .and_then(Value::as_u64)
        .unwrap_or((cleanable_gb * 1_073_741_824.0) as u64);

    // Agent Sessions & Token stats (skipped on focused Security/Network/Context domains for <1s response)
    let sess_json_p = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
    if opts.scope == AuditScope::Full || (!is_focused_domain && !sess_json_p.is_file()) {
        let _ = run_unified_pipeline(&UnifiedPipelineOpts {
            mode: "audit-only",
            home: &home,
            out_dir: &out_dir,
            policy_cfg: &policy.gemini_governance,
            main_dir: Some(opts.main_dir),
            policy: Some(&policy),
            skip_magpie: false,
            magpie_csv_file: None,
            full_ledger_sync: false,
        });
    }
    let sess_v: Option<Value> = if is_focused_domain {
        None
    } else {
        fs::read_to_string(&sess_json_p)
            .ok()
            .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok())
    };
    let agent_phys_gb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/physicalGb").and_then(Value::as_f64));
    let safe_recl_mb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/safeReclaimMb").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let uncomp_cold_mb = sess_v
        .as_ref()
        .and_then(|v| {
            v.pointer("/totals/uncompressedColdMb")
                .and_then(Value::as_f64)
        })
        .unwrap_or(0.0);

    // Inference :3435 check + Log analytics + GC / MemCache reports
    let inf_endpoint = if policy.inference_governance.endpoint.trim().is_empty() {
        "http://127.0.0.1:3435"
    } else {
        policy.inference_governance.endpoint.trim_end_matches('/')
    };
    let inf_health = if is_focused_domain {
        None
    } else {
        winhttp_request("GET", &format!("{inf_endpoint}/health"), None, None, 800)
            .ok()
            .filter(|r| (200..300).contains(&r.status))
            .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok())
    };
    let inf_pid_opt = (!policy.inference_governance.pid_file.trim().is_empty()).then(|| {
        PathBuf::from(maint_core::config::expand_env_vars(
            &policy.inference_governance.pid_file,
        ))
    });
    let cache_db_cand = inf_pid_opt
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.join("inference_cache.db")))
        .filter(|p| p.is_file())
        .or_else(|| {
            if !policy.memory_bridge_active() {
                return None;
            }
            dev_drv_path
                .as_ref()
                .map(|r| r.join(r"dev-memory\runtime\inference_cache.db"))
                .filter(|p| p.is_file())
        })
        .or_else(|| {
            if !policy.memory_bridge_active() {
                return None;
            }
            dev_drv_path
                .as_ref()
                .map(|r| r.join(r"dev-memory\cache.db"))
                .filter(|p| p.is_file())
        });
    let cache_db_mb = round_n(
        cache_db_cand
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1_048_576.0,
        2,
    );

    let log_an = get_maint_log_analytics(
        Some(&out_dir),
        opts.main_dir,
        &LogFilterOpts {
            hours: 24,
            include_external: !is_focused_domain,
            ..Default::default()
        },
    )?;
    let (gc_built, mc_built) = if is_focused_domain {
        (None, None)
    } else {
        (
            build_maint_gc_trend_report(&out_dir, opts.main_dir, false).ok(),
            build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, None).ok(),
        )
    };

    let net_val = if matches!(opts.scope, AuditScope::Full | AuditScope::Network) {
        Some(build_network_section(&policy, &procs)?)
    } else {
        None
    };
    let sec_val = if matches!(opts.scope, AuditScope::Full | AuditScope::Security) {
        Some(build_security_section(&policy, opts.main_dir))
    } else {
        None
    };
    let ctx_val = if opts.scope == AuditScope::Context || opts.include_context {
        invoke_context_audit(&home, &out_dir, opts.main_dir, &policy, false, &op_id)
            .ok()
            .and_then(|c| serde_json::from_str::<Value>(&c.agent_summary_json).ok())
    } else {
        None
    };

    let registry = super::rules::ConstraintRegistry::from_policy_and_dir(&policy, opts.main_dir);
    let constraints =
        super::evaluator::evaluate_audit_constraints(&super::evaluator::AuditEvalInput {
            registry: &registry,
            scope: opts.scope,
            policy: &policy,
            log_dir: &log_dir,
            rep_dir: &rep_dir,
            now_utc,
            sys_drv: &sys_drv,
            c_free,
            m2_info: m2_info.as_ref(),
            m3_used,
            m4_dev,
            os_mem: &os_mem,
            hiberboot,
            core_boot_gb,
            early_app_gb,
            ghost_commits: &ghost_commits,
            handle_leaks: &handle_leaks,
            mc_delta: &mc_delta,
            proc_priv_sum,
            mc_built: mc_built.as_ref(),
            cpu_hw: &cpu_hw,
            q_len,
            intr_pct,
            dpc_pct,
            load_pct,
            clk_ratio,
            cur_mhz,
            adapters_v: &adapters_v,
            nv: nv.as_ref(),
            phys_disks: &phys_disks,
            volumes: &volumes,
            max_busy,
            max_q,
            max_lat,
            agent_phys_gb,
            uncomp_cold_mb,
            safe_recl_mb,
            sess_v: sess_v.as_ref(),
            procs: &procs,
            inf_health: inf_health.as_ref(),
            cache_db_mb,
            mcp_cnt,
            llm_cnt,
            vmmem_running,
            vmmem_priv_mb,
            net_val: net_val.as_ref(),
            sec_val: sec_val.as_ref(),
            ctx_val: ctx_val.as_ref(),
            log_an: &log_an,
        });
    let central_jsonl_kb = round_n(
        log_dir
            .join("maintenance.jsonl")
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1024.0,
        1,
    );
    let inc_cnt = log_an.recent_incidents.len();
    let (verdict, mut exit_code) = classify_constraints(&constraints);
    if !matches!(
        opts.scope,
        AuditScope::Network | AuditScope::Security | AuditScope::Context
    ) && cleanable_bytes > 500 * 1_048_576
        && exit_code == 0
    {
        exit_code = 10;
    }
    let pass_cnt = constraints.iter().filter(|c| c.pass).count();
    let tot_cnt = constraints.len();

    let mut anom_counts = BTreeMap::from([
        ("critical".to_owned(), 0usize),
        ("high".to_owned(), 0usize),
        ("medium".to_owned(), 0usize),
        ("info".to_owned(), 0usize),
    ]);
    let mut anomalies: Vec<Value> = Vec::new();
    for c in &constraints {
        if !c.pass {
            let bucket = match c.sev.as_str() {
                "S4_CRITICAL" => "critical",
                "S3_HIGH" => "high",
                "S2_MEDIUM" => "medium",
                _ => "info",
            };
            *anom_counts.entry(bucket.to_owned()).or_insert(0) += 1;
            anomalies.push(json!({ "id": c.id, "sev": c.sev, "tier": c.tier, "detail": c.detail }));
        }
    }

    // History delta & append to reports\history-metrics.jsonl
    let hist_path = rep_dir.join("history-metrics.jsonl");
    let prev_hist: Option<Value> = fs::read_to_string(&hist_path).ok().and_then(|s| {
        s.trim_start_matches('\u{FEFF}')
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(|l| serde_json::from_str(l).ok())
    });
    let delta_since = prev_hist.as_ref().map(|p| {
        let prev_at = val_str(p, "ts").unwrap_or_default();
        let hrs = parse_utc_flex(&prev_at)
            .map(|dt| round_n((now_utc - dt).num_seconds() as f64 / 3600.0, 1))
            .unwrap_or(0.0);
        json!({
            "previousAt": prev_at,
            "hoursElapsed": hrs,
            "previousVerdict": val_str(p, "verdict").unwrap_or_default(),
            "m1DeltaGb": val_f64(p, "cFreeGb").map(|v| round_n(c_free - v, 2)),
            "rFreeDeltaGb": val_f64(p, "rFreeGb").map(|v| round_n(r_free - v, 2)),
            "m3DeltaGb": m3_used.and_then(|m3| val_f64(p, "wslGb").map(|v| round_n(m3 - v, 2))),
            "m5DeltaMb": val_f64(p, "m5Mb").map(|v| round_n(oc_mb - v, 1)),
            "cleanableDeltaGb": val_f64(p, "cleanableGb").map(|v| round_n(cleanable_gb - v, 2)),
            "memUsedDeltaGb": val_f64(p, "memUsedGb").map(|v| round_n(os_mem.used_gb - v, 2)),
            "commitDeltaPct": val_f64(p, "commitPct").map(|v| round_n(os_mem.commit_pct - v, 1)),
            "nonPagedDeltaGb": val_f64(p, "nonPagedGb").map(|v| round_n(os_mem.non_paged_gb - v, 2)),
        })
    });

    let hist_row = json!({
        "ts": now_iso,
        "scope": opts.scope.as_str(),
        "verdict": verdict,
        "cFreeGb": c_free,
        "rFreeGb": r_free,
        "wslGb": m3_used,
        "m5Mb": oc_mb,
        "memUsedGb": os_mem.used_gb,
        "nonPagedGb": os_mem.non_paged_gb,
        "commitPct": os_mem.commit_pct,
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": round_n(core_boot_gb + early_app_gb, 2),
        "cleanableGb": cleanable_gb,
        "agentPhysGb": agent_phys_gb,
        "conPass": pass_cnt,
        "conTot": tot_cnt,
        "warnErr24h": log_an.warn_error_count,
    });
    if let Ok(mut hf) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&hist_path)
    {
        let _ = writeln!(
            hf,
            "{}",
            serde_json::to_string(&hist_row).unwrap_or_default()
        );
    }

    if !is_focused_domain {
        let boot_payload =
            crate::shared::build_boot_snapshot_payload(&crate::shared::BootSnapshotInput {
                policy: &policy,
                procs: &procs,
                os_mem: &os_mem,
                mc_delta: &mc_delta,
                boot_utc,
                now_iso: &now_iso,
                uptime_hours: up_hr,
                pagefile_used_mb: pf_used_mb,
                pagefile_peak_mb: pf_peak_mb,
                hiberboot,
                sysmain: &sysmain,
                cpu_pct: Some(load_pct),
                boot_win_max_min: policy.daemon_schedule.boot_spike_window_min as f64,
            });
        let _ = save_maint_boot_snapshot_entry(
            &log_dir.join("boot-snapshots.jsonl"),
            Some(&boot_payload),
            120,
            90,
        );
    }

    let next_actions =
        super::triage::build_next_actions(&constraints, &findings_sum.totals, &sys_drv);
    let triage_val = json!({
        "verdict": verdict,
        "constraintsPass": pass_cnt,
        "constraintsTot": tot_cnt,
        "anomalyCounts": anom_counts,
        "anomalies": anomalies,
        "constraints": constraints,
        "incidentBundles": inc_cnt,
        "actionCount": next_actions.len(),
        "nextActions": next_actions,
    });
    let mut m6_map = serde_json::Map::new();
    let m6_part1 = json!({
        "bootTimeUtc": boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "uptimeHours": up_hr,
        "totalGb": os_mem.total_gb,
        "usedGb": os_mem.used_gb,
        "freeGb": os_mem.available_gb,
        "availableGb": mc_delta.available_gb,
        "standbyGb": mc_delta.standby_gb,
        "standbyCoreMb": mc_delta.standby_core_mb,
        "standbySqueezed": mc_delta.standby_squeezed,
        "freeZeroGb": mc_delta.free_zero_gb,
        "modifiedMb": mc_delta.modified_mb,
        "sysCacheMb": mc_delta.sys_cache_mb,
        "compMb": comp_mb,
        "pagesInputPerSec": mc_delta.pages_input_per_sec,
        "pagesOutputPerSec": mc_delta.pages_output_per_sec,
        "pageReadsPerSec": mc_delta.page_reads_per_sec,
        "transFaultsPerSec": mc_delta.trans_faults_per_sec,
        "repurposedPerSec": mc_delta.repurposed_per_sec,
        "softFaultHitPct": mc_delta.soft_fault_hit_pct,
        "softFaultBootPct": mc_delta.soft_fault_boot_pct,
        "copyReadHitPct": mc_delta.copy_read_hit_pct,
        "copyReadHitDeltaPct": mc_delta.copy_read_hit_delta_pct,
        "copyReadBootPct": mc_delta.copy_read_boot_pct,
        "copyReadActive": mc_delta.copy_read_active,
        "copyReadOpsPerSec": mc_delta.copy_read_ops_per_sec,
    });
    let m6_part2 = json!({
        "cacheRegime": mc_delta.cache_regime,
        "pagefileUsedMb": pf_used_mb,
        "pagefilePeakMb": pf_peak_mb,
        "sysMainState": sysmain,
        "commitGb": os_mem.commit_gb,
        "commitLimitGb": os_mem.commit_limit_gb,
        "commitPct": os_mem.commit_pct,
        "nonPagedGb": os_mem.non_paged_gb,
        "pagedGb": os_mem.paged_gb,
        "procPrivSumGb": round_n(proc_priv_sum / 1024.0, 2),
        "procWsSumGb": round_n(proc_ws_sum / 1024.0, 2),
        "hiberbootEnabled": hiberboot,
        "totalProcs": procs.len(),
        "bootWinProcs": boot_cnt,
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": round_n(core_boot_gb + early_app_gb, 2),
        "bootWinWsGb": round_n(boot_ws / 1024.0, 2),
        "runtimeTopFamilies": rt_families,
        "ghostCommits": ghost_commits,
        "handleLeaks": handle_leaks,
        "healthy": true,
    });
    for part in [m6_part1, m6_part2] {
        if let Value::Object(obj) = part {
            m6_map.extend(obj);
        }
    }
    let m6_val = Value::Object(m6_map);
    let _ = (opts.quiet, opts.agent_summary);
    super::report::finalize_and_write_audit_report(super::report::AuditReportInput {
        opts,
        policy: &policy,
        sys_drv: &sys_drv,
        dev_drv_present: dev_drv_prefix.is_some(),
        out_dir: &out_dir,
        rep_dir: &rep_dir,
        log_dir: &log_dir,
        hist_path: &hist_path,
        now_utc,
        now_iso: &now_iso,
        sw: &sw,
        op_id: &op_id,
        verdict,
        exit_code,
        pass_cnt,
        tot_cnt,
        c_free,
        c_used,
        r_free,
        r_used,
        m2_info: m2_info.as_ref(),
        m3_used,
        m4_dev,
        oc_mb,
        m5_wsl_mb,
        m5_wsl_events,
        m6_val,
        os_mem: &os_mem,
        mc_delta: &mc_delta,
        cpu_hw: &cpu_hw,
        cur_mhz,
        clk_ratio,
        load_pct,
        kernel_pct,
        intr_pct,
        dpc_pct,
        q_len,
        ctx_s,
        adapters_v: &adapters_v,
        nv: nv.as_ref(),
        phys_disks: &phys_disks,
        volumes: &volumes,
        max_busy,
        max_q,
        max_lat,
        triage_val,
        delta_since,
        findings_sum: &findings_sum,
        sess_v: sess_v.as_ref(),
        inf_health: inf_health.as_ref(),
        cache_db_mb,
        mcp_cnt,
        llm_cnt,
        vmmem_running,
        vmmem_priv_mb,
        ctx_val: ctx_val.as_ref(),
        sec_val: sec_val.as_ref(),
        net_val: net_val.as_ref(),
        central_jsonl_kb,
        inc_cnt,
        log_an: &log_an,
        gc_built: gc_built.as_ref(),
        mc_built: mc_built.as_ref(),
        constraints: &constraints,
    })
}
