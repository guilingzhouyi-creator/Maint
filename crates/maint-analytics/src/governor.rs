use crate::autogc::{run_auto_gc, AutoGcOpts};
use crate::charts::{parse_utc_flex, val_f64};
use crate::gc::{write_maint_gc_event, GcLedgerEvent};
use crate::logs::{invoke_maint_log_distill, invoke_maint_log_retention};
use crate::memcache::{build_maint_mem_cache_report, save_maint_runtime_trend_entry};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::error::Result;
use maint_core::logging::{
    decode_win_cli_bytes, new_op_id, write_maint_event, LogLevel, MaintEvent,
};
use maint_core::sync::{named_mutex_key, with_named_mutex, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{is_file_locked, query_drive_free_gb, remove_tree_safe};
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, compute_top_io_rates, query_os_memory_quick, round_n,
    snapshot_process_io_bytes, snapshot_processes, terminate_process_pid, MemCacheDelta,
    OsMemoryQuick, PdhSampler, WinProcessInfo,
};
use maint_win32::network_win::winhttp_request;
use maint_win32::sys_info::{query_os_boot_and_uptime, query_pagefile_usage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct GovernorOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub reason: &'a str,
    pub dry_run: bool,
    pub force_memcache_report: bool,
    pub force_log_distill: bool,
    pub skip_wsl: bool,
    pub wsl_only: bool,
    pub inference_only: bool,
    pub immediate_if_idle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PidSamplePoint {
    pub ts: String,
    pub priv_mb: f64,
    pub ws_mb: f64,
    pub peak_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernorState {
    pub schema: u32,
    #[serde(rename = "wslLastActiveUtc")]
    pub wsl_last_active_utc: Option<String>,
    #[serde(rename = "wslIdleStreak")]
    pub wsl_idle_streak: u32,
    #[serde(rename = "lastWslShutdownUtc")]
    pub last_wsl_shutdown_utc: Option<String>,
    #[serde(rename = "lastWslReason")]
    pub last_wsl_reason: Option<String>,
    #[serde(rename = "lastInfUnloadUtc")]
    pub last_inf_unload_utc: Option<String>,
    #[serde(rename = "lastTempHygieneUtc")]
    pub last_temp_hygiene_utc: Option<String>,
    #[serde(rename = "lastSpikeAlertUtc")]
    pub last_spike_alert_utc: Option<String>,
    #[serde(rename = "lastAutoGcUtc")]
    pub last_auto_gc_utc: Option<String>,
    #[serde(rename = "lastCheckedUtc")]
    pub last_checked_utc: Option<String>,
    #[serde(rename = "pidTrackers")]
    pub pid_trackers: BTreeMap<String, Vec<Value>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GovernorTickReport {
    pub ts: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub reason: String,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "commitPct")]
    pub commit_pct: f64,
    #[serde(rename = "usedGb")]
    pub used_gb: f64,
    #[serde(rename = "standbyGb")]
    pub standby_gb: f64,
    #[serde(rename = "copyHitDeltaPct")]
    pub copy_hit_delta_pct: Option<f64>,
    #[serde(rename = "softHitPct")]
    pub soft_hit_pct: Option<f64>,
    #[serde(rename = "cacheRegime")]
    pub cache_regime: String,
    #[serde(rename = "infAction")]
    pub inf_action: String,
    #[serde(rename = "wslAction")]
    pub wsl_action: String,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: usize,
    #[serde(rename = "tempHygieneMb")]
    pub temp_hygiene_mb: f64,
    #[serde(rename = "leakAlerts")]
    pub leak_alerts: Vec<String>,
    #[serde(rename = "spikeTriggers")]
    pub spike_triggers: Vec<String>,
    #[serde(rename = "trendRows")]
    pub trend_rows: usize,
    #[serde(rename = "memcacheRebuilt")]
    pub memcache_rebuilt: bool,
    #[serde(rename = "logDistillRan")]
    pub log_distill_ran: bool,
    #[serde(rename = "autoGcTriggered")]
    pub auto_gc_triggered: bool,
}

fn load_state(path: &Path) -> GovernorState {
    if let Ok(raw) = fs::read_to_string(path) {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        if let Ok(st) = serde_json::from_str::<GovernorState>(trimmed) {
            return st;
        }
    }
    GovernorState {
        schema: 2,
        ..Default::default()
    }
}

fn hours_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (Utc::now() - dt).num_seconds() as f64 / 3600.0)
}

fn minutes_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (Utc::now() - dt).num_seconds() as f64 / 60.0)
}

fn process_age_minutes(create_ft: u64) -> f64 {
    if create_ft == 0 {
        return 0.0;
    }
    let dt = crate::charts::filetime_to_utc(create_ft);
    ((Utc::now() - dt).num_seconds().max(0) as f64) / 60.0
}

fn govern_inference_daemon(
    policy: &Policy,
    commit_pct: f64,
    procs: &[WinProcessInfo],
    state: &mut GovernorState,
    dry_run: bool,
) -> (String, f64, f64) {
    let ig = &policy.inference_governance;
    let endpoint = if ig.endpoint.trim().is_empty() {
        "http://127.0.0.1:3435"
    } else {
        ig.endpoint.trim_end_matches('/')
    };
    let pid_path = if !ig.pid_file.trim().is_empty() {
        Some(PathBuf::from(expand_env_vars(&ig.pid_file)))
    } else {
        None
    };

    let health_url = format!("{endpoint}/health");
    let Ok(resp) = winhttp_request("GET", &health_url, None, None, 1200) else {
        // Stale PID cleanup if /health unreachable and PID absent from live processes
        if let Some(ref pf) = pid_path {
            if pf.is_file() {
                let alive_pid = fs::read_to_string(pf)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .is_some_and(|pid| procs.iter().any(|p| p.pid == pid));
                if !alive_pid && !dry_run {
                    let _ = fs::remove_file(pf);
                }
            }
        }
        return ("standby".to_owned(), 0.0, 0.0);
    };
    if !(200..300).contains(&resp.status) {
        return ("unhealthy_http".to_owned(), 0.0, 0.0);
    }
    let Ok(hv) = serde_json::from_slice::<Value>(&resp.body) else {
        return ("invalid_health_json".to_owned(), 0.0, 0.0);
    };

    let active_req = hv
        .get("active_requests")
        .or_else(|| hv.get("activeRequests"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let loaded_cnt = hv
        .get("loaded_models")
        .or_else(|| hv.get("loadedModels"))
        .and_then(Value::as_array)
        .map_or_else(
            || {
                let emb = hv
                    .get("embed_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let rnk = hv
                    .get("rerank_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                usize::from(emb) + usize::from(rnk)
            },
            Vec::len,
        );
    let idle_sec = hv
        .get("idle_sec")
        .or_else(|| hv.get("idleSec"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let vram_mb = hv
        .get("vram_allocated_mb")
        .or_else(|| hv.get("vramMb"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    if active_req > 0 {
        return ("active_busy".to_owned(), 0.0, vram_mb);
    }
    let unload_lim = if ig.auto_unload_on_idle_sec > 0.0 {
        ig.auto_unload_on_idle_sec
    } else {
        ig.max_idle_unload_sec.max(300.0)
    };
    if loaded_cnt > 0
        && (idle_sec >= unload_lim
            || (ig.governor_high_commit_pct > 0.0 && commit_pct >= ig.governor_high_commit_pct))
    {
        if dry_run {
            return ("would_unload".to_owned(), 0.0, vram_mb);
        }
        let u_url = format!("{endpoint}/unload");
        let _ = winhttp_request("POST", &u_url, None, None, 2500);
        state.last_inf_unload_utc = Some(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
        return ("unloaded".to_owned(), vram_mb, 0.0);
    }

    if loaded_cnt == 0
        && ig.unloaded_bloat_exit_priv_mb > 0.0
        && ig.unloaded_bloat_min_idle_sec > 0.0
        && idle_sec >= ig.unloaded_bloat_min_idle_sec
    {
        let srv_proc = procs.iter().find(|p| {
            (p.name_lower.contains("llama")
                || p.name_lower.contains("devmem")
                || p.name_lower.contains("embedding")
                || p.name_lower.contains("python"))
                && p.private_mb >= ig.unloaded_bloat_exit_priv_mb
        });
        if srv_proc.is_some() {
            if dry_run {
                return ("would_exit_bloat".to_owned(), 0.0, vram_mb);
            }
            let e_url = format!("{endpoint}/exit");
            let _ = winhttp_request("POST", &e_url, None, None, 2000);
            return ("exited_bloat".to_owned(), 0.0, 0.0);
        }
    }
    ("healthy_idle".to_owned(), 0.0, vram_mb)
}

fn prune_orphans_and_idle_daemons(
    policy: &Policy,
    procs: &[WinProcessInfo],
    dry_run: bool,
) -> (usize, f64) {
    let live_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
    let max_mcp_priv = if policy.inference_governance.max_python_mcp_priv_mb > 0.0 {
        policy.inference_governance.max_python_mcp_priv_mb
    } else {
        1600.0
    };
    let min_age_m = if policy.inference_governance.orphan_min_age_minutes > 0.0 {
        policy.inference_governance.orphan_min_age_minutes
    } else {
        10.0
    };
    let gradle_age_m = if policy.runtime_monitoring.idle_gradle_min_age_minutes > 0.0 {
        policy.runtime_monitoring.idle_gradle_min_age_minutes
    } else {
        45.0
    };

    let mut pruned = 0usize;
    let mut freed_mb = 0.0_f64;

    for p in procs {
        let orphan_parent = p.ppid != 0 && !live_pids.contains(&p.ppid);
        let age = process_age_minutes(p.create_filetime_100ns);
        let is_py = p.name_lower == "python" || p.name_lower == "python.exe";
        if is_py && orphan_parent && p.private_mb > max_mcp_priv && age > min_age_m {
            if !dry_run && terminate_process_pid(p.pid) {
                pruned += 1;
                freed_mb += p.private_mb;
            } else if dry_run {
                pruned += 1;
            }
            continue;
        }
        let is_gradle_daemon = (p.name_lower == "java" || p.name_lower == "java.exe")
            && p.private_mb >= 350.0
            && age >= gradle_age_m
            && p.exe_path.to_ascii_lowercase().contains("gradle");
        if is_gradle_daemon {
            if !dry_run && terminate_process_pid(p.pid) {
                pruned += 1;
                freed_mb += p.private_mb;
            } else if dry_run {
                pruned += 1;
            }
        }
    }
    (pruned, round_n(freed_mb, 1))
}

fn run_temp_micro_hygiene(
    policy: &Policy,
    procs: &[WinProcessInfo],
    state: &mut GovernorState,
    dry_run: bool,
) -> f64 {
    if !policy.runtime_monitoring.auto_prune_temp_hygiene {
        return 0.0;
    }
    let interval_h = if policy.runtime_monitoring.temp_hygiene_interval_hours > 0.0 {
        policy.runtime_monitoring.temp_hygiene_interval_hours
    } else {
        6.0
    };
    if hours_since(state.last_temp_hygiene_utc.as_deref()).is_some_and(|h| h < interval_h) {
        return 0.0;
    }
    let ra_busy = procs.iter().any(|p| p.name_lower.contains("rust-analyzer"));
    let min_age_m = if policy.runtime_monitoring.proc_macro_temp_min_age_minutes > 0.0 {
        policy.runtime_monitoring.proc_macro_temp_min_age_minutes
    } else {
        120.0
    };
    let cut = Utc::now() - Duration::minutes(min_age_m as i64);
    let temp = std::env::temp_dir();
    let mut freed_bytes = 0u64;
    if let Ok(rd) = fs::read_dir(&temp) {
        for ent in rd.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !nm.starts_with("proc-macro-srv") && !nm.starts_with("rust-analyzer") {
                continue;
            }
            if ra_busy {
                continue;
            }
            let mt = ent
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(Utc::now);
            if mt >= cut {
                continue;
            }
            if p.is_file() && !is_file_locked(&p) && policy.ensure_unprotected(&p).is_ok() {
                let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                if !dry_run && fs::remove_file(&p).is_ok() {
                    freed_bytes = freed_bytes.saturating_add(sz);
                }
            } else if p.is_dir() && policy.ensure_unprotected(&p).is_ok() && !dry_run {
                let _ = remove_tree_safe(policy, &p, false);
            }
        }
    }
    if !dry_run {
        state.last_temp_hygiene_utc = Some(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    round_n(freed_bytes as f64 / 1_048_576.0, 2)
}

struct GovernorSpikeInput<'a> {
    now_iso: &'a str,
    triggers: &'a [String],
    os_mem: &'a OsMemoryQuick,
    delta: &'a MemCacheDelta,
    comp_mb: f64,
    pf_used_mb: u64,
    by_priv_desc: &'a [&'a WinProcessInfo],
    top_fam3: &'a [String],
    top_io3: &'a [String],
    spike_free_gb: f64,
}

fn build_governor_spike_record(inp: &GovernorSpikeInput<'_>) -> Value {
    let top_runtime: Vec<Value> = inp
        .by_priv_desc
        .iter()
        .filter(|p| p.pid > 4 && !matches!(p.name_lower.as_str(), "idle" | "system" | "registry"))
        .take(4)
        .map(|p| {
            json!({
                "family": p.name.trim_end_matches(".exe"),
                "cnt": 1,
                "pid": p.pid,
                "privMb": round_n(p.private_mb, 1),
                "wsMb": round_n(p.working_set_mb, 1),
            })
        })
        .collect();
    let hard_fault_spike = matches!(
        inp.delta.cache_regime.as_str(),
        "HARD_FAULT_BURST" | "REPURPOSE_THRASH" | "STANDBY_SQUEEZE"
    );
    let rt_ok = !hard_fault_spike
        && inp.os_mem.available_gb >= inp.spike_free_gb.max(3.0)
        && inp.triggers.iter().all(|t| !t.starts_with("HIGH_COMMIT"));
    json!({
        "ts": inp.now_iso,
        "source": "runtime-governor",
        "triggers": inp.triggers,
        "mem": {
            "usedGb": inp.os_mem.used_gb,
            "commitPct": inp.os_mem.commit_pct,
            "freeGb": inp.os_mem.available_gb,
            "standbyGb": inp.delta.standby_gb,
            "freeZeroGb": inp.delta.free_zero_gb,
            "compMb": inp.comp_mb,
            "sysCacheMb": inp.delta.sys_cache_mb,
            "pfUsedMb": inp.pf_used_mb,
            "pagesInSec": inp.delta.pages_input_per_sec,
            "repurposedSec": inp.delta.repurposed_per_sec,
            "copyActive": inp.delta.copy_read_active,
            "copyOpsSec": inp.delta.copy_read_ops_per_sec,
            "copyHitPct": inp.delta.copy_read_hit_pct,
            "copyHitDeltaPct": inp.delta.copy_read_hit_delta_pct,
            "softHitPct": inp.delta.soft_fault_hit_pct,
            "regime": inp.delta.cache_regime,
            "rtOk": rt_ok,
            "topRuntime": top_runtime,
            "topFam3": inp.top_fam3,
            "topIo3": inp.top_io3,
        },
        "gpu": Value::Null,
    })
}

/// Evaluate rolling PID private-memory leak slope across recent tracker samples.
#[must_use]
pub fn evaluate_pid_leak_growth(
    samples: &[Value],
    min_windows: usize,
    min_growth_mb: f64,
) -> Option<f64> {
    if samples.len() < min_windows.max(3) {
        return None;
    }
    let first = samples.first().and_then(|s| val_f64(s, "priv"))?;
    let last = samples.last().and_then(|s| val_f64(s, "priv"))?;
    let growth = round_n(last - first, 1);
    if growth >= min_growth_mb {
        Some(growth)
    } else {
        None
    }
}

fn update_pid_trackers(
    policy: &Policy,
    procs: &[WinProcessInfo],
    state: &mut GovernorState,
    now_iso: &str,
) -> Vec<String> {
    let min_priv = if policy.runtime_monitoring.leak_track_min_priv_mb > 0.0 {
        policy.runtime_monitoring.leak_track_min_priv_mb
    } else {
        280.0
    };
    let min_wins = policy.runtime_monitoring.leak_min_windows.max(4);
    let min_grow = if policy.runtime_monitoring.leak_min_growth_mb > 0.0 {
        policy.runtime_monitoring.leak_min_growth_mb
    } else {
        250.0
    };
    let mut alive_keys: HashSet<String> = HashSet::new();
    let mut alerts = Vec::new();
    for p in procs {
        if p.private_mb < min_priv {
            continue;
        }
        let key = format!("{}|{}", p.pid, p.name);
        alive_keys.insert(key.clone());
        let arr = state.pid_trackers.entry(key.clone()).or_default();
        arr.push(json!({
            "ts": now_iso,
            "priv": round_n(p.private_mb, 1),
            "ws": round_n(p.working_set_mb, 1),
            "peak": round_n(p.peak_ws_mb, 1),
        }));
        if arr.len() > 12 {
            let drain_n = arr.len() - 12;
            arr.drain(0..drain_n);
        }
        if let Some(grow) = evaluate_pid_leak_growth(arr, min_wins, min_grow) {
            alerts.push(format!("{key} +{grow}MB"));
        }
    }
    state.pid_trackers.retain(|k, _| alive_keys.contains(k));
    alerts
}

fn govern_wsl_idle(
    policy: &Policy,
    procs: &[WinProcessInfo],
    state: &mut GovernorState,
    now_iso: &str,
    dry_run: bool,
) -> String {
    let vmmem = procs.iter().find(|p| p.name_lower.contains("vmmem"));
    let Some(vp) = vmmem else {
        state.wsl_idle_streak = 0;
        return "stopped".to_owned();
    };
    let distro = if policy.wsl_governor.distro.trim().is_empty() {
        "Ubuntu"
    } else {
        policy.wsl_governor.distro.trim()
    };
    let probe = Command::new("wsl.exe")
        .args(["-d", distro, "--", "sh", "-c", "cat /proc/loadavg && ps -eo comm= | grep -E 'cargo|rustc|node|python|vim|nvim|tmux' | wc -l"])
        .output();
    let busy = match probe {
        Ok(out) if out.status.success() => {
            let txt = decode_win_cli_bytes(&out.stdout);
            let mut lines = txt.lines();
            let load_1m = lines
                .next()
                .and_then(|l| l.split_whitespace().next())
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0);
            let workers = lines
                .next()
                .and_then(|l| l.trim().parse::<u32>().ok())
                .unwrap_or(0);
            load_1m > 0.35 || workers > 0
        }
        _ => true,
    };
    if busy {
        state.wsl_idle_streak = 0;
        state.wsl_last_active_utc = Some(now_iso.to_owned());
        return "active".to_owned();
    }
    state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
    let min_probes = policy.wsl_governor.min_consecutive_idle_probes.max(3);
    let min_idle_m = if policy.wsl_governor.idle_shutdown_minutes > 0.0 {
        policy.wsl_governor.idle_shutdown_minutes
    } else {
        15.0
    };
    let idle_m = minutes_since(state.wsl_last_active_utc.as_deref()).unwrap_or(min_idle_m);
    if state.wsl_idle_streak >= min_probes && idle_m >= min_idle_m {
        if dry_run {
            return format!("would_shutdown(streak={})", state.wsl_idle_streak);
        }
        let _ = Command::new("wsl.exe").arg("--shutdown").output();
        state.last_wsl_shutdown_utc = Some(now_iso.to_owned());
        state.last_wsl_reason = Some("scheduled_idle".to_owned());
        state.wsl_idle_streak = 0;
        return format!("shutdown(vmmem={}MB)", round_n(vp.private_mb, 0));
    }
    format!("idle_probe(streak={})", state.wsl_idle_streak)
}

/// Execute one complete `Invoke-RuntimeGovernor` control tick (PDH delta, :3435, WSL, trend/spikes, auto-GC).
pub fn run_runtime_governor(opts: &GovernorOpts<'_>) -> Result<GovernorTickReport> {
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    let rep_dir = out_dir.join("reports");
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let mtx = named_mutex_key("RuntimeGovernor");
    with_named_mutex(&mtx, 15_000, || {
        let op_id = new_op_id("gov");
        let state_path = log_dir.join("runtime-governor-state.json");
        let mut state = load_state(&state_path);

        if opts.wsl_only || opts.inference_only {
            let procs = snapshot_processes(false);
            let os_mem = query_os_memory_quick()?;
            let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let inf_action = if opts.inference_only {
                govern_inference_daemon(
                    &policy,
                    os_mem.commit_pct,
                    &procs,
                    &mut state,
                    opts.dry_run,
                )
                .0
            } else {
                "skipped".to_owned()
            };
            let wsl_action = if opts.wsl_only && !opts.skip_wsl {
                if opts.immediate_if_idle {
                    state.wsl_idle_streak = policy.wsl_governor.min_consecutive_idle_probes.max(3);
                    state.wsl_last_active_utc = None;
                }
                govern_wsl_idle(&policy, &procs, &mut state, &now_iso, opts.dry_run)
            } else {
                "skipped".to_owned()
            };
            state.last_checked_utc = Some(now_iso.clone());
            if !opts.dry_run {
                let mut s_json = serde_json::to_string_pretty(&state)?;
                s_json.push('\n');
                write_atomic_utf8(&state_path, &s_json)?;
            }
            return Ok(GovernorTickReport {
                ts: now_iso,
                op_id,
                reason: opts.reason.to_owned(),
                dry_run: opts.dry_run,
                commit_pct: os_mem.commit_pct,
                used_gb: os_mem.used_gb,
                standby_gb: 0.0,
                copy_hit_delta_pct: None,
                soft_hit_pct: None,
                cache_regime: "TARGETED_TICK".to_owned(),
                inf_action,
                wsl_action,
                orphans_pruned: 0,
                temp_hygiene_mb: 0.0,
                leak_alerts: Vec::new(),
                spike_triggers: Vec::new(),
                trend_rows: 0,
                memcache_rebuilt: false,
                log_distill_ran: false,
                auto_gc_triggered: false,
            });
        }

        let sampler = PdhSampler::open_system_monitor(false).ok();
        let io_pre = snapshot_process_io_bytes();
        let io_t0 = Instant::now();
        let t0 = sampler.as_ref().and_then(|s| s.collect().ok());
        if t0.is_some() {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let procs = snapshot_processes(true);
        let io_elapsed_sec = io_t0.elapsed().as_secs_f64();
        let os_mem = query_os_memory_quick()?;
        let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
        let (pf_used_mb, pf_peak_mb) = query_pagefile_usage();
        let t1 = sampler.as_ref().and_then(|s| s.collect().ok());

        let delta = match (&t0, &t1) {
            (Some(s0), Some(s1)) => compute_mem_cache_delta(
                s0,
                s1,
                os_mem.available_gb,
                os_mem.commit_pct,
                &policy.runtime_monitoring,
            ),
            _ => {
                // Fallback synthetic delta when PDH unavailable
                compute_mem_cache_delta(
                    &Default::default(),
                    &Default::default(),
                    os_mem.available_gb,
                    os_mem.commit_pct,
                    &policy.runtime_monitoring,
                )
            }
        };

        let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let (inf_action, vram_recl_mb, inf_vram_res_mb) =
            govern_inference_daemon(&policy, os_mem.commit_pct, &procs, &mut state, opts.dry_run);
        let (orphans_pruned, mem_recl_mb) =
            prune_orphans_and_idle_daemons(&policy, &procs, opts.dry_run);
        let temp_hyg_mb = run_temp_micro_hygiene(&policy, &procs, &mut state, opts.dry_run);
        let leak_alerts = update_pid_trackers(&policy, &procs, &mut state, &now_iso);
        let wsl_action = if opts.skip_wsl {
            "skipped".to_owned()
        } else {
            if opts.immediate_if_idle {
                state.wsl_idle_streak = state
                    .wsl_idle_streak
                    .max(policy.wsl_governor.min_consecutive_idle_probes.max(3));
                state.wsl_last_active_utc = None;
            }
            govern_wsl_idle(&policy, &procs, &mut state, &now_iso, opts.dry_run)
        };

        let mut spike_triggers: Vec<String> = Vec::new();
        let commit_warn = if policy.thresholds.m6_commit_warn_pct > 0.0 {
            policy.thresholds.m6_commit_warn_pct
        } else {
            80.0
        };
        if os_mem.commit_pct >= commit_warn {
            spike_triggers.push(format!("HIGH_COMMIT({}%)", os_mem.commit_pct));
        }
        if delta.standby_squeezed {
            spike_triggers.push(format!("STANDBY_SQUEEZE({}GB)", delta.standby_gb));
        }
        if matches!(
            delta.cache_regime.as_str(),
            "HARD_FAULT_BURST" | "REPURPOSE_THRASH"
        ) {
            spike_triggers.push(delta.cache_regime.clone());
        }
        if !leak_alerts.is_empty() {
            spike_triggers.push(format!("PID_GROWTH({})", leak_alerts.len()));
        }

        let c_free = query_drive_free_gb("C:");
        let r_free = query_drive_free_gb("R:");
        let comp_mb = procs
            .iter()
            .find(|p| p.name_lower.starts_with("memory compression"))
            .map(|p| round_n(p.working_set_mb, 1))
            .unwrap_or(0.0);
        let msmp_priv_mb = procs
            .iter()
            .filter(|p| p.name_lower.starts_with("msmpeng"))
            .map(|p| p.private_mb)
            .fold(0.0_f64, f64::max);
        let mut by_priv_desc: Vec<&WinProcessInfo> = procs.iter().collect();
        by_priv_desc.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb));
        let top3: Vec<String> = by_priv_desc
            .iter()
            .take(3)
            .map(|p| {
                format!(
                    "{}#{}:{}M",
                    p.name.trim_end_matches(".exe"),
                    p.pid,
                    round_n(p.private_mb, 1)
                )
            })
            .collect();
        let mut fam_map: BTreeMap<String, f64> = BTreeMap::new();
        for p in &procs {
            let fam = p.name.trim_end_matches(".exe").to_owned();
            *fam_map.entry(fam).or_insert(0.0) += p.private_mb;
        }
        let mut fam_vec: Vec<(String, f64)> = fam_map.into_iter().collect();
        fam_vec.sort_by(|a, b| b.1.total_cmp(&a.1));
        let top_fam3: Vec<String> = fam_vec
            .into_iter()
            .take(3)
            .map(|(f, m)| format!("{f}:{}M", round_n(m, 1)))
            .collect();

        let top_io3 = compute_top_io_rates(&io_pre, &procs, io_elapsed_sec);
        let static_cnt = procs
            .iter()
            .filter(|p| {
                p.create_filetime_100ns != 0
                    && process_age_minutes(p.create_filetime_100ns) >= up_min * 0.9
            })
            .count();

        let trend_entry = json!({
            "ts": now_iso,
            "reason": opts.reason,
            "usedGb": os_mem.used_gb,
            "freeGb": os_mem.available_gb,
            "freeZeroGb": delta.free_zero_gb,
            "standbyGb": delta.standby_gb,
            "standbyCoreMb": delta.standby_core_mb,
            "standbySqueezed": delta.standby_squeezed,
            "modifiedMb": delta.modified_mb,
            "sysCacheMb": delta.sys_cache_mb,
            "compMb": comp_mb,
            "commitPct": os_mem.commit_pct,
            "nonPagedGb": os_mem.non_paged_gb,
            "pfUsedMb": pf_used_mb,
            "pfPeakMb": pf_peak_mb,
            "pagesInSec": delta.pages_input_per_sec,
            "repurposedSec": delta.repurposed_per_sec,
            "copyActive": delta.copy_read_active,
            "copyHitPct": delta.copy_read_hit_pct,
            "copyHitDeltaPct": delta.copy_read_hit_delta_pct,
            "copyBootPct": delta.copy_read_boot_pct,
            "copyOpsSec": delta.copy_read_ops_per_sec,
            "softHitPct": delta.soft_fault_hit_pct,
            "softBootPct": delta.soft_fault_boot_pct,
            "regime": delta.cache_regime,
            "infState": inf_action,
            "vramResMb": round_n(inf_vram_res_mb, 1),
            "leakCnt": leak_alerts.len(),
            "staticCnt": static_cnt,
            "orphans": orphans_pruned,
            "tempCleanMb": temp_hyg_mb,
            "msMpPrivMb": round_n(msmp_priv_mb, 1),
            "cFreeGb": c_free,
            "rFreeGb": r_free,
            "top3": top3,
            "topFam3": top_fam3,
            "topIo3": top_io3,
            "bootTimeUtc": boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "uptimeHours": up_hr,
        });

        let trend_rows = if !opts.dry_run {
            let max_r = if policy.runtime_monitoring.trend_max_rows > 0 {
                policy.runtime_monitoring.trend_max_rows
            } else {
                2000
            };
            let min_iv = if policy.runtime_monitoring.trend_min_interval_sec > 0.0 {
                policy.runtime_monitoring.trend_min_interval_sec
            } else {
                240.0
            };
            save_maint_runtime_trend_entry(
                &rep_dir.join("runtime-trend.jsonl"),
                &trend_entry,
                max_r,
                min_iv,
            )
            .map(|r| r.rows)
            .unwrap_or(0)
        } else {
            0
        };

        if !opts.dry_run && !spike_triggers.is_empty() {
            let cool_m = if policy.runtime_monitoring.spike_alert_cooldown_minutes > 0.0 {
                policy.runtime_monitoring.spike_alert_cooldown_minutes
            } else {
                15.0
            };
            let cooled =
                minutes_since(state.last_spike_alert_utc.as_deref()).is_none_or(|m| m >= cool_m);
            if cooled {
                let spike_rec = build_governor_spike_record(&GovernorSpikeInput {
                    now_iso: &now_iso,
                    triggers: &spike_triggers,
                    os_mem: &os_mem,
                    delta: &delta,
                    comp_mb,
                    pf_used_mb,
                    by_priv_desc: &by_priv_desc,
                    top_fam3: &top_fam3,
                    top_io3: &top_io3,
                    spike_free_gb: policy.inference_governance.governor_spike_free_gb,
                });
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_dir.join("resource-spikes.jsonl"))
                {
                    let _ = writeln!(
                        f,
                        "{}",
                        serde_json::to_string(&spike_rec).unwrap_or_default()
                    );
                }
                state.last_spike_alert_utc = Some(now_iso.clone());
            }
        }

        if !opts.dry_run
            && (mem_recl_mb > 0.0 || vram_recl_mb > 0.0 || orphans_pruned > 0 || temp_hyg_mb >= 0.1)
        {
            let _ = write_maint_gc_event(
                &out_dir,
                opts.main_dir,
                GcLedgerEvent {
                    schema: 1,
                    event_id: format!("governor|{op_id}"),
                    ts: now_iso.clone(),
                    day: Utc::now().format("%Y-%m-%d").to_string(),
                    source: "governor".to_owned(),
                    mode: "AUTO".to_owned(),
                    op_id: op_id.clone(),
                    log_ref: r"logs\maintenance.jsonl".to_owned(),
                    realm: if temp_hyg_mb >= 0.1 && mem_recl_mb == 0.0 {
                        "DISK".to_owned()
                    } else {
                        "MEM".to_owned()
                    },
                    disk_reclaimed_mb: temp_hyg_mb,
                    mem_reclaimed_mb: mem_recl_mb,
                    vram_reclaimed_mb: vram_recl_mb,
                    orphans_pruned: orphans_pruned as i64,
                    ..Default::default()
                },
            );
        }

        // Periodic MemCache trend rebuild (15m) & Log distill (6h)
        let mc_path = rep_dir.join("mem-cache-trend-latest.json");
        let mc_iv_m = if policy.runtime_monitoring.memcache_report_interval_minutes > 0.0 {
            policy.runtime_monitoring.memcache_report_interval_minutes
        } else {
            15.0
        };
        let need_mc = opts.force_memcache_report
            || !mc_path.is_file()
            || fs::metadata(&mc_path)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (Utc::now() - DateTime::<Utc>::from(mt)).num_minutes() as f64 >= mc_iv_m
                });
        let memcache_rebuilt = if !opts.dry_run && need_mc {
            build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, Some(&trend_entry)).is_ok()
        } else {
            false
        };

        let inc_idx = out_dir.join(r"incidents\incidents-index.json");
        let ld_iv_h = if policy.runtime_monitoring.log_distill_interval_hours > 0.0 {
            policy.runtime_monitoring.log_distill_interval_hours
        } else {
            6.0
        };
        let need_ld = opts.force_log_distill
            || !inc_idx.is_file()
            || fs::metadata(&inc_idx)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (Utc::now() - DateTime::<Utc>::from(mt)).num_minutes() as f64 >= ld_iv_h * 60.0
                });
        let log_distill_ran = if !opts.dry_run && need_ld {
            let _ = invoke_maint_log_distill(Some(&out_dir), opts.main_dir, false);
            let _ = invoke_maint_log_retention(Some(&out_dir), opts.main_dir, false);
            true
        } else {
            false
        };

        // Watermark AutoGc trigger
        let mut auto_gc_triggered = false;
        if !opts.dry_run && policy.autogc.governor_auto_trigger {
            let c_free_val = c_free.unwrap_or(999.0);
            let r_trig =
                r_free.is_some_and(|r| r < policy.autogc.auto_prune_r_drive_below_gb.max(25.0));
            let c_trig = c_free_val < policy.thresholds.m1_healthy_gb.max(100.0);
            let cool_h = if r_trig {
                policy.autogc.governor_r_yellow_cooldown_hours.max(4.0)
            } else {
                policy.autogc.governor_c_low_cooldown_hours.max(12.0)
            };
            let cooled = hours_since(state.last_auto_gc_utc.as_deref()).is_none_or(|h| h >= cool_h);
            if (r_trig || c_trig) && cooled {
                let _ = run_auto_gc(&AutoGcOpts {
                    main_dir: opts.main_dir,
                    out_dir_override: Some(&out_dir),
                    approve: false,
                    dry_run: false,
                    include_dormant_scan: false,
                    force_cargo_sweep: false,
                    auto_compact_cold: true,
                    skip_context_audit: true,
                    ids: Vec::new(),
                    categories: Vec::new(),
                    compact_only: false,
                    include_soft_locked: false,
                });
                state.last_auto_gc_utc = Some(now_iso.clone());
                auto_gc_triggered = true;
            }
        }

        state.last_checked_utc = Some(now_iso.clone());
        if !opts.dry_run {
            let mut s_json = serde_json::to_string_pretty(&state)?;
            s_json.push('\n');
            write_atomic_utf8(&state_path, &s_json)?;
        }

        let summary_msg = format!(
            "reason={} dryRun={} commit={}% used={}G standby={}G regime={} inf={} wsl={}",
            opts.reason,
            opts.dry_run,
            os_mem.commit_pct,
            os_mem.used_gb,
            delta.standby_gb,
            delta.cache_regime,
            inf_action,
            wsl_action
        );
        if !opts.dry_run {
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: opts.main_dir,
                component: "governor",
                event: "governor_tick",
                message: &summary_msg,
                level: if spike_triggers.is_empty() {
                    LogLevel::Info
                } else {
                    LogLevel::Warn
                },
                op_id: &op_id,
                data: None,
            });
        }

        Ok(GovernorTickReport {
            ts: now_iso,
            op_id,
            reason: opts.reason.to_owned(),
            dry_run: opts.dry_run,
            commit_pct: os_mem.commit_pct,
            used_gb: os_mem.used_gb,
            standby_gb: delta.standby_gb,
            copy_hit_delta_pct: delta.copy_read_hit_delta_pct,
            soft_hit_pct: delta.soft_fault_hit_pct,
            cache_regime: delta.cache_regime,
            inf_action,
            wsl_action,
            orphans_pruned,
            temp_hygiene_mb: temp_hyg_mb,
            leak_alerts,
            spike_triggers,
            trend_rows,
            memcache_rebuilt,
            log_distill_ran,
            auto_gc_triggered,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_leak_tracker_flags_sustained_growth() {
        let samples = vec![
            json!({ "ts": "2026-11-30T00:00:00Z", "priv": 300.0 }),
            json!({ "ts": "2026-11-30T00:05:00Z", "priv": 420.0 }),
            json!({ "ts": "2026-11-30T00:10:00Z", "priv": 540.0 }),
            json!({ "ts": "2026-11-30T00:15:00Z", "priv": 660.0 }),
        ];
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 250.0), Some(360.0));
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 400.0), None);
    }

    #[test]
    fn dry_run_governor_does_not_create_runtime_state_in_temp_dir() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let main_dir = Path::new(r"C:\Maintenance");
            if main_dir.join(r"config\policy.json").is_file() {
                let res = run_runtime_governor(&GovernorOpts {
                    main_dir,
                    out_dir_override: Some(dir.path()),
                    reason: "test",
                    dry_run: true,
                    force_memcache_report: false,
                    force_log_distill: false,
                    skip_wsl: true,
                    wsl_only: false,
                    inference_only: false,
                    immediate_if_idle: false,
                });
                assert!(res.is_ok());
                assert!(!dir
                    .path()
                    .join(r"logs\runtime-governor-state.json")
                    .exists());
                    assert!(!dir.path().join(r"logs\runtime-trend.jsonl").exists());
                }
            }
        }

    #[test]
    fn governor_spike_record_uses_sorted_runtime_and_mem_wrapper() {
        let idle = WinProcessInfo {
            pid: 0,
            name: "Idle".to_owned(),
            name_lower: "idle".to_owned(),
            private_mb: 0.1,
            ..Default::default()
        };
        let heavy = WinProcessInfo {
            pid: 4242,
            name: "Antigravity".to_owned(),
            name_lower: "antigravity".to_owned(),
            private_mb: 1850.5,
            working_set_mb: 1920.0,
            ..Default::default()
        };
        let os_mem = OsMemoryQuick {
            used_gb: 20.0,
            available_gb: 11.8,
            commit_pct: 55.0,
            ..Default::default()
        };
        let delta = MemCacheDelta {
            standby_gb: 10.2,
            cache_regime: "HEALTHY_WARM".to_owned(),
            ..Default::default()
        };
        let ranked = vec![&heavy, &idle];
        let rec = build_governor_spike_record(&GovernorSpikeInput {
            now_iso: "2026-11-30T10:00:00Z",
            triggers: &["PID_GROWTH(1)".to_owned()],
            os_mem: &os_mem,
            delta: &delta,
            comp_mb: 400.0,
            pf_used_mb: 64,
            by_priv_desc: &ranked,
            top_fam3: &["Antigravity:1850.5M".to_owned()],
            top_io3: &["rustc#4242:120.5MBs".to_owned()],
            spike_free_gb: 3.0,
        });
        assert_eq!(rec["source"], "runtime-governor");
        assert_eq!(rec["mem"]["topRuntime"][0]["family"], "Antigravity");
        assert_eq!(rec["mem"]["topRuntime"][0]["pid"], 4242);
        assert_eq!(rec["mem"]["topIo3"][0], "rustc#4242:120.5MBs");
    }
}
