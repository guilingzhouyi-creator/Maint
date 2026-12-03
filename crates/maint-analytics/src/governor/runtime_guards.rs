use crate::charts::{parse_utc_flex, val_f64};
use crate::shared::{probe_inference_health, resolve_inference_base_url, InferenceProbeError};
use chrono::{Duration, Utc};
use maint_core::config::{expand_env_vars, Policy};
use maint_win32::filesystem_ntfs::{
    is_file_locked, list_top_level_entries_win32, remove_tree_safe,
};
use maint_win32::memory_pdh::{
    query_pid_exe_path, query_process_command_line, round_n, terminate_process_pid, MemCacheDelta,
    OsMemoryQuick, ProcessTableSoA, WinProcessInfo,
};
use maint_win32::network_win::winhttp_request;
use maint_win32::os_env::decode_win_cli_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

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
    #[serde(rename = "lastRFreeGb")]
    pub last_r_free_gb: Option<f64>,
    #[serde(rename = "lastRFreeTsUtc")]
    pub last_r_free_ts_utc: Option<String>,
    #[serde(rename = "rBurnEmaGbDay")]
    pub r_burn_ema_gb_day: Option<f64>,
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
    #[serde(rename = "recommendedNextSec")]
    pub recommended_next_sec: u64,
    #[serde(rename = "onAcPower")]
    pub on_ac_power: bool,
    #[serde(rename = "userIdleSec")]
    pub user_idle_sec: Option<u64>,
    #[serde(rename = "cpuUtilPct")]
    pub cpu_util_pct: Option<f64>,
}

pub(super) fn load_state(path: &Path) -> GovernorState {
    if let Ok(st) = maint_core::sync::read_json_no_bom::<GovernorState>(path) {
        return st;
    }
    GovernorState {
        schema: 2,
        ..Default::default()
    }
}

pub(super) fn hours_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (Utc::now() - dt).num_seconds() as f64 / 3600.0)
}

pub(super) fn minutes_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (Utc::now() - dt).num_seconds() as f64 / 60.0)
}

pub(super) fn process_age_minutes(create_ft: u64) -> f64 {
    if create_ft == 0 {
        return 0.0;
    }
    let dt = crate::charts::filetime_to_utc(create_ft);
    ((Utc::now() - dt).num_seconds().max(0) as f64) / 60.0
}

pub(super) fn govern_inference_daemon(
    policy: &Policy,
    commit_pct: f64,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    dry_run: bool,
) -> (String, f64, f64) {
    let ig = &policy.inference_governance;
    let Some(endpoint) = resolve_inference_base_url(&ig.endpoint) else {
        return ("standby".to_owned(), 0.0, 0.0);
    };
    let pid_path = if !ig.pid_file.trim().is_empty() {
        Some(PathBuf::from(expand_env_vars(&ig.pid_file)))
    } else {
        None
    };

    let hv = match probe_inference_health(&endpoint, 1200) {
        Ok(v) => v,
        Err(InferenceProbeError::Unreachable) => {
            // Stale PID cleanup if /health unreachable and PID absent from live processes
            if let Some(ref pf) = pid_path {
                if pf.is_file() {
                    let alive_pid = fs::read_to_string(pf)
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        .is_some_and(|pid| procs.pids.contains(&pid));
                    if !alive_pid && !dry_run {
                        let _ = fs::remove_file(pf);
                    }
                }
            }
            return ("standby".to_owned(), 0.0, 0.0);
        }
        Err(InferenceProbeError::HttpStatus(_)) => {
            return ("unhealthy_http".to_owned(), 0.0, 0.0);
        }
        Err(InferenceProbeError::InvalidJson) => {
            return ("invalid_health_json".to_owned(), 0.0, 0.0);
        }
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
        maint_core::config::or_pos_f64(ig.max_idle_unload_sec, 300.0)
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
        state.last_inf_unload_utc = Some(maint_core::now_iso_utc());
        return ("unloaded".to_owned(), vram_mb, 0.0);
    }

    if loaded_cnt == 0
        && ig.unloaded_bloat_exit_priv_mb > 0.0
        && ig.unloaded_bloat_min_idle_sec > 0.0
        && idle_sec >= ig.unloaded_bloat_min_idle_sec
    {
        let recorded_pid = pid_path
            .as_ref()
            .filter(|pf| pf.is_file())
            .and_then(|pf| fs::read_to_string(pf).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        let srv_proc = (0..procs.len()).find(|&i| {
            let priv_mb = f64::from(procs.private_kb[i]) / 1024.0;
            if priv_mb < ig.unloaded_bloat_exit_priv_mb {
                return false;
            }
            let pid = procs.pids[i];
            if let Some(rpid) = recorded_pid {
                return pid == rpid;
            }
            let name_lower = procs.names_lower[i].as_str();
            if name_lower.contains("llama")
                || name_lower.contains("devmem")
                || name_lower.contains("embedding")
                || name_lower.contains("pf-serve")
            {
                return true;
            }
            if name_lower == "python" || name_lower == "python.exe" {
                return query_process_command_line(pid).is_some_and(|cmd| {
                    let cl = cmd.to_ascii_lowercase();
                    cl.contains("inference")
                        || cl.contains("devmem")
                        || cl.contains("embedding")
                        || cl.contains("llama")
                        || cl.contains("uvicorn")
                        || cl.contains(":3435")
                        || cl.contains("3435")
                });
            }
            false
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

fn is_mcp_worker_python(pid: u32) -> bool {
    let Some(cmd) = query_process_command_line(pid) else {
        return false;
    };
    let cl = cmd.to_ascii_lowercase();
    cl.contains("mcp")
        || cl.contains("fastmcp")
        || cl.contains("devmem")
        || cl.contains("dev-memory")
        || cl.contains("stdio")
        || cl.contains("antigravity")
        || cl.contains("codex")
        || cl.contains("claude")
        || cl.contains("rag")
}

pub(super) fn prune_orphans_and_idle_daemons(
    policy: &Policy,
    procs: &ProcessTableSoA,
    dry_run: bool,
) -> (usize, f64) {
    let live_pids: HashSet<u32> = procs.pids.iter().copied().collect();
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

    for i in 0..procs.len() {
        let pid = procs.pids[i];
        let ppid = procs.ppids[i];
        let name_lower = procs.names_lower[i].as_str();
        let private_mb = f64::from(procs.private_kb[i]) / 1024.0;
        let orphan_parent = ppid != 0 && !live_pids.contains(&ppid);
        let age = process_age_minutes(procs.create_filetime_100ns[i]);
        let is_py = name_lower == "python" || name_lower == "python.exe";
        if is_py
            && orphan_parent
            && private_mb > max_mcp_priv
            && age > min_age_m
            && is_mcp_worker_python(pid)
        {
            if !dry_run && terminate_process_pid(pid) {
                pruned += 1;
                freed_mb += private_mb;
            } else if dry_run {
                pruned += 1;
            }
            continue;
        }
        let is_gradle_daemon = (name_lower == "java" || name_lower == "java.exe")
            && private_mb >= 350.0
            && age >= gradle_age_m
            && query_pid_exe_path(pid)
                .is_some_and(|exe| exe.to_ascii_lowercase().contains("gradle"));
        if is_gradle_daemon {
            if !dry_run && terminate_process_pid(pid) {
                pruned += 1;
                freed_mb += private_mb;
            } else if dry_run {
                pruned += 1;
            }
        }
    }
    (pruned, round_n(freed_mb, 1))
}

pub(super) fn run_temp_micro_hygiene(
    policy: &Policy,
    procs: &ProcessTableSoA,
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
    let ra_busy = procs
        .names_lower
        .iter()
        .any(|n| n.as_str().contains("rust-analyzer"));
    let min_age_m = if policy.runtime_monitoring.proc_macro_temp_min_age_minutes > 0.0 {
        policy.runtime_monitoring.proc_macro_temp_min_age_minutes
    } else {
        120.0
    };
    const UNIX_EPOCH_IN_FILETIME_SECS: i64 = 11_644_473_600;
    let cut = Utc::now() - Duration::minutes(min_age_m as i64);
    let cut_ft = u64::try_from(cut.timestamp().saturating_add(UNIX_EPOCH_IN_FILETIME_SECS))
        .unwrap_or(0)
        .saturating_mul(10_000_000);
    let temp = std::env::temp_dir();
    let mut freed_bytes = 0u64;
    if !ra_busy {
        for ent in list_top_level_entries_win32(&temp) {
            if !crate::shared::is_proc_macro_temp_dir(&ent.name, ent.is_dir)
                && !ent.name.starts_with("rust-analyzer")
            {
                continue;
            }
            if ent.write_ft >= cut_ft {
                continue;
            }
            let p = temp.join(&ent.name);
            if !ent.is_dir && !is_file_locked(&p) && policy.ensure_unprotected(&p).is_ok() {
                if !dry_run && fs::remove_file(&p).is_ok() {
                    freed_bytes = freed_bytes.saturating_add(ent.logical_bytes);
                }
            } else if ent.is_dir && policy.ensure_unprotected(&p).is_ok() && !dry_run {
                let _ = remove_tree_safe(policy, &p, false);
            }
        }
    }
    if !dry_run {
        state.last_temp_hygiene_utc = Some(maint_core::now_iso_utc());
    }
    round_n(freed_bytes as f64 / 1_048_576.0, 2)
}

pub(super) struct GovernorSpikeInput<'a> {
    pub(super) now_iso: &'a str,
    pub(super) triggers: &'a [String],
    pub(super) os_mem: &'a OsMemoryQuick,
    pub(super) delta: &'a MemCacheDelta,
    pub(super) comp_mb: f64,
    pub(super) pf_used_mb: u64,
    pub(super) by_priv_desc: &'a [&'a WinProcessInfo],
    pub(super) top_fam3: &'a [String],
    pub(super) top_io3: &'a [String],
    pub(super) spike_free_gb: f64,
}

pub(super) fn build_governor_spike_record(inp: &GovernorSpikeInput<'_>) -> Value {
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
        && inp.os_mem.available_gb >= maint_core::config::or_pos_f64(inp.spike_free_gb, 3.0)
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
    if samples.len() < min_windows.max(2) {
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

pub(super) fn update_pid_trackers(
    policy: &Policy,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    now_iso: &str,
) -> Vec<String> {
    let min_priv = if policy.runtime_monitoring.leak_track_min_priv_mb > 0.0 {
        policy.runtime_monitoring.leak_track_min_priv_mb
    } else {
        280.0
    };
    let min_wins = maint_core::config::or_pos_usize(policy.runtime_monitoring.leak_min_windows, 4);
    let min_grow = if policy.runtime_monitoring.leak_min_growth_mb > 0.0 {
        policy.runtime_monitoring.leak_min_growth_mb
    } else {
        250.0
    };
    let mut alive_keys: HashSet<String> = HashSet::new();
    let mut alerts = Vec::new();
    for i in 0..procs.len() {
        let private_mb = f64::from(procs.private_kb[i]) / 1024.0;
        if private_mb < min_priv {
            continue;
        }
        let ws_mb = f64::from(procs.working_set_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(procs.peak_ws_kb[i]) / 1024.0;
        let key = format!("{}|{}", procs.pids[i], procs.names[i].as_str());
        alive_keys.insert(key.clone());
        let arr = state.pid_trackers.entry(key.clone()).or_default();
        arr.push(json!({
            "ts": now_iso,
            "priv": round_n(private_mb, 1),
            "ws": round_n(ws_mb, 1),
            "peak": round_n(peak_ws_mb, 1),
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

pub(super) fn govern_wsl_idle(
    policy: &Policy,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    now_iso: &str,
    dry_run: bool,
) -> String {
    let vmmem_idx = procs
        .names_lower
        .iter()
        .position(|n| n.as_str().contains("vmmem"));
    let Some(v_idx) = vmmem_idx else {
        state.wsl_idle_streak = 0;
        return "stopped".to_owned();
    };
    let vmmem_priv_mb = f64::from(procs.private_kb[v_idx]) / 1024.0;
    let Some(distro) = crate::discovery::resolve_wsl_distro(&policy.wsl_governor.distro) else {
        state.wsl_idle_streak = 0;
        return "skipped".to_owned();
    };
    let probe = maint_win32::os_env::run_hidden_capture(
        "wsl.exe",
        &["-d", &distro, "--", "sh", "-c", "cat /proc/loadavg && ps -eo comm= | grep -E 'cargo|rustc|node|python|vim|nvim|tmux' | wc -l"],
        None,
    );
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
    let min_probes =
        maint_core::config::or_pos_u32(policy.wsl_governor.min_consecutive_idle_probes, 3);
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
        let _ = maint_win32::os_env::run_command_bounded(
            "wsl.exe",
            &["--shutdown"],
            std::time::Duration::from_secs(10),
        );
        state.last_wsl_shutdown_utc = Some(now_iso.to_owned());
        state.last_wsl_reason = Some("scheduled_idle".to_owned());
        state.wsl_idle_streak = 0;
        return format!("shutdown(vmmem={}MB)", round_n(vmmem_priv_mb, 0));
    }
    format!("idle_probe(streak={})", state.wsl_idle_streak)
}
