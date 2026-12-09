use crate::shared::{probe_inference_health, resolve_inference_base_url, InferenceProbeError};
use chrono::{Duration, Utc};
use maint_core::config::catalog::DEFAULT_WS_TRIM_PROTECTED_NAMES;
use maint_core::config::{expand_env_vars, Policy, WslGovCfg};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_win32::filesystem_ntfs::{
    filetime_to_datetime_utc, is_file_locked, list_top_level_entries_win32, remove_tree_safe,
};
use maint_win32::hw_guard::set_process_eco_qos_and_mem_priority;
use maint_win32::memory_pdh::{
    query_process_command_line, round_n, terminate_process_pid, trim_process_working_set_measured,
    MemCacheDelta, OsMemoryQuick, ProcActivity, ProcessTableSoA,
};
use maint_win32::network_win::winhttp_request;
use maint_win32::os_env::decode_win_cli_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct PidSamplePoint {
    pub ts: String,
    #[serde(rename = "priv")]
    pub priv_mb: f64,
    #[serde(rename = "ws")]
    pub ws_mb: f64,
    #[serde(rename = "peak")]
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
    #[serde(rename = "lastWslDropCachesUtc")]
    pub last_wsl_drop_caches_utc: Option<String>,
    #[serde(rename = "lastWslPrivSpikeUtc")]
    pub last_wsl_priv_spike_utc: Option<String>,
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
    #[serde(rename = "lastMemRescueSignalUtc")]
    pub last_mem_rescue_signal_utc: Option<String>,
    #[serde(rename = "wsTrimCooldowns")]
    pub ws_trim_cooldowns: BTreeMap<String, String>,
    #[serde(rename = "wsTrimIdleStreaks")]
    pub ws_trim_idle_streaks: BTreeMap<String, u32>,
    #[serde(rename = "lastDevFreeGb")]
    pub last_dev_free_gb: Option<f64>,
    #[serde(rename = "lastDevFreeTsUtc")]
    pub last_dev_free_ts_utc: Option<String>,
    #[serde(rename = "devBurnEmaGbDay")]
    pub dev_burn_ema_gb_day: Option<f64>,
    #[serde(rename = "volumeBurnEmas")]
    pub volume_burn_emas: BTreeMap<String, f64>,
    #[serde(rename = "lastVolumeFreeGb")]
    pub last_volume_free_gb: BTreeMap<String, (f64, String)>,
    #[serde(rename = "lastCheckedUtc")]
    pub last_checked_utc: Option<String>,
    #[serde(rename = "pidTrackers")]
    pub pid_trackers: BTreeMap<String, maint_core::BoundedRing<PidSamplePoint, 12>>,
    #[serde(rename = "ecoThrottledPids")]
    pub eco_throttled_pids: Vec<String>,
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
    #[serde(rename = "wsTrimmedCount")]
    pub ws_trimmed_count: usize,
    #[serde(rename = "wsTrimmedMb")]
    pub ws_trimmed_mb: f64,
    #[serde(rename = "ecoThrottledCount")]
    pub eco_throttled_count: usize,
    #[serde(rename = "ecoRestoredCount")]
    pub eco_restored_count: usize,
    #[serde(rename = "wslReclaimedMb")]
    pub wsl_reclaimed_mb: f64,
    #[serde(rename = "memRescueSignaled")]
    pub mem_rescue_signaled: bool,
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
    let dt = filetime_to_datetime_utc(create_ft);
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

    // INTEROP_EXTERNAL: external local inference server /health payload accepts snake_case and camelCase keys.
    let active_req = hv
        .get("active_requests")
        .or_else(|| hv.get("activeRequests"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // INTEROP_EXTERNAL: external inference server loaded model list.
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
    // INTEROP_EXTERNAL: external inference server idle duration.
    let idle_sec = hv
        .get("idle_sec")
        .or_else(|| hv.get("idleSec"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    // INTEROP_EXTERNAL: external inference server VRAM allocation metric.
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
        ig.resolved_max_idle_unload_sec()
    };
    if loaded_cnt > 0
        && (idle_sec >= unload_lim
            || (ig.governor_high_commit_pct > 0.0 && commit_pct >= ig.governor_high_commit_pct))
    {
        if dry_run {
            return ("would_unload".to_owned(), 0.0, vram_mb);
        }
        let u_url = format!("{endpoint}/unload");
        match winhttp_request(
            "POST",
            &u_url,
            None,
            None,
            maint_core::config::catalog::DEFAULT_HTTP_UNLOAD_TIMEOUT_MS,
        ) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                state.last_inf_unload_utc = Some(maint_core::now_iso_utc());
                return ("unloaded".to_owned(), vram_mb, 0.0);
            }
            _ => return ("unload_failed".to_owned(), 0.0, vram_mb),
        }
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
                let ep_port = maint_win32::parse_loopback_http_port(&endpoint);
                return query_process_command_line(pid).is_some_and(|cmd| {
                    let cl = cmd.to_ascii_lowercase();
                    cl.contains("inference")
                        || cl.contains("devmem")
                        || cl.contains("embedding")
                        || cl.contains("llama")
                        || cl.contains("uvicorn")
                        || ep_port.is_some_and(|p| {
                            cl.contains(&format!(":{p}")) || cl.contains(&p.to_string())
                        })
                });
            }
            false
        });
        if srv_proc.is_some() {
            if dry_run {
                return ("would_exit_bloat".to_owned(), 0.0, vram_mb);
            }
            let e_url = format!("{endpoint}/exit");
            match winhttp_request(
                "POST",
                &e_url,
                None,
                None,
                maint_core::config::catalog::DEFAULT_HTTP_PROBE_TIMEOUT_MS,
            ) {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    return ("exited_bloat".to_owned(), 0.0, 0.0);
                }
                _ => return ("exit_failed".to_owned(), 0.0, vram_mb),
            }
        }
    }
    ("healthy_idle".to_owned(), 0.0, vram_mb)
}

fn is_mcp_worker_python(pid: u32, extra_tokens: &[String]) -> bool {
    let Some(cmd) = query_process_command_line(pid) else {
        return false;
    };
    let cl = cmd.to_ascii_lowercase();
    const BUILTIN_TOKENS: &[&str] = &[
        "mcp",
        "fastmcp",
        "devmem",
        "dev-memory",
        "stdio",
        "antigravity",
        "codex",
        "claude",
        "rag",
    ];
    BUILTIN_TOKENS.iter().any(|t| cl.contains(t))
        || extra_tokens.iter().any(|raw| {
            let t = raw.trim().to_ascii_lowercase();
            !t.is_empty() && cl.contains(&t)
        })
}

struct ProtectedProcSet {
    stems: maint_core::FastHashSet<maint_core::CompactName>,
}

impl ProtectedProcSet {
    fn new(policy: &Policy) -> Self {
        let mut stems = maint_core::FastHashSet::default();
        for &p in DEFAULT_WS_TRIM_PROTECTED_NAMES {
            Self::insert_raw(&mut stems, p);
        }
        for p in policy
            .runtime_monitoring
            .ws_trim_protected_names
            .iter()
            .chain(policy.network_profile.bridge_process_names.iter())
            .chain(policy.network_profile.upstream_process_names.iter())
        {
            Self::insert_raw(&mut stems, p);
        }
        Self { stems }
    }

    fn insert_raw(stems: &mut maint_core::FastHashSet<maint_core::CompactName>, pat: &str) {
        let clean = pat.trim();
        if clean.is_empty() {
            return;
        }
        let low = clean.to_ascii_lowercase();
        let stem = low.trim_end_matches(".exe");
        if !stem.is_empty() {
            stems.insert(maint_core::CompactName::from_str_slice(stem));
        }
    }

    #[inline]
    fn matches(&self, name_lower: &str) -> bool {
        let stem = name_lower.trim_end_matches(".exe");
        !stem.is_empty() && self.stems.contains(stem)
    }
}

struct CompiledOrphanRule {
    require_orphan_parent: bool,
    min_age_minutes: f64,
    min_priv_mb: f64,
    max_cpu_pct: f64,
    process_stems: Vec<maint_core::CompactName>,
    cmdline_subs_low: Vec<String>,
}

impl CompiledOrphanRule {
    fn from_spec(rule: &maint_core::OrphanPruneRuleSpec) -> Option<Self> {
        if !rule.enabled || rule.process_names.is_empty() {
            return None;
        }
        let process_stems: Vec<maint_core::CompactName> = rule
            .process_names
            .iter()
            .filter_map(|n| {
                let nl = n.trim().to_ascii_lowercase();
                let stem = nl.trim_end_matches(".exe");
                (!stem.is_empty()).then(|| maint_core::CompactName::from_str_slice(stem))
            })
            .collect();
        if process_stems.is_empty() {
            return None;
        }
        let cmdline_subs_low = rule
            .cmdline_contains_any
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Some(Self {
            require_orphan_parent: rule.require_orphan_parent,
            min_age_minutes: rule.min_age_minutes,
            min_priv_mb: rule.min_priv_mb,
            max_cpu_pct: rule.max_cpu_pct,
            process_stems,
            cmdline_subs_low,
        })
    }

    fn matches(
        &self,
        pid: u32,
        name_lower: &str,
        orphan_parent: bool,
        age: f64,
        private_mb: f64,
        proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    ) -> bool {
        if self.require_orphan_parent && !orphan_parent {
            return false;
        }
        let stem = name_lower.trim_end_matches(".exe");
        let name_hit = self.process_stems.iter().any(|s| s.as_str() == stem);
        if !name_hit || age < self.min_age_minutes || private_mb < self.min_priv_mb {
            return false;
        }
        if self.max_cpu_pct > 0.0
            && !proc_activity
                .get(&pid)
                .is_some_and(|a| a.cpu_pct <= self.max_cpu_pct)
        {
            return false;
        }
        if self.cmdline_subs_low.is_empty() {
            return true;
        }
        let Some(cmd) = query_process_command_line(pid) else {
            return false;
        };
        let cl = cmd.to_ascii_lowercase();
        self.cmdline_subs_low.iter().any(|sub| cl.contains(sub))
    }
}

pub(super) fn prune_orphans_and_idle_daemons(
    policy: &Policy,
    procs: &ProcessTableSoA,
    proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    foreground_pid: Option<u32>,
    visible_pids: &maint_core::FastHashSet<u32>,
    suppress_kills: bool,
    dry_run: bool,
) -> (usize, f64, Vec<String>) {
    if suppress_kills {
        return (0, 0.0, Vec::new());
    }
    let live_birth_by_pid: maint_core::FastHashMap<u32, u64> = (0..procs.len())
        .map(|i| (procs.pids[i], procs.create_filetime_100ns[i]))
        .collect();
    let protected = ProtectedProcSet::new(policy);
    let extra_rules: Vec<CompiledOrphanRule> = policy
        .runtime_monitoring
        .extra_orphan_rules
        .iter()
        .filter_map(CompiledOrphanRule::from_spec)
        .collect();
    let self_pid = std::process::id();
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
    let mut labels = Vec::new();

    for i in 0..procs.len() {
        let pid = procs.pids[i];
        let ppid = procs.ppids[i];
        if pid <= 4
            || pid == self_pid
            || foreground_pid == Some(pid)
            || (ppid > 4 && foreground_pid == Some(ppid))
            || visible_pids.contains(&pid)
        {
            continue;
        }
        let name_lower = procs.names_lower[i].as_str();
        if protected.matches(name_lower) {
            continue;
        }
        let private_mb = f64::from(procs.private_kb[i]) / 1024.0;
        let child_birth = procs.create_filetime_100ns[i];
        // Verify parent creation time <= child creation time to guard against Windows PID reuse.
        let orphan_parent = ppid != 0
            && live_birth_by_pid
                .get(&ppid)
                .is_none_or(|&p_birth| p_birth > child_birth);
        let age = process_age_minutes(child_birth);
        let is_idle_now = proc_activity
            .get(&pid)
            .is_some_and(|a| a.cpu_pct < 0.2 && a.io_mb_sec < 0.05);
        let is_py = name_lower == "python" || name_lower == "python.exe";
        if is_py
            && orphan_parent
            && is_idle_now
            && private_mb > max_mcp_priv
            && age > min_age_m
            && is_mcp_worker_python(pid, &policy.runtime_monitoring.mcp_worker_cmd_tokens_extra)
        {
            if !dry_run && terminate_process_pid(pid) {
                pruned += 1;
                freed_mb += private_mb;
                labels.push(format!(
                    "{}#{}:{}M(mcp_orphan)",
                    procs.names[i].as_str(),
                    pid,
                    round_n(private_mb, 0)
                ));
            } else if dry_run {
                pruned += 1;
            }
            continue;
        }
        let is_gradle_daemon = (name_lower == "java" || name_lower == "java.exe")
            && private_mb >= 350.0
            && age >= gradle_age_m
            && is_idle_now
            && query_process_command_line(pid).is_some_and(|cmd| {
                let cl = cmd.to_ascii_lowercase();
                cl.contains("org.gradle.launcher.daemon") || cl.contains("gradle-daemon")
            });
        if is_gradle_daemon {
            if !dry_run && terminate_process_pid(pid) {
                pruned += 1;
                freed_mb += private_mb;
                labels.push(format!(
                    "{}#{}:{}M(gradle_idle)",
                    procs.names[i].as_str(),
                    pid,
                    round_n(private_mb, 0)
                ));
            } else if dry_run {
                pruned += 1;
            }
            continue;
        }
        if extra_rules.iter().any(|r| {
            r.matches(
                pid,
                name_lower,
                orphan_parent,
                age,
                private_mb,
                proc_activity,
            )
        }) {
            if !dry_run && terminate_process_pid(pid) {
                pruned += 1;
                freed_mb += private_mb;
                labels.push(format!(
                    "{}#{}:{}M(rule)",
                    procs.names[i].as_str(),
                    pid,
                    round_n(private_mb, 0)
                ));
            } else if dry_run {
                pruned += 1;
            }
        }
    }
    (pruned, round_n(freed_mb, 1), labels)
}

#[derive(Debug, Clone)]
pub(super) struct WsTrimCandidate {
    pub pid: u32,
    pub state_key: String,
    pub name: String,
    pub ws_mb: f64,
}

pub(super) fn select_ws_trim_candidates(
    policy: &Policy,
    procs: &ProcessTableSoA,
    proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    foreground_pid: Option<u32>,
    state: &GovernorState,
) -> Vec<WsTrimCandidate> {
    let self_pid = std::process::id();
    let protected = ProtectedProcSet::new(policy);
    let min_age_m = policy
        .runtime_monitoring
        .resolved_ws_trim_min_idle_minutes();
    let min_priv_mb = policy.runtime_monitoring.resolved_ws_trim_min_priv_mb();
    let cooldown_m = policy
        .runtime_monitoring
        .resolved_ws_trim_cooldown_minutes();
    let max_pids = policy
        .runtime_monitoring
        .resolved_ws_trim_max_pids_per_tick();
    let mut out = Vec::new();
    for i in 0..procs.len() {
        let pid = procs.pids[i];
        if pid <= 4 || pid == self_pid || foreground_pid == Some(pid) {
            continue;
        }
        let name_lower = procs.names_lower[i].as_str();
        if name_lower.contains("vmmem") || protected.matches(name_lower) {
            continue;
        }
        let priv_mb = f64::from(procs.private_kb[i]) / 1024.0;
        let ws_mb = f64::from(procs.working_set_kb[i]) / 1024.0;
        if priv_mb < min_priv_mb || ws_mb < 64.0 {
            continue;
        }
        if process_age_minutes(procs.create_filetime_100ns[i]) < min_age_m {
            continue;
        }
        let Some(act) = proc_activity.get(&pid) else {
            continue;
        };
        if act.cpu_pct >= 0.2 || act.io_mb_sec >= 0.05 || act.faults_per_sec >= 25.0 {
            continue;
        }
        let state_key = format!("{}|{}", pid, procs.create_filetime_100ns[i]);
        if state
            .ws_trim_cooldowns
            .get(&state_key)
            .and_then(|ts| minutes_since(Some(ts)))
            .is_some_and(|m| m < cooldown_m)
        {
            continue;
        }
        out.push(WsTrimCandidate {
            pid,
            state_key,
            name: procs.names[i].as_str().to_owned(),
            ws_mb,
        });
    }
    maint_core::select_top_k_unstable_by(out, max_pids, |a, b| b.ws_mb.total_cmp(&a.ws_mb))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WsTrimExecCtx<'a> {
    pub foreground_pid: Option<u32>,
    pub visible_pids: &'a maint_core::FastHashSet<u32>,
    pub now_iso: &'a str,
    pub pressure_active: bool,
    pub commit_pct: f64,
    pub suppress_ws_trim: bool,
    pub dry_run: bool,
}

pub(super) fn reclaim_idle_working_sets(
    policy: &Policy,
    procs: &ProcessTableSoA,
    proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    state: &mut GovernorState,
    ctx: WsTrimExecCtx<'_>,
) -> (usize, f64, Vec<String>) {
    if !policy.runtime_monitoring.enable_idle_ws_trim || !ctx.pressure_active {
        return (0, 0.0, Vec::new());
    }
    if ctx.suppress_ws_trim && ctx.commit_pct < 92.0 {
        return (0, 0.0, Vec::new());
    }
    let live_keys: HashSet<String> = (0..procs.len())
        .map(|i| format!("{}|{}", procs.pids[i], procs.create_filetime_100ns[i]))
        .collect();
    if !state.ws_trim_cooldowns.is_empty() {
        state.ws_trim_cooldowns.retain(|k, _| live_keys.contains(k));
    }
    if !state.ws_trim_idle_streaks.is_empty() {
        state
            .ws_trim_idle_streaks
            .retain(|k, _| live_keys.contains(k));
    }
    let visible_pids = ctx.visible_pids;
    let raw_cands =
        select_ws_trim_candidates(policy, procs, proc_activity, ctx.foreground_pid, state);
    // Exclude multi-monitor visible windows and direct children of visible/foreground hosts.
    let mut ppid_by_pid =
        maint_core::FastHashMap::with_capacity_and_hasher(procs.len(), Default::default());
    for i in 0..procs.len() {
        ppid_by_pid.insert(procs.pids[i], procs.ppids[i]);
    }
    let cands: Vec<WsTrimCandidate> = raw_cands
        .into_iter()
        .filter(|c| {
            if visible_pids.contains(&c.pid) {
                return false;
            }
            if let Some(ppid) = ppid_by_pid.get(&c.pid).copied().filter(|&p| p > 4) {
                if ctx.foreground_pid == Some(ppid) || visible_pids.contains(&ppid) {
                    return false;
                }
            }
            true
        })
        .collect();
    if cands.is_empty() {
        return (0, 0.0, Vec::new());
    }
    if ctx.dry_run {
        let labels = cands
            .iter()
            .map(|c| format!("{}#{}:{}M", c.name, c.pid, round_n(c.ws_mb, 0)))
            .collect();
        return (cands.len(), 0.0, labels);
    }
    let min_streak: u32 = if ctx.commit_pct >= 90.0 { 1 } else { 2 };
    let mut trimmed = 0usize;
    let mut freed_mb = 0.0_f64;
    let mut labels = Vec::new();
    for c in cands {
        let streak = state
            .ws_trim_idle_streaks
            .entry(c.state_key.clone())
            .or_insert(0);
        *streak = streak.saturating_add(1);
        if *streak < min_streak {
            continue;
        }
        if let Some(delta_mb) = trim_process_working_set_measured(c.pid) {
            state
                .ws_trim_cooldowns
                .insert(c.state_key.clone(), ctx.now_iso.to_owned());
            state.ws_trim_idle_streaks.remove(&c.state_key);
            trimmed += 1;
            freed_mb += delta_mb;
            labels.push(format!("{}#{}:-{}M", c.name, c.pid, delta_mb));
        }
    }
    (trimmed, round_n(freed_mb, 1), labels)
}

fn parse_pid_key(k: &str) -> Option<(u32, u64)> {
    let (p, ft) = k.split_once('|')?;
    Some((p.parse::<u32>().ok()?, ft.parse::<u64>().ok()?))
}

/// Bidirectionally govern external background PIDs with Windows EcoQoS + `MEMORY_PRIORITY_LOW`:
/// restores any tracked PID that exited, resumed CPU/IO activity, became visible/foreground, or
/// when `enable_idle_eco_qos` is disabled; only applies EcoQoS to conservative idle candidates.
pub(super) fn govern_idle_eco_qos(
    policy: &Policy,
    procs: &ProcessTableSoA,
    proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    state: &mut GovernorState,
    foreground_pid: Option<u32>,
    visible_pids: &maint_core::FastHashSet<u32>,
    dry_run: bool,
) -> (usize, usize) {
    let mut row_by_pid: maint_core::FastHashMap<u32, usize> =
        maint_core::FastHashMap::with_capacity_and_hasher(procs.len(), Default::default());
    let mut ppid_by_pid: maint_core::FastHashMap<u32, u32> =
        maint_core::FastHashMap::with_capacity_and_hasher(procs.len(), Default::default());
    for i in 0..procs.len() {
        row_by_pid.insert(procs.pids[i], i);
        ppid_by_pid.insert(procs.pids[i], procs.ppids[i]);
    }
    let is_protected_tree = |pid: u32| -> bool {
        if foreground_pid == Some(pid) || visible_pids.contains(&pid) {
            return true;
        }
        if let Some(ppid) = ppid_by_pid.get(&pid).copied().filter(|&p| p > 4) {
            if foreground_pid == Some(ppid) || visible_pids.contains(&ppid) {
                return true;
            }
        }
        false
    };

    let mut restored_count = 0usize;
    let enabled = policy.runtime_monitoring.enable_idle_eco_qos;
    let mut kept_keys = Vec::with_capacity(state.eco_throttled_pids.len());
    for key in state.eco_throttled_pids.drain(..) {
        let Some((pid, ft)) = parse_pid_key(&key) else {
            continue;
        };
        let Some(&idx) = row_by_pid.get(&pid) else {
            continue;
        };
        if procs.create_filetime_100ns[idx] != ft {
            continue; // PID was recycled by the OS; never modify an unrelated process
        }
        let active = proc_activity.get(&pid).is_some_and(|act| {
            act.cpu_pct >= 0.2 || act.io_mb_sec >= 0.05 || act.faults_per_sec >= 25.0
        });
        if !enabled || active || is_protected_tree(pid) {
            if dry_run || set_process_eco_qos_and_mem_priority(pid, false) {
                restored_count += 1;
            }
        } else {
            kept_keys.push(key);
        }
    }
    state.eco_throttled_pids = kept_keys;

    if !enabled {
        return (0, restored_count);
    }

    let target_filters: Vec<String> = policy
        .runtime_monitoring
        .eco_qos_target_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let self_pid = std::process::id();
    let protected = ProtectedProcSet::new(policy);
    let min_age_m = policy
        .runtime_monitoring
        .resolved_ws_trim_min_idle_minutes();
    let max_pids = policy
        .runtime_monitoring
        .resolved_ws_trim_max_pids_per_tick();
    let mut throttled_count = 0usize;

    for i in 0..procs.len() {
        if throttled_count >= max_pids {
            break;
        }
        let pid = procs.pids[i];
        if pid <= 4 || pid == self_pid || is_protected_tree(pid) {
            continue;
        }
        let name_lower = procs.names_lower[i].as_str();
        if name_lower.contains("vmmem") || protected.matches(name_lower) {
            continue;
        }
        if !target_filters.is_empty()
            && !target_filters
                .iter()
                .any(|f| name_lower == f || name_lower.starts_with(f))
        {
            continue;
        }
        let state_key = format!("{pid}|{}", procs.create_filetime_100ns[i]);
        if state.eco_throttled_pids.iter().any(|k| k == &state_key) {
            continue;
        }
        if process_age_minutes(procs.create_filetime_100ns[i]) < min_age_m {
            continue;
        }
        let Some(act) = proc_activity.get(&pid) else {
            continue;
        };
        if act.cpu_pct >= 0.2 || act.io_mb_sec >= 0.05 || act.faults_per_sec >= 25.0 {
            continue;
        }
        if !dry_run && set_process_eco_qos_and_mem_priority(pid, true) {
            state.eco_throttled_pids.push(state_key);
            throttled_count += 1;
        } else if dry_run {
            throttled_count += 1;
        }
    }
    (throttled_count, restored_count)
}

/// Restore normal QoS & memory priority for every tracked process before daemon exit.
pub fn release_all_eco_throttled_pids(state: &mut GovernorState) -> usize {
    let mut restored = 0usize;
    for key in state.eco_throttled_pids.drain(..) {
        if let Some((pid, _)) = parse_pid_key(&key) {
            if set_process_eco_qos_and_mem_priority(pid, false) {
                restored += 1;
            }
        }
    }
    restored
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
    let cut = Utc::now() - Duration::minutes(min_age_m as i64);
    let cut_ft = maint_core::unix_secs_to_filetime_100ns(cut.timestamp());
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
    pub(super) procs: &'a ProcessTableSoA,
    pub(super) by_priv_desc_idx: &'a [usize],
    pub(super) top_fam3: &'a [String],
    pub(super) top_io3: &'a [String],
    pub(super) spike_free_gb: f64,
}

#[derive(Serialize)]
struct GovernorSpikeRuntimeProc<'a> {
    family: &'a str,
    cnt: u32,
    pid: u32,
    #[serde(rename = "privMb")]
    priv_mb: f64,
    #[serde(rename = "wsMb")]
    ws_mb: f64,
}

#[derive(Serialize)]
struct GovernorSpikeMem<'a> {
    #[serde(rename = "usedGb")]
    used_gb: f64,
    #[serde(rename = "commitPct")]
    commit_pct: f64,
    #[serde(rename = "freeGb")]
    free_gb: f64,
    #[serde(rename = "standbyGb")]
    standby_gb: f64,
    #[serde(rename = "freeZeroGb")]
    free_zero_gb: f64,
    #[serde(rename = "compMb")]
    comp_mb: f64,
    #[serde(rename = "sysCacheMb")]
    sys_cache_mb: f64,
    #[serde(rename = "pfUsedMb")]
    pf_used_mb: u64,
    #[serde(rename = "pagesInSec")]
    pages_in_sec: f64,
    #[serde(rename = "repurposedSec")]
    repurposed_sec: f64,
    #[serde(rename = "copyActive")]
    copy_active: bool,
    #[serde(rename = "copyOpsSec")]
    copy_ops_sec: f64,
    #[serde(rename = "copyHitPct")]
    copy_hit_pct: Option<f64>,
    #[serde(rename = "copyHitDeltaPct")]
    copy_hit_delta_pct: Option<f64>,
    #[serde(rename = "softHitPct")]
    soft_hit_pct: Option<f64>,
    regime: &'a str,
    #[serde(rename = "rtOk")]
    rt_ok: bool,
    #[serde(rename = "topRuntime")]
    top_runtime: Vec<GovernorSpikeRuntimeProc<'a>>,
    #[serde(rename = "topFam3")]
    top_fam3: &'a [String],
    #[serde(rename = "topIo3")]
    top_io3: &'a [String],
}

#[derive(Serialize)]
struct GovernorSpikeRecord<'a> {
    ts: &'a str,
    source: &'static str,
    triggers: &'a [String],
    mem: GovernorSpikeMem<'a>,
    gpu: Option<()>,
}

pub(super) fn build_governor_spike_record(inp: &GovernorSpikeInput<'_>) -> Value {
    let top_runtime: Vec<GovernorSpikeRuntimeProc<'_>> = inp
        .by_priv_desc_idx
        .iter()
        .copied()
        .filter(|&i| {
            let pid = inp.procs.pids[i];
            let nl = inp.procs.names_lower[i].as_str();
            pid > 4 && !matches!(nl, "idle" | "system" | "registry")
        })
        .take(4)
        .map(|i| {
            let priv_mb = f64::from(inp.procs.private_kb[i]) / 1024.0;
            let ws_mb = f64::from(inp.procs.working_set_kb[i]) / 1024.0;
            GovernorSpikeRuntimeProc {
                family: inp.procs.names[i].as_str().trim_end_matches(".exe"),
                cnt: 1,
                pid: inp.procs.pids[i],
                priv_mb: round_n(priv_mb, 1),
                ws_mb: round_n(ws_mb, 1),
            }
        })
        .collect();
    let hard_fault_spike = matches!(
        inp.delta.cache_regime.as_str(),
        "HARD_FAULT_BURST" | "REPURPOSE_THRASH" | "STANDBY_SQUEEZE"
    );
    let rt_ok = !hard_fault_spike
        && inp.os_mem.available_gb >= maint_core::config::or_pos_f64(inp.spike_free_gb, 3.0)
        && inp.triggers.iter().all(|t| !t.starts_with("HIGH_COMMIT"));
    let rec = GovernorSpikeRecord {
        ts: inp.now_iso,
        source: "runtime-governor",
        triggers: inp.triggers,
        mem: GovernorSpikeMem {
            used_gb: inp.os_mem.used_gb,
            commit_pct: inp.os_mem.commit_pct,
            free_gb: inp.os_mem.available_gb,
            standby_gb: inp.delta.standby_gb,
            free_zero_gb: inp.delta.free_zero_gb,
            comp_mb: inp.comp_mb,
            sys_cache_mb: inp.delta.sys_cache_mb,
            pf_used_mb: inp.pf_used_mb,
            pages_in_sec: inp.delta.pages_input_per_sec,
            repurposed_sec: inp.delta.repurposed_per_sec,
            copy_active: inp.delta.copy_read_active,
            copy_ops_sec: inp.delta.copy_read_ops_per_sec,
            copy_hit_pct: inp.delta.copy_read_hit_pct,
            copy_hit_delta_pct: inp.delta.copy_read_hit_delta_pct,
            soft_hit_pct: inp.delta.soft_fault_hit_pct,
            regime: &inp.delta.cache_regime,
            rt_ok,
            top_runtime,
            top_fam3: inp.top_fam3,
            top_io3: inp.top_io3,
        },
        gpu: None,
    };
    serde_json::to_value(rec).unwrap_or(Value::Null)
}

/// Evaluate rolling PID private-memory leak slope across recent tracker samples.
#[must_use]
pub fn evaluate_pid_leak_growth(
    samples: &maint_core::BoundedRing<PidSamplePoint, 12>,
    min_windows: usize,
    min_growth_mb: f64,
) -> Option<f64> {
    if samples.len() < min_windows.max(2) {
        return None;
    }
    let first = samples.front()?.priv_mb;
    let last = samples.back()?.priv_mb;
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
        let key = format!(
            "{}|{}|{}",
            procs.pids[i],
            procs.create_filetime_100ns[i],
            procs.names[i].as_str()
        );
        alive_keys.insert(key.clone());
        let ring = state.pid_trackers.entry(key.clone()).or_default();
        ring.push(PidSamplePoint {
            ts: now_iso.to_owned(),
            priv_mb: round_n(private_mb, 1),
            ws_mb: round_n(ws_mb, 1),
            peak_mb: round_n(peak_ws_mb, 1),
        });
        if let Some(grow) = evaluate_pid_leak_growth(ring, min_wins, min_grow) {
            alerts.push(format!("{key} +{grow}MB"));
        }
    }
    state.pid_trackers.retain(|k, _| alive_keys.contains(k));
    alerts
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum WslActivityKind {
    #[default]
    ActiveCompute,
    ActiveService,
    TrueIdle,
}

#[derive(Debug, Clone, Default)]
pub(super) struct WslTelemetrySample {
    pub linux_reclaimable_cache_mb: f64,
    pub activity: WslActivityKind,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WslHostContext {
    pub standby_pressured: bool,
    pub host_commit_pct: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WslTimingWindows {
    pub last_active_m: Option<f64>,
    pub last_spike_m: Option<f64>,
    pub drop_cooldown_m: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WslActionDecision {
    ActiveCompute,
    GentleDropCaches { service_alive: bool },
    ActiveService,
    WarmingIdle { increment_streak: bool },
    ShutdownIdle,
}

const WSL_PROBE_CMD: &str = r#"printf 'LOAD:' && cat /proc/loadavg && printf 'MEM:' && awk '/^(Buffers|Cached|SReclaimable):/{gsub(/:/,"",$1);printf "%s=%s ",$1,$2} END{printf "\n"}' /proc/meminfo && printf 'DOCKER:' && (command -v docker >/dev/null 2>&1 && docker ps -q 2>/dev/null | wc -l || echo 0) && printf 'CONNS:' && (ss -Htan state established 2>/dev/null | awk '$4 !~ /^127\.0\.0\.1:/ && $4 !~ /^\[::1\]:/ && $5 !~ /^127\.0\.0\.1:/ && $5 !~ /^\[::1\]:/ {c++} END{print c+0}') && printf 'PROCS_BEGIN\n' && ps -eo pcpu=,args="#;
const WSL_DROP_CACHES_CMD: &str = r#"sync && echo 3 > /proc/sys/vm/drop_caches && awk '/^(Buffers|Cached|SReclaimable):/{s+=$2} END{printf "%.1f\n", s/1024}' /proc/meminfo"#;

fn is_wsl_compute_worker_comm(comm_lower: &str) -> bool {
    matches!(
        comm_lower,
        "cargo"
            | "rustc"
            | "cc1"
            | "cc1plus"
            | "clang"
            | "clang++"
            | "lld"
            | "ld"
            | "cbmc"
            | "cadical"
            | "z3"
            | "kani"
            | "cmake"
            | "ninja"
            | "make"
            | "node"
            | "python"
            | "python3"
            | "bun"
            | "deno"
            | "go"
            | "java"
            | "gradle"
            | "vim"
            | "nvim"
            | "tmux"
            | "screen"
            | "gdb"
            | "lldb"
    )
}

fn is_wsl_probe_or_kernel_noise(comm_lower: &str, args_lower: &str) -> bool {
    if args_lower.is_empty() || comm_lower.starts_with('[') {
        return true;
    }
    args_lower.contains("procs_begin")
        || args_lower.contains("/proc/loadavg")
        || args_lower.contains("ps -eo pcpu=")
        || (matches!(comm_lower, "docker" | "ss" | "awk" | "wc")
            && args_lower.contains("2>/dev/null"))
}

pub(super) fn parse_wsl_telemetry_output(raw: &str, cfg: &WslGovCfg) -> Option<WslTelemetrySample> {
    let mut load_1m: Option<f64> = None;
    let mut mem_kb = 0.0_f64;
    let mut docker_containers = 0u32;
    let mut active_ext_conns = 0u32;
    let mut in_procs = false;
    let mut compute_workers = 0u32;
    let busy_cpu = cfg.resolved_busy_proc_cpu_pct();
    let ignored_pats_low: Vec<String> = cfg
        .ignored_daemon_args_patterns
        .iter()
        .map(|pat| pat.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();

    for line in raw.lines() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        if !in_procs {
            if let Some(rest) = tr.strip_prefix("LOAD:") {
                load_1m = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok());
            } else if let Some(rest) = tr.strip_prefix("MEM:") {
                for tok in rest.split_whitespace() {
                    if let Some((_, val_s)) = tok.split_once('=') {
                        if let Ok(kb) = val_s.parse::<f64>() {
                            mem_kb += kb;
                        }
                    }
                }
            } else if let Some(rest) = tr.strip_prefix("DOCKER:") {
                docker_containers = rest.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(rest) = tr.strip_prefix("CONNS:") {
                active_ext_conns = rest.trim().parse::<u32>().unwrap_or(0);
            } else if tr == "PROCS_BEGIN" {
                in_procs = true;
            }
            continue;
        }

        let mut it = tr.split_whitespace();
        let Some(cpu_tok) = it.next() else {
            continue;
        };
        let Some(cmd_tok) = it.next() else {
            continue;
        };
        let cpu_pct = cpu_tok.parse::<f64>().unwrap_or(0.0);
        let cmd_clean = cmd_tok.trim_start_matches('-').trim_end_matches(':');
        let comm_lower = cmd_clean
            .rsplit('/')
            .next()
            .unwrap_or(cmd_clean)
            .to_ascii_lowercase();
        let mut full_args = String::with_capacity(tr.len());
        full_args.push_str(cmd_tok);
        for tok in it {
            full_args.push(' ');
            full_args.push_str(tok);
        }
        let rest_args = full_args.to_ascii_lowercase();
        if is_wsl_probe_or_kernel_noise(&comm_lower, &rest_args) {
            continue;
        }
        let shim_ignored = ignored_pats_low
            .iter()
            .any(|p| rest_args.contains(p.as_str()));
        if shim_ignored && cpu_pct < busy_cpu {
            continue;
        }
        if cpu_pct >= busy_cpu || (!shim_ignored && is_wsl_compute_worker_comm(&comm_lower)) {
            compute_workers = compute_workers.saturating_add(1);
        }
    }

    let load_val = load_1m?;
    let activity = if load_val > cfg.resolved_busy_load_1m_threshold() || compute_workers > 0 {
        WslActivityKind::ActiveCompute
    } else if docker_containers > 0 || active_ext_conns > 0 {
        WslActivityKind::ActiveService
    } else {
        WslActivityKind::TrueIdle
    };
    Some(WslTelemetrySample {
        linux_reclaimable_cache_mb: round_n(mem_kb / 1024.0, 1),
        activity,
    })
}

pub(super) fn evaluate_wsl_action_plan(
    sample: Option<&WslTelemetrySample>,
    cfg: &WslGovCfg,
    vmmem_priv_mb: f64,
    host_ctx: WslHostContext,
    streak_before: u32,
    timing: WslTimingWindows,
) -> WslActionDecision {
    let Some(s) = sample else {
        return WslActionDecision::ActiveCompute;
    };
    if s.activity == WslActivityKind::ActiveCompute {
        return WslActionDecision::ActiveCompute;
    }

    let min_vmmem = cfg.resolved_drop_caches_min_vmmem_mb();
    let high_vmmem_or_spike = vmmem_priv_mb >= min_vmmem
        || (vmmem_priv_mb >= (min_vmmem * 0.5).max(1024.0)
            && timing.last_spike_m.is_some_and(|m| m <= 30.0));
    let can_drop_caches = cfg.enable_gentle_drop_caches
        && (host_ctx.standby_pressured || host_ctx.host_commit_pct >= 72.0 || high_vmmem_or_spike)
        && s.linux_reclaimable_cache_mb >= cfg.resolved_drop_caches_min_linux_cache_mb()
        && timing
            .drop_cooldown_m
            .is_none_or(|m| m >= cfg.resolved_drop_caches_cooldown_minutes());

    if s.activity == WslActivityKind::ActiveService {
        if can_drop_caches {
            return WslActionDecision::GentleDropCaches {
                service_alive: true,
            };
        }
        return WslActionDecision::ActiveService;
    }

    let min_probes = maint_core::config::or_pos_u32(cfg.min_consecutive_idle_probes, 3);
    let min_idle_m = if cfg.idle_shutdown_minutes > 0.0 {
        cfg.idle_shutdown_minutes
    } else {
        15.0
    };
    let next_streak = streak_before.saturating_add(1);
    let idle_m = timing.last_active_m.unwrap_or(min_idle_m);
    if next_streak >= min_probes && idle_m >= min_idle_m {
        return WslActionDecision::ShutdownIdle;
    }
    if can_drop_caches {
        return WslActionDecision::GentleDropCaches {
            service_alive: false,
        };
    }
    WslActionDecision::WarmingIdle {
        increment_streak: true,
    }
}

pub(super) fn govern_wsl_idle(
    policy: &Policy,
    procs: &ProcessTableSoA,
    host_ctx: WslHostContext,
    state: &mut GovernorState,
    now_iso: &str,
    dry_run: bool,
) -> (String, f64) {
    let vmmem_idx = procs
        .names_lower
        .iter()
        .position(|n| n.as_str().contains("vmmem"));
    let Some(v_idx) = vmmem_idx else {
        state.wsl_idle_streak = 0;
        return ("stopped".to_owned(), 0.0);
    };
    let vmmem_priv_mb = f64::from(procs.private_kb[v_idx]) / 1024.0;
    if vmmem_priv_mb >= policy.wsl_governor.resolved_drop_caches_min_vmmem_mb() {
        state.last_wsl_priv_spike_utc = Some(now_iso.to_owned());
    }
    let Some(distro) = crate::discovery::resolve_wsl_distro(&policy.wsl_governor.distro) else {
        state.wsl_idle_streak = 0;
        return ("skipped".to_owned(), 0.0);
    };

    let sample = maint_win32::os_env::run_command_capture_bounded(
        "wsl.exe",
        &["-d", &distro, "--", "sh", "-c", WSL_PROBE_CMD],
        None,
        std::time::Duration::from_secs(8),
    )
    .filter(|(ok, _)| *ok)
    .and_then(|(_, stdout)| {
        parse_wsl_telemetry_output(&decode_win_cli_bytes(&stdout), &policy.wsl_governor)
    });

    let timing = WslTimingWindows {
        last_active_m: minutes_since(state.wsl_last_active_utc.as_deref()),
        last_spike_m: minutes_since(state.last_wsl_priv_spike_utc.as_deref()),
        drop_cooldown_m: minutes_since(state.last_wsl_drop_caches_utc.as_deref()),
    };
    let decision = evaluate_wsl_action_plan(
        sample.as_ref(),
        &policy.wsl_governor,
        vmmem_priv_mb,
        host_ctx,
        state.wsl_idle_streak,
        timing,
    );

    match decision {
        WslActionDecision::ActiveCompute => {
            state.wsl_idle_streak = 0;
            state.wsl_last_active_utc = Some(now_iso.to_owned());
            ("active".to_owned(), 0.0)
        }
        WslActionDecision::ActiveService => {
            state.wsl_idle_streak = 0;
            state.wsl_last_active_utc = Some(now_iso.to_owned());
            ("active_service".to_owned(), 0.0)
        }
        WslActionDecision::GentleDropCaches { service_alive } => {
            if service_alive {
                state.wsl_idle_streak = 0;
                state.wsl_last_active_utc = Some(now_iso.to_owned());
            } else {
                state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            }
            let cache_before = sample
                .as_ref()
                .map_or(0.0, |s| s.linux_reclaimable_cache_mb);
            if dry_run {
                return (
                    format!("would_drop_caches(cache={}MB)", round_n(cache_before, 0)),
                    0.0,
                );
            }
            let drop_res = maint_win32::os_env::run_command_capture_bounded(
                "wsl.exe",
                &[
                    "-d",
                    &distro,
                    "-u",
                    "root",
                    "--",
                    "sh",
                    "-c",
                    WSL_DROP_CACHES_CMD,
                ],
                None,
                std::time::Duration::from_secs(8),
            );
            let Some((true, stdout_bytes)) = drop_res else {
                return ("drop_caches_timeout_or_failed".to_owned(), 0.0);
            };
            let after_mb = decode_win_cli_bytes(&stdout_bytes)
                .trim()
                .parse::<f64>()
                .unwrap_or(cache_before);
            let reclaimed_mb = round_n((cache_before - after_mb).max(0.0), 1);
            state.last_wsl_drop_caches_utc = Some(now_iso.to_owned());
            (
                format!("drop_caches(reclaimed={}MB)", reclaimed_mb),
                reclaimed_mb,
            )
        }
        WslActionDecision::WarmingIdle { .. } => {
            state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            (format!("idle_probe(streak={})", state.wsl_idle_streak), 0.0)
        }
        WslActionDecision::ShutdownIdle => {
            // Do not blindly issue global `wsl --shutdown` when other unprobed distros are also running.
            let running_cnt = maint_win32::os_env::run_command_capture_bounded(
                "wsl.exe",
                &["-l", "-q", "--running"],
                None,
                std::time::Duration::from_secs(4),
            )
            .filter(|(ok, _)| *ok)
            .map(|(_, bytes)| {
                decode_win_cli_bytes(&bytes)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count()
            })
            .unwrap_or(1);
            if running_cnt > 1 {
                state.wsl_idle_streak = 0;
                return ("active_other_distro_skip_shutdown".to_owned(), 0.0);
            }
            state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            if dry_run {
                return (
                    format!("would_shutdown(streak={})", state.wsl_idle_streak),
                    0.0,
                );
            }
            let _ = maint_win32::os_env::run_command_bounded(
                "wsl.exe",
                &["--shutdown"],
                std::time::Duration::from_secs(10),
            );
            state.last_wsl_shutdown_utc = Some(now_iso.to_owned());
            state.last_wsl_reason = Some("scheduled_idle".to_owned());
            state.wsl_idle_streak = 0;
            (
                format!("shutdown(vmmem={}MB)", round_n(vmmem_priv_mb, 0)),
                0.0,
            )
        }
    }
}
