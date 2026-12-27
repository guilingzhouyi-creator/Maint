use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_win32::memory_pdh::{
    ProcActivity, ProcessTableSoA, query_process_command_line, terminate_process_pid,
    trim_process_working_set_measured,
};
use std::path::Path;

use super::types::{
    GovernorState, ProtectedProcSet, is_mcp_worker_python, minutes_since, process_age_minutes,
};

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

#[doc(hidden)]
pub struct GovRuntimeEnv<'a> {
    pub policy: &'a Policy,
    pub main_dir: &'a Path,
    pub procs: &'a ProcessTableSoA,
    pub proc_activity: &'a maint_core::FastHashMap<u32, ProcActivity>,
    pub foreground_pid: Option<u32>,
    pub visible_pids: &'a maint_core::FastHashSet<u32>,
    pub dry_run: bool,
}

pub(super) fn prune_orphans_and_idle_daemons(
    env: &GovRuntimeEnv<'_>,
    suppress_kills: bool,
) -> (usize, f64, Vec<String>) {
    let GovRuntimeEnv {
        policy,
        main_dir,
        procs,
        proc_activity,
        foreground_pid,
        visible_pids,
        dry_run,
    } = *env;
    if suppress_kills {
        return (0, 0.0, Vec::new());
    }
    let live_birth_by_pid: maint_core::FastHashMap<u32, u64> = (0..procs.len())
        .map(|i| (procs.pids[i], procs.create_filetime_100ns[i]))
        .collect();
    let protected = ProtectedProcSet::new(policy, main_dir);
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
        let orphan_parent = ppid != 0
            && live_birth_by_pid
                .get(&ppid)
                .is_none_or(|&p_birth| p_birth > child_birth);
        let age = process_age_minutes(child_birth);
        let is_idle_now = proc_activity
            .get(&pid)
            .is_some_and(|a| a.cpu_pct < 0.2 && a.io_mb_sec < 0.05);
        let is_py = name_lower
            == maint_core::strip_exe_suffix(maint_core::config::catalog::EXE_PYTHON)
            || name_lower == maint_core::config::catalog::EXE_PYTHON;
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
        let is_gradle_daemon = (name_lower
            == maint_core::strip_exe_suffix(maint_core::config::catalog::EXE_JAVA)
            || name_lower == maint_core::config::catalog::EXE_JAVA)
            && private_mb >= maint_core::config::catalog::DEFAULT_GRADLE_IDLE_MIN_PRIV_MB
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
#[doc(hidden)]
pub struct WsTrimCandidate {
    pub pid: u32,
    pub state_key: String,
    pub name: String,
    pub ws_mb: f64,
}

#[doc(hidden)]
pub fn select_ws_trim_candidates(
    policy: &Policy,
    main_dir: &Path,
    procs: &ProcessTableSoA,
    proc_activity: &maint_core::FastHashMap<u32, ProcActivity>,
    foreground_pid: Option<u32>,
    state: &GovernorState,
) -> Vec<WsTrimCandidate> {
    let self_pid = std::process::id();
    let protected = ProtectedProcSet::new(policy, main_dir);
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
    pub main_dir: &'a Path,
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
    if !state.ws_trim_cooldowns.is_empty() || !state.ws_trim_idle_streaks.is_empty() {
        let live_keys: maint_core::FastHashSet<String> = (0..procs.len())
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
    }
    let visible_pids = ctx.visible_pids;
    let raw_cands = select_ws_trim_candidates(
        policy,
        ctx.main_dir,
        procs,
        proc_activity,
        ctx.foreground_pid,
        state,
    );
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
            if let Some(ppid) = ppid_by_pid.get(&c.pid).copied().filter(|&p| p > 4)
                && (ctx.foreground_pid == Some(ppid) || visible_pids.contains(&ppid))
            {
                return false;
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
        if maint_win32::query_process_is_frozen(c.pid) == Some(true) {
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

pub(super) fn parse_pid_key(k: &str) -> Option<(u32, u64)> {
    let (p, ft) = k.split_once('|')?;
    Some((p.parse::<u32>().ok()?, ft.parse::<u64>().ok()?))
}
