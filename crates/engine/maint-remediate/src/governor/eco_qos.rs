use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_win32::hw_guard::set_process_eco_qos_and_mem_priority;
use maint_win32::memory_pdh::ProcessTableSoA;
use std::path::Path;

use super::procs::{GovRuntimeEnv, parse_pid_key};
use super::types::{GovernorState, ProtectedProcSet, process_age_minutes};

#[doc(hidden)]
pub fn govern_idle_eco_qos(env: &GovRuntimeEnv<'_>, state: &mut GovernorState) -> (usize, usize) {
    let GovRuntimeEnv {
        policy,
        main_dir,
        procs,
        proc_activity,
        foreground_pid,
        visible_pids,
        dry_run,
    } = *env;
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
        if let Some(ppid) = ppid_by_pid.get(&pid).copied().filter(|&p| p > 4)
            && (foreground_pid == Some(ppid) || visible_pids.contains(&ppid))
        {
            return true;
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
            continue;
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
    let protected = ProtectedProcSet::new(policy, main_dir);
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
        if maint_win32::query_process_is_frozen(pid) == Some(true) {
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
        if let Some((pid, _)) = parse_pid_key(&key)
            && set_process_eco_qos_and_mem_priority(pid, false)
        {
            restored += 1;
        }
    }
    restored
}

pub(super) fn summarize_procs_mem(
    procs_soa: &ProcessTableSoA,
    policy: &Policy,
    up_min: f64,
    _main_dir: &Path,
) -> (f64, f64, usize, Vec<usize>, Vec<String>, Vec<String>) {
    let mut comp_mb = 0.0_f64;
    let mut msmp_priv_mb = 0.0_f64;
    let mut static_cnt = 0usize;
    let mut fam_map: std::collections::BTreeMap<String, f64> = std::collections::BTreeMap::new();
    for i in 0..procs_soa.len() {
        let nl = procs_soa.names_lower[i].as_str();
        let priv_mb = f64::from(procs_soa.private_kb[i]) / 1024.0;
        if comp_mb == 0.0 && nl.starts_with("memory compression") {
            comp_mb = round_n(f64::from(procs_soa.working_set_kb[i]) / 1024.0, 1);
        }
        if nl.starts_with("msmpeng") && priv_mb > msmp_priv_mb {
            msmp_priv_mb = priv_mb;
        }
        let cft = procs_soa.create_filetime_100ns[i];
        if cft != 0 && process_age_minutes(cft) >= up_min * 0.9 {
            static_cnt += 1;
        }
        let fam = maint_observe::json_extract::classify_process_family_with(
            procs_soa.names[i].as_str(),
            &policy.process_families,
        )
        .to_owned();
        *fam_map.entry(fam).or_insert(0.0) += priv_mb;
    }
    let by_priv_desc_idx: Vec<usize> =
        maint_core::select_top_k_unstable_by(0..procs_soa.len(), 12, |&a, &b| {
            procs_soa.private_kb[b]
                .cmp(&procs_soa.private_kb[a])
                .then_with(|| procs_soa.pids[a].cmp(&procs_soa.pids[b]))
        });
    let top3: Vec<String> = by_priv_desc_idx
        .iter()
        .take(3)
        .map(|&i| {
            format!(
                "{}#{}:{}M",
                procs_soa.names[i].as_str().trim_end_matches(".exe"),
                procs_soa.pids[i],
                round_n(f64::from(procs_soa.private_kb[i]) / 1024.0, 1)
            )
        })
        .collect();
    let fam_vec: Vec<(String, f64)> =
        maint_core::select_top_k_unstable_by(fam_map, 3, |a, b| b.1.total_cmp(&a.1));
    let top_fam3: Vec<String> = fam_vec
        .into_iter()
        .map(|(f, m)| format!("{f}:{}M", round_n(m, 1)))
        .collect();
    (
        comp_mb,
        msmp_priv_mb,
        static_cnt,
        by_priv_desc_idx,
        top3,
        top_fam3,
    )
}
