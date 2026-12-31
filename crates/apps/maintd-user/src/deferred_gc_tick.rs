//! Lightweight event/idle/boot-quiet deferred AutoGC tick for `maintd-user`.
//! Zero overhead when disabled or when `state/deferred-gc-queue.json` is absent.

use super::cli::run_windowless_maint_exec;
use super::gov_gate::{OP_USER_DEFERRED_GC, authorize_user_numeric_op};
use super::state::DaemonRuntimeState;
use maint_core::UtcTimestamp;
use maint_core::logging::{LogLevel, MaintEvent};
use maint_remediate::deferred_queue::{
    DeferredHostSnapshot, deferred_queue_path, evaluate_due_deferred_entries, load_deferred_queue,
    record_deferred_trigger, save_deferred_queue,
};
use maint_win32::os_env::write_maint_event;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[derive(Debug)]
pub struct DeferredGcTickState {
    pub in_flight: Arc<AtomicBool>,
    pub last_poll: Option<Instant>,
    pub lock_gone_since: BTreeMap<String, Instant>,
}

impl Default for DeferredGcTickState {
    fn default() -> Self {
        Self {
            in_flight: Arc::new(AtomicBool::new(false)),
            last_poll: None,
            lock_gone_since: BTreeMap::new(),
        }
    }
}

pub fn tick_deferred_gc(st: &mut DaemonRuntimeState) {
    if st.dry_run || st.skip_resource_guard || !st.policy.autogc.deferred_gc.enabled {
        return;
    }
    let poll_iv = st.policy.autogc.deferred_gc.resolved_poll_interval_sec();
    if st
        .deferred_gc
        .last_poll
        .is_some_and(|t| t.elapsed().as_secs() < poll_iv)
    {
        return;
    }
    st.deferred_gc.last_poll = Some(Instant::now());
    let q_path = deferred_queue_path(&st.out_dir);
    if !q_path.is_file() || st.deferred_gc.in_flight.load(Ordering::Acquire) {
        return;
    }
    let mut doc = load_deferred_queue(&st.out_dir);
    if doc.items.is_empty() {
        st.deferred_gc.lock_gone_since.clear();
        return;
    }

    let procs = maint_win32::memory_pdh::snapshot_processes_soa();
    let running_procs_lower: std::collections::BTreeSet<String> = procs
        .collect_running_names_lower()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let wsl_running =
        running_procs_lower.contains("vmmem") || running_procs_lower.contains("vmmemwsl");
    let pwr = maint_win32::memory_pdh::query_power_and_idle_status();
    let (_, up_min, _) = maint_win32::sys_info::query_os_boot_and_uptime();
    let snap = DeferredHostSnapshot {
        running_procs_lower,
        on_ac_power: pwr.on_ac_power,
        power_saver: pwr.power_saver,
        foreground_fullscreen: pwr.foreground_fullscreen,
        user_idle_sec: pwr.user_idle_sec.unwrap_or(0),
        uptime_sec: (up_min * 60.0).max(0.0) as u64,
        wsl_running,
    };

    let now_inst = Instant::now();
    let elapsed_map: BTreeMap<String, u64> = st
        .deferred_gc
        .lock_gone_since
        .iter()
        .map(|(k, t)| (k.clone(), now_inst.saturating_duration_since(*t).as_secs()))
        .collect();
    let now_epoch = UtcTimestamp::now().timestamp();
    let eval = evaluate_due_deferred_entries(&mut doc, &st.policy, &snap, &elapsed_map, now_epoch);

    let cleared_set: std::collections::BTreeSet<&str> = eval
        .cleared_lock_rule_ids
        .iter()
        .map(String::as_str)
        .collect();
    st.deferred_gc
        .lock_gone_since
        .retain(|k, _| cleared_set.contains(k.as_str()));
    for rid in &eval.cleared_lock_rule_ids {
        st.deferred_gc
            .lock_gone_since
            .entry(rid.clone())
            .or_insert(now_inst);
    }

    if eval.queue_changed {
        let _ = save_deferred_queue(&st.out_dir, &doc);
    }

    // Elevated offline maintenance rules never trigger unattended UAC; emit plan-ready event only.
    for rid in eval.plan_ready_elevated {
        let _ = record_deferred_trigger(&st.out_dir, &rid, false, now_epoch);
        let msg = format!("deferred offline rule `{rid}` is ready for manual approval");
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(&st.out_dir),
            main_dir: &st.main_dir,
            component: "maintd-user",
            event: "deferred_gc_plan_ready",
            message: &msg,
            level: LogLevel::Info,
            op_id: &st.op_id,
            data: None,
        });
    }

    let Some(rule_id) = eval.to_execute.into_iter().next() else {
        return;
    };
    let target_uri = format!("autogc-rule://{rule_id}");
    if !authorize_user_numeric_op(
        &st.policy,
        &st.main_dir,
        &st.out_dir,
        OP_USER_DEFERRED_GC,
        "deferred_gc.trigger_rule",
        &target_uri,
        true,
    ) {
        return;
    }
    let _ = record_deferred_trigger(&st.out_dir, &rule_id, true, now_epoch);
    st.deferred_gc.lock_gone_since.remove(&rule_id);
    st.deferred_gc.in_flight.store(true, Ordering::Release);
    let flag = Arc::clone(&st.deferred_gc.in_flight);
    let exe_p = st.exe_p.clone();
    let main_dir = st.main_dir.clone();
    let spawned = std::thread::Builder::new()
        .name("maint-deferred-gc".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let args_vec = vec![
                "--approve".to_owned(),
                "autogc".to_owned(),
                "--rule-id".to_owned(),
                rule_id,
                "--quiet".to_owned(),
            ];
            let _ = run_windowless_maint_exec(exe_p.as_deref(), &main_dir, &args_vec);
            flag.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        st.deferred_gc.in_flight.store(false, Ordering::Release);
    }
}
