mod eval;
mod types;

pub use types::{MonitoredTaskDecision, MonitoredTaskSlot, MonitoredTaskWatchSnap, TaskWatchCtx};

use eval::{emit_task_watch_log, evaluate_task_last_result};
use maint_core::SCHED_NON_FAILURE_CODES;
use maint_core::config::ScheduledTaskTemplateSpec;
use maint_core::lifecycle::{CircuitStateKind, LifecyclePhase, ManagedResourceSpec};
use maint_core::logging::LogLevel;
use maint_core::third_party::consume_circuit_reset_flag;
use maint_win32::tasks::{
    ScheduledTaskInfo, TaskRunState, query_tasks_batch, resolve_catalog_templates,
    run_scheduled_task,
};
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use types::build_task_snap;

pub fn evaluate_monitored_task_slot(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    now_utc: maint_core::UtcTimestamp,
    now_inst: Instant,
) -> MonitoredTaskDecision {
    evaluate_monitored_task_slot_with_deps(slot, tpl, live, now_utc, now_inst, &[])
}

pub fn evaluate_monitored_task_slot_with_deps(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    now_utc: maint_core::UtcTimestamp,
    now_inst: Instant,
    upstream_blockers: &[String],
) -> MonitoredTaskDecision {
    if slot.managed.id.is_empty() {
        slot.managed.id = tpl.id.clone();
    }
    let spec_fp = tpl.spec_fingerprint();
    let _ = slot.managed.sync_spec(spec_fp);
    slot.managed.blocked_by = upstream_blockers.to_vec();
    let now_sec = u64::try_from(now_utc.timestamp().max(0)).unwrap_or(0);

    let mut decision = MonitoredTaskDecision {
        event: None,
        should_restart: false,
        changed: false,
    };
    let prev_issue = slot.snap.issue.clone();
    let prev_state = slot.snap.state;
    let mut issue: Option<String> = None;

    match live {
        None => {
            if tpl.optional {
                issue = Some("optional_not_registered".to_owned());
                if prev_issue.as_deref() != Some("optional_not_registered") {
                    decision.changed = true;
                }
            } else {
                issue = Some("not_registered".to_owned());
                if prev_issue.as_deref() != Some("not_registered") {
                    decision.event = Some((
                        "task_missing",
                        LogLevel::Warn,
                        format!("task={} id={} not registered", tpl.task_path, tpl.id),
                    ));
                    decision.changed = true;
                }
            }
        }
        Some(info) => {
            if !info.enabled || info.state == TaskRunState::Disabled {
                let tag = if tpl.optional {
                    "optional_disabled"
                } else {
                    "disabled"
                };
                issue = Some(tag.to_owned());
                if prev_issue.as_deref() != Some(tag) {
                    if !tpl.optional {
                        decision.event = Some((
                            "task_disabled",
                            LogLevel::Warn,
                            format!("task={} id={} is disabled", tpl.task_path, tpl.id),
                        ));
                    }
                    decision.changed = true;
                }
            } else if info.state == TaskRunState::Running {
                if tpl.health_check.max_running_sec > 0
                    && let Some(ref lr) = info.last_run_time
                    && let Some(dt) = maint_core::parse_rfc3339(lr)
                {
                    let elapsed = now_utc.signed_duration_since(dt).num_seconds();
                    if elapsed > i64::try_from(tpl.health_check.max_running_sec).unwrap_or(i64::MAX)
                    {
                        let msg = format!(
                            "task={} id={} stuck_running={}s limit={}s",
                            tpl.task_path, tpl.id, elapsed, tpl.health_check.max_running_sec
                        );
                        issue = Some(format!("stuck_running_{elapsed}s"));
                        if slot.stuck_warned_for_run.as_deref() != Some(lr.as_str()) {
                            slot.stuck_warned_for_run = Some(lr.clone());
                            decision.event = Some(("task_stuck_timeout", LogLevel::Warn, msg));
                            decision.changed = true;
                        }
                    }
                }
            } else if let Some(rc) = info.last_task_result {
                evaluate_task_last_result(
                    slot,
                    tpl,
                    info,
                    rc,
                    now_sec,
                    spec_fp,
                    now_inst,
                    upstream_blockers,
                    &mut issue,
                    &mut decision,
                );
            }

            if issue.is_none()
                && tpl.health_check.expected_max_interval_sec > 0
                && let Some(ref lr) = info.last_run_time
                && let Some(dt) = maint_core::parse_rfc3339(lr)
            {
                let age = now_utc.signed_duration_since(dt).num_seconds();
                if age
                    > i64::try_from(tpl.health_check.expected_max_interval_sec).unwrap_or(i64::MAX)
                {
                    issue = Some(format!("overdue_{age}s"));
                    if !slot.overdue_warned {
                        slot.overdue_warned = true;
                        decision.event = Some((
                            "task_overdue",
                            LogLevel::Warn,
                            format!(
                                "task={} id={} overdue={}s limit={}s",
                                tpl.task_path,
                                tpl.id,
                                age,
                                tpl.health_check.expected_max_interval_sec
                            ),
                        ));
                        decision.changed = true;
                    }
                } else {
                    slot.overdue_warned = false;
                }
            }
            if issue.is_none() && info.missed_runs.unwrap_or(0) > 0 {
                let mr = info.missed_runs.unwrap_or(0);
                issue = Some(format!("missed_runs={mr}"));
                if prev_issue.as_deref() != issue.as_deref() {
                    decision.event = Some((
                        "task_missed_runs",
                        LogLevel::Warn,
                        format!("task={} id={} missed_runs={mr}", tpl.task_path, tpl.id),
                    ));
                    decision.changed = true;
                }
            }
        }
    }

    if prev_issue != issue || prev_state != live.map(|l| l.state) {
        decision.changed = true;
    }

    if !upstream_blockers.is_empty() && !slot.circuit_open {
        slot.managed.phase = LifecyclePhase::WaitingDeps;
    } else if slot.circuit_open {
        slot.managed.phase = LifecyclePhase::CircuitOpen;
    } else if issue.is_none() && live.is_some_and(|l| l.enabled) {
        slot.managed.phase = LifecyclePhase::Healthy;
        slot.managed.mark_observed();
    } else if issue.is_some()
        && !matches!(
            slot.managed.phase,
            LifecyclePhase::Recovering | LifecyclePhase::CircuitOpen
        )
    {
        slot.managed.phase = LifecyclePhase::Degraded;
    }

    slot.snap = build_task_snap(slot, tpl, live, issue);
    decision
}

pub fn tick_monitored_tasks(
    slots: &mut HashMap<String, MonitoredTaskSlot>,
    snaps: &mut Vec<MonitoredTaskWatchSnap>,
    ctx: &TaskWatchCtx<'_>,
    state_changed: &mut bool,
) {
    let monitored: Vec<ScheduledTaskTemplateSpec> =
        resolve_catalog_templates(ctx.policy, &ctx.network.profile)
            .into_iter()
            .filter(|t| t.enabled && t.health_check.enabled)
            .collect();
    if monitored.is_empty() {
        if !slots.is_empty() || !snaps.is_empty() {
            slots.clear();
            snaps.clear();
            *state_changed = true;
        }
        return;
    }

    let rotate_bytes = ctx.observability.resolved_daemon_log_rotate_bytes();
    let keep_files = ctx.observability.resolved_daemon_log_keep_files();
    let now_utc = maint_core::UtcTimestamp::now();
    let now_inst = Instant::now();
    let active_keys: HashSet<String> = monitored
        .iter()
        .map(|t| t.task_path.trim().to_ascii_lowercase())
        .collect();
    slots.retain(|k, _| active_keys.contains(k));

    let path_refs: Vec<&str> = monitored.iter().map(|t| t.task_path.as_str()).collect();
    let Ok(live_batch) = query_tasks_batch(&path_refs, false) else {
        return;
    };
    let healthy_nodes: HashSet<String> = {
        let mut set = HashSet::new();
        for c in &ctx.policy.companion_supervisors {
            if c.enabled
                && ctx.companion_slots.get(&c.id).is_some_and(|sl| {
                    sl.managed.phase == LifecyclePhase::Healthy
                        && !sl.last_paused
                        && sl.managed.circuit.state != CircuitStateKind::Open
                })
            {
                set.insert(c.id.trim().to_ascii_lowercase());
            }
        }
        for (tpl, live_opt) in monitored.iter().zip(&live_batch) {
            if let Some(info) = live_opt {
                let ok_exit = info.last_task_result.is_none_or(|rc| {
                    tpl.health_check.is_exit_code_allowed(rc)
                        || SCHED_NON_FAILURE_CODES.contains(&rc)
                });
                if info.enabled && ok_exit {
                    set.insert(format!("task:{}", tpl.id.trim().to_ascii_lowercase()));
                }
            }
        }
        for ns in &ctx.network_stacks.stacks {
            if ns.enabled {
                set.insert(format!("net:{}", ns.id.trim().to_ascii_lowercase()));
            }
        }
        set
    };
    let mut next_snaps = Vec::with_capacity(monitored.len());
    for (tpl, live_opt) in monitored.iter().zip(live_batch) {
        let key = tpl.task_path.trim().to_ascii_lowercase();
        let slot = slots.entry(key).or_default();
        if consume_circuit_reset_flag(ctx.out_dir, &tpl.id) {
            slot.consecutive_failures = 0;
            slot.circuit_open = false;
            slot.managed.circuit.reset();
            slot.managed.phase = LifecyclePhase::Pending;
            *state_changed = true;
            emit_task_watch_log(
                ctx,
                tpl,
                LogLevel::Info,
                "task_circuit_reset",
                &format!(
                    "task={} id={} circuit_breaker manually reset",
                    tpl.task_path, tpl.id
                ),
                rotate_bytes,
                keep_files,
            );
        }
        let node_key = format!("task:{}", tpl.id.trim().to_ascii_lowercase());
        let upstream_blockers = ctx.extension_dag.map_or_else(Vec::new, |dag| {
            dag.upstream_blockers(&node_key, |nid| {
                healthy_nodes.contains(&nid.to_ascii_lowercase())
            })
        });
        let dec = if upstream_blockers.is_empty() {
            evaluate_monitored_task_slot(slot, tpl, live_opt.as_ref(), now_utc, now_inst)
        } else {
            evaluate_monitored_task_slot_with_deps(
                slot,
                tpl,
                live_opt.as_ref(),
                now_utc,
                now_inst,
                &upstream_blockers,
            )
        };
        if let Some((ev_name, lvl, msg)) = dec.event {
            emit_task_watch_log(ctx, tpl, lvl, ev_name, &msg, rotate_bytes, keep_files);
        }
        if dec.should_restart
            && !ctx.dry_run
            && crate::gov_gate::authorize_user_numeric_op(
                ctx.policy,
                ctx.main_dir,
                ctx.out_dir,
                crate::gov_gate::OP_USER_TASK_RESTART,
                "user.task_auto_restart",
                &format!("user://task/{}", tpl.id),
                false,
            )
        {
            let restart_res = run_scheduled_task(&tpl.task_path);
            let (ev_name, lvl, msg) = match restart_res {
                Ok(()) => (
                    "task_auto_restarted",
                    LogLevel::Info,
                    format!("task={} id={} auto_restarted=true", tpl.task_path, tpl.id),
                ),
                Err(e) => (
                    "task_auto_restart_failed",
                    LogLevel::Warn,
                    format!("task={} id={} auto_restart_err={e}", tpl.task_path, tpl.id),
                ),
            };
            emit_task_watch_log(ctx, tpl, lvl, ev_name, &msg, rotate_bytes, keep_files);
        }
        *state_changed |= dec.changed;
        next_snaps.push(slot.snap.clone());
    }
    *snaps = next_snaps;
}
