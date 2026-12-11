use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
use maint_core::lifecycle::{
    CircuitStateKind, DependencyDag, LifecyclePhase, ManagedResourceKind, ManagedResourceSpec,
    ManagedSlotState,
};
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta};
use maint_core::third_party::consume_circuit_reset_flag;
use maint_core::SCHED_NON_FAILURE_CODES;
use maint_win32::network_win::append_user_log_cfg;
use maint_win32::os_env::{
    write_maint_event, write_maint_event_meta, write_third_party_component_log_file_only,
};
use maint_win32::win_tasks::{
    query_tasks_batch, resolve_catalog_templates, run_scheduled_task, ScheduledTaskInfo,
    TaskRunState,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MonitoredTaskWatchSnap {
    pub id: String,
    pub task_path: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    pub state: Option<TaskRunState>,
    pub last_task_result: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_time: Option<String>,
    pub consecutive_failures: u32,
    pub circuit_open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    pub phase: LifecyclePhase,
    pub spec_generation: u64,
    pub observed_generation: u64,
    pub circuit_state: CircuitStateKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct MonitoredTaskSlot {
    pub last_seen_run_time: Option<String>,
    pub last_seen_result: Option<i32>,
    pub consecutive_failures: u32,
    pub circuit_open: bool,
    pub stuck_warned_for_run: Option<String>,
    pub overdue_warned: bool,
    pub last_restart_at: Option<Instant>,
    pub managed: ManagedSlotState,
    pub snap: MonitoredTaskWatchSnap,
}

impl Default for MonitoredTaskSlot {
    fn default() -> Self {
        Self {
            last_seen_run_time: None,
            last_seen_result: None,
            consecutive_failures: 0,
            circuit_open: false,
            stuck_warned_for_run: None,
            overdue_warned: false,
            last_restart_at: None,
            managed: ManagedSlotState::new("", ManagedResourceKind::ScheduledTask, 0),
            snap: MonitoredTaskWatchSnap::default(),
        }
    }
}

pub(crate) struct MonitoredTaskDecision {
    pub event: Option<(&'static str, LogLevel, String)>,
    pub should_restart: bool,
    pub changed: bool,
}

#[allow(dead_code)] // ALLOW_REASON: Direct helper exercised by existing unit tests and default call path without dependencies.
pub(crate) fn evaluate_monitored_task_slot(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    now_utc: chrono::DateTime<chrono::Utc>,
    now_inst: Instant,
) -> MonitoredTaskDecision {
    evaluate_monitored_task_slot_with_deps(slot, tpl, live, now_utc, now_inst, &[])
}

pub(crate) fn evaluate_monitored_task_slot_with_deps(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    now_utc: chrono::DateTime<chrono::Utc>,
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
                if tpl.optional {
                    issue = Some("optional_disabled".to_owned());
                    if prev_issue.as_deref() != Some("optional_disabled") {
                        decision.changed = true;
                    }
                } else {
                    issue = Some("disabled".to_owned());
                    if prev_issue.as_deref() != Some("disabled") {
                        decision.event = Some((
                            "task_disabled",
                            LogLevel::Warn,
                            format!("task={} id={} is disabled", tpl.task_path, tpl.id),
                        ));
                        decision.changed = true;
                    }
                }
            } else if info.state == TaskRunState::Running {
                if tpl.health_check.max_running_sec > 0 {
                    if let Some(ref lr) = info.last_run_time {
                        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(lr) {
                            let elapsed = now_utc
                                .signed_duration_since(dt.with_timezone(&chrono::Utc))
                                .num_seconds();
                            if elapsed
                                > i64::try_from(tpl.health_check.max_running_sec)
                                    .unwrap_or(i64::MAX)
                            {
                                let msg = format!(
                                    "task={} id={} stuck_running={}s limit={}s",
                                    tpl.task_path,
                                    tpl.id,
                                    elapsed,
                                    tpl.health_check.max_running_sec
                                );
                                issue = Some(format!("stuck_running_{elapsed}s"));
                                if slot.stuck_warned_for_run.as_deref() != Some(lr.as_str()) {
                                    slot.stuck_warned_for_run = Some(lr.clone());
                                    decision.event =
                                        Some(("task_stuck_timeout", LogLevel::Warn, msg));
                                    decision.changed = true;
                                }
                            }
                        }
                    }
                }
            } else if let Some(rc) = info.last_task_result {
                let normal = tpl.health_check.is_exit_code_allowed(rc)
                    || SCHED_NON_FAILURE_CODES.contains(&rc);
                let new_run = slot.last_seen_run_time != info.last_run_time
                    || slot.last_seen_result != Some(rc);
                if !normal {
                    let iss = format!("last_task_result={rc} (0x{:08X})", rc as u32);
                    issue = Some(iss.clone());
                    if new_run {
                        slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
                        let _ = slot.managed.circuit.record_failure(
                            &tpl.circuit_breaker,
                            now_sec,
                            now_sec ^ (spec_fp & 0xFFFF_FFFF),
                        );
                        let cap = tpl.health_check.max_consecutive_failures;
                        if tpl.health_check.restart_on_failure
                            && cap > 0
                            && slot.consecutive_failures <= cap
                            && slot
                                .managed
                                .circuit
                                .allow_attempt(&tpl.circuit_breaker, now_sec)
                            && upstream_blockers.is_empty()
                        {
                            let cd_sec = tpl.health_check.restart_cooldown_sec.max(30);
                            let cd_ok = slot
                                .last_restart_at
                                .is_none_or(|t| now_inst.duration_since(t).as_secs() >= cd_sec);
                            if cd_ok {
                                slot.last_restart_at = Some(now_inst);
                                decision.should_restart = true;
                            }
                            slot.managed.phase = LifecyclePhase::Recovering;
                            decision.event = Some((
                                "task_run_failed",
                                LogLevel::Warn,
                                format!(
                                    "task={} id={} {iss} failures={}/{}",
                                    tpl.task_path, tpl.id, slot.consecutive_failures, cap
                                ),
                            ));
                        } else if tpl.health_check.restart_on_failure
                            && cap > 0
                            && (!slot.circuit_open
                                || slot.managed.circuit.state == CircuitStateKind::Open)
                        {
                            slot.circuit_open = true;
                            slot.managed.circuit.state = CircuitStateKind::Open;
                            slot.managed.phase = LifecyclePhase::CircuitOpen;
                            decision.event = Some((
                                "task_circuit_open",
                                LogLevel::Warn,
                                format!(
                                    "task={} id={} {iss} exceeded max_consecutive_failures={cap}",
                                    tpl.task_path, tpl.id
                                ),
                            ));
                        } else {
                            slot.managed.phase = if !upstream_blockers.is_empty() {
                                LifecyclePhase::WaitingDeps
                            } else {
                                LifecyclePhase::Degraded
                            };
                            decision.event = Some((
                                "task_run_failed",
                                LogLevel::Warn,
                                format!("task={} id={} {iss}", tpl.task_path, tpl.id),
                            ));
                        }
                        decision.changed = true;
                    }
                } else if new_run && (slot.consecutive_failures > 0 || slot.circuit_open) {
                    slot.consecutive_failures = 0;
                    slot.circuit_open = false;
                    slot.managed.circuit.reset();
                    slot.managed.mark_observed();
                    slot.managed.phase = LifecyclePhase::Healthy;
                    slot.overdue_warned = false;
                    decision.event = Some((
                        "task_recovered",
                        LogLevel::Info,
                        format!("task={} id={} recovered rc={rc}", tpl.task_path, tpl.id),
                    ));
                    decision.changed = true;
                } else if normal && issue.is_none() {
                    slot.managed.mark_observed();
                    slot.managed.phase = LifecyclePhase::Healthy;
                }
                slot.last_seen_run_time = info.last_run_time.clone();
                slot.last_seen_result = Some(rc);
            }

            if issue.is_none() && tpl.health_check.expected_max_interval_sec > 0 {
                if let Some(ref lr) = info.last_run_time {
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(lr) {
                        let age = now_utc
                            .signed_duration_since(dt.with_timezone(&chrono::Utc))
                            .num_seconds();
                        if age
                            > i64::try_from(tpl.health_check.expected_max_interval_sec)
                                .unwrap_or(i64::MAX)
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

    slot.snap = MonitoredTaskWatchSnap {
        id: tpl.id.clone(),
        task_path: tpl.task_path.clone(),
        registered: live.is_some(),
        enabled: live.map(|l| l.enabled),
        state: live.map(|l| l.state),
        last_task_result: live.and_then(|l| l.last_task_result),
        last_run_time: live.and_then(|l| l.last_run_time.clone()),
        consecutive_failures: slot.consecutive_failures,
        circuit_open: slot.circuit_open,
        issue,
        phase: slot.managed.phase,
        spec_generation: slot.managed.spec_generation,
        observed_generation: slot.managed.observed_generation,
        circuit_state: if slot.circuit_open {
            CircuitStateKind::Open
        } else {
            slot.managed.circuit.state
        },
        blocked_by: slot.managed.blocked_by.clone(),
    };

    decision
}

pub(crate) struct TaskWatchCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub tz_log: &'a Path,
    pub policy: &'a Policy,
    pub network: &'a maint_core::config::NetworkConfig,
    pub observability: &'a maint_core::config::LoggingPolicy,
    pub extension_dag: Option<&'a DependencyDag>,
    pub companion_slots: &'a HashMap<String, super::companion_loop::CompanionSlot>,
    pub network_stacks: &'a maint_core::NetworkStacksDoc,
    pub op_id: &'a str,
    pub dry_run: bool,
}

fn emit_task_watch_log(
    ctx: &TaskWatchCtx<'_>,
    tpl: &ScheduledTaskTemplateSpec,
    lvl: LogLevel,
    ev_name: &str,
    msg: &str,
    rotate_bytes: u64,
    keep_files: usize,
) {
    if tpl.is_third_party_task() {
        let comp = tpl.resolved_log_component();
        let stem = tpl.resolved_log_file_stem();
        write_third_party_component_log_file_only(
            ctx.main_dir,
            ctx.out_dir,
            &stem,
            &comp,
            lvl.as_str(),
            msg,
        );
        let _ = write_maint_event_meta(
            MaintEvent {
                out_dir: Some(ctx.out_dir),
                main_dir: ctx.main_dir,
                component: &comp,
                event: ev_name,
                message: msg,
                level: lvl,
                op_id: ctx.op_id,
                data: None,
            },
            MaintEventMeta {
                domain: Some("EXT"),
                ..Default::default()
            },
        );
    } else {
        append_user_log_cfg(ctx.tz_log, lvl.as_str(), msg, rotate_bytes, keep_files);
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(ctx.out_dir),
            main_dir: ctx.main_dir,
            component: "maintd-user",
            event: ev_name,
            message: msg,
            level: lvl,
            op_id: ctx.op_id,
            data: None,
        });
    }
}

pub(crate) fn tick_monitored_tasks(
    slots: &mut std::collections::HashMap<String, MonitoredTaskSlot>,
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
    let now_utc = chrono::Utc::now();
    let now_inst = Instant::now();
    let active_keys: std::collections::HashSet<String> = monitored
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
        let dec = evaluate_monitored_task_slot_with_deps(
            slot,
            tpl,
            live_opt.as_ref(),
            now_utc,
            now_inst,
            &upstream_blockers,
        );
        if let Some((ev_name, lvl, msg)) = dec.event {
            emit_task_watch_log(ctx, tpl, lvl, ev_name, &msg, rotate_bytes, keep_files);
        }
        if dec.should_restart && !ctx.dry_run {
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

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::TaskHealthPolicyCfg;

    #[test]
    fn monitored_task_slot_tracks_failure_recovery_and_circuit_breaker() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now());
        let t0 = Instant::now();
        let tpl = ScheduledTaskTemplateSpec {
            id: "demo_job".to_owned(),
            task_path: r"\Maint-DemoJob".to_owned(),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                max_consecutive_failures: 1,
                restart_cooldown_sec: 30,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut slot = MonitoredTaskSlot::default();
        let fail1 = ScheduledTaskInfo {
            uri: r"\Maint-DemoJob".to_owned(),
            name: "Maint-DemoJob".to_owned(),
            enabled: true,
            highest_run_level: false,
            state: TaskRunState::Ready,
            last_run_time: Some("2026-12-08T11:50:00Z".to_owned()),
            next_run_time: None,
            last_task_result: Some(1),
            missed_runs: Some(0),
            exec_command: None,
            exec_arguments: None,
        };
        let d1 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&fail1), now, t0);
        assert!(d1.should_restart);
        assert_eq!(slot.consecutive_failures, 1);
        assert!(!slot.circuit_open);

        let mut fail2 = fail1.clone();
        fail2.last_run_time = Some("2026-12-08T11:51:00Z".to_owned());
        let d2 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&fail2), now, t0);
        assert!(!d2.should_restart);
        assert_eq!(slot.consecutive_failures, 2);
        assert!(slot.circuit_open);

        let mut recovered = fail2;
        recovered.last_run_time = Some("2026-12-08T11:55:00Z".to_owned());
        recovered.last_task_result = Some(0);
        let d3 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&recovered), now, t0);
        assert_eq!(d3.event.map(|e| e.0), Some("task_recovered"));
        assert_eq!(slot.consecutive_failures, 0);
        assert!(!slot.circuit_open);
    }

    #[test]
    fn optional_third_party_task_suppresses_missing_and_disabled_warnings_but_tracks_failures() {
        let now = chrono::Utc::now();
        let t0 = Instant::now();
        let tpl = ScheduledTaskTemplateSpec {
            id: "qq_liveness".to_owned(),
            task_path: r"\QQBot-LivenessWatch".to_owned(),
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                max_consecutive_failures: 1,
                restart_cooldown_sec: 30,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(tpl.is_third_party_task());
        assert_eq!(tpl.resolved_log_component(), "ext-task:qq_liveness");

        let mut slot = MonitoredTaskSlot::default();
        let d_missing = evaluate_monitored_task_slot(&mut slot, &tpl, None, now, t0);
        assert!(d_missing.event.is_none());
        assert_eq!(slot.snap.issue.as_deref(), Some("optional_not_registered"));

        let disabled = ScheduledTaskInfo {
            uri: r"\QQBot-LivenessWatch".to_owned(),
            name: "QQBot-LivenessWatch".to_owned(),
            enabled: false,
            highest_run_level: false,
            state: TaskRunState::Disabled,
            last_run_time: None,
            next_run_time: None,
            last_task_result: None,
            missed_runs: None,
            exec_command: None,
            exec_arguments: None,
        };
        let d_dis = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&disabled), now, t0);
        assert!(d_dis.event.is_none());
        assert_eq!(slot.snap.issue.as_deref(), Some("optional_disabled"));
    }
}
