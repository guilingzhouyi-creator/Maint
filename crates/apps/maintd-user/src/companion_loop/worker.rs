use super::types::{
    CompanionSlot, CompanionTickCtx, PendingCompanionOp, emit_companion_log,
    resolve_companion_env_and_aliases,
};
use maint_core::config::CompanionSupervisorSpec;
use maint_core::lifecycle::{CircuitStateKind, LifecyclePhase, ReconcileAction};
use maint_core::logging::LogLevel;
use maint_win32::constants::DEFAULT_COMPANION_SYNC_MUTEX_PREFIX;
use maint_win32::sync::NamedMutex;
use maint_win32::{
    CompanionExecOpts, ensure_process_aliases, exec_companion_command_isolated_with_stderr,
    spawn_companion_detached,
};
use std::sync::Arc;
use std::time::Instant;

pub(super) fn handle_completed_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
    spec_fp: u64,
    now: Instant,
    now_sec: u64,
    state_changed: &mut bool,
) {
    let rc = slot
        .result_code
        .swap(i32::MIN, std::sync::atomic::Ordering::AcqRel);
    if rc == i32::MIN {
        return;
    }
    slot.managed.in_flight = false;
    let seed = now_sec ^ (spec_fp & 0xFFFF_FFFF);
    let pending = slot.pending_op.take();
    let stderr_tail = slot.last_stderr_tail.lock().ok().and_then(|mut g| g.take());
    if matches!(pending, Some(PendingCompanionOp::LifecycleStop)) {
        slot.start_verify_deadline_sec = None;
        slot.managed.last_error = (rc != 0).then(|| match stderr_tail.as_deref() {
            Some(t) => format!("stop_rc={rc}; stderr={t}"),
            None => format!("stop_rc={rc}"),
        });
        if rc == 0 {
            if let Ok(mut jg) = slot.detached_job.lock() {
                *jg = None;
            }
            slot.managed.phase = LifecyclePhase::WaitingDeps;
            slot.managed.mark_observed();
        }
    } else if matches!(pending, Some(PendingCompanionOp::LifecycleStart)) && rc == 0 {
        // Do NOT reset circuit_breaker until readiness is actually observed within startup_grace_sec.
        slot.managed.mark_observed();
        slot.start_verify_deadline_sec =
            Some(now_sec.saturating_add(spec.startup_grace_sec.max(2)));
        slot.managed.phase = LifecyclePhase::Starting;
    } else {
        if matches!(pending, Some(PendingCompanionOp::LifecycleStart)) {
            slot.start_verify_deadline_sec = None;
        }
        slot.managed
            .record_action_exit(&spec.circuit_breaker, rc, now_sec, seed);
        if rc != 0
            && let Some(ref t) = stderr_tail
        {
            slot.managed.last_error = Some(format!("exit_code={rc}; stderr={t}"));
        }
    }
    if slot.managed.circuit.state == CircuitStateKind::Open {
        emit_companion_log(
            ctx,
            spec,
            LogLevel::Warn,
            "companion_circuit_open",
            &format!(
                "companion={} circuit_open failures={} cooldown_rem={}s",
                spec.id,
                slot.managed.circuit.consecutive_failures,
                slot.managed.circuit.remaining_cooldown_sec(now_sec)
            ),
        );
    }
    match pending {
        Some(PendingCompanionOp::WatchReload) => {
            if rc == 0 {
                slot.watch.pending_dirty = false;
                slot.watch.auto_paused = false;
                slot.last_paused = false;
                slot.last_probe_at = None;
                slot.startup_probe_done = false;
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Info,
                    "watch_reload_completed",
                    &format!("companion={} auto hot-reload completed rc=0", spec.id),
                );
            } else {
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Warn,
                    "watch_reload_failed",
                    &format!(
                        "companion={} auto hot-reload failed rc={rc} (leaving paused)",
                        spec.id
                    ),
                );
            }
        }
        Some(PendingCompanionOp::LivenessRecover { check_id }) => {
            if let Some(cs) = slot.liveness.get_mut(&check_id) {
                cs.last_recovery_at = Some(now);
                if rc == 0 {
                    cs.consecutive_unhealthy = 0;
                    slot.last_probe_at = None;
                }
            }
            let (ev_name, lvl) = if rc == 0 {
                ("liveness_recovered_exec", LogLevel::Info)
            } else {
                ("liveness_recover_failed", LogLevel::Warn)
            };
            emit_companion_log(
                ctx,
                spec,
                lvl,
                ev_name,
                &format!(
                    "companion={} check={} op=recover rc={rc}",
                    spec.id, check_id
                ),
            );
        }
        pending => {
            let op_label = match pending {
                Some(PendingCompanionOp::LifecycleStart) => "start",
                Some(PendingCompanionOp::LifecycleStop) => "stop",
                _ => "cmd",
            };
            let ev_name = match (op_label, rc) {
                ("start", 0) => "companion_started",
                ("stop", 0) => "companion_stopped",
                ("start", _) => "companion_start_failed",
                ("stop", _) => "companion_stop_failed",
                _ => "companion_cmd_done",
            };
            let lvl = if rc == 0 {
                LogLevel::Info
            } else {
                LogLevel::Warn
            };
            let tail_suffix = match stderr_tail.as_deref() {
                Some(t) if rc != 0 => format!(" stderr={t}"),
                _ => String::new(),
            };
            emit_companion_log(
                ctx,
                spec,
                lvl,
                ev_name,
                &format!("companion={} op={} rc={rc}{tail_suffix}", spec.id, op_label),
            );
        }
    }
    *state_changed = true;
}

pub(super) fn spawn_lifecycle_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
    reconcile_act: ReconcileAction,
) {
    let is_start = match reconcile_act {
        ReconcileAction::Start | ReconcileAction::Restart => true,
        ReconcileAction::Stop => false,
        ReconcileAction::None | ReconcileAction::Recover { .. } => return,
    };
    let (cmd_s, args_s, label, pending_op, reason_str, next_phase) = if is_start {
        (
            &spec.start_command,
            &spec.start_arguments,
            "start",
            PendingCompanionOp::LifecycleStart,
            "dependency_up",
            LifecyclePhase::Starting,
        )
    } else {
        (
            &spec.stop_command,
            &spec.stop_arguments,
            "stop",
            PendingCompanionOp::LifecycleStop,
            "dependency_down",
            LifecyclePhase::Stopping,
        )
    };
    if cmd_s.trim().is_empty() {
        return;
    }
    if !crate::gov_gate::authorize_user_numeric_op(
        ctx.policy,
        ctx.main_dir,
        ctx.out_dir,
        crate::gov_gate::OP_USER_COMPANION_EXEC,
        if is_start {
            "user.companion_start"
        } else {
            "user.companion_stop"
        },
        &format!("user://companion/{}", spec.id),
        true,
    ) {
        return;
    }
    if slot
        .in_flight
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    slot.managed.in_flight = true;
    slot.managed.phase = next_phase;
    slot.pending_op = Some(pending_op);
    let flag = Arc::clone(&slot.in_flight);
    let res_out = Arc::clone(&slot.result_code);
    let stderr_out = Arc::clone(&slot.last_stderr_tail);
    let detached_job_out = Arc::clone(&slot.detached_job);
    let is_detached_start = is_start && spec.resolved_spawn_mode() == "detached";
    let cmd_owned = cmd_s.clone();
    let args_owned = args_s.clone();
    let wd_owned = spec.working_dir.clone();
    let id_owned = spec.id.clone();
    let isolation_cfg = spec.isolation.clone();
    let stop_on_exit = spec.stop_on_daemon_exit;
    let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);
    emit_companion_log(
        ctx,
        spec,
        LogLevel::Info,
        "companion_spawn",
        &format!(
            "companion={} op={} reason={} (spawning windowless worker)",
            spec.id, label, reason_str
        ),
    );
    let spawn_ok = ctx
        .worker_pool
        .try_spawn(&format!("companion-{}", spec.id), move || {
            let lock_name = format!("{DEFAULT_COMPANION_SYNC_MUTEX_PREFIX}{id_owned}");
            let _guard = NamedMutex::acquire(
                &lock_name,
                maint_core::config::catalog::DEFAULT_COMPANION_SYNC_MUTEX_WAIT_MS,
            )
            .ok()
            .flatten();
            if is_start && !aliases.is_empty() {
                let _ = ensure_process_aliases(&aliases, false);
            }
            let (code, tail) = if is_detached_start {
                match spawn_companion_detached(
                    &CompanionExecOpts {
                        raw_cmd: &cmd_owned,
                        raw_args: &args_owned,
                        raw_work_dir: &wd_owned,
                        env_cfg: &spawn_env,
                        isolation: &isolation_cfg,
                        stop_on_daemon_exit: stop_on_exit,
                        job_name: None,
                        cancel_flag: None,
                    },
                    true,
                ) {
                    Ok(handle) => {
                        if let Ok(mut g) = detached_job_out.lock() {
                            *g = handle.job_guard;
                        }
                        (0, None)
                    }
                    Err(e) => (-1, Some(e.to_string())),
                }
            } else {
                match exec_companion_command_isolated_with_stderr(&CompanionExecOpts {
                    raw_cmd: &cmd_owned,
                    raw_args: &args_owned,
                    raw_work_dir: &wd_owned,
                    env_cfg: &spawn_env,
                    isolation: &isolation_cfg,
                    stop_on_daemon_exit: stop_on_exit,
                    job_name: None,
                    cancel_flag: None,
                }) {
                    Ok(out) => (out.exit_code, out.stderr_tail),
                    Err(e) => (-1, Some(e.to_string())),
                }
            };
            if let Ok(mut g) = stderr_out.lock() {
                *g = tail;
            }
            res_out.store(code, std::sync::atomic::Ordering::Release);
            flag.store(false, std::sync::atomic::Ordering::Release);
        });
    if !spawn_ok {
        slot.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        slot.managed.in_flight = false;
        slot.pending_op = None;
    }
}
