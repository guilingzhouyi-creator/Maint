mod liveness;
mod types;
mod watch;
mod worker;

pub use types::{
    CompanionLivenessSlot, CompanionSlot, CompanionTickCtx, CompanionWatchSlot, CompanionWatchSnap,
    LivenessStepOutcome, PendingCompanionOp, collect_companion_snaps,
    effective_companion_probe_interval_sec, evaluate_liveness_step,
};

use liveness::run_liveness_checks;
use maint_core::ManagedResourceSpec;
use maint_core::lifecycle::{
    CircuitStateKind, LifecyclePhase, ManagedResourceKind, ManagedSlotState, ProbePipelineState,
    ProbeRunner, ReconcileAction, ReconcileStepInput,
};
use maint_core::logging::LogLevel;
use maint_core::third_party::consume_circuit_reset_flag;
use maint_win32::{CompanionProbeContext, Win32ProbeRunner, probe_companion_health_in};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use types::emit_companion_log;
use watch::tick_watch_reload;
use worker::{handle_completed_worker, spawn_lifecycle_worker};

pub fn tick_companions(
    slots: &mut HashMap<String, CompanionSlot>,
    ctx: &CompanionTickCtx<'_>,
    state_changed: &mut bool,
    pending_down_grace: &mut bool,
) {
    let specs = &ctx.policy.companion_supervisors;
    let now = Instant::now();
    let now_sec = u64::try_from(maint_core::UtcTimestamp::now().timestamp().max(0)).unwrap_or(0);
    *pending_down_grace = false;
    if specs.is_empty() {
        slots.clear();
        return;
    }
    let active_ids: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    slots.retain(|id, _| active_ids.contains(id.as_str()));

    let need_deps = specs.iter().any(|s| s.enabled && !s.depends_on.is_empty());
    let healthy_nodes: HashSet<String> = if need_deps {
        let mut set = HashSet::new();
        for s in specs {
            if s.enabled
                && slots.get(&s.id).is_some_and(|sl| {
                    sl.managed.phase == LifecyclePhase::Healthy
                        && !sl.last_paused
                        && sl.managed.circuit.state != CircuitStateKind::Open
                        && sl.liveness.values().all(|c| c.last_healthy != Some(false))
                })
            {
                set.insert(s.id.trim().to_ascii_lowercase());
            }
        }
        for ts in ctx.monitored_task_snaps {
            if ts.registered && ts.enabled == Some(true) && !ts.circuit_open && ts.issue.is_none() {
                set.insert(format!("task:{}", ts.id.trim().to_ascii_lowercase()));
            }
        }
        for ns in &ctx.network_stacks.stacks {
            if ns.enabled {
                set.insert(format!("net:{}", ns.id.trim().to_ascii_lowercase()));
            }
        }
        set
    } else {
        HashSet::new()
    };

    let due_specs: Vec<_> = specs
        .iter()
        .filter(|s| {
            s.enabled
                && slots.get(&s.id).is_none_or(|sl| {
                    let eff_iv = effective_companion_probe_interval_sec(
                        s.resolved_probe_interval_sec(),
                        sl.managed.phase,
                        sl.steady_streak,
                        sl.managed.unhealthy_streak,
                        sl.last_pending_down,
                    );
                    sl.last_pending_down
                        || sl.managed.unhealthy_streak > 0
                        || sl.last_probe_at.is_none_or(|t| {
                            now.saturating_duration_since(t) >= Duration::from_secs(eff_iv)
                        })
                })
        })
        .cloned()
        .collect();
    let probe_ctx = (!due_specs.is_empty()).then(|| CompanionProbeContext::capture_for(&due_specs));

    for spec in specs {
        let slot = slots
            .entry(spec.id.clone())
            .or_insert_with(|| CompanionSlot {
                managed: ManagedSlotState::new(
                    &spec.id,
                    ManagedResourceKind::Companion,
                    ManagedResourceSpec::spec_fingerprint(spec),
                ),
                ..Default::default()
            });
        if slot.managed.id.is_empty() {
            slot.managed.id = spec.id.clone();
        }
        let spec_fp = ManagedResourceSpec::spec_fingerprint(spec);
        if slot.managed.sync_spec(spec_fp) {
            slot.startup_probe_done = false;
            slot.readiness_probes = ProbePipelineState::default();
            *state_changed = true;
        }
        let check_reset_due = !spec.enabled
            || slot.managed.circuit.state != CircuitStateKind::Closed
            || slot.managed.in_flight
            || (!slot.last_paused && slot.managed.phase != LifecyclePhase::Stopped)
            || slot.last_reset_poll_at.is_none_or(|t| {
                now.saturating_duration_since(t)
                    >= Duration::from_secs(
                        maint_core::config::catalog::DEFAULT_COMPANION_INACTIVE_RESET_POLL_SEC,
                    )
            });
        if check_reset_due {
            slot.last_reset_poll_at = Some(now);
            if consume_circuit_reset_flag(ctx.out_dir, &spec.id) {
                slot.managed.circuit.reset();
                slot.managed.last_error = None;
                slot.managed.phase = LifecyclePhase::Pending;
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Info,
                    "companion_circuit_reset",
                    &format!("companion={} circuit_breaker manually reset", spec.id),
                );
                *state_changed = true;
            }
        }

        handle_completed_worker(slot, spec, ctx, spec_fp, now, now_sec, state_changed);
        slot.managed.in_flight = slot.in_flight.load(std::sync::atomic::Ordering::Acquire);

        if !spec.enabled {
            slot.managed.phase = LifecyclePhase::Stopped;
            continue;
        }

        let eff_iv = effective_companion_probe_interval_sec(
            spec.resolved_probe_interval_sec(),
            slot.managed.phase,
            slot.steady_streak,
            slot.managed.unhealthy_streak,
            slot.last_pending_down,
        );
        let probe_due = slot.last_pending_down
            || slot.managed.unhealthy_streak > 0
            || slot
                .last_probe_at
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(eff_iv));
        if !probe_due {
            let paused_externally = slot.last_paused && !slot.watch.auto_paused;
            tick_watch_reload(slot, spec, ctx, paused_externally, now, state_changed);
            *pending_down_grace |= slot.last_pending_down;
            continue;
        }
        slot.last_probe_at = Some(now);

        let live = probe_companion_health_in(probe_ctx.as_ref(), spec, Some(ctx.out_dir));
        slot.last_paused = live.paused;
        let paused_externally = live.paused && !slot.watch.auto_paused;
        tick_watch_reload(slot, spec, ctx, paused_externally, now, state_changed);
        if slot.watch.auto_paused {
            slot.managed.phase = LifecyclePhase::Paused;
            continue;
        }

        let node_key = spec.id.trim().to_ascii_lowercase();
        let upstream_blockers = ctx.extension_dag.map_or_else(Vec::new, |dag| {
            dag.upstream_blockers(&node_key, |nid| {
                healthy_nodes.contains(&nid.to_ascii_lowercase())
            })
        });

        if !live.any_companion_up {
            slot.startup_probe_done = false;
            slot.readiness_probes = ProbePipelineState::default();
        }
        let mut all_ready = live.all_companions_up;
        if live.all_companions_up
            && (spec.startup_probe.is_some() || !spec.readiness_probes.is_empty())
        {
            let runner = Win32ProbeRunner {
                ctx: probe_ctx.as_ref(),
            };
            if !slot.startup_probe_done {
                if let Some(ref sp) = spec.startup_probe {
                    let v = runner.run_probe(&sp.id, sp.role, &sp.target);
                    if v.ok {
                        slot.startup_probe_done = true;
                        let _ = slot.readiness_probes.record(sp, true);
                    } else {
                        let _ = slot.readiness_probes.record(sp, false);
                        slot.managed.last_error =
                            Some(format!("startup_probe {}: {}", sp.id, v.detail));
                        all_ready = false;
                    }
                } else {
                    slot.startup_probe_done = true;
                }
            }
            if slot.startup_probe_done {
                for rp in &spec.readiness_probes {
                    let v = runner.run_probe(&rp.id, rp.role, &rp.target);
                    if slot.readiness_probes.record(rp, v.ok) {
                        slot.managed.last_error =
                            Some(format!("readiness_probe {}: {}", rp.id, v.detail));
                        all_ready = false;
                    }
                }
            }
        }

        if all_ready {
            slot.start_verify_deadline_sec = None;
        } else if let Some(deadline) = slot.start_verify_deadline_sec
            && now_sec >= deadline
            && !slot.managed.in_flight
            && !live.paused
        {
            slot.start_verify_deadline_sec = None;
            let seed = now_sec ^ (spec_fp & 0xFFFF_FFFF);
            slot.managed
                .circuit
                .record_failure(&spec.circuit_breaker, now_sec, seed);
            slot.managed.last_error = Some(
                "start_unready: rc=0 but readiness not reached within startup_grace_sec".to_owned(),
            );
            emit_companion_log(
                ctx,
                spec,
                LogLevel::Warn,
                "companion_start_unready",
                &format!(
                    "companion={} op=start_unready failures={} cooldown_rem={}s (rc=0 but readiness probes still down)",
                    spec.id,
                    slot.managed.circuit.consecutive_failures,
                    slot.managed.circuit.remaining_cooldown_sec(now_sec)
                ),
            );
            if slot.managed.circuit.state == CircuitStateKind::Open {
                slot.managed.phase = LifecyclePhase::CircuitOpen;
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
            *state_changed = true;
        }

        let prev_phase = slot.managed.phase;
        let (reconcile_act, _) = slot.managed.evaluate_step(ReconcileStepInput {
            enabled: spec.enabled,
            keep_alive: spec.keep_alive,
            stop_on_deps_down: spec.stop_on_dependency_down,
            deps_satisfied: live.dependency_up,
            upstream_blockers: &upstream_blockers,
            all_up: all_ready,
            any_up: live.any_companion_up,
            liveness_ok: slot
                .liveness
                .values()
                .all(|c| c.last_healthy != Some(false)),
            failing_liveness_id: None,
            paused: live.paused,
            has_stop_cmd: !spec.stop_command.trim().is_empty(),
            startup_grace_sec: spec.startup_grace_sec,
            down_grace_sec: spec.down_grace_sec,
            restart_cooldown_sec: spec.restart_cooldown_sec,
            unhealthy_threshold: spec.resolved_unhealthy_threshold(),
            circuit_policy: spec.circuit_breaker,
            now_sec,
        });
        let is_down_grace = slot.managed.dep_down_since_sec.is_some()
            && live.any_companion_up
            && spec.stop_on_dependency_down;
        if slot.managed.phase != prev_phase {
            slot.steady_streak = 0;
            *state_changed = true;
        } else if matches!(
            slot.managed.phase,
            LifecyclePhase::Healthy | LifecyclePhase::Stopped
        ) && slot.managed.unhealthy_streak == 0
            && !is_down_grace
        {
            slot.steady_streak = slot.steady_streak.saturating_add(1);
        } else {
            slot.steady_streak = 0;
        }

        slot.last_pending_down = is_down_grace;
        if is_down_grace {
            *pending_down_grace = true;
        }

        if matches!(reconcile_act, ReconcileAction::None) {
            if !spec.liveness_checks.is_empty()
                && live.dependency_up
                && upstream_blockers.is_empty()
                && all_ready
                && !live.paused
                && !slot.managed.in_flight
            {
                run_liveness_checks(slot, spec, ctx, now, now_sec, state_changed);
            }
            continue;
        }

        if !ctx.dry_run {
            spawn_lifecycle_worker(slot, spec, ctx, reconcile_act);
        }
    }
}
