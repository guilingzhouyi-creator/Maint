use maint_core::config::{CompanionLivenessProbeSpec, CompanionSupervisorSpec, Policy};
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta};
use maint_core::network_stacks::{
    resolve_companion_network_env, NetworkProcessAliasSpec, NetworkStacksDoc,
};
use maint_core::third_party::{clear_companion_pause_flag, write_companion_pause_flag};
use maint_win32::os_env::{write_maint_event_meta, write_third_party_component_log_file_only};
use maint_win32::sync::NamedMutex;
use maint_win32::{
    ensure_process_aliases, evaluate_companion_transition, exec_companion_command_with_env,
    probe_companion_health_in, probe_companion_liveness_check, snapshot_watch_tree,
    validate_json_watch_files, CompanionAction, CompanionEvalInput, CompanionEvalState,
    CompanionProbeContext, CompanionSpawnEnv,
};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompanionWatchSnap {
    pub id: String,
    pub running: bool,
    pub paused: bool,
    pub unhealthy_streak: u32,
    pub liveness_unhealthy: bool,
    pub watch_pending: bool,
    pub watch_auto_paused: bool,
    pub in_flight: bool,
}

#[derive(Debug, Default)]
pub(crate) struct CompanionLivenessSlot {
    pub last_probe_at: Option<Instant>,
    pub consecutive_unhealthy: u32,
    pub last_recovery_at: Option<Instant>,
    pub last_healthy: Option<bool>,
}

#[derive(Debug, Default)]
pub(crate) struct CompanionWatchSlot {
    pub last_poll_at: Option<Instant>,
    pub baseline_fingerprint: Option<u64>,
    pub pending_dirty: bool,
    pub last_change_at: Option<Instant>,
    pub auto_paused: bool,
    pub last_json_err: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingCompanionOp {
    Lifecycle(CompanionAction),
    LivenessRecover { check_id: String },
    WatchReload,
}

pub(crate) struct CompanionSlot {
    pub eval: CompanionEvalState,
    pub in_flight: Arc<std::sync::atomic::AtomicBool>,
    pub result_code: Arc<std::sync::atomic::AtomicI32>,
    pub pending_op: Option<PendingCompanionOp>,
    pub last_probe_at: Option<Instant>,
    pub last_pending_down: bool,
    pub last_paused: bool,
    pub liveness: HashMap<String, CompanionLivenessSlot>,
    pub watch: CompanionWatchSlot,
}

impl Default for CompanionSlot {
    fn default() -> Self {
        Self {
            eval: CompanionEvalState::default(),
            in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            result_code: Arc::new(std::sync::atomic::AtomicI32::new(i32::MIN)),
            pending_op: None,
            last_probe_at: None,
            last_pending_down: false,
            last_paused: false,
            liveness: HashMap::new(),
            watch: CompanionWatchSlot::default(),
        }
    }
}

pub(crate) fn collect_companion_snaps(
    policy: &Policy,
    slots: &HashMap<String, CompanionSlot>,
) -> Vec<CompanionWatchSnap> {
    policy
        .companion_supervisors
        .iter()
        .filter(|s| s.enabled)
        .map(|s| {
            let sl = slots.get(&s.id);
            let liv_bad =
                sl.is_some_and(|st| st.liveness.values().any(|c| c.last_healthy == Some(false)));
            CompanionWatchSnap {
                id: s.id.clone(),
                running: sl.is_some_and(|st| st.eval.managed_running),
                paused: sl.is_some_and(|st| st.last_paused),
                unhealthy_streak: sl.map_or(0, |st| st.eval.unhealthy_streak),
                liveness_unhealthy: liv_bad,
                watch_pending: sl.is_some_and(|st| st.watch.pending_dirty),
                watch_auto_paused: sl.is_some_and(|st| st.watch.auto_paused),
                in_flight: sl.is_some_and(|st| st.eval.in_flight),
            }
        })
        .collect()
}

pub(crate) struct CompanionTickCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    // ALLOW_REASON: retains timezone log path on supervisor context for TZ-scoped companion telemetry.
    #[allow(dead_code)]
    pub tz_log: &'a Path,
    pub policy: &'a Policy,
    pub network_stacks: &'a NetworkStacksDoc,
    pub upstream_port: u16,
    pub op_id: &'a str,
    pub dry_run: bool,
}

fn resolve_companion_env_and_aliases(
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
) -> (CompanionSpawnEnv, Vec<NetworkProcessAliasSpec>) {
    let Some(stack_id) = spec
        .network_stack_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (CompanionSpawnEnv::default(), Vec::new());
    };
    let resolved = resolve_companion_network_env(stack_id, ctx.upstream_port, ctx.network_stacks);
    let aliases = resolved
        .as_ref()
        .map(|r| r.process_aliases.clone())
        .unwrap_or_default();
    let env = CompanionSpawnEnv::from_resolved_network(resolved.as_ref());
    (env, aliases)
}

fn emit_companion_log(
    ctx: &CompanionTickCtx<'_>,
    spec: &CompanionSupervisorSpec,
    level: LogLevel,
    event: &str,
    msg: &str,
) {
    let comp = spec.resolved_log_component();
    let stem = spec.resolved_log_file_stem();
    write_third_party_component_log_file_only(
        ctx.main_dir,
        ctx.out_dir,
        &stem,
        &comp,
        level.as_str(),
        msg,
    );
    let _ = write_maint_event_meta(
        MaintEvent {
            out_dir: Some(ctx.out_dir),
            main_dir: ctx.main_dir,
            component: &comp,
            event,
            message: msg,
            level,
            op_id: ctx.op_id,
            data: None,
        },
        MaintEventMeta {
            domain: Some("EXT"),
            ..Default::default()
        },
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LivenessStepOutcome {
    Healthy,
    Recovered,
    UnhealthyDegraded,
    TriggerRecovery,
}

pub(crate) fn evaluate_liveness_step(
    slot: &mut CompanionLivenessSlot,
    healthy: bool,
    unhealthy_threshold: u32,
    recovery_cooldown_sec: u64,
    now: Instant,
) -> LivenessStepOutcome {
    slot.last_probe_at = Some(now);
    if healthy {
        let was_bad = slot.last_healthy == Some(false);
        slot.consecutive_unhealthy = 0;
        slot.last_healthy = Some(true);
        return if was_bad {
            LivenessStepOutcome::Recovered
        } else {
            LivenessStepOutcome::Healthy
        };
    }

    slot.consecutive_unhealthy = slot.consecutive_unhealthy.saturating_add(1);
    slot.last_healthy = Some(false);
    let cooldown_ok = slot.last_recovery_at.is_none_or(|t| {
        now.saturating_duration_since(t) >= Duration::from_secs(recovery_cooldown_sec)
    });
    if slot.consecutive_unhealthy >= unhealthy_threshold.max(1) && cooldown_ok {
        LivenessStepOutcome::TriggerRecovery
    } else {
        LivenessStepOutcome::UnhealthyDegraded
    }
}

fn spawn_liveness_recover_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    chk: &CompanionLivenessProbeSpec,
    ctx: &CompanionTickCtx<'_>,
) {
    let has_targeted = !chk.recover_command.trim().is_empty();
    let has_fallback_start = !spec.start_command.trim().is_empty();
    if !has_targeted && !has_fallback_start {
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

    slot.eval.in_flight = true;
    slot.pending_op = Some(PendingCompanionOp::LivenessRecover {
        check_id: chk.id.clone(),
    });
    let flag = Arc::clone(&slot.in_flight);
    let res_out = Arc::clone(&slot.result_code);
    let id_owned = spec.id.clone();
    let wd_owned = spec.working_dir.clone();
    let rec_cmd = chk.recover_command.clone();
    let rec_args = chk.recover_arguments.clone();
    let stop_cmd = spec.stop_command.clone();
    let stop_args = spec.stop_arguments.clone();
    let start_cmd = spec.start_command.clone();
    let start_args = spec.start_arguments.clone();
    let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);

    emit_companion_log(
        ctx,
        spec,
        LogLevel::Warn,
        "liveness_recover_triggered",
        &format!(
            "companion={} check={} mode={} (spawning windowless recovery)",
            spec.id,
            chk.id,
            if has_targeted {
                "recover_command"
            } else {
                "fallback_restart"
            }
        ),
    );

    let spawn_res = std::thread::Builder::new()
        .name(format!("companion-recover-{}-{}", spec.id, chk.id))
        .spawn(move || {
            let lock_name = format!(r"Local\MaintCompanionSync_{id_owned}");
            let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();
            if !aliases.is_empty() {
                let _ = ensure_process_aliases(&aliases, false);
            }
            let code = if !rec_cmd.trim().is_empty() {
                exec_companion_command_with_env(&rec_cmd, &rec_args, &wd_owned, &spawn_env)
                    .unwrap_or(-1)
            } else {
                if !stop_cmd.trim().is_empty() {
                    let _ = exec_companion_command_with_env(
                        &stop_cmd, &stop_args, &wd_owned, &spawn_env,
                    );
                    std::thread::sleep(Duration::from_secs(2));
                }
                exec_companion_command_with_env(&start_cmd, &start_args, &wd_owned, &spawn_env)
                    .unwrap_or(-1)
            };
            res_out.store(code, std::sync::atomic::Ordering::Release);
            flag.store(false, std::sync::atomic::Ordering::Release);
        });

    if spawn_res.is_err() {
        slot.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        slot.eval.in_flight = false;
        slot.pending_op = None;
    }
}

fn spawn_watch_reload_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
) {
    let Some(ref wr) = spec.watch_reload else {
        return;
    };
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
    slot.eval.in_flight = true;
    slot.pending_op = Some(PendingCompanionOp::WatchReload);
    let flag = Arc::clone(&slot.in_flight);
    let res_out = Arc::clone(&slot.result_code);
    let id_owned = spec.id.clone();
    let wd_owned = spec.working_dir.clone();
    let pre_cmd = wr.preflight_command.clone();
    let pre_args = wr.preflight_arguments.clone();
    let rel_cmd = wr.reload_command.clone();
    let rel_args = wr.reload_arguments.clone();
    let stop_cmd = spec.stop_command.clone();
    let stop_args = spec.stop_arguments.clone();
    let start_cmd = spec.start_command.clone();
    let start_args = spec.start_arguments.clone();
    let out_dir_owned: PathBuf = ctx.out_dir.to_path_buf();
    let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);

    emit_companion_log(
        ctx,
        spec,
        LogLevel::Info,
        "watch_reload_triggered",
        &format!("companion={} watch_reload starting (windowless)", spec.id),
    );

    let spawn_res = std::thread::Builder::new()
        .name(format!("companion-watch-{}", spec.id))
        .spawn(move || {
            let lock_name = format!(r"Local\MaintCompanionSync_{id_owned}");
            let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();
            if !aliases.is_empty() {
                let _ = ensure_process_aliases(&aliases, false);
            }
            let mut final_code = 0;
            if !pre_cmd.trim().is_empty() {
                final_code =
                    exec_companion_command_with_env(&pre_cmd, &pre_args, &wd_owned, &spawn_env)
                        .unwrap_or(-1);
            }
            if final_code == 0 {
                if !rel_cmd.trim().is_empty() {
                    final_code =
                        exec_companion_command_with_env(&rel_cmd, &rel_args, &wd_owned, &spawn_env)
                            .unwrap_or(-1);
                } else {
                    if !stop_cmd.trim().is_empty() {
                        let _ = exec_companion_command_with_env(
                            &stop_cmd, &stop_args, &wd_owned, &spawn_env,
                        );
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    final_code = exec_companion_command_with_env(
                        &start_cmd,
                        &start_args,
                        &wd_owned,
                        &spawn_env,
                    )
                    .unwrap_or(-1);
                }
            }
            if final_code == 0 {
                let _ = clear_companion_pause_flag(&out_dir_owned, &id_owned);
            }
            res_out.store(final_code, std::sync::atomic::Ordering::Release);
            flag.store(false, std::sync::atomic::Ordering::Release);
        });

    if spawn_res.is_err() {
        slot.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        slot.eval.in_flight = false;
        slot.pending_op = None;
    }
}

fn tick_watch_reload(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
    paused_externally: bool,
    now: Instant,
    state_changed: &mut bool,
) {
    let Some(ref wr) = spec.watch_reload else {
        return;
    };
    if !wr.enabled {
        return;
    }
    let poll_due = slot.watch.last_poll_at.is_none_or(|t| {
        now.saturating_duration_since(t) >= Duration::from_secs(wr.resolved_poll_interval_sec())
    });
    if !poll_due {
        return;
    }
    slot.watch.last_poll_at = Some(now);

    if paused_externally {
        slot.watch.pending_dirty = false;
        slot.watch.auto_paused = false;
        slot.watch.last_json_err = None;
        let snap = snapshot_watch_tree(wr);
        slot.watch.baseline_fingerprint = Some(snap.fingerprint);
        return;
    }

    let snap = snapshot_watch_tree(wr);
    let Some(prev_fp) = slot.watch.baseline_fingerprint else {
        slot.watch.baseline_fingerprint = Some(snap.fingerprint);
        return;
    };
    if snap.fingerprint != prev_fp {
        slot.watch.baseline_fingerprint = Some(snap.fingerprint);
        slot.watch.last_change_at = Some(now);
        slot.watch.last_json_err = None;
        if !slot.watch.pending_dirty {
            slot.watch.pending_dirty = true;
            if !slot.watch.auto_paused
                && !ctx.dry_run
                && write_companion_pause_flag(
                    ctx.out_dir,
                    &spec.id,
                    wr.resolved_auto_pause_ttl_sec(),
                    "auto-hot-reload",
                )
                .is_ok()
            {
                slot.watch.auto_paused = true;
                slot.last_paused = true;
            }
            emit_companion_log(
                ctx,
                spec,
                LogLevel::Info,
                "watch_reload_debouncing",
                &format!(
                    "companion={} source change detected (tracked={}, debounce={}s)",
                    spec.id,
                    snap.file_count,
                    wr.resolved_debounce_sec()
                ),
            );
            *state_changed = true;
        }
        return;
    }

    if !slot.watch.pending_dirty || slot.eval.in_flight {
        return;
    }
    let quiet_ok = slot.watch.last_change_at.is_some_and(|t| {
        now.saturating_duration_since(t) >= Duration::from_secs(wr.resolved_debounce_sec())
    });
    if !quiet_ok {
        return;
    }

    if wr.validate_json {
        if let Err(err) = validate_json_watch_files(&snap.json_files) {
            if slot.watch.last_json_err.as_deref() != Some(err.as_str()) {
                slot.watch.last_json_err = Some(err.clone());
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Warn,
                    "watch_reload_validation_failed",
                    &format!("companion={} validation blocked reload: {err}", spec.id),
                );
                *state_changed = true;
            }
            slot.watch.last_change_at = Some(now);
            return;
        }
    }
    slot.watch.last_json_err = None;
    if ctx.dry_run {
        slot.watch.pending_dirty = false;
        return;
    }
    spawn_watch_reload_worker(slot, spec, ctx);
    *state_changed = true;
}

pub(crate) fn tick_companions(
    slots: &mut HashMap<String, CompanionSlot>,
    ctx: &CompanionTickCtx<'_>,
    state_changed: &mut bool,
    pending_down_grace: &mut bool,
) {
    let specs = &ctx.policy.companion_supervisors;
    let now = Instant::now();
    *pending_down_grace = false;
    if specs.is_empty() {
        slots.clear();
        return;
    }
    let any_probe_due = specs.iter().any(|s| {
        s.enabled
            && slots.get(&s.id).is_none_or(|sl| {
                sl.last_pending_down
                    || sl.eval.unhealthy_streak > 0
                    || sl.last_probe_at.is_none_or(|t| {
                        now.saturating_duration_since(t)
                            >= Duration::from_secs(s.resolved_probe_interval_sec())
                    })
            })
    });
    let probe_ctx = any_probe_due.then(|| CompanionProbeContext::capture_for(specs));

    for spec in specs {
        let slot = slots.entry(spec.id.clone()).or_default();
        let rc = slot
            .result_code
            .swap(i32::MIN, std::sync::atomic::Ordering::AcqRel);
        if rc != i32::MIN {
            slot.eval.in_flight = false;
            match slot.pending_op.take() {
                Some(PendingCompanionOp::WatchReload) => {
                    if rc == 0 {
                        slot.watch.pending_dirty = false;
                        slot.watch.auto_paused = false;
                        slot.last_paused = false;
                        slot.eval.consecutive_failures = 0;
                        slot.last_probe_at = None;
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
                    let msg = format!(
                        "companion={} check={} op=recover rc={rc}",
                        spec.id, check_id
                    );
                    emit_companion_log(ctx, spec, lvl, ev_name, &msg);
                }
                pending => {
                    let op_label = match pending {
                        Some(PendingCompanionOp::Lifecycle(CompanionAction::Start)) => "start",
                        Some(PendingCompanionOp::Lifecycle(CompanionAction::Stop)) => "stop",
                        _ => "cmd",
                    };
                    if rc == 0 {
                        slot.eval.consecutive_failures = 0;
                        if op_label == "start" {
                            slot.eval.managed_running = true;
                        }
                    } else {
                        slot.eval.consecutive_failures =
                            slot.eval.consecutive_failures.saturating_add(1);
                    }
                    let ev_name = match (op_label, rc) {
                        ("start", 0) => "companion_started",
                        ("stop", 0) => "companion_stopped",
                        ("start", _) => "companion_start_failed",
                        ("stop", _) => "companion_stop_failed",
                        _ => "companion_cmd_done",
                    };
                    let msg = format!("companion={} op={} rc={rc}", spec.id, op_label);
                    let lvl = if rc == 0 {
                        LogLevel::Info
                    } else {
                        LogLevel::Warn
                    };
                    emit_companion_log(ctx, spec, lvl, ev_name, &msg);
                }
            }
            *state_changed = true;
        }
        slot.eval.in_flight = slot.in_flight.load(std::sync::atomic::Ordering::Acquire);

        if !spec.enabled {
            continue;
        }

        let probe_due = slot.last_pending_down
            || slot.eval.unhealthy_streak > 0
            || slot.last_probe_at.is_none_or(|t| {
                now.saturating_duration_since(t)
                    >= Duration::from_secs(spec.resolved_probe_interval_sec())
            });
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
            continue;
        }
        let action = evaluate_companion_transition(
            &mut slot.eval,
            CompanionEvalInput {
                enabled: spec.enabled,
                keep_alive: spec.keep_alive,
                stop_on_dependency_down: spec.stop_on_dependency_down,
                dep_alive: live.dependency_up,
                all_companions_up: live.all_companions_up,
                any_companion_up: live.any_companion_up,
                paused: live.paused,
                has_stop_cmd: !spec.stop_command.trim().is_empty(),
                startup_grace_sec: spec.startup_grace_sec,
                down_grace_sec: spec.down_grace_sec,
                restart_cooldown_sec: spec.restart_cooldown_sec,
                unhealthy_threshold: spec.resolved_unhealthy_threshold(),
                now,
            },
        );
        let is_down_grace = slot.eval.dep_down_since.is_some()
            && live.any_companion_up
            && spec.stop_on_dependency_down;
        slot.last_pending_down = is_down_grace;
        if is_down_grace {
            *pending_down_grace = true;
        }

        if action == CompanionAction::None {
            if !spec.liveness_checks.is_empty()
                && live.dependency_up
                && live.all_companions_up
                && !live.paused
                && !slot.eval.in_flight
            {
                let mut trigger_chk: Option<&CompanionLivenessProbeSpec> = None;
                for chk in &spec.liveness_checks {
                    let cslot = slot.liveness.entry(chk.id.clone()).or_default();
                    let due = cslot.last_probe_at.is_none_or(|t| {
                        now.saturating_duration_since(t)
                            >= Duration::from_secs(chk.resolved_interval_sec())
                    });
                    if !due {
                        continue;
                    }
                    let res = probe_companion_liveness_check(chk);
                    let prev_bad = cslot.last_healthy == Some(false);
                    let step = evaluate_liveness_step(
                        cslot,
                        res.ok,
                        chk.resolved_unhealthy_threshold(),
                        chk.resolved_recovery_cooldown_sec(),
                        now,
                    );
                    match step {
                        LivenessStepOutcome::Recovered => {
                            emit_companion_log(
                                ctx,
                                spec,
                                LogLevel::Info,
                                "liveness_recovered",
                                &format!("companion={} check={} recovered", spec.id, chk.id),
                            );
                            *state_changed = true;
                        }
                        LivenessStepOutcome::UnhealthyDegraded => {
                            if !prev_bad {
                                emit_companion_log(
                                    ctx,
                                    spec,
                                    LogLevel::Warn,
                                    "liveness_unhealthy",
                                    &format!(
                                        "companion={} check={} streak={} err={}",
                                        spec.id, chk.id, cslot.consecutive_unhealthy, res.detail
                                    ),
                                );
                                *state_changed = true;
                            }
                        }
                        LivenessStepOutcome::TriggerRecovery => {
                            emit_companion_log(
                                ctx,
                                spec,
                                LogLevel::Warn,
                                "liveness_unhealthy",
                                &format!(
                                    "companion={} check={} threshold_reached={} err={}",
                                    spec.id, chk.id, cslot.consecutive_unhealthy, res.detail
                                ),
                            );
                            *state_changed = true;
                            if trigger_chk.is_none() {
                                trigger_chk = Some(chk);
                            }
                        }
                        LivenessStepOutcome::Healthy => {}
                    }
                }
                if let (false, Some(chk)) = (ctx.dry_run, trigger_chk) {
                    if let Some(cs) = slot.liveness.get_mut(&chk.id) {
                        cs.last_recovery_at = Some(now);
                    }
                    spawn_liveness_recover_worker(slot, spec, chk, ctx);
                }
            }
            continue;
        }

        if ctx.dry_run {
            continue;
        }

        let (cmd_s, args_s, label) = match action {
            CompanionAction::Start => (&spec.start_command, &spec.start_arguments, "start"),
            CompanionAction::Stop => (&spec.stop_command, &spec.stop_arguments, "stop"),
            CompanionAction::None => continue,
        };
        if cmd_s.trim().is_empty() {
            continue;
        }
        if slot
            .in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            slot.eval.in_flight = true;
            slot.pending_op = Some(PendingCompanionOp::Lifecycle(action));
            let flag = Arc::clone(&slot.in_flight);
            let res_out = Arc::clone(&slot.result_code);
            let cmd_owned = cmd_s.clone();
            let args_owned = args_s.clone();
            let wd_owned = spec.working_dir.clone();
            let id_owned = spec.id.clone();
            let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);
            emit_companion_log(
                ctx,
                spec,
                LogLevel::Info,
                "companion_spawn",
                &format!(
                    "companion={} op={} reason={} (spawning windowless worker)",
                    spec.id,
                    label,
                    if action == CompanionAction::Start {
                        "dependency_up"
                    } else {
                        "dependency_down"
                    }
                ),
            );
            let spawn_res = std::thread::Builder::new()
                .name(format!("companion-{}", spec.id))
                .spawn(move || {
                    let lock_name = format!(r"Local\MaintCompanionSync_{id_owned}");
                    let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();
                    if action == CompanionAction::Start && !aliases.is_empty() {
                        let _ = ensure_process_aliases(&aliases, false);
                    }
                    let code = exec_companion_command_with_env(
                        &cmd_owned,
                        &args_owned,
                        &wd_owned,
                        &spawn_env,
                    )
                    .unwrap_or(-1);
                    res_out.store(code, std::sync::atomic::Ordering::Release);
                    flag.store(false, std::sync::atomic::Ordering::Release);
                });
            if spawn_res.is_err() {
                slot.in_flight
                    .store(false, std::sync::atomic::Ordering::Release);
                slot.eval.in_flight = false;
                slot.pending_op = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liveness_evaluator_respects_threshold_cooldown_and_recovery() {
        let t0 = Instant::now();
        let mut slot = CompanionLivenessSlot::default();
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0),
            LivenessStepOutcome::UnhealthyDegraded
        );
        assert_eq!(slot.consecutive_unhealthy, 1);

        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(30)),
            LivenessStepOutcome::TriggerRecovery
        );
        slot.last_recovery_at = Some(t0 + Duration::from_secs(30));

        // Within cooldown: does not re-trigger recovery even with high streak.
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(60)),
            LivenessStepOutcome::UnhealthyDegraded
        );
        // Past cooldown: triggers recovery again.
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(160)),
            LivenessStepOutcome::TriggerRecovery
        );
        // Healthy probe resets streak and reports Recovered.
        assert_eq!(
            evaluate_liveness_step(&mut slot, true, 2, 120, t0 + Duration::from_secs(180)),
            LivenessStepOutcome::Recovered
        );
        assert_eq!(slot.consecutive_unhealthy, 0);
        assert_eq!(
            evaluate_liveness_step(&mut slot, true, 2, 120, t0 + Duration::from_secs(210)),
            LivenessStepOutcome::Healthy
        );
    }
}
