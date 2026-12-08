use maint_core::config::Policy;
use maint_core::logging::{LogLevel, MaintEvent};
use maint_win32::network_win::append_user_log_cfg;
use maint_win32::os_env::write_maint_event;
use maint_win32::sync::NamedMutex;
use maint_win32::{
    evaluate_companion_transition, exec_companion_command, probe_companion_health, CompanionAction,
    CompanionEvalInput, CompanionEvalState,
};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) struct CompanionSlot {
    pub eval: CompanionEvalState,
    pub in_flight: Arc<std::sync::atomic::AtomicBool>,
    pub result_code: Arc<std::sync::atomic::AtomicI32>,
    pub pending_op: Option<CompanionAction>,
    pub last_probe_at: Option<Instant>,
    pub last_pending_down: bool,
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
        }
    }
}

pub(crate) struct CompanionTickCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub tz_log: &'a Path,
    pub policy: &'a Policy,
    pub op_id: &'a str,
    pub dry_run: bool,
}

pub(crate) fn tick_companions(
    slots: &mut std::collections::HashMap<String, CompanionSlot>,
    ctx: &CompanionTickCtx<'_>,
    state_changed: &mut bool,
    pending_down_grace: &mut bool,
) {
    let specs = &ctx.policy.companion_supervisors;
    let rotate_bytes = ctx.policy.network_profile.resolved_user_log_rotate_bytes();
    let keep_files = ctx.policy.network_profile.resolved_user_log_keep_files();
    let now = Instant::now();
    *pending_down_grace = false;

    for spec in specs {
        let slot = slots.entry(spec.id.clone()).or_default();
        let rc = slot
            .result_code
            .swap(i32::MIN, std::sync::atomic::Ordering::AcqRel);
        if rc != i32::MIN {
            slot.eval.in_flight = false;
            let op_label = match slot.pending_op.take() {
                Some(CompanionAction::Start) => "start",
                Some(CompanionAction::Stop) => "stop",
                _ => "cmd",
            };
            if rc == 0 {
                slot.eval.consecutive_failures = 0;
                if op_label == "start" {
                    slot.eval.managed_running = true;
                }
            } else {
                slot.eval.consecutive_failures = slot.eval.consecutive_failures.saturating_add(1);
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
            append_user_log_cfg(ctx.tz_log, lvl.as_str(), &msg, rotate_bytes, keep_files);
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(ctx.out_dir),
                main_dir: ctx.main_dir,
                component: "maintd-user",
                event: ev_name,
                message: &msg,
                level: lvl,
                op_id: ctx.op_id,
                data: None,
            });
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
            *pending_down_grace |= slot.last_pending_down;
            continue;
        }
        slot.last_probe_at = Some(now);

        let live = probe_companion_health(spec);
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
        if ctx.dry_run || action == CompanionAction::None {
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
            slot.pending_op = Some(action);
            let flag = Arc::clone(&slot.in_flight);
            let res_out = Arc::clone(&slot.result_code);
            let cmd_owned = cmd_s.clone();
            let args_owned = args_s.clone();
            let wd_owned = spec.working_dir.clone();
            let id_owned = spec.id.clone();
            append_user_log_cfg(
                ctx.tz_log,
                "INFO",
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
                rotate_bytes,
                keep_files,
            );
            let spawn_res = std::thread::Builder::new()
                .name(format!("companion-{}", spec.id))
                .spawn(move || {
                    let lock_name = format!(r"Local\MaintCompanionSync_{id_owned}");
                    let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();
                    let code =
                        exec_companion_command(&cmd_owned, &args_owned, &wd_owned).unwrap_or(-1);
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
