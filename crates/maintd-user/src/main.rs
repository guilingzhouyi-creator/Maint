#![windows_subsystem = "windows"]

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use maint_analytics::audit::SCHED_NON_FAILURE_CODES;
use maint_analytics::discovery::resolve_wsl_distro;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
#[cfg(feature = "telemetry-digest")]
use maint_analytics::telemetry_digest::PushBusRuntime;
use maint_core::config::{
    expand_env_vars, or_pos_u64, Policy, ProxyTransportKind, ScheduledTaskTemplateSpec,
};
#[cfg(test)]
use maint_core::dedup_semicolon_list;
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_core::pool::global_policy_pool;
use maint_core::ports_file_sig;
use maint_core::{TzSwitchDecision, TzSwitchStabilizer};
use maint_win32::daemon_rt::{
    create_named_event_or_exit, read_prev_daemon_meta, write_daemon_state_json,
};
use maint_win32::is_pid_alive_fast;
#[cfg(feature = "testing")]
use maint_win32::network_win::test_socks5_upstream;
use maint_win32::network_win::{
    append_user_log_cfg, apply_exit_timezone_and_toolchain, apply_user_proxy_state,
    discover_active_proxy_runtime, emit_user_transition_event, invalidate_winhttp_sessions,
    probe_exit_geoip, reconcile_inactive_cascade_state, reconcile_toolchain_tz_conflicts,
    restore_cascade_env_and_tz, set_winhttp_session_pool_max_entries, tcp_connect_probe,
    teardown_stale_upstream_port, ExitTzApplyCtx, HttpsProbeRuntime, HttpsProbeTargetState,
    InactiveCascadeCtx, IpInterfaceWatcher, ProxyStateCtx, RestoreEnvTzCtx, TzConflictReconcileCtx,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::{
    enable_ctrl_c_handler, install_lifecycle_message_pump, mark_shutdown_flushed,
    query_os_boot_and_uptime, request_stop, stop_requested, take_wake_requested,
};
#[cfg(test)]
use maint_win32::tz_lookup::iana_to_windows_tz;
use maint_win32::tz_lookup::{query_current_windows_tz, resolve_iana_to_windows_tz};
use maint_win32::win_tasks::{
    query_task, resolve_catalog_templates, run_scheduled_task, ScheduledTaskInfo, TaskRunState,
};
use maint_win32::{
    evaluate_companion_transition, exec_companion_command, probe_companion_health, CompanionAction,
    CompanionEvalInput, CompanionEvalState,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "testing")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Default)]
struct Args {
    #[cfg(feature = "testing")]
    self_test: bool,
    once: bool,
    dry_run: bool,
    skip_governor: bool,
    root_dir: Option<PathBuf>,
    main_dir: Option<PathBuf>,
    /// Execute sibling `maint.exe` completely windowless (`CREATE_NO_WINDOW`) for Scheduled Tasks.
    bg_exec: bool,
    bg_args: Vec<String>,
}

impl Args {
    fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            if out.bg_exec {
                out.bg_args.push(arg);
                continue;
            }
            match arg.as_str() {
                #[cfg(feature = "testing")]
                "--self-test" => out.self_test = true,
                "--once" => out.once = true,
                "--dry-run" => out.dry_run = true,
                "--skip-governor" => out.skip_governor = true,
                "--bg-exec" => out.bg_exec = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--home" | "--main-dir" => {
                    let v = it.next().ok_or_else(|| format!("missing {arg} value"))?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-user {}", env!("CARGO_PKG_VERSION")));
                }
                "-h" | "--help" => {
                    return Err("maintd-user [--once] [--dry-run] [--skip-governor] [--root-dir PATH] [--home PATH] [--main-dir PATH] [--bg-exec ...]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
struct UserSelfTest {
    ok: bool,
    clash_upstream: bool,
    bridge_port_open: bool,
    current_tz: String,
    supervisor_alive: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AutoGcActiveLockMeta {
    pid: u32,
}

struct UserStateSnap<'a> {
    uptime_sec: u64,
    status: &'a str,
    proxy_active: bool,
    proxy_online: Option<bool>,
    last_exit_ip: &'a str,
    target_win_tz: Option<&'a str>,
    boot_time_utc: &'a str,
    clean_shutdown: bool,
    last_clean_shutdown_utc: Option<&'a str>,
    last_wake_utc: Option<&'a str>,
    unclean_restart_detected: bool,
    config_generation: u64,
    ports_generation: u64,
    aux_generation: u64,
    hot_reload_lkg: bool,
    last_reload_error: Option<&'a str>,
    telemetry_digest_enabled: bool,
    telemetry_push_seq: u64,
    telemetry_push_endpoint: Option<String>,
    telemetry_pipe_name: Option<String>,
    https_probe: Option<&'a [HttpsProbeTargetState]>,
    monitored_tasks: &'a [MonitoredTaskWatchSnap],
}

#[derive(Serialize)]
struct UserStateRecord<'a> {
    schema: u8,
    daemon: &'static str,
    version: &'static str,
    il: &'static str,
    pid: u32,
    ts: String,
    #[serde(rename = "uptimeSec")]
    uptime_sec: u64,
    status: &'a str,
    #[serde(rename = "proxyActive")]
    proxy_active: bool,
    #[serde(rename = "proxyOnline")]
    proxy_online: Option<bool>,
    #[serde(rename = "lastExitIp")]
    last_exit_ip: &'a str,
    #[serde(rename = "targetWinTz")]
    target_win_tz: Option<&'a str>,
    #[serde(rename = "currentWinTz")]
    current_win_tz: String,
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: &'a str,
    #[serde(rename = "cleanShutdown")]
    clean_shutdown: bool,
    #[serde(rename = "lastCleanShutdownUtc")]
    last_clean_shutdown_utc: Option<&'a str>,
    #[serde(rename = "lastWakeUtc")]
    last_wake_utc: Option<&'a str>,
    #[serde(rename = "uncleanRestartDetected")]
    unclean_restart_detected: bool,
    #[serde(rename = "configGeneration")]
    config_generation: u64,
    #[serde(rename = "portsGeneration")]
    ports_generation: u64,
    #[serde(rename = "auxGeneration")]
    aux_generation: u64,
    #[serde(rename = "hotReloadLkg")]
    hot_reload_lkg: bool,
    #[serde(rename = "lastReloadError", skip_serializing_if = "Option::is_none")]
    last_reload_error: Option<&'a str>,
    #[serde(rename = "telemetryDigestEnabled")]
    telemetry_digest_enabled: bool,
    #[serde(rename = "telemetryPushSeq")]
    telemetry_push_seq: u64,
    #[serde(rename = "telemetryPushEndpoint")]
    telemetry_push_endpoint: Option<String>,
    #[serde(rename = "telemetryPipeName")]
    telemetry_pipe_name: Option<String>,
    #[serde(rename = "httpsProbe", skip_serializing_if = "Option::is_none")]
    https_probe: Option<&'a [HttpsProbeTargetState]>,
    #[serde(rename = "monitoredTasks", skip_serializing_if = "Vec::is_empty")]
    monitored_tasks: Vec<MonitoredTaskWatchSnap>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct MonitoredTaskWatchSnap {
    id: String,
    task_path: String,
    registered: bool,
    enabled: Option<bool>,
    state: Option<TaskRunState>,
    last_task_result: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_run_time: Option<String>,
    consecutive_failures: u32,
    circuit_open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue: Option<String>,
}

#[derive(Debug, Default)]
struct MonitoredTaskSlot {
    last_seen_run_time: Option<String>,
    last_seen_result: Option<i32>,
    consecutive_failures: u32,
    circuit_open: bool,
    stuck_warned_for_run: Option<String>,
    overdue_warned: bool,
    last_restart_at: Option<Instant>,
    snap: MonitoredTaskWatchSnap,
}

struct MonitoredTaskDecision {
    event: Option<(&'static str, LogLevel, String)>,
    should_restart: bool,
    changed: bool,
}

fn evaluate_monitored_task_slot(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    now_utc: chrono::DateTime<chrono::Utc>,
    now_inst: Instant,
) -> MonitoredTaskDecision {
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
        Some(info) => {
            if !info.enabled || info.state == TaskRunState::Disabled {
                issue = Some("disabled".to_owned());
                if prev_issue.as_deref() != Some("disabled") {
                    decision.event = Some((
                        "task_disabled",
                        LogLevel::Warn,
                        format!("task={} id={} is disabled", tpl.task_path, tpl.id),
                    ));
                    decision.changed = true;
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
                        let cap = tpl.health_check.max_consecutive_failures;
                        if tpl.health_check.restart_on_failure
                            && cap > 0
                            && slot.consecutive_failures <= cap
                        {
                            let cd_sec = tpl.health_check.restart_cooldown_sec.max(30);
                            let cd_ok = slot
                                .last_restart_at
                                .is_none_or(|t| now_inst.duration_since(t).as_secs() >= cd_sec);
                            if cd_ok {
                                slot.last_restart_at = Some(now_inst);
                                decision.should_restart = true;
                            }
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
                            && !slot.circuit_open
                        {
                            slot.circuit_open = true;
                            decision.event = Some((
                                "task_circuit_open",
                                LogLevel::Warn,
                                format!(
                                    "task={} id={} {iss} exceeded max_consecutive_failures={cap}",
                                    tpl.task_path, tpl.id
                                ),
                            ));
                        } else {
                            decision.event = Some((
                                "task_run_failed",
                                LogLevel::Warn,
                                format!("task={} id={} {iss}", tpl.task_path, tpl.id),
                            ));
                        }
                        decision.changed = true;
                    }
                } else if new_run && slot.consecutive_failures > 0 {
                    slot.consecutive_failures = 0;
                    slot.circuit_open = false;
                    slot.overdue_warned = false;
                    decision.event = Some((
                        "task_recovered",
                        LogLevel::Info,
                        format!("task={} id={} recovered rc={rc}", tpl.task_path, tpl.id),
                    ));
                    decision.changed = true;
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
    };

    decision
}

struct TaskWatchCtx<'a> {
    main_dir: &'a Path,
    out_dir: &'a Path,
    tz_log: &'a Path,
    policy: &'a Policy,
    op_id: &'a str,
    dry_run: bool,
}

fn tick_monitored_tasks(
    slots: &mut std::collections::HashMap<String, MonitoredTaskSlot>,
    snaps: &mut Vec<MonitoredTaskWatchSnap>,
    ctx: &TaskWatchCtx<'_>,
    state_changed: &mut bool,
) {
    let monitored: Vec<ScheduledTaskTemplateSpec> = resolve_catalog_templates(ctx.policy)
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

    let rotate_bytes = ctx.policy.network_profile.resolved_user_log_rotate_bytes();
    let keep_files = ctx.policy.network_profile.resolved_user_log_keep_files();
    let now_utc = chrono::Utc::now();
    let now_inst = Instant::now();
    let active_keys: std::collections::HashSet<String> = monitored
        .iter()
        .map(|t| t.task_path.trim().to_ascii_lowercase())
        .collect();
    slots.retain(|k, _| active_keys.contains(k));

    let mut next_snaps = Vec::with_capacity(monitored.len());
    for tpl in &monitored {
        let key = tpl.task_path.trim().to_ascii_lowercase();
        let slot = slots.entry(key).or_default();
        let live_opt = match query_task(&tpl.task_path) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let dec = evaluate_monitored_task_slot(slot, tpl, live_opt.as_ref(), now_utc, now_inst);
        if let Some((ev_name, lvl, msg)) = dec.event {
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
        }
        *state_changed |= dec.changed;
        next_snaps.push(slot.snap.clone());
    }
    *snaps = next_snaps;
}

struct CompanionSlot {
    eval: CompanionEvalState,
    in_flight: Arc<std::sync::atomic::AtomicBool>,
    result_code: Arc<std::sync::atomic::AtomicI32>,
    pending_op: Option<CompanionAction>,
}

impl Default for CompanionSlot {
    fn default() -> Self {
        Self {
            eval: CompanionEvalState::default(),
            in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            result_code: Arc::new(std::sync::atomic::AtomicI32::new(i32::MIN)),
            pending_op: None,
        }
    }
}

struct CompanionTickCtx<'a> {
    main_dir: &'a Path,
    out_dir: &'a Path,
    tz_log: &'a Path,
    policy: &'a Policy,
    op_id: &'a str,
    dry_run: bool,
}

fn tick_companions(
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
                now,
            },
        );
        if slot.eval.dep_down_since.is_some()
            && live.any_companion_up
            && spec.stop_on_dependency_down
        {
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

fn write_user_state_snapshot(path: &Path, snap: &UserStateSnap<'_>) {
    let rec = UserStateRecord {
        schema: 2,
        daemon: "maintd-user",
        version: env!("CARGO_PKG_VERSION"),
        il: "Medium",
        pid: std::process::id(),
        ts: now_iso_utc(),
        uptime_sec: snap.uptime_sec,
        status: snap.status,
        proxy_active: snap.proxy_active,
        proxy_online: snap.proxy_online,
        last_exit_ip: snap.last_exit_ip,
        target_win_tz: snap.target_win_tz,
        current_win_tz: query_current_windows_tz(),
        boot_time_utc: snap.boot_time_utc,
        clean_shutdown: snap.clean_shutdown,
        last_clean_shutdown_utc: snap.last_clean_shutdown_utc,
        last_wake_utc: snap.last_wake_utc,
        unclean_restart_detected: snap.unclean_restart_detected,
        config_generation: snap.config_generation,
        ports_generation: snap.ports_generation,
        aux_generation: snap.aux_generation,
        hot_reload_lkg: snap.hot_reload_lkg,
        last_reload_error: snap.last_reload_error,
        telemetry_digest_enabled: snap.telemetry_digest_enabled,
        telemetry_push_seq: snap.telemetry_push_seq,
        telemetry_push_endpoint: snap.telemetry_push_endpoint.clone(),
        telemetry_pipe_name: snap.telemetry_pipe_name.clone(),
        https_probe: snap.https_probe,
        monitored_tasks: snap.monitored_tasks.to_vec(),
    };
    write_daemon_state_json(path, &rec);
}

fn run_windowless_maint_exec(exe_p: Option<&Path>, main_dir: &Path, bg_args: &[String]) -> i32 {
    if bg_args.is_empty() {
        return 30;
    }
    let Some(maint_exe) = exe_p
        .and_then(Path::parent)
        .map(|d| d.join(maint_core::config::catalog::BIN_MAINT_EXE))
        .filter(|p| p.is_file())
    else {
        return 1;
    };
    let has_home_flag = bg_args.iter().any(|a| {
        a == "--home"
            || a == "--main-dir"
            || a.starts_with("--home=")
            || a.starts_with("--main-dir=")
    });
    let mut cmd = maint_win32::hidden_command(&maint_exe);
    if !has_home_flag {
        cmd.arg("--home").arg(main_dir);
    }
    cmd.args(bg_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 1,
    }
}

fn main() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let exe_p = std::env::current_exe().ok();
    let main_dir = resolve_maint_home(args.main_dir.as_deref(), exe_p.as_deref()).main_dir;
    if args.bg_exec {
        let code = run_windowless_maint_exec(exe_p.as_deref(), &main_dir, &args.bg_args);
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    let initial_snap = global_policy_pool().snapshot_for(&main_dir).ok();
    let mut policy = initial_snap
        .as_ref()
        .map_or_else(|| Arc::new(Policy::default()), |s| Arc::clone(&s.policy));
    let mut cfg_generation = initial_snap.as_ref().map_or(0, |s| s.generation);
    let mut hot_reload_lkg = false;
    let root = args
        .root_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(expand_env_vars(&policy.network_profile.proxy_root)));
    let proxy_paths = maint_core::ProxySetupPaths::new(&root);
    let setup_dir = if args.root_dir.is_some() || policy.network_ssot_path.trim().is_empty() {
        proxy_paths.setup_dir()
    } else {
        policy.resolved_proxy_setup_dir()
    };
    let archive_dir = setup_dir.join(maint_core::config::catalog::DIR_ARCHIVE);
    let tz_log = proxy_paths.timezone_cascade_log();

    let mut ports_sig = ports_file_sig(&setup_dir);
    let mut aux_sig = maint_core::aux_configs_sig(&main_dir, &setup_dir, &archive_dir);
    let mut aux_generation: u64 = 1;
    let mut ports_cfg_opt = maint_core::cached_ports_config(
        &setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON),
    )
    .ok();
    let (mut upstream_port, mut bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
        c.resolve_proxy_ports(
            &policy.network_profile.upstream_role,
            &policy.network_profile.bridge_role,
        )
    });
    let mut proxy_active = policy.network_profile.enabled;
    let mut env_cascade_enabled =
        policy.network_profile.enabled && policy.network_profile.proxy_env_cascade;
    let mut tz_cascade_enabled =
        policy.network_profile.enabled && policy.network_profile.timezone_cascade;
    let mut sys_tz_sync_event = policy
        .network_profile
        .resolved_sys_tz_sync_event()
        .to_owned();
    let mut geoip_endpoints = policy.network_profile.resolved_geoip_endpoints();
    let sup_mutex_name = policy
        .network_profile
        .resolved_supervisor_mutex()
        .to_owned();
    let tz_mutex_name = policy.network_profile.resolved_tz_mutex().to_owned();
    let user_mutex_name = policy
        .network_profile
        .resolved_user_daemon_mutex()
        .to_owned();
    let wake_ev_name = policy.network_profile.resolved_user_wake_event().to_owned();
    let stop_ev_name = policy.network_profile.resolved_user_stop_event().to_owned();
    let reload_ev_name = policy.hot_reload.resolved_user_reload_event().to_owned();
    let mut sup_task_name = policy
        .network_profile
        .resolved_supervisor_task_name()
        .to_owned();
    let mut wsl_proxy_script = policy
        .network_profile
        .resolved_wsl_proxy_script()
        .to_owned();
    let mut wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);
    set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

    #[cfg(feature = "testing")]
    if args.self_test {
        let out = UserSelfTest {
            ok: true,
            clash_upstream: upstream_port > 0
                && test_socks5_upstream("127.0.0.1", upstream_port, 400),
            bridge_port_open: bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
            current_tz: query_current_windows_tz(),
            supervisor_alive: NamedMutex::is_existing(&sup_mutex_name),
        };
        if let Ok(js) = serde_json::to_string(&out) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let Ok(Some(_tz_mtx)) = NamedMutex::acquire_single_instance(&tz_mutex_name) else {
        return;
    };
    let Ok(Some(_usr_mtx)) = NamedMutex::acquire_single_instance(&user_mutex_name) else {
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = create_named_event_or_exit(
        &stop_ev_name,
        maint_core::config::catalog::EVENT_USER_STOP_FALLBACK,
        false,
    );
    let wake_ev = create_named_event_or_exit(
        &wake_ev_name,
        maint_core::config::catalog::EVENT_USER_WAKE_FALLBACK,
        false,
    );
    let reload_ev = create_named_event_or_exit(
        &reload_ev_name,
        maint_core::config::catalog::EVENT_USER_RELOAD_FALLBACK,
        false,
    );
    let power_resumed_wake = create_named_event_or_exit(
        &format!(
            "{}{}",
            maint_core::config::catalog::IPC_EVENT_USER_POWER_WAKE_PREFIX,
            std::process::id()
        ),
        maint_core::config::catalog::EVENT_USER_WAKE_FALLBACK,
        false,
    );
    let net_change_wake = create_named_event_or_exit(
        &format!(
            "{}{}",
            maint_core::config::catalog::IPC_EVENT_USER_NET_CHANGE_PREFIX,
            std::process::id()
        ),
        maint_core::config::catalog::EVENT_USER_WAKE_FALLBACK,
        false,
    );
    let _ip_watcher = IpInterfaceWatcher::register(Arc::clone(&net_change_wake)).ok();
    install_lifecycle_message_pump(Arc::clone(&stop_ev), Some(Arc::clone(&power_resumed_wake)));

    if args.once {
        if !args.skip_governor && maint_core::HomePaths::new(&main_dir).policy().is_file() {
            let _ = run_runtime_governor(&GovernorOpts {
                main_dir: &main_dir,
                out_dir_override: None,
                reason: "daemon_once",
                dry_run: args.dry_run,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
        }
        return;
    }

    let op_id = new_op_id("usrd");
    let _ = write_maint_event(MaintEvent {
        out_dir: None,
        main_dir: &main_dir,
        component: "maintd-user",
        event: "daemon_start",
        message: "Medium-IL Cascade + RuntimeGovernor daemon online",
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });
    append_user_log_cfg(
        &tz_log,
        "INFO",
        &format!(
            "maintd-user online upstream={upstream_port} bridge={bridge_port} gen={cfg_generation}"
        ),
        policy.network_profile.resolved_user_log_rotate_bytes(),
        policy.network_profile.resolved_user_log_keep_files(),
    );

    let started_at = Instant::now();
    let out_dir = resolve_out_dir_from_home(&main_dir, None);
    let state_path = out_dir.join(maint_core::config::catalog::REL_DAEMON_USER_STATE);
    let cascade_state_path = out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
    let (boot_dt, _, _) = query_os_boot_and_uptime();
    let boot_time_utc = boot_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let prev_state = read_prev_daemon_meta(&state_path);
    let unclean_restart_detected = prev_state.clean_shutdown == Some(false);
    let last_clean_shutdown_utc = prev_state.last_clean_shutdown_utc;
    if unclean_restart_detected {
        let active_gc_lock = out_dir.join(maint_core::config::catalog::REL_AUTOGC_ACTIVE_LOCK);
        if active_gc_lock.is_file() {
            let lock_meta: AutoGcActiveLockMeta =
                maint_core::sync::read_json_no_bom(&active_gc_lock).unwrap_or_default();
            let alive = lock_meta.pid > 4 && is_pid_alive_fast(lock_meta.pid);
            if !alive {
                let _ = std::fs::remove_file(&active_gc_lock);
            }
        }
        let msg = format!(
            "previous daemon exit was ungraceful (prevBoot={} prevTs={} curBoot={boot_time_utc})",
            prev_state.boot_time_utc, prev_state.ts
        );
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(&out_dir),
            main_dir: &main_dir,
            component: "maintd-user",
            event: "daemon_unclean_restart",
            message: &msg,
            level: LogLevel::Warn,
            op_id: &op_id,
            data: None,
        });
        append_user_log_cfg(
            &tz_log,
            "WARN",
            &msg,
            policy.network_profile.resolved_user_log_rotate_bytes(),
            policy.network_profile.resolved_user_log_keep_files(),
        );
    }

    let mut last_clash_state: Option<bool> = None;
    let mut last_wake_utc: Option<String> = None;
    let mut last_wsl_file_tz = String::new();
    let mut last_wsl_live_tz = String::new();
    if !proxy_active || !env_cascade_enabled || !tz_cascade_enabled {
        reconcile_inactive_cascade_state(InactiveCascadeCtx {
            cascade_state_path: &cascade_state_path,
            wsl_proxy_script: &wsl_proxy_script,
            no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
            fallback_iana_tz: policy.network_profile.fallback_iana_tz.as_deref(),
            wsl_distro: wsl_distro.as_deref(),
            sys_tz_sync_event: &sys_tz_sync_event,
            force_teardown: false,
            archive_dir: &archive_dir,
            log_path: &tz_log,
            main_dir: &main_dir,
            out_dir: &out_dir,
            last_file_tz: &mut last_wsl_file_tz,
            last_live_tz: &mut last_wsl_live_tz,
            dry_run: args.dry_run,
        });
    }
    #[cfg(feature = "telemetry-digest")]
    let mut push_bus = PushBusRuntime::start(
        main_dir.clone(),
        out_dir.clone(),
        policy.telemetry_digest.clone(),
    );
    #[cfg(feature = "telemetry-digest")]
    let push_meta = || push_bus.snapshot_meta();
    #[cfg(not(feature = "telemetry-digest"))]
    let push_meta = || -> (bool, u64, Option<String>, Option<String>) { (false, 0, None, None) };
    let mut https_probe = HttpsProbeRuntime::default();
    let mut ports_generation: u64 = 1;
    let (td_enabled, td_seq, td_ep, td_pipe) = push_meta();
    write_user_state_snapshot(
        &state_path,
        &UserStateSnap {
            uptime_sec: 0,
            status: "online",
            proxy_active,
            proxy_online: None,
            last_exit_ip: "",
            target_win_tz: None,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
            last_wake_utc: None,
            unclean_restart_detected,
            config_generation: cfg_generation,
            ports_generation,
            aux_generation,
            hot_reload_lkg,
            last_reload_error: None,
            telemetry_digest_enabled: td_enabled,
            telemetry_push_seq: td_seq,
            telemetry_push_endpoint: td_ep,
            telemetry_pipe_name: td_pipe,
            https_probe: https_probe.snapshot(),
            monitored_tasks: &[],
        },
    );
    let mut down_count = 0u32;
    let mut target_win_tz: Option<String> = None;
    let mut last_exit_ip = String::new();
    let mut active_cascade_port: u16 = 0;
    let mut last_runtime_transport = ProxyTransportKind::TunnelOrDirect;
    let mut pending_tz_stabilizing = false;
    let mut last_stabilize_log: Option<(String, u32)> = None;
    let mut net_change_requested = false;
    let mut tz_stabilizer = TzSwitchStabilizer::new(
        policy.network_profile.resolved_tz_switch_stabilize_sec(),
        policy.network_profile.resolved_tz_switch_min_confirm_hits(),
        policy.network_profile.resolved_tz_flap_max_switches(),
        policy.network_profile.resolved_tz_flap_window_sec(),
        policy.network_profile.resolved_tz_flap_cooldown_sec(),
    );
    let mut last_geo: Option<Instant> = None;
    let mut last_geo_wall = chrono::Utc::now() - chrono::Duration::seconds(180);
    let mut last_sup_poke: Option<Instant> = None;
    let mut last_tz_reconcile: Option<Instant> = None;
    let mut last_tz_reconcile_iana: Option<String> = None;
    let mut next_gov_at = Instant::now();
    let mut wall_next_gov_at = chrono::Utc::now();
    let mut last_loop_wall = chrono::Utc::now();
    let mut active_gov_iv_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut last_cfg_poll = Instant::now();
    let mut reload_requested = false;
    let mut external_wake_requested = false;
    let mut last_reload_err: Option<String> = None;
    let mut steady_polls = 0u32;

    let mut geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
    let mut gov_interval_sec = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let mut hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
    let mut poll_sleep_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
    let mut stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
    let mut snap_interval_sec = policy
        .daemon_schedule
        .resolved_state_snapshot_interval_sec();
    let mut stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
    let mut boot_spike_win_sec = policy
        .daemon_schedule
        .boot_spike_window_min
        .saturating_mul(60);
    let mut boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);
    let mut eco_qos = Some(maint_win32::ProcessEcoQosGuard::enter(
        policy.runtime_monitoring.worker_eco_qos,
    ));
    let mut mem_prio = Some(maint_win32::ProcessMemoryPriorityGuard::enter(
        policy.runtime_monitoring.worker_eco_qos,
    ));
    let gov_in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gov_done_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gov_rec_sec = Arc::new(std::sync::atomic::AtomicU64::new(gov_interval_sec));
    let session_lc_in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut last_session_lc_spawn: Option<Instant> = None;
    let mut companion_slots: std::collections::HashMap<String, CompanionSlot> =
        std::collections::HashMap::new();
    let mut pending_companion_down = false;
    let mut monitored_task_slots: std::collections::HashMap<String, MonitoredTaskSlot> =
        std::collections::HashMap::new();
    let mut monitored_task_snaps: Vec<MonitoredTaskWatchSnap> = Vec::new();
    let mut task_watch_iv_sec = policy.daemon_schedule.resolved_task_watch_interval_sec();
    let mut next_task_watch_at = Instant::now();

    while !stop_requested() {
        let now_wall = chrono::Utc::now();
        let wall_jump_sec = (now_wall - last_loop_wall).num_seconds();
        last_loop_wall = now_wall;
        let wall_wake =
            wall_jump_sec >= policy.daemon_schedule.resolved_power_resume_wall_jump_sec();
        if wall_wake {
            maint_win32::sys_info::record_power_wake_now();
        }
        let power_resumed = take_wake_requested() || wall_wake;
        let mut state_changed = power_resumed;

        if gov_done_flag.swap(false, std::sync::atomic::Ordering::AcqRel) {
            let (_, up_min_now, _) = maint_win32::sys_info::query_os_boot_and_uptime();
            let up_sec_now = (up_min_now * 60.0).max(0.0) as u64;
            let rec_sec = gov_rec_sec
                .load(std::sync::atomic::Ordering::Acquire)
                .max(30);
            active_gov_iv_sec = compute_boot_adaptive_interval_sec(
                boot_spike_win_sec,
                up_sec_now,
                boot_spike_iv,
                rec_sec,
            );
            let step = std::time::Duration::from_secs(active_gov_iv_sec);
            let after_tick = Instant::now();
            next_gov_at = if after_tick.saturating_duration_since(next_gov_at) >= step {
                after_tick + step
            } else {
                next_gov_at + step
            };
            wall_next_gov_at =
                chrono::Utc::now() + chrono::Duration::seconds(active_gov_iv_sec as i64);
            state_changed = true;
        }

        let explicit_reload = std::mem::take(&mut reload_requested);
        let reload_iv = policy.hot_reload.resolved_check_interval_sec();
        if explicit_reload
            || (policy.hot_reload.enabled && last_cfg_poll.elapsed().as_secs() >= reload_iv)
        {
            last_cfg_poll = Instant::now();
            let snap_res = if explicit_reload {
                global_policy_pool().force_reload(&main_dir)
            } else {
                global_policy_pool().snapshot_for(&main_dir)
            };
            let cur_ports_sig = if policy.hot_reload.watch_ports_json {
                ports_file_sig(&setup_dir)
            } else {
                ports_sig
            };
            let cur_aux_sig = maint_core::aux_configs_sig(&main_dir, &setup_dir, &archive_dir);
            if let Ok(snap) = snap_res {
                hot_reload_lkg = snap.loaded_from_lkg;
                if let Some(ref err_s) = snap.last_error {
                    if last_reload_err.as_deref() != Some(err_s.as_str()) {
                        append_user_log_cfg(
                            &tz_log,
                            "WARN",
                            &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generation),
                            policy.network_profile.resolved_user_log_rotate_bytes(),
                            policy.network_profile.resolved_user_log_keep_files(),
                        );
                        last_reload_err = Some(err_s.clone());
                    }
                    if explicit_reload {
                        state_changed = true;
                    }
                } else {
                    last_reload_err = None;
                }
                if snap.generation != cfg_generation
                    || cur_ports_sig != ports_sig
                    || cur_aux_sig != aux_sig
                    || explicit_reload
                {
                    let prev_up = upstream_port;
                    let prev_active = proxy_active;
                    let prev_env = env_cascade_enabled;
                    let prev_tz = tz_cascade_enabled;
                    policy = snap.policy;
                    cfg_generation = snap.generation;
                    if cur_aux_sig != aux_sig || explicit_reload {
                        maint_core::invalidate_aux_config_caches(
                            &main_dir,
                            &setup_dir,
                            &archive_dir,
                        );
                        aux_sig = cur_aux_sig;
                        aux_generation = aux_generation.saturating_add(1);
                    }
                    if cur_ports_sig != ports_sig {
                        ports_cfg_opt = maint_core::cached_ports_config(
                            &setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        )
                        .ok();
                        ports_sig = cur_ports_sig;
                        ports_generation = ports_generation.saturating_add(1);
                    }
                    (upstream_port, bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
                        c.resolve_proxy_ports(
                            &policy.network_profile.upstream_role,
                            &policy.network_profile.bridge_role,
                        )
                    });
                    proxy_active = policy.network_profile.enabled;
                    env_cascade_enabled =
                        policy.network_profile.enabled && policy.network_profile.proxy_env_cascade;
                    tz_cascade_enabled =
                        policy.network_profile.enabled && policy.network_profile.timezone_cascade;
                    sys_tz_sync_event = policy
                        .network_profile
                        .resolved_sys_tz_sync_event()
                        .to_owned();
                    geoip_endpoints = policy.network_profile.resolved_geoip_endpoints();
                    tz_stabilizer.update_tuning(
                        policy.network_profile.resolved_tz_switch_stabilize_sec(),
                        policy.network_profile.resolved_tz_switch_min_confirm_hits(),
                        policy.network_profile.resolved_tz_flap_max_switches(),
                        policy.network_profile.resolved_tz_flap_window_sec(),
                        policy.network_profile.resolved_tz_flap_cooldown_sec(),
                    );
                    sup_task_name = policy
                        .network_profile
                        .resolved_supervisor_task_name()
                        .to_owned();
                    wsl_proxy_script = policy
                        .network_profile
                        .resolved_wsl_proxy_script()
                        .to_owned();
                    wsl_distro = resolve_wsl_distro(&policy.wsl_governor.distro);
                    geo_poll_sec = or_pos_u64(policy.daemon_schedule.geoip_poll_sec, 150);
                    gov_interval_sec =
                        or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
                    hb_interval_sec = or_pos_u64(policy.daemon_schedule.user_heartbeat_sec, 1800);
                    poll_sleep_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
                    stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
                    snap_interval_sec = policy
                        .daemon_schedule
                        .resolved_state_snapshot_interval_sec();
                    #[cfg(feature = "telemetry-digest")]
                    push_bus.reconcile(&policy.telemetry_digest);
                    stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
                    boot_spike_win_sec = policy
                        .daemon_schedule
                        .boot_spike_window_min
                        .saturating_mul(60);
                    boot_spike_iv = or_pos_u64(policy.daemon_schedule.boot_spike_interval_sec, 60);
                    task_watch_iv_sec = policy.daemon_schedule.resolved_task_watch_interval_sec();
                    for slot in monitored_task_slots.values_mut() {
                        slot.circuit_open = false;
                    }
                    next_task_watch_at = Instant::now();
                    set_winhttp_session_pool_max_entries(
                        policy.runtime_pools.http_session_pool_max_entries,
                    );
                    maint_core::global_io_buffer_pool()
                        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);
                    drop(eco_qos.take());
                    eco_qos = Some(maint_win32::ProcessEcoQosGuard::enter(
                        policy.runtime_monitoring.worker_eco_qos,
                    ));
                    drop(mem_prio.take());
                    mem_prio = Some(maint_win32::ProcessMemoryPriorityGuard::enter(
                        policy.runtime_monitoring.worker_eco_qos,
                    ));
                    if prev_up != upstream_port
                        || prev_active != proxy_active
                        || prev_env != env_cascade_enabled
                        || prev_tz != tz_cascade_enabled
                    {
                        invalidate_winhttp_sessions();
                        last_clash_state = None;
                        if (prev_active && !proxy_active) || (prev_env && !env_cascade_enabled) {
                            active_cascade_port = 0;
                            target_win_tz = None;
                            last_exit_ip.clear();
                            pending_tz_stabilizing = false;
                            tz_stabilizer.reset();
                            reconcile_inactive_cascade_state(InactiveCascadeCtx {
                                cascade_state_path: &cascade_state_path,
                                wsl_proxy_script: &wsl_proxy_script,
                                no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
                                fallback_iana_tz: policy
                                    .network_profile
                                    .fallback_iana_tz
                                    .as_deref(),
                                wsl_distro: wsl_distro.as_deref(),
                                sys_tz_sync_event: &sys_tz_sync_event,
                                force_teardown: true,
                                archive_dir: &archive_dir,
                                log_path: &tz_log,
                                main_dir: &main_dir,
                                out_dir: &out_dir,
                                last_file_tz: &mut last_wsl_file_tz,
                                last_live_tz: &mut last_wsl_live_tz,
                                dry_run: args.dry_run,
                            });
                        } else if prev_tz && !tz_cascade_enabled {
                            target_win_tz = None;
                            last_exit_ip.clear();
                            pending_tz_stabilizing = false;
                            tz_stabilizer.reset();
                            let _ = restore_cascade_env_and_tz(RestoreEnvTzCtx {
                                fallback_iana_tz: policy
                                    .network_profile
                                    .fallback_iana_tz
                                    .as_deref(),
                                wsl_distro: wsl_distro.as_deref(),
                                sys_tz_sync_event: &sys_tz_sync_event,
                                archive_dir: &archive_dir,
                                main_dir: &main_dir,
                                out_dir: &out_dir,
                                log_path: &tz_log,
                                last_file_tz: &mut last_wsl_file_tz,
                                last_live_tz: &mut last_wsl_live_tz,
                                dry_run: args.dry_run,
                            });
                        } else if prev_active
                            && proxy_active
                            && prev_up != upstream_port
                            && prev_up > 0
                        {
                            teardown_stale_upstream_port(
                                prev_up,
                                &wsl_proxy_script,
                                policy.network_profile.http_client.resolved_no_proxy(),
                                &tz_log,
                                args.dry_run,
                            );
                        }
                    }
                    state_changed = true;
                    #[cfg(feature = "telemetry-digest")]
                    push_bus.emit_lifecycle_event(
                        "dev.maint.telemetry.config.reloaded.v1",
                        "maintd-user",
                        vec![
                            format!("configGeneration={cfg_generation}"),
                            format!("auxGeneration={aux_generation}"),
                            format!("portsGeneration={ports_generation}"),
                            format!("hotReloadLkg={hot_reload_lkg}"),
                        ],
                    );
                    append_user_log_cfg(
                        &tz_log,
                        "INFO",
                        &format!(
                            "[HOT_RELOAD] gen={cfg_generation} proxy_active={proxy_active} env={env_cascade_enabled} tz={tz_cascade_enabled} upstream={upstream_port} bridge={bridge_port}"
                        ),
                        policy.network_profile.resolved_user_log_rotate_bytes(),
                        policy.network_profile.resolved_user_log_keep_files(),
                    );
                }
            }
        }
        if power_resumed {
            let w_iso = now_iso_utc();
            last_wake_utc = Some(w_iso.clone());
            append_user_log_cfg(
                &tz_log,
                "INFO",
                &format!("power_resume reconciled jump_sec={wall_jump_sec} wake_ts={w_iso}"),
                policy.network_profile.resolved_user_log_rotate_bytes(),
                policy.network_profile.resolved_user_log_keep_files(),
            );
            last_geo_wall = now_wall - chrono::Duration::seconds(geo_poll_sec as i64 + 1);
            let delay = maint_core::config::catalog::DEFAULT_USER_BOOT_GOV_DELAY_SEC;
            wall_next_gov_at = now_wall + chrono::Duration::seconds(delay as i64);
            next_gov_at = Instant::now() + std::time::Duration::from_secs(delay);
        }
        let net_changed = std::mem::take(&mut net_change_requested);
        if net_changed {
            invalidate_winhttp_sessions();
            state_changed = true;
        }
        let port_alive = if proxy_active {
            let active_rt =
                discover_active_proxy_runtime(&policy.network_profile, ports_cfg_opt.as_deref());
            let proxy_proc_alive = active_rt.process_name.is_some();
            let alive_now = active_rt.detected;
            if alive_now && last_runtime_transport != active_rt.transport {
                last_runtime_transport = active_rt.transport;
                invalidate_winhttp_sessions();
            }

            let effective_up: Option<bool> = if alive_now {
                down_count = 0;
                Some(true)
            } else {
                down_count = down_count.saturating_add(1);
                let thresh = if proxy_proc_alive {
                    policy.daemon_schedule.resolved_upstream_down_thresh_proc()
                } else {
                    policy
                        .daemon_schedule
                        .resolved_upstream_down_thresh_no_proc()
                };
                if last_clash_state.is_none()
                    && started_at.elapsed().as_secs()
                        < maint_core::config::catalog::DEFAULT_USER_CLASH_WARMUP_SEC
                {
                    None
                } else if down_count >= thresh {
                    Some(false)
                } else {
                    last_clash_state
                }
            };

            if let Some(up_now) = effective_up {
                if last_clash_state != Some(up_now) {
                    last_clash_state = Some(up_now);
                    state_changed = true;
                    if up_now {
                        if env_cascade_enabled && active_rt.port > 0 && !args.dry_run {
                            apply_user_proxy_state(ProxyStateCtx {
                                enable: true,
                                upstream_port: active_rt.port,
                                wsl_proxy_script: &wsl_proxy_script,
                                no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
                                log_path: &tz_log,
                                cascade_state_path: &cascade_state_path,
                            });
                            active_cascade_port = active_rt.port;
                        }
                        tz_stabilizer.reset();
                        pending_tz_stabilizing = false;
                        last_stabilize_log = None;
                        last_geo = None;
                        last_geo_wall =
                            now_wall - chrono::Duration::seconds((geo_poll_sec * 2) as i64);
                        let msg = format!(
                            "proxy_runtime_up source={} stack={:?} proc={:?} transport={} port={} tun={:?}",
                            active_rt.source,
                            active_rt.stack_id,
                            active_rt.process_name,
                            active_rt.transport.as_str(),
                            active_rt.port,
                            active_rt.tunnel_adapter
                        );
                        append_user_log_cfg(
                            &tz_log,
                            "INFO",
                            &msg,
                            policy.network_profile.resolved_user_log_rotate_bytes(),
                            policy.network_profile.resolved_user_log_keep_files(),
                        );
                        if !args.dry_run {
                            emit_user_transition_event(
                                &main_dir,
                                &out_dir,
                                "proxy_runtime_up",
                                LogLevel::Info,
                                &msg,
                                Some(serde_json::json!({
                                    "source": active_rt.source,
                                    "stack": active_rt.stack_id,
                                    "proc": active_rt.process_name,
                                    "transport": active_rt.transport.as_str(),
                                    "port": active_rt.port,
                                    "tun": active_rt.tunnel_adapter,
                                })),
                            );
                        }
                    } else {
                        if !args.dry_run {
                            if env_cascade_enabled || active_cascade_port > 0 {
                                apply_user_proxy_state(ProxyStateCtx {
                                    enable: false,
                                    upstream_port: active_cascade_port.max(upstream_port),
                                    wsl_proxy_script: &wsl_proxy_script,
                                    no_proxy: policy
                                        .network_profile
                                        .http_client
                                        .resolved_no_proxy(),
                                    log_path: &tz_log,
                                    cascade_state_path: &cascade_state_path,
                                });
                            }
                            let _ = restore_cascade_env_and_tz(RestoreEnvTzCtx {
                                fallback_iana_tz: policy
                                    .network_profile
                                    .fallback_iana_tz
                                    .as_deref(),
                                wsl_distro: wsl_distro.as_deref(),
                                sys_tz_sync_event: &sys_tz_sync_event,
                                archive_dir: &archive_dir,
                                main_dir: &main_dir,
                                out_dir: &out_dir,
                                log_path: &tz_log,
                                last_file_tz: &mut last_wsl_file_tz,
                                last_live_tz: &mut last_wsl_live_tz,
                                dry_run: false,
                            });
                            emit_user_transition_event(
                                &main_dir,
                                &out_dir,
                                "proxy_runtime_down",
                                LogLevel::Info,
                                &format!("proxy_runtime_down prev_port={active_cascade_port}"),
                                Some(serde_json::json!({ "prevPort": active_cascade_port })),
                            );
                        }
                        active_cascade_port = 0;
                        target_win_tz = None;
                        last_exit_ip.clear();
                        pending_tz_stabilizing = false;
                        last_stabilize_log = None;
                        tz_stabilizer.reset();
                    }
                } else if up_now
                    && env_cascade_enabled
                    && active_rt.port > 0
                    && active_rt.port != active_cascade_port
                    && !args.dry_run
                {
                    if active_cascade_port > 0 {
                        teardown_stale_upstream_port(
                            active_cascade_port,
                            &wsl_proxy_script,
                            policy.network_profile.http_client.resolved_no_proxy(),
                            &tz_log,
                            false,
                        );
                    }
                    apply_user_proxy_state(ProxyStateCtx {
                        enable: true,
                        upstream_port: active_rt.port,
                        wsl_proxy_script: &wsl_proxy_script,
                        no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
                        log_path: &tz_log,
                        cascade_state_path: &cascade_state_path,
                    });
                    active_cascade_port = active_rt.port;
                    last_geo = None;
                    last_geo_wall = now_wall - chrono::Duration::seconds((geo_poll_sec * 2) as i64);
                }
            }

            if bridge_port > 0
                && should_nudge_supervisor_on_boot(
                    proxy_proc_alive,
                    started_at.elapsed().as_secs(),
                    last_sup_poke.map_or(u64::MAX, |t| t.elapsed().as_secs()),
                    args.dry_run,
                    || tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
                    || NamedMutex::is_existing(&sup_mutex_name),
                )
            {
                let _ = run_scheduled_task(&sup_task_name);
                last_sup_poke = Some(Instant::now());
                append_user_log_cfg(
                    &tz_log,
                    "INFO",
                    &format!("Poked {sup_task_name} because bridge mutex absent"),
                    policy.network_profile.resolved_user_log_rotate_bytes(),
                    policy.network_profile.resolved_user_log_keep_files(),
                );
            }

            if last_clash_state == Some(true) && tz_cascade_enabled {
                if let Some(active_iana) = tz_stabilizer.active_iana().map(str::to_owned) {
                    let need_reconcile = state_changed
                        || last_tz_reconcile_iana.as_deref() != Some(active_iana.as_str())
                        || last_tz_reconcile.is_none_or(|t| {
                            t.elapsed().as_secs()
                                >= maint_core::config::catalog::DEFAULT_USER_TZ_RECONCILE_INTERVAL_SEC
                        });
                    if need_reconcile {
                        reconcile_toolchain_tz_conflicts(TzConflictReconcileCtx {
                            expected_exit_iana: &active_iana,
                            toolchain_tz_override: policy.network_profile.toolchain_tz_override,
                            wsl_distro: wsl_distro.as_deref(),
                            sys_tz_sync_event: &sys_tz_sync_event,
                            archive_dir: &archive_dir,
                            main_dir: &main_dir,
                            out_dir: &out_dir,
                            log_path: &tz_log,
                            last_file_tz: &mut last_wsl_file_tz,
                            last_live_tz: &mut last_wsl_live_tz,
                            dry_run: args.dry_run,
                        });
                        last_tz_reconcile = Some(Instant::now());
                        last_tz_reconcile_iana = Some(active_iana);
                    }
                }

                let confirm_iv = policy.network_profile.resolved_tz_confirm_interval_sec();
                let geo_elapsed = last_geo.map_or(u64::MAX, |t| t.elapsed().as_secs());
                let geo_due = net_changed
                    || power_resumed
                    || (pending_tz_stabilizing && geo_elapsed >= confirm_iv)
                    || geo_elapsed >= geo_poll_sec
                    || (now_wall - last_geo_wall).num_seconds() >= geo_poll_sec as i64;

                if geo_due {
                    let probe_port = if active_rt.port > 0 {
                        active_rt.port
                    } else {
                        upstream_port
                    };
                    if let Some(exit_info) = probe_exit_geoip(
                        active_rt.transport,
                        &active_rt.host,
                        probe_port,
                        &geoip_endpoints,
                        policy.network_profile.resolved_geoip_timeout_ms(),
                    ) {
                        let now_epoch = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
                        match tz_stabilizer.observe(now_epoch, &exit_info) {
                            TzSwitchDecision::Commit(exit) => {
                                pending_tz_stabilizing = false;
                                last_stabilize_log = None;
                                target_win_tz = resolve_iana_to_windows_tz(&exit.iana);
                                last_exit_ip = exit.ip.clone();
                                apply_exit_timezone_and_toolchain(ExitTzApplyCtx {
                                    exit: &exit,
                                    toolchain_tz_override: policy
                                        .network_profile
                                        .toolchain_tz_override,
                                    dynamic_locale_from_exit: policy
                                        .network_profile
                                        .dynamic_locale_from_exit,
                                    locale_up: &policy.network_profile.locale_up,
                                    wsl_distro: wsl_distro.as_deref(),
                                    sys_tz_sync_event: &sys_tz_sync_event,
                                    archive_dir: &archive_dir,
                                    main_dir: &main_dir,
                                    out_dir: &out_dir,
                                    log_path: &tz_log,
                                    last_file_tz: &mut last_wsl_file_tz,
                                    last_live_tz: &mut last_wsl_live_tz,
                                    dry_run: args.dry_run,
                                });
                            }
                            TzSwitchDecision::Stabilizing {
                                target_iana,
                                hits,
                                required_hits,
                                remaining_sec,
                            } => {
                                pending_tz_stabilizing = true;
                                let sig = (target_iana.clone(), hits);
                                if last_stabilize_log.as_ref() != Some(&sig) {
                                    last_stabilize_log = Some(sig);
                                    append_user_log_cfg(
                                        &tz_log,
                                        "INFO",
                                        &format!(
                                            "tz_stabilizing ip={} target={target_iana} hits={hits}/{required_hits} remaining_sec={remaining_sec}",
                                            exit_info.ip
                                        ),
                                        policy.network_profile.resolved_user_log_rotate_bytes(),
                                        policy.network_profile.resolved_user_log_keep_files(),
                                    );
                                }
                            }
                            TzSwitchDecision::CircuitOpen {
                                target_iana,
                                cooldown_remaining_sec,
                            } => {
                                pending_tz_stabilizing = false;
                                last_stabilize_log = None;
                                let msg = format!(
                                    "[TZ_FLAP_CIRCUIT_OPEN] suppressed target={target_iana} cooldown_remaining_sec={cooldown_remaining_sec}"
                                );
                                append_user_log_cfg(
                                    &tz_log,
                                    "WARN",
                                    &msg,
                                    policy.network_profile.resolved_user_log_rotate_bytes(),
                                    policy.network_profile.resolved_user_log_keep_files(),
                                );
                                if !args.dry_run {
                                    emit_user_transition_event(
                                        &main_dir,
                                        &out_dir,
                                        "tz_flap_circuit_open",
                                        LogLevel::Warn,
                                        &msg,
                                        Some(serde_json::json!({
                                            "target": target_iana,
                                            "cooldownSec": cooldown_remaining_sec,
                                        })),
                                    );
                                }
                            }
                            TzSwitchDecision::SameAsActive => {
                                pending_tz_stabilizing = false;
                                if last_exit_ip != exit_info.ip {
                                    append_user_log_cfg(
                                        &tz_log,
                                        "INFO",
                                        &format!(
                                            "node_alive ip={} iana={} tz={}",
                                            exit_info.ip,
                                            exit_info.iana,
                                            query_current_windows_tz()
                                        ),
                                        policy.network_profile.resolved_user_log_rotate_bytes(),
                                        policy.network_profile.resolved_user_log_keep_files(),
                                    );
                                    last_exit_ip = exit_info.ip;
                                }
                            }
                        }
                    }
                    last_geo = Some(Instant::now());
                    last_geo_wall = chrono::Utc::now();
                }
            }
            alive_now
        } else {
            false
        };

        let wake_triggered = std::mem::take(&mut external_wake_requested) && !power_resumed;
        let now_tick = Instant::now();
        let now_gov_wall = chrono::Utc::now();
        if !args.skip_governor
            && !gov_in_flight.load(std::sync::atomic::Ordering::Acquire)
            && (wake_triggered || now_tick >= next_gov_at || now_gov_wall >= wall_next_gov_at)
            && maint_core::HomePaths::new(&main_dir).policy().is_file()
        {
            let gov_reason = if wake_triggered {
                "wake"
            } else if power_resumed {
                "power_resume"
            } else {
                "scheduled"
            };
            {
                gov_in_flight.store(true, std::sync::atomic::Ordering::Release);
                let g_main_dir = main_dir.clone();
                let g_dry = args.dry_run;
                let g_fallback_iv = gov_interval_sec;
                let g_in_flight = Arc::clone(&gov_in_flight);
                let g_done = Arc::clone(&gov_done_flag);
                let g_rec = Arc::clone(&gov_rec_sec);
                let spawn_res = std::thread::Builder::new()
                    .name("maint-gov-tick".to_owned())
                    .spawn(move || {
                        let rep_res = run_runtime_governor(&GovernorOpts {
                            main_dir: &g_main_dir,
                            out_dir_override: None,
                            reason: gov_reason,
                            dry_run: g_dry,
                            force_memcache_report: false,
                            force_log_distill: false,
                            skip_wsl: false,
                            wsl_only: false,
                            inference_only: false,
                            immediate_if_idle: false,
                        });
                        let rec = rep_res
                            .as_ref()
                            .map_or(g_fallback_iv, |r| r.recommended_next_sec.max(30));
                        g_rec.store(rec, std::sync::atomic::Ordering::Release);
                        g_done.store(true, std::sync::atomic::Ordering::Release);
                        g_in_flight.store(false, std::sync::atomic::Ordering::Release);
                    });
                if spawn_res.is_err() {
                    gov_in_flight.store(false, std::sync::atomic::Ordering::Release);
                } else {
                    // Advance next_gov_at tentatively while async worker executes.
                    let step = std::time::Duration::from_secs(active_gov_iv_sec);
                    next_gov_at = Instant::now() + step;
                    wall_next_gov_at =
                        chrono::Utc::now() + chrono::Duration::seconds(active_gov_iv_sec as i64);
                }
            }
        }

        if !args.dry_run
            && !args.skip_governor
            && (policy.session_governance.auto_lifecycle.enabled
                || policy.session_governance.subagent_gc.enabled)
            && !session_lc_in_flight.load(std::sync::atomic::Ordering::Acquire)
            && last_session_lc_spawn.is_none_or(|t| {
                t.elapsed().as_secs()
                    >= maint_core::config::catalog::DEFAULT_USER_SESSION_LC_DEBOUNCE_SEC
            })
            && maint_core::HomePaths::new(&main_dir).policy().is_file()
        {
            let due_st = maint_analytics::session_lifecycle::evaluate_session_lifecycle_due(
                &out_dir, &policy,
            );
            if due_st.due {
                let busy = if policy.session_governance.auto_lifecycle.defer_when_busy {
                    let pwr = maint_win32::memory_pdh::query_power_and_idle_status();
                    let procs = maint_win32::memory_pdh::snapshot_processes_soa();
                    !pwr.on_ac_power
                        || pwr.power_saver
                        || pwr.foreground_fullscreen
                        || maint_analytics::compute_guard::is_active_build_workload_soa(&procs)
                } else {
                    false
                };
                if !busy {
                    last_session_lc_spawn = Some(Instant::now());
                    session_lc_in_flight.store(true, std::sync::atomic::Ordering::Release);
                    let lc_exe = exe_p.clone();
                    let lc_main = main_dir.clone();
                    let lc_flag = Arc::clone(&session_lc_in_flight);
                    let spawn_lc = std::thread::Builder::new()
                        .name("maint-session-lc".to_owned())
                        .spawn(move || {
                            let args_vec = vec![
                                "--approve".to_owned(),
                                "distill".to_owned(),
                                "--lifecycle-auto".to_owned(),
                                "--quiet".to_owned(),
                            ];
                            let _ =
                                run_windowless_maint_exec(lc_exe.as_deref(), &lc_main, &args_vec);
                            lc_flag.store(false, std::sync::atomic::Ordering::Release);
                        });
                    if spawn_lc.is_err() {
                        session_lc_in_flight.store(false, std::sync::atomic::Ordering::Release);
                    }
                }
            }
        }

        let probe_cfg = &policy.network_profile.https_probe;
        if Instant::now() >= next_task_watch_at {
            next_task_watch_at = Instant::now() + std::time::Duration::from_secs(task_watch_iv_sec);
            tick_monitored_tasks(
                &mut monitored_task_slots,
                &mut monitored_task_snaps,
                &TaskWatchCtx {
                    main_dir: &main_dir,
                    out_dir: &out_dir,
                    tz_log: &tz_log,
                    policy: &policy,
                    op_id: &op_id,
                    dry_run: args.dry_run,
                },
                &mut state_changed,
            );
        }
        tick_companions(
            &mut companion_slots,
            &CompanionTickCtx {
                main_dir: &main_dir,
                out_dir: &out_dir,
                tz_log: &tz_log,
                policy: &policy,
                op_id: &op_id,
                dry_run: args.dry_run,
            },
            &mut state_changed,
            &mut pending_companion_down,
        );
        state_changed |= https_probe.tick(
            (!args.dry_run && policy.network_profile.enabled && probe_cfg.enabled)
                .then_some(probe_cfg),
            cfg_generation,
            power_resumed,
            |transitions, target| {
                let rotate_bytes = policy.network_profile.resolved_user_log_rotate_bytes();
                let keep_files = policy.network_profile.resolved_user_log_keep_files();
                if let Some(sample) = target.log_sample() {
                    append_user_log_cfg(&tz_log, "INFO", &sample, rotate_bytes, keep_files);
                }
                for transition in transitions.into_iter().flatten() {
                    let event = transition.event();
                    let level = transition.level();
                    let data = serde_json::to_value(target).ok();
                    let message = format!("event={event} target={}", target.id());
                    append_user_log_cfg(
                        &tz_log,
                        level.as_str(),
                        &message,
                        rotate_bytes,
                        keep_files,
                    );
                    let _ = write_maint_event(MaintEvent {
                        out_dir: Some(&out_dir),
                        main_dir: &main_dir,
                        component: "maintd-user",
                        event,
                        message: &message,
                        level,
                        op_id: &op_id,
                        data: data.as_ref(),
                    });
                }
            },
        );
        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec {
            #[cfg(feature = "telemetry-digest")]
            push_bus.maybe_refresh_digest(false, "dev.maint.telemetry.digest.ready.v1");
            #[cfg(feature = "telemetry-digest")]
            let (td_enabled, td_seq, td_ep, td_pipe) = push_bus.snapshot_meta();
            #[cfg(not(feature = "telemetry-digest"))]
            let (td_enabled, td_seq, td_ep, td_pipe) = (false, 0, None, None);
            write_user_state_snapshot(
                &state_path,
                &UserStateSnap {
                    uptime_sec: started_at.elapsed().as_secs(),
                    status: "online",
                    proxy_active,
                    proxy_online: last_clash_state,
                    last_exit_ip: &last_exit_ip,
                    target_win_tz: target_win_tz.as_deref(),
                    boot_time_utc: &boot_time_utc,
                    clean_shutdown: false,
                    last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                    last_wake_utc: last_wake_utc.as_deref(),
                    unclean_restart_detected,
                    config_generation: cfg_generation,
                    ports_generation,
                    aux_generation,
                    hot_reload_lkg,
                    last_reload_error: last_reload_err.as_deref(),
                    telemetry_digest_enabled: td_enabled,
                    telemetry_push_seq: td_seq,
                    telemetry_push_endpoint: td_ep,
                    telemetry_pipe_name: td_pipe,
                    https_probe: https_probe.snapshot(),
                    monitored_tasks: &monitored_task_snaps,
                },
            );
            last_snap = Instant::now();
        }

        if last_hb.elapsed().as_secs() >= hb_interval_sec {
            let bridge_ok = bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 300).0;
            append_user_log_cfg(
                &tz_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} proxy_active={proxy_active} proxy_up={port_alive} bridge={bridge_ok} gov_iv_sec={active_gov_iv_sec} gen={cfg_generation} exit_ip='{last_exit_ip}' tz={}",
                    started_at.elapsed().as_secs() / 60,
                    query_current_windows_tz()
                ),
                policy.network_profile.resolved_user_log_rotate_bytes(),
                policy.network_profile.resolved_user_log_keep_files(),
            );
            last_hb = Instant::now();
        }

        if state_changed || down_count > 0 || !port_alive {
            steady_polls = 0;
        } else {
            steady_polls = steady_polls.saturating_add(1);
        }
        let mut wait_ms = if !proxy_active || steady_polls >= stable_req {
            stable_poll_ms
        } else {
            poll_sleep_ms
        };
        if pending_tz_stabilizing {
            let confirm_ms = u32::try_from(
                policy
                    .network_profile
                    .resolved_tz_confirm_interval_sec()
                    .saturating_mul(1000),
            )
            .unwrap_or(u32::MAX);
            wait_ms = wait_ms.min(confirm_ms.max(1000));
        }
        if !args.skip_governor && !gov_in_flight.load(std::sync::atomic::Ordering::Acquire) {
            let rem_ms = next_gov_at
                .saturating_duration_since(Instant::now())
                .as_millis();
            let clamped = u32::try_from(rem_ms).unwrap_or(u32::MAX).max(500);
            wait_ms = wait_ms.min(clamped);
        }
        let wait_ms = https_probe.clamp_wait(wait_ms);
        let wait_ms = if pending_companion_down {
            wait_ms.min(2500)
        } else {
            wait_ms
        };
        let _keep_eco_qos = &eco_qos;
        match NamedEvent::wait_any(
            &[
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &power_resumed_wake,
                &net_change_wake,
            ],
            wait_ms,
        ) {
            Some(0) => {
                request_stop();
                break;
            }
            Some(1) => {
                external_wake_requested = true;
            }
            Some(2) => {
                reload_requested = true;
            }
            Some(4) => {
                net_change_requested = true;
            }
            _ => {}
        }
    }

    if !args.dry_run {
        reconcile_inactive_cascade_state(InactiveCascadeCtx {
            cascade_state_path: &cascade_state_path,
            wsl_proxy_script: &wsl_proxy_script,
            no_proxy: policy.network_profile.http_client.resolved_no_proxy(),
            fallback_iana_tz: policy.network_profile.fallback_iana_tz.as_deref(),
            wsl_distro: wsl_distro.as_deref(),
            sys_tz_sync_event: &sys_tz_sync_event,
            force_teardown: active_cascade_port > 0,
            archive_dir: &archive_dir,
            log_path: &tz_log,
            main_dir: &main_dir,
            out_dir: &out_dir,
            last_file_tz: &mut last_wsl_file_tz,
            last_live_tz: &mut last_wsl_live_tz,
            dry_run: false,
        });
    }

    let gov_state_path = maint_core::OutPaths::new(&out_dir).runtime_governor_state();
    if let Ok(mut gov_st) = maint_core::sync::read_json_no_bom::<
        maint_analytics::governor::GovernorState,
    >(&gov_state_path)
    {
        if !gov_st.eco_throttled_pids.is_empty() {
            let released = maint_analytics::governor::release_all_eco_throttled_pids(&mut gov_st);
            if released > 0 {
                if let Ok(mut s) = serde_json::to_string_pretty(&gov_st) {
                    s.push('\n');
                    let _ = maint_core::sync::write_atomic_utf8(&gov_state_path, &s);
                }
            }
        }
    }

    #[cfg(feature = "telemetry-digest")]
    let (td_enabled, td_seq, td_ep, td_pipe) = push_bus.snapshot_meta();
    #[cfg(not(feature = "telemetry-digest"))]
    let (td_enabled, td_seq, td_ep, td_pipe) = (false, 0, None, None);
    https_probe.shutdown();
    if !args.dry_run {
        for spec in &policy.companion_supervisors {
            if spec.enabled
                && spec.stop_on_daemon_exit
                && !spec.stop_command.trim().is_empty()
                && probe_companion_health(spec).any_companion_up
            {
                let _ = exec_companion_command(
                    &spec.stop_command,
                    &spec.stop_arguments,
                    &spec.working_dir,
                );
            }
        }
    }

    let clean_ts = now_iso_utc();
    write_user_state_snapshot(
        &state_path,
        &UserStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            proxy_active,
            proxy_online: Some(false),
            last_exit_ip: &last_exit_ip,
            target_win_tz: target_win_tz.as_deref(),
            boot_time_utc: &boot_time_utc,
            clean_shutdown: true,
            last_clean_shutdown_utc: Some(&clean_ts),
            last_wake_utc: last_wake_utc.as_deref(),
            unclean_restart_detected,
            config_generation: cfg_generation,
            ports_generation,
            aux_generation,
            hot_reload_lkg,
            last_reload_error: last_reload_err.as_deref(),
            telemetry_digest_enabled: td_enabled,
            telemetry_push_seq: td_seq,
            telemetry_push_endpoint: td_ep,
            telemetry_pipe_name: td_pipe,
            https_probe: https_probe.snapshot(),
            monitored_tasks: &monitored_task_snaps,
        },
    );
    append_user_log_cfg(
        &tz_log,
        "INFO",
        "maintd-user shutdown complete",
        policy.network_profile.resolved_user_log_rotate_bytes(),
        policy.network_profile.resolved_user_log_keep_files(),
    );
    mark_shutdown_flushed();
}

fn should_nudge_supervisor_on_boot<FReach, FMutex>(
    clash_proc: bool,
    started_elapsed_sec: u64,
    last_poke_elapsed_sec: u64,
    dry_run: bool,
    bridge_reachable: FReach,
    sup_mutex_alive: FMutex,
) -> bool
where
    FReach: FnOnce() -> bool,
    FMutex: FnOnce() -> bool,
{
    clash_proc
        && started_elapsed_sec >= 30
        && last_poke_elapsed_sec >= 30
        && !dry_run
        && !bridge_reachable()
        && !sup_mutex_alive()
}

fn compute_boot_adaptive_interval_sec(
    boot_spike_win_sec: u64,
    up_sec_now: u64,
    boot_spike_iv: u64,
    recommended_sec: u64,
) -> u64 {
    maint_core::config::DaemonScheduleCfg::compute_boot_adaptive_interval_sec(
        boot_spike_win_sec,
        up_sec_now,
        boot_spike_iv,
        recommended_sec,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_boot_nudge_enforces_30s_startup_grace_and_cooldown() {
        assert!(!should_nudge_supervisor_on_boot(
            true,
            29,
            60,
            false,
            || false,
            || false
        ));
        assert!(should_nudge_supervisor_on_boot(
            true,
            30,
            30,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            29,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || true,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || false,
            || true
        ));
        assert!(!should_nudge_supervisor_on_boot(
            false,
            45,
            45,
            false,
            || false,
            || false
        ));
    }

    #[test]
    fn boot_adaptive_interval_steps_from_60s_to_180s_to_normal() {
        assert_eq!(compute_boot_adaptive_interval_sec(900, 120, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 300, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 301, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 900, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 901, 60, 300), 300);
        assert_eq!(compute_boot_adaptive_interval_sec(0, 60, 60, 300), 300);
    }

    #[test]
    fn iana_lookup_integrates_with_cascade_mapper() {
        assert_eq!(
            iana_to_windows_tz("Asia/Tokyo"),
            Some("Tokyo Standard Time")
        );
        assert!(!query_current_windows_tz().is_empty());
        assert_eq!(dedup_semicolon_list("a;b;a;c;b"), "a;b;c");
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-user", "--self-test"]);
        #[cfg(feature = "testing")]
        assert!(parsed.is_ok());
        #[cfg(not(feature = "testing"))]
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_windowless_bg_exec_trailing_args() {
        let parsed = Args::try_parse_from([
            "maintd-user",
            "--bg-exec",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--quiet",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_exec);
            assert_eq!(
                a.bg_args,
                vec!["audit", "--scope", "Quick", "--no-wsl", "--quiet"]
            );
        }
    }

    #[test]
    fn monitored_task_slot_tracks_failure_recovery_and_circuit_breaker() {
        use maint_core::config::TaskHealthPolicyCfg;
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
}
