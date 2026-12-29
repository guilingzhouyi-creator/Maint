use maint_core::config::Policy;
use maint_core::lifecycle::{CircuitStateKind, DependencyDag, LifecyclePhase, ManagedSlotState};
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta};
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionWatchSnap {
    pub id: String,
    pub running: bool,
    pub paused: bool,
    pub unhealthy_streak: u32,
    pub liveness_unhealthy: bool,
    pub watch_pending: bool,
    pub watch_auto_paused: bool,
    pub in_flight: bool,
    pub phase: LifecyclePhase,
    pub spec_generation: u64,
    pub observed_generation: u64,
    pub circuit_state: CircuitStateKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct CompanionLivenessSlot {
    pub last_probe_at: Option<Instant>,
    pub consecutive_unhealthy: u32,
    pub last_recovery_at: Option<Instant>,
    pub last_healthy: Option<bool>,
}

#[derive(Debug, Default)]
pub struct CompanionWatchSlot {
    pub last_poll_at: Option<Instant>,
    pub baseline_fingerprint: Option<u64>,
    pub pending_dirty: bool,
    pub last_change_at: Option<Instant>,
    pub auto_paused: bool,
    pub last_json_err: Option<String>,
    pub watcher: Option<maint_win32::NativeDirWatcher>,
    pub watcher_spec_fingerprint: u64,
    pub accumulated_json_files: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub enum PendingCompanionOp {
    LifecycleStart,
    LifecycleStop,
    LivenessRecover { check_id: String },
    WatchReload,
}

pub struct CompanionSlot {
    pub managed: ManagedSlotState,
    pub startup_probe_done: bool,
    pub readiness_probes: maint_core::lifecycle::ProbePipelineState,
    pub in_flight: Arc<std::sync::atomic::AtomicBool>,
    pub result_code: Arc<std::sync::atomic::AtomicI32>,
    pub last_stderr_tail: Arc<std::sync::Mutex<Option<String>>>,
    pub start_verify_deadline_sec: Option<u64>,
    pub detached_job: Arc<std::sync::Mutex<Option<maint_win32::Win32JobGuard>>>,
    pub pending_op: Option<PendingCompanionOp>,
    pub last_probe_at: Option<Instant>,
    pub steady_streak: u32,
    pub last_pending_down: bool,
    pub last_paused: bool,
    pub last_reset_poll_at: Option<Instant>,
    pub liveness: HashMap<String, CompanionLivenessSlot>,
    pub watch: CompanionWatchSlot,
}

impl Default for CompanionSlot {
    fn default() -> Self {
        Self {
            managed: ManagedSlotState::new(
                "",
                maint_core::lifecycle::ManagedResourceKind::Companion,
                0,
            ),
            startup_probe_done: false,
            readiness_probes: maint_core::lifecycle::ProbePipelineState::default(),
            in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            result_code: Arc::new(std::sync::atomic::AtomicI32::new(i32::MIN)),
            last_stderr_tail: Arc::new(std::sync::Mutex::new(None)),
            start_verify_deadline_sec: None,
            detached_job: Arc::new(std::sync::Mutex::new(None)),
            pending_op: None,
            last_probe_at: None,
            steady_streak: 0,
            last_pending_down: false,
            last_paused: false,
            last_reset_poll_at: None,
            liveness: HashMap::new(),
            watch: CompanionWatchSlot::default(),
        }
    }
}

pub fn effective_companion_probe_interval_sec(
    base_sec: u64,
    phase: LifecyclePhase,
    steady_streak: u32,
    unhealthy_streak: u32,
    pending_down: bool,
) -> u64 {
    if unhealthy_streak > 0 || pending_down {
        return base_sec;
    }
    if matches!(phase, LifecyclePhase::Healthy | LifecyclePhase::Stopped) && steady_streak >= 4 {
        return base_sec.saturating_mul(2).min(60).max(base_sec);
    }
    base_sec
}

pub fn collect_companion_snaps(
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
                running: sl.is_some_and(|st| {
                    matches!(
                        st.managed.phase,
                        LifecyclePhase::Healthy
                            | LifecyclePhase::Degraded
                            | LifecyclePhase::Recovering
                    )
                }),
                paused: sl.is_some_and(|st| st.last_paused),
                unhealthy_streak: sl.map_or(0, |st| st.managed.unhealthy_streak),
                liveness_unhealthy: liv_bad,
                watch_pending: sl.is_some_and(|st| st.watch.pending_dirty),
                watch_auto_paused: sl.is_some_and(|st| st.watch.auto_paused),
                in_flight: sl.is_some_and(|st| st.managed.in_flight),
                phase: sl.map_or(LifecyclePhase::Pending, |st| st.managed.phase),
                spec_generation: sl.map_or(1, |st| st.managed.spec_generation),
                observed_generation: sl.map_or(0, |st| st.managed.observed_generation),
                circuit_state: sl.map_or(CircuitStateKind::Closed, |st| st.managed.circuit.state),
                blocked_by: sl.map_or_else(Vec::new, |st| st.managed.blocked_by.clone()),
                last_error: sl.and_then(|st| st.managed.last_error.clone()),
            }
        })
        .collect()
}

pub struct CompanionTickCtx<'a> {
    pub main_dir: &'a std::path::Path,
    pub out_dir: &'a std::path::Path,
    pub policy: &'a Policy,
    pub network_stacks: &'a maint_core::network_stacks::NetworkStacksDoc,
    pub pre_resolved_envs: &'a std::collections::BTreeMap<
        String,
        maint_core::network_stacks::ResolvedCompanionNetwork,
    >,
    pub extension_dag: Option<&'a DependencyDag>,
    pub monitored_task_snaps: &'a [crate::task_watch::MonitoredTaskWatchSnap],
    pub worker_pool: &'a maint_win32::CompanionWorkerPool,
    pub upstream_port: u16,
    pub op_id: &'a str,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessStepOutcome {
    Healthy,
    Recovered,
    UnhealthyDegraded,
    TriggerRecovery,
}

pub fn evaluate_liveness_step(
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
        now.saturating_duration_since(t) >= std::time::Duration::from_secs(recovery_cooldown_sec)
    });
    if slot.consecutive_unhealthy >= unhealthy_threshold.max(1) && cooldown_ok {
        LivenessStepOutcome::TriggerRecovery
    } else {
        LivenessStepOutcome::UnhealthyDegraded
    }
}

pub(super) fn resolve_companion_env_and_aliases(
    spec: &maint_core::config::CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
) -> (
    maint_win32::CompanionSpawnEnv,
    Vec<maint_core::network_stacks::NetworkProcessAliasSpec>,
) {
    let Some(stack_id) = spec
        .network_stack_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (maint_win32::CompanionSpawnEnv::default(), Vec::new());
    };
    let key = stack_id.to_ascii_lowercase();
    let owned;
    let resolved = if let Some(cached) = ctx.pre_resolved_envs.get(&key) {
        Some(cached)
    } else {
        owned = maint_core::network_stacks::resolve_companion_network_env(
            stack_id,
            ctx.upstream_port,
            ctx.network_stacks,
        );
        owned.as_ref()
    };
    let aliases = resolved
        .as_ref()
        .map(|r| r.process_aliases.clone())
        .unwrap_or_default();
    let env = maint_win32::CompanionSpawnEnv::from_resolved_network(resolved);
    (env, aliases)
}

pub(super) fn emit_companion_log(
    ctx: &CompanionTickCtx<'_>,
    spec: &maint_core::config::CompanionSupervisorSpec,
    level: LogLevel,
    event: &str,
    msg: &str,
) {
    let comp = spec.resolved_log_component();
    let stem = spec.resolved_log_file_stem();
    maint_win32::os_env::write_third_party_component_log_file_only(
        ctx.main_dir,
        ctx.out_dir,
        &stem,
        &comp,
        level.as_str(),
        msg,
    );
    let _ = maint_win32::os_env::write_maint_event_meta(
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
