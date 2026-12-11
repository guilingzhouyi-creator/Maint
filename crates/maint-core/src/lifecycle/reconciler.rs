//! Generic level-triggered reconciler state machine with `(spec_generation, observed_generation)`
//! convergence and unified circuit-breaker gating (`maint-core` OS-agnostic).

use super::circuit::{
    CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, CircuitTransition,
};
use super::dag::DependencySpec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LifecyclePhase {
    #[default]
    Pending,
    WaitingDeps,
    Starting,
    Healthy,
    Degraded,
    Recovering,
    CircuitOpen,
    Paused,
    Stopping,
    Stopped,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedResourceKind {
    Companion,
    ScheduledTask,
    BridgeSupervisor,
}

/// Shared abstraction implemented by companion supervisors, scheduled tasks, and daemon supervisors.
pub trait ManagedResourceSpec {
    fn unit_id(&self) -> &str;
    fn resource_kind(&self) -> ManagedResourceKind;
    fn unit_owner(&self) -> &str;
    fn is_enabled(&self) -> bool;
    fn spec_fingerprint(&self) -> u64;
    fn unit_dependencies(&self) -> &[DependencySpec];
    fn circuit_policy(&self) -> CircuitBreakerPolicyCfg;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileAction {
    None,
    Start,
    Stop,
    Restart,
    Recover { check_id: String },
}

/// Level-triggered per-unit slot tracking generation drift, phase, circuit state, and active blockers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedSlotState {
    pub id: String,
    pub kind: ManagedResourceKind,
    pub spec_generation: u64,
    pub observed_generation: u64,
    pub last_spec_fingerprint: u64,
    pub phase: LifecyclePhase,
    pub circuit: CircuitBreaker,
    pub blocked_by: Vec<String>,
    pub in_flight: bool,
    pub active_job_processes: u32,
    pub last_error: Option<String>,
    pub dep_up_since_sec: Option<u64>,
    pub dep_down_since_sec: Option<u64>,
    pub last_action_at_sec: Option<u64>,
    pub unhealthy_streak: u32,
}

impl ManagedSlotState {
    #[must_use]
    pub fn new(id: &str, kind: ManagedResourceKind, fingerprint: u64) -> Self {
        Self {
            id: id.to_owned(),
            kind,
            spec_generation: 1,
            observed_generation: 0,
            last_spec_fingerprint: fingerprint,
            phase: LifecyclePhase::Pending,
            circuit: CircuitBreaker::default(),
            blocked_by: Vec::new(),
            in_flight: false,
            active_job_processes: 0,
            last_error: None,
            dep_up_since_sec: None,
            dep_down_since_sec: None,
            last_action_at_sec: None,
            unhealthy_streak: 0,
        }
    }

    /// Increment `spec_generation` if the declarative spec fingerprint changed.
    pub fn sync_spec(&mut self, next_fingerprint: u64) -> bool {
        if self.last_spec_fingerprint != next_fingerprint {
            self.last_spec_fingerprint = next_fingerprint;
            self.spec_generation = self.spec_generation.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Record convergence of `observed_generation` to current `spec_generation`.
    pub fn mark_observed(&mut self) {
        self.observed_generation = self.spec_generation;
    }

    #[must_use]
    pub fn has_pending_spec_drift(&self) -> bool {
        self.observed_generation != self.spec_generation
    }

    /// Evaluate level-triggered phase transition for a dependency-coupled unit.
    pub fn evaluate_step(
        &mut self,
        inp: ReconcileStepInput<'_>,
    ) -> (ReconcileAction, Option<CircuitTransition>) {
        if !inp.enabled {
            self.dep_up_since_sec = None;
            self.dep_down_since_sec = None;
            self.unhealthy_streak = 0;
            self.blocked_by.clear();
            self.phase = LifecyclePhase::Stopped;
            return (ReconcileAction::None, None);
        }

        if inp.paused {
            self.unhealthy_streak = 0;
            self.phase = LifecyclePhase::Paused;
            return (ReconcileAction::None, None);
        }

        self.blocked_by = inp.upstream_blockers.to_vec();
        let deps_ok = inp.deps_satisfied && inp.upstream_blockers.is_empty();

        if deps_ok {
            self.dep_down_since_sec = None;
            let up_since = *self.dep_up_since_sec.get_or_insert(inp.now_sec);
            let up_elapsed = inp.now_sec.saturating_sub(up_since);

            if inp.all_up && inp.liveness_ok {
                self.unhealthy_streak = 0;
                self.last_error = None;
                let tr = self
                    .circuit
                    .record_success(&inp.circuit_policy, inp.now_sec);
                self.phase = LifecyclePhase::Healthy;
                self.mark_observed();
                return (ReconcileAction::None, Some(tr));
            }

            if self.in_flight {
                return (ReconcileAction::None, None);
            }

            if !inp.keep_alive {
                self.phase = if inp.any_up {
                    LifecyclePhase::Degraded
                } else {
                    LifecyclePhase::Stopped
                };
                return (ReconcileAction::None, None);
            }

            if up_elapsed < inp.startup_grace_sec {
                self.phase = LifecyclePhase::Starting;
                return (ReconcileAction::None, None);
            }

            self.unhealthy_streak = self.unhealthy_streak.saturating_add(1);
            if self.unhealthy_streak < inp.unhealthy_threshold.max(1) {
                self.phase = LifecyclePhase::Degraded;
                return (ReconcileAction::None, None);
            }

            if !self.circuit.allow_attempt(&inp.circuit_policy, inp.now_sec) {
                self.phase = LifecyclePhase::CircuitOpen;
                return (ReconcileAction::None, None);
            }

            let eff_cooldown = inp.restart_cooldown_sec.saturating_mul(
                1u64.checked_shl(self.circuit.consecutive_failures.min(3))
                    .unwrap_or(8),
            );
            if let Some(prev) = self.last_action_at_sec {
                if inp.now_sec.saturating_sub(prev) < eff_cooldown {
                    self.phase = LifecyclePhase::Degraded;
                    return (ReconcileAction::None, None);
                }
            }

            self.last_action_at_sec = Some(inp.now_sec);
            self.unhealthy_streak = 0;
            self.phase = if inp.all_up && !inp.liveness_ok {
                LifecyclePhase::Recovering
            } else {
                LifecyclePhase::Starting
            };
            let action = if let Some(chk) = inp.failing_liveness_id {
                ReconcileAction::Recover {
                    check_id: chk.to_owned(),
                }
            } else {
                ReconcileAction::Start
            };
            return (action, None);
        }

        // Dependencies absent or blocked upstream.
        self.dep_up_since_sec = None;
        self.unhealthy_streak = 0;
        let down_since = *self.dep_down_since_sec.get_or_insert(inp.now_sec);
        let down_elapsed = inp.now_sec.saturating_sub(down_since);

        if !inp.any_up {
            self.phase = LifecyclePhase::WaitingDeps;
            return (ReconcileAction::None, None);
        }
        if self.in_flight || !inp.stop_on_deps_down || !inp.has_stop_cmd {
            self.phase = LifecyclePhase::WaitingDeps;
            return (ReconcileAction::None, None);
        }
        if down_elapsed < inp.down_grace_sec {
            self.phase = LifecyclePhase::WaitingDeps;
            return (ReconcileAction::None, None);
        }
        if let Some(prev) = self.last_action_at_sec {
            if inp.now_sec.saturating_sub(prev) < inp.restart_cooldown_sec.min(15) {
                return (ReconcileAction::None, None);
            }
        }
        self.last_action_at_sec = Some(inp.now_sec);
        self.phase = LifecyclePhase::Stopping;
        (ReconcileAction::Stop, None)
    }

    /// Record completion of an in-flight start/stop/recovery action.
    pub fn record_action_exit(
        &mut self,
        policy: &CircuitBreakerPolicyCfg,
        exit_code: i32,
        now_sec: u64,
        entropy_seed: u64,
    ) -> CircuitTransition {
        self.in_flight = false;
        if exit_code == 0 {
            self.last_error = None;
            self.mark_observed();
            self.circuit.record_success(policy, now_sec)
        } else {
            self.last_error = Some(format!("exit_code={exit_code}"));
            let tr = self.circuit.record_failure(policy, now_sec, entropy_seed);
            if self.circuit.state == CircuitStateKind::Open {
                self.phase = LifecyclePhase::CircuitOpen;
            } else {
                self.phase = LifecyclePhase::Degraded;
            }
            tr
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReconcileStepInput<'a> {
    pub enabled: bool,
    pub keep_alive: bool,
    pub stop_on_deps_down: bool,
    pub deps_satisfied: bool,
    pub upstream_blockers: &'a [String],
    pub all_up: bool,
    pub any_up: bool,
    pub liveness_ok: bool,
    pub failing_liveness_id: Option<&'a str>,
    pub paused: bool,
    pub has_stop_cmd: bool,
    pub startup_grace_sec: u64,
    pub down_grace_sec: u64,
    pub restart_cooldown_sec: u64,
    pub unhealthy_threshold: u32,
    pub circuit_policy: CircuitBreakerPolicyCfg,
    pub now_sec: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciler_tracks_generation_and_circuit_state() {
        let mut slot = ManagedSlotState::new("qq-agent-stack", ManagedResourceKind::Companion, 111);
        assert!(slot.has_pending_spec_drift());
        assert!(!slot.sync_spec(111));
        assert!(slot.sync_spec(222));
        assert_eq!(slot.spec_generation, 2);

        let cb_pol = CircuitBreakerPolicyCfg {
            failure_threshold: 2,
            cooldown_base_sec: 30,
            cooldown_max_sec: 120,
            jitter_pct: 0,
            ..Default::default()
        };
        let step_unhealthy = ReconcileStepInput {
            enabled: true,
            keep_alive: true,
            stop_on_deps_down: true,
            deps_satisfied: true,
            upstream_blockers: &[],
            all_up: false,
            any_up: false,
            liveness_ok: true,
            failing_liveness_id: None,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 0,
            down_grace_sec: 5,
            restart_cooldown_sec: 0,
            unhealthy_threshold: 1,
            circuit_policy: cb_pol,
            now_sec: 100,
        };
        let (act1, _) = slot.evaluate_step(step_unhealthy.clone());
        assert_eq!(act1, ReconcileAction::Start);
        slot.record_action_exit(&cb_pol, 1, 101, 7);
        let (act2, _) = slot.evaluate_step(ReconcileStepInput {
            now_sec: 102,
            ..step_unhealthy.clone()
        });
        assert_eq!(act2, ReconcileAction::Start);
        slot.record_action_exit(&cb_pol, 1, 103, 9);
        assert_eq!(slot.phase, LifecyclePhase::CircuitOpen);

        // Circuit open blocks immediate restart.
        let (act3, _) = slot.evaluate_step(ReconcileStepInput {
            now_sec: 110,
            ..step_unhealthy
        });
        assert_eq!(act3, ReconcileAction::None);
        assert_eq!(slot.phase, LifecyclePhase::CircuitOpen);
    }

    #[test]
    fn reconciler_covers_boot_pause_flap_and_dep_exit() {
        let mut st = ManagedSlotState::new("demo", ManagedResourceKind::Companion, 1);
        let cb = CircuitBreakerPolicyCfg {
            failure_threshold: 5,
            cooldown_base_sec: 30,
            cooldown_max_sec: 120,
            jitter_pct: 0,
            ..Default::default()
        };
        let base = ReconcileStepInput {
            enabled: true,
            keep_alive: true,
            stop_on_deps_down: true,
            deps_satisfied: true,
            upstream_blockers: &[],
            all_up: false,
            any_up: false,
            liveness_ok: true,
            failing_liveness_id: None,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            unhealthy_threshold: 1,
            circuit_policy: cb,
            now_sec: 100,
        };
        assert_eq!(st.evaluate_step(base.clone()).0, ReconcileAction::None);
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                paused: true,
                now_sec: 103,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                paused: false,
                now_sec: 104,
                ..base.clone()
            })
            .0,
            ReconcileAction::Start
        );

        let mut st_flap = ManagedSlotState::new("flap", ManagedResourceKind::Companion, 2);
        let flap = ReconcileStepInput {
            unhealthy_threshold: 3,
            now_sec: 105,
            ..base.clone()
        };
        assert_eq!(st_flap.evaluate_step(flap.clone()).0, ReconcileAction::None);
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 120,
                    ..flap.clone()
                })
                .0,
            ReconcileAction::None
        );
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 135,
                    ..flap.clone()
                })
                .0,
            ReconcileAction::None
        );
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 150,
                    ..flap
                })
                .0,
            ReconcileAction::Start
        );

        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 110,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 120,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 126,
                ..base
            })
            .0,
            ReconcileAction::Stop
        );
    }
}
