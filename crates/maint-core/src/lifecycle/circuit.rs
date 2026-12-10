//! Unified circuit breaker and exponential backoff policies shared across
//! companion services, monitored tasks, and Dual-IL supervisors (`maint-core` OS-agnostic).

use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CircuitStateKind {
    #[default]
    Closed,
    Open,
    HalfOpen,
}

/// Strategy trait for computing retry/recovery backoff delays deterministically.
pub trait BackoffSchedule {
    fn delay_secs(&self, attempt: u32, entropy_seed: u64) -> u64;
}

impl BackoffSchedule for [u64] {
    fn delay_secs(&self, attempt: u32, _entropy_seed: u64) -> u64 {
        if self.is_empty() {
            return 5;
        }
        let idx = usize::try_from(attempt.saturating_sub(1))
            .unwrap_or(0)
            .min(self.len() - 1);
        self[idx].max(1)
    }
}

/// Declarative circuit breaker & exponential backoff policy (`#[serde(default)]` safe).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CircuitBreakerPolicyCfg {
    pub enabled: bool,
    /// Consecutive failures before tripping from `Closed` -> `Open`.
    pub failure_threshold: u32,
    /// Initial open-state cooldown in seconds before allowing a `HalfOpen` probe.
    pub cooldown_base_sec: u64,
    /// Maximum capped cooldown in seconds across repeated trips.
    pub cooldown_max_sec: u64,
    /// Exponential multiplier applied per consecutive trip (clamped 1..=4).
    pub backoff_factor: u32,
    /// Symmetric deterministic jitter percentage (0..=50).
    pub jitter_pct: u8,
    /// Consecutive successes in `HalfOpen` required to return to `Closed`.
    pub half_open_success_threshold: u32,
    /// Continuous healthy seconds required to decay accumulated trip count.
    pub success_reset_sec: u64,
}

impl Default for CircuitBreakerPolicyCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 5,
            cooldown_base_sec: 30,
            cooldown_max_sec: 600,
            backoff_factor: 2,
            jitter_pct: 10,
            half_open_success_threshold: 1,
            success_reset_sec: 300,
        }
    }
}

impl CircuitBreakerPolicyCfg {
    #[must_use]
    pub fn resolved_failure_threshold(&self) -> u32 {
        self.failure_threshold.clamp(1, 100)
    }

    #[must_use]
    pub fn resolved_cooldown_base_sec(&self) -> u64 {
        self.cooldown_base_sec.clamp(1, 86_400)
    }

    #[must_use]
    pub fn resolved_cooldown_max_sec(&self) -> u64 {
        self.cooldown_max_sec
            .max(self.resolved_cooldown_base_sec())
            .min(86_400)
    }

    #[must_use]
    pub fn resolved_backoff_factor(&self) -> u32 {
        self.backoff_factor.clamp(1, 4)
    }

    #[must_use]
    pub fn resolved_half_open_success_threshold(&self) -> u32 {
        self.half_open_success_threshold.clamp(1, 10)
    }

    pub fn validate(&self, ctx: &str) -> Result<()> {
        if self.jitter_pct > 50 {
            return Err(MaintError::InvalidConfig(format!(
                "{ctx}.circuit_breaker.jitter_pct must be <= 50 (got {})",
                self.jitter_pct
            )));
        }
        if self.cooldown_max_sec > 0
            && self.cooldown_base_sec > 0
            && self.cooldown_max_sec < self.cooldown_base_sec
        {
            return Err(MaintError::InvalidConfig(format!(
                "{ctx}.circuit_breaker.cooldown_max_sec ({}) cannot be < cooldown_base_sec ({})",
                self.cooldown_max_sec, self.cooldown_base_sec
            )));
        }
        Ok(())
    }
}

impl BackoffSchedule for CircuitBreakerPolicyCfg {
    fn delay_secs(&self, attempt: u32, entropy_seed: u64) -> u64 {
        let base = self.resolved_cooldown_base_sec();
        let cap = self.resolved_cooldown_max_sec();
        let factor = u64::from(self.resolved_backoff_factor());
        let exp = attempt.saturating_sub(1).min(12);
        let mut raw = base;
        for _ in 0..exp {
            raw = raw.saturating_mul(factor).min(cap);
        }
        let raw = raw.min(cap);
        let jit = u64::from(self.jitter_pct.min(50));
        if jit == 0 || raw <= 1 {
            return raw.max(1);
        }
        let span = (raw.saturating_mul(jit)) / 100;
        if span == 0 {
            return raw.max(1);
        }
        // Deterministic splitmix64-inspired dispersion without global PRNG locks.
        let mixed = entropy_seed
            .wrapping_add(0x9E37_79B9_7F4A_7C15)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let offset = mixed % (span.saturating_mul(2).saturating_add(1));
        raw.saturating_sub(span)
            .saturating_add(offset)
            .clamp(1, cap)
    }
}

/// Deterministic, OS-agnostic circuit breaker state machine using monotonic seconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CircuitBreaker {
    pub state: CircuitStateKind,
    pub consecutive_failures: u32,
    pub half_open_successes: u32,
    pub trip_count: u32,
    pub opened_at_sec: Option<u64>,
    pub next_probe_at_sec: Option<u64>,
    pub last_healthy_since_sec: Option<u64>,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self {
            state: CircuitStateKind::Closed,
            consecutive_failures: 0,
            half_open_successes: 0,
            trip_count: 0,
            opened_at_sec: None,
            next_probe_at_sec: None,
            last_healthy_since_sec: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitTransition {
    Unchanged(CircuitStateKind),
    TrippedOpen { cooldown_sec: u64, trip_count: u32 },
    EnteredHalfOpen,
    ClosedRecovered,
}

impl CircuitBreaker {
    /// Check whether a recovery/start attempt is permitted at `now_sec`.
    #[must_use]
    pub fn allow_attempt(&mut self, policy: &CircuitBreakerPolicyCfg, now_sec: u64) -> bool {
        if !policy.enabled {
            return true;
        }
        match self.state {
            CircuitStateKind::Closed | CircuitStateKind::HalfOpen => true,
            CircuitStateKind::Open => {
                if self.next_probe_at_sec.is_none_or(|t| now_sec >= t) {
                    self.state = CircuitStateKind::HalfOpen;
                    self.half_open_successes = 0;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Remaining cooldown seconds while `Open` (returns `0` when ready or not `Open`).
    #[must_use]
    pub fn remaining_cooldown_sec(&self, now_sec: u64) -> u64 {
        match (self.state, self.next_probe_at_sec) {
            (CircuitStateKind::Open, Some(next_t)) => next_t.saturating_sub(now_sec),
            _ => 0,
        }
    }

    /// Record a failed probe/spawn/start at `now_sec`.
    pub fn record_failure(
        &mut self,
        policy: &CircuitBreakerPolicyCfg,
        now_sec: u64,
        entropy_seed: u64,
    ) -> CircuitTransition {
        self.last_healthy_since_sec = None;
        self.half_open_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if !policy.enabled {
            return CircuitTransition::Unchanged(CircuitStateKind::Closed);
        }
        let should_trip = match self.state {
            CircuitStateKind::HalfOpen => true,
            CircuitStateKind::Closed => {
                self.consecutive_failures >= policy.resolved_failure_threshold()
            }
            CircuitStateKind::Open => false,
        };
        if should_trip {
            self.trip_count = self.trip_count.saturating_add(1);
            let cooldown = policy.delay_secs(self.trip_count, entropy_seed);
            self.state = CircuitStateKind::Open;
            self.opened_at_sec = Some(now_sec);
            self.next_probe_at_sec = Some(now_sec.saturating_add(cooldown));
            CircuitTransition::TrippedOpen {
                cooldown_sec: cooldown,
                trip_count: self.trip_count,
            }
        } else {
            CircuitTransition::Unchanged(self.state)
        }
    }

    /// Record a healthy observation at `now_sec`.
    pub fn record_success(
        &mut self,
        policy: &CircuitBreakerPolicyCfg,
        now_sec: u64,
    ) -> CircuitTransition {
        self.consecutive_failures = 0;
        match self.state {
            CircuitStateKind::Closed => {
                let since = *self.last_healthy_since_sec.get_or_insert(now_sec);
                if policy.success_reset_sec > 0
                    && now_sec.saturating_sub(since) >= policy.success_reset_sec
                {
                    self.trip_count = 0;
                }
                CircuitTransition::Unchanged(CircuitStateKind::Closed)
            }
            CircuitStateKind::Open => {
                // External recovery succeeded while open; close cleanly.
                self.state = CircuitStateKind::Closed;
                self.opened_at_sec = None;
                self.next_probe_at_sec = None;
                self.half_open_successes = 0;
                self.last_healthy_since_sec = Some(now_sec);
                CircuitTransition::ClosedRecovered
            }
            CircuitStateKind::HalfOpen => {
                self.half_open_successes = self.half_open_successes.saturating_add(1);
                if self.half_open_successes >= policy.resolved_half_open_success_threshold() {
                    self.state = CircuitStateKind::Closed;
                    self.opened_at_sec = None;
                    self.next_probe_at_sec = None;
                    self.half_open_successes = 0;
                    self.last_healthy_since_sec = Some(now_sec);
                    CircuitTransition::ClosedRecovered
                } else {
                    CircuitTransition::Unchanged(CircuitStateKind::HalfOpen)
                }
            }
        }
    }

    /// Manually reset circuit breaker back to `Closed`.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_trips_opens_half_opens_and_recovers() {
        let pol = CircuitBreakerPolicyCfg {
            enabled: true,
            failure_threshold: 2,
            cooldown_base_sec: 10,
            cooldown_max_sec: 80,
            backoff_factor: 2,
            jitter_pct: 0,
            half_open_success_threshold: 2,
            success_reset_sec: 60,
        };
        let mut cb = CircuitBreaker::default();
        assert!(cb.allow_attempt(&pol, 100));

        assert_eq!(
            cb.record_failure(&pol, 100, 1),
            CircuitTransition::Unchanged(CircuitStateKind::Closed)
        );
        assert_eq!(
            cb.record_failure(&pol, 105, 2),
            CircuitTransition::TrippedOpen {
                cooldown_sec: 10,
                trip_count: 1
            }
        );
        assert!(!cb.allow_attempt(&pol, 110));
        assert_eq!(cb.remaining_cooldown_sec(110), 5);
        assert!(cb.allow_attempt(&pol, 115));
        assert_eq!(cb.state, CircuitStateKind::HalfOpen);

        // Fail inside HalfOpen immediately re-trips with doubled cooldown (20s).
        assert_eq!(
            cb.record_failure(&pol, 116, 3),
            CircuitTransition::TrippedOpen {
                cooldown_sec: 20,
                trip_count: 2
            }
        );
        assert!(!cb.allow_attempt(&pol, 130));
        assert!(cb.allow_attempt(&pol, 136));
        assert_eq!(
            cb.record_success(&pol, 137),
            CircuitTransition::Unchanged(CircuitStateKind::HalfOpen)
        );
        assert_eq!(
            cb.record_success(&pol, 138),
            CircuitTransition::ClosedRecovered
        );
        assert_eq!(cb.state, CircuitStateKind::Closed);

        // Sustained health decays trip_count after success_reset_sec (60s).
        assert_eq!(
            cb.record_success(&pol, 200),
            CircuitTransition::Unchanged(CircuitStateKind::Closed)
        );
        assert_eq!(cb.trip_count, 0);
    }
}
