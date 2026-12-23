//! Cross-ring zero-heap circuit breaker SSOT (`os-abi::sync::circuit_breaker`).
//!
//! Shared directly by Ring 0 (`FaultCircuitController`), Tier 1 isolated drivers
//! (`DriverAdapterHost`), and Ring 1 service supervisor (`os-svc-procmgr`) with zero duplicate
//! state machines, zero floating point, and cache-line-aligned 64 B `CircuitBreakerCell`.

use crate::constants::{
    HASH_SPLITMIX64_GAMMA, SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN,
    SVC_CIRCUIT_QUARANTINED, SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX, SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS,
    SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS, SVC_DEFAULT_CB_FAILURE_THRESHOLD,
    SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES, SVC_DEFAULT_CB_JITTER_PCT,
    SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT, SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
};
use crate::error::KernelErrorCode;
use crate::state_machine::CIRCUIT_FSM;

/// Circuit breaker state aligned 1:1 with `os_abi::CIRCUIT_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CircuitState {
    #[default]
    Closed = SVC_CIRCUIT_CLOSED,
    Open = SVC_CIRCUIT_OPEN,
    HalfOpen = SVC_CIRCUIT_HALF_OPEN,
    Quarantined = SVC_CIRCUIT_QUARANTINED,
}

/// Actionable outcome emitted when recording a fault against a `CircuitBreakerCell`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitFaultOutcome {
    /// Failure counted, but threshold not yet reached; subsystem stays `Closed`.
    RemainedClosed { consecutive_failures: u8 },
    /// Circuit tripped to `Open` with deterministic jittered backoff deadline.
    TrippedOpen {
        trip_count: u8,
        backoff_ticks: u64,
        retry_at_tick: u64,
    },
    /// Repeated trips exceeded `quarantine_trip_limit`; permanently isolated until operator reset.
    EnteredQuarantine { trip_count: u8 },
}

/// Declarative per-unit backoff, tripping, and quarantine policy (pure integer ticks, 0 FP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerPolicy {
    pub failure_threshold: u8,
    pub cooldown_base_ticks: u64,
    pub cooldown_max_ticks: u64,
    pub backoff_shift_max: u8,
    pub jitter_pct: u8,
    pub half_open_success_threshold: u8,
    pub quarantine_trip_limit: u8,
    pub success_reset_ticks: u64,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl CircuitBreakerPolicy {
    /// Standard production policy for services and isolated hardware drivers.
    pub const STANDARD: Self = Self {
        failure_threshold: SVC_DEFAULT_CB_FAILURE_THRESHOLD,
        cooldown_base_ticks: SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS,
        cooldown_max_ticks: SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS,
        backoff_shift_max: SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX,
        jitter_pct: SVC_DEFAULT_CB_JITTER_PCT,
        half_open_success_threshold: SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES,
        quarantine_trip_limit: 0, // 0 = no permanent quarantine (preserves unlimited Open/HalfOpen retry when opted out)
        success_reset_ticks: SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
    };

    /// Strict hardware driver policy that permanently quarantines after `SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT` trips.
    pub const STRICT_DRIVER: Self = Self {
        quarantine_trip_limit: SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT,
        ..Self::STANDARD
    };

    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.failure_threshold == 0
            || self.cooldown_base_ticks == 0
            || self.cooldown_max_ticks < self.cooldown_base_ticks
            || self.jitter_pct > 50
            || self.half_open_success_threshold == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Compute deterministic jittered exponential backoff delay in monotonic ticks (0 FP, 0 alloc).
    #[must_use]
    pub const fn backoff_delay_ticks(&self, trip_count: u8, entropy_seed: u64) -> u64 {
        let shift = if trip_count == 0 {
            0
        } else {
            let exponent = trip_count.saturating_sub(1);
            if exponent > self.backoff_shift_max {
                self.backoff_shift_max
            } else {
                exponent
            }
        };
        let scaled = match self.cooldown_base_ticks.checked_shl(shift as u32) {
            Some(val) => val,
            None => u64::MAX,
        };
        let capped = if scaled > self.cooldown_max_ticks {
            self.cooldown_max_ticks
        } else {
            scaled
        };
        if self.jitter_pct == 0 {
            return capped;
        }
        let max_jitter = capped.saturating_mul(self.jitter_pct as u64) / 100;
        if max_jitter == 0 {
            return capped;
        }
        let span = max_jitter.saturating_mul(2).saturating_add(1);
        let mixed = entropy_seed
            .wrapping_mul(HASH_SPLITMIX64_GAMMA)
            .rotate_left(17);
        let offset = mixed % span;
        let low = capped.saturating_sub(max_jitter);
        let result = low.saturating_add(offset);
        if result == 0 { 1 } else { result }
    }
}

/// 64-byte cache-line-aligned, `.bss`-safe zero-heap circuit breaker cell guarded by `CIRCUIT_FSM`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerCell {
    state: CircuitState,
    consecutive_failures: u8,
    half_open_successes: u8,
    trip_count: u8,
    last_fault_code: u16,
    reserved0: u16,
    open_until_tick: u64,
    healthy_since_tick: u64,
    total_faults: u64,
    total_recoveries: u64,
    reserved_tail: [u64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<CircuitBreakerCell>() == 64);
    assert!(core::mem::align_of::<CircuitBreakerCell>() == 64);
};

impl Default for CircuitBreakerCell {
    fn default() -> Self {
        Self::new()
    }
}

impl CircuitBreakerCell {
    /// All-zero constructor safe for static `SHT_NOBITS` `.bss` arrays.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            half_open_successes: 0,
            trip_count: 0,
            last_fault_code: 0,
            reserved0: 0,
            open_until_tick: 0,
            healthy_since_tick: 0,
            total_faults: 0,
            total_recoveries: 0,
            reserved_tail: [0; 3],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn state(&self) -> CircuitState {
        self.state
    }

    #[inline(always)]
    #[must_use]
    pub const fn open_until_tick(&self) -> u64 {
        self.open_until_tick
    }

    #[inline(always)]
    #[must_use]
    pub const fn trip_count(&self) -> u8 {
        self.trip_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_fault_code(&self) -> u16 {
        self.last_fault_code
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_faults(&self) -> u64 {
        self.total_faults
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_recoveries(&self) -> u64 {
        self.total_recoveries
    }

    /// Evaluate monotonic clock; transitions `Open -> HalfOpen` once cooldown has elapsed.
    pub fn poll_tick(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> CircuitState {
        if self.state == CircuitState::Open && now_tick >= self.open_until_tick {
            if CIRCUIT_FSM
                .transition(CircuitState::Open as u8, CircuitState::HalfOpen as u8)
                .is_ok()
            {
                self.state = CircuitState::HalfOpen;
                self.half_open_successes = 0;
            }
        } else if self.state == CircuitState::Closed
            && self.trip_count > 0
            && self.healthy_since_tick > 0
            && now_tick.saturating_sub(self.healthy_since_tick) >= policy.success_reset_ticks
        {
            self.trip_count = 0;
            self.healthy_since_tick = now_tick;
        }
        self.state
    }

    /// Record a fault with structured `fault_code`; returns exact state transition outcome.
    pub fn record_fault(
        &mut self,
        now_tick: u64,
        fault_code: u16,
        entropy_seed: u64,
        policy: &CircuitBreakerPolicy,
    ) -> CircuitFaultOutcome {
        self.healthy_since_tick = 0;
        self.last_fault_code = fault_code;
        self.total_faults = self.total_faults.saturating_add(1);
        if self.state == CircuitState::Quarantined {
            return CircuitFaultOutcome::EnteredQuarantine {
                trip_count: self.trip_count,
            };
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let should_trip = match self.state {
            CircuitState::Closed => self.consecutive_failures >= policy.failure_threshold,
            CircuitState::HalfOpen => true,
            CircuitState::Open | CircuitState::Quarantined => false,
        };
        if !should_trip {
            return CircuitFaultOutcome::RemainedClosed {
                consecutive_failures: self.consecutive_failures,
            };
        }
        let next_trips = self.trip_count.saturating_add(1);
        if policy.quarantine_trip_limit > 0
            && next_trips >= policy.quarantine_trip_limit
            && CIRCUIT_FSM
                .transition(self.state as u8, CircuitState::Quarantined as u8)
                .is_ok()
        {
            self.state = CircuitState::Quarantined;
            self.trip_count = next_trips;
            self.half_open_successes = 0;
            return CircuitFaultOutcome::EnteredQuarantine {
                trip_count: self.trip_count,
            };
        }
        if CIRCUIT_FSM
            .transition(self.state as u8, CircuitState::Open as u8)
            .is_ok()
        {
            self.state = CircuitState::Open;
            self.trip_count = next_trips;
            let delay = policy.backoff_delay_ticks(self.trip_count, entropy_seed);
            self.open_until_tick = now_tick.saturating_add(delay);
            self.half_open_successes = 0;
            return CircuitFaultOutcome::TrippedOpen {
                trip_count: self.trip_count,
                backoff_ticks: delay,
                retry_at_tick: self.open_until_tick,
            };
        }
        CircuitFaultOutcome::RemainedClosed {
            consecutive_failures: self.consecutive_failures,
        }
    }

    /// Record a crash/fault (legacy supervisor signature delegating to `record_fault`).
    pub fn record_failure(
        &mut self,
        now_tick: u64,
        entropy_seed: u64,
        policy: &CircuitBreakerPolicy,
    ) -> CircuitState {
        let _ = self.record_fault(now_tick, 0, entropy_seed, policy);
        self.state
    }

    /// Record a healthy heartbeat or successful probe; closes `HalfOpen -> Closed` on threshold.
    pub fn record_success(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> CircuitState {
        if self.state == CircuitState::Quarantined {
            return CircuitState::Quarantined;
        }
        self.consecutive_failures = 0;
        if self.state == CircuitState::HalfOpen {
            self.half_open_successes = self.half_open_successes.saturating_add(1);
            if self.half_open_successes >= policy.half_open_success_threshold
                && CIRCUIT_FSM
                    .transition(CircuitState::HalfOpen as u8, CircuitState::Closed as u8)
                    .is_ok()
            {
                self.state = CircuitState::Closed;
                self.healthy_since_tick = now_tick;
                self.total_recoveries = self.total_recoveries.saturating_add(1);
            }
        } else if self.state == CircuitState::Closed && self.healthy_since_tick == 0 {
            self.healthy_since_tick = now_tick;
        }
        self.state
    }

    /// Explicit operator/governance rescue reset out of `Quarantined` back to `Closed`.
    pub fn operator_reset(&mut self, now_tick: u64) -> Result<(), KernelErrorCode> {
        if self.state == CircuitState::Quarantined {
            CIRCUIT_FSM.transition(CircuitState::Quarantined as u8, CircuitState::Closed as u8)?;
        }
        self.state = CircuitState::Closed;
        self.consecutive_failures = 0;
        self.half_open_successes = 0;
        self.trip_count = 0;
        self.open_until_tick = 0;
        self.healthy_since_tick = now_tick;
        Ok(())
    }

    /// Returns `true` iff execution/dispatch is permitted in the current state (`Closed`/`HalfOpen`).
    #[inline(always)]
    #[must_use]
    pub const fn allows_execution(&self) -> bool {
        matches!(self.state, CircuitState::Closed | CircuitState::HalfOpen)
    }

    /// Evaluate clock and return `true` iff dispatch is allowed at `now_tick`.
    #[inline]
    pub fn allow_dispatch(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> bool {
        let _ = self.poll_tick(now_tick, policy);
        self.allows_execution()
    }
}
