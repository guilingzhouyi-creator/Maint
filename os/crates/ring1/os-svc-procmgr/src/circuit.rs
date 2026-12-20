//! Zero-allocation circuit breaker & deterministic exponential backoff (`CIRCUIT_FSM`),
//! adapted from the governance lifecycle blueprint for bare-metal Ring 1 (`#![no_std]`, 0 heap).

use os_abi::constants::{
    SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN, SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX,
    SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS, SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS,
    SVC_DEFAULT_CB_FAILURE_THRESHOLD, SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES,
    SVC_DEFAULT_CB_JITTER_PCT, SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
};
use os_abi::error::KernelErrorCode;
use os_abi::state_machine::CIRCUIT_FSM;

/// Circuit breaker state aligned 1:1 with `os_abi::CIRCUIT_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CircuitState {
    #[default]
    Closed = SVC_CIRCUIT_CLOSED,
    Open = SVC_CIRCUIT_OPEN,
    HalfOpen = SVC_CIRCUIT_HALF_OPEN,
}

/// Declarative per-unit backoff & tripping policy (pure integer ticks, zero floating point).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerPolicy {
    pub failure_threshold: u8,
    pub cooldown_base_ticks: u64,
    pub cooldown_max_ticks: u64,
    pub backoff_shift_max: u8,
    pub jitter_pct: u8,
    pub half_open_success_threshold: u8,
    pub success_reset_ticks: u64,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: SVC_DEFAULT_CB_FAILURE_THRESHOLD,
            cooldown_base_ticks: SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS,
            cooldown_max_ticks: SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS,
            backoff_shift_max: SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX,
            jitter_pct: SVC_DEFAULT_CB_JITTER_PCT,
            half_open_success_threshold: SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES,
            success_reset_ticks: SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
        }
    }
}

impl CircuitBreakerPolicy {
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
            let s = trip_count.saturating_sub(1);
            if s > self.backoff_shift_max {
                self.backoff_shift_max
            } else {
                s
            }
        };
        let scaled = match self.cooldown_base_ticks.checked_shl(shift as u32) {
            Some(v) => v,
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
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(17);
        let offset = mixed % span;
        let low = capped.saturating_sub(max_jitter);
        let result = low.saturating_add(offset);
        if result == 0 { 1 } else { result }
    }
}

/// Per-unit zero-alloc circuit breaker guarded by `os_abi::CIRCUIT_FSM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroAllocCircuitBreaker {
    state: CircuitState,
    consecutive_failures: u8,
    half_open_successes: u8,
    trip_count: u8,
    open_until_tick: u64,
    healthy_since_tick: u64,
}

impl Default for ZeroAllocCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroAllocCircuitBreaker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            half_open_successes: 0,
            trip_count: 0,
            open_until_tick: 0,
            healthy_since_tick: 0,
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

    /// Record a crash/fault; trips `Closed -> Open` on threshold or `HalfOpen -> Open` immediately.
    pub fn record_failure(
        &mut self,
        now_tick: u64,
        entropy_seed: u64,
        policy: &CircuitBreakerPolicy,
    ) -> CircuitState {
        self.healthy_since_tick = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let should_trip = match self.state {
            CircuitState::Closed => self.consecutive_failures >= policy.failure_threshold,
            CircuitState::HalfOpen => true,
            CircuitState::Open => false,
        };
        if should_trip
            && CIRCUIT_FSM
                .transition(self.state as u8, CircuitState::Open as u8)
                .is_ok()
        {
            self.state = CircuitState::Open;
            self.trip_count = self.trip_count.saturating_add(1);
            let delay = policy.backoff_delay_ticks(self.trip_count, entropy_seed);
            self.open_until_tick = now_tick.saturating_add(delay);
            self.half_open_successes = 0;
        }
        self.state
    }

    /// Record a healthy heartbeat or successful probe; closes `HalfOpen -> Closed` on threshold.
    pub fn record_success(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> CircuitState {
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
            }
        } else if self.state == CircuitState::Closed && self.healthy_since_tick == 0 {
            self.healthy_since_tick = now_tick;
        }
        self.state
    }

    /// True iff the unit is allowed to spawn/restart at `now_tick`.
    #[inline(always)]
    #[must_use]
    pub const fn allows_execution(&self) -> bool {
        !matches!(self.state, CircuitState::Open)
    }
}
