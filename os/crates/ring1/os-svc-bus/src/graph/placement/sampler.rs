//! A3-sim default-OFF, bounded, aggregate-only read-only shadow sampler.
//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]`, `os-abi`-only.
//! Never stores ObjectId, GridPoint, capabilities, or payloads, and never affects dispatch.

use os_abi::error::KernelErrorCode;

use super::ALGORITHM_ID;
use super::shadow::ShadowStats;

/// Explicit sampling mode; defaults strictly to `Off`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SamplingMode {
    #[default]
    Off,
    ReadOnlyShadow,
}

/// Bounded per-window read-only sampling policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SamplingPolicy {
    pub mode: SamplingMode,
    pub window_budget: u32,
}

/// Outcome of one non-blocking sampling attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleStatus {
    Disabled,
    BudgetExhausted,
    Recorded,
    Skipped,
    Denied(KernelErrorCode),
}

/// Aggregate-only counters; contains no endpoints, coordinates, objects, caps, or payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShadowAggregate {
    pub algorithm: &'static str,
    pub sampled: u64,
    pub skipped: u64,
    pub budget_dropped: u64,
    pub denied: u64,
    pub zero_ref_cases: u64,
    pub sum_ref_units: u64,
    pub sum_best_units: u64,
    pub sum_saved_units: u64,
    pub max_saved_units: u32,
}

impl ShadowAggregate {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            algorithm: ALGORITHM_ID,
            sampled: 0,
            skipped: 0,
            budget_dropped: 0,
            denied: 0,
            zero_ref_cases: 0,
            sum_ref_units: 0,
            sum_best_units: 0,
            sum_saved_units: 0,
            max_saved_units: 0,
        }
    }
}

/// Non-blocking, default-OFF read-only Ring 1 shadow sampler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowSampler {
    mode: SamplingMode,
    remaining_budget: u32,
    aggregate: ShadowAggregate,
}

impl Default for ShadowSampler {
    fn default() -> Self {
        Self::new_off()
    }
}

impl ShadowSampler {
    #[must_use]
    pub const fn new_off() -> Self {
        Self {
            mode: SamplingMode::Off,
            remaining_budget: 0,
            aggregate: ShadowAggregate::empty(),
        }
    }

    #[must_use]
    pub const fn with_policy(policy: SamplingPolicy) -> Self {
        Self {
            mode: policy.mode,
            remaining_budget: policy.window_budget,
            aggregate: ShadowAggregate::empty(),
        }
    }

    pub fn set_policy(&mut self, policy: SamplingPolicy) {
        self.mode = policy.mode;
        self.remaining_budget = policy.window_budget;
    }

    pub fn reset_window_budget(&mut self, budget: u32) {
        self.remaining_budget = budget;
    }

    #[must_use]
    pub const fn mode(&self) -> SamplingMode {
        self.mode
    }

    #[must_use]
    pub const fn remaining_budget(&self) -> u32 {
        self.remaining_budget
    }

    #[must_use]
    pub const fn aggregate(&self) -> ShadowAggregate {
        self.aggregate
    }

    /// Invoke `sample_fn` only when enabled and within budget.
    /// When `Off` or budget-exhausted, `sample_fn` is never called (zero snapshot work).
    pub fn observe_with<F>(&mut self, sample_fn: F) -> SampleStatus
    where
        F: FnOnce() -> Result<Option<ShadowStats>, KernelErrorCode>,
    {
        if self.mode == SamplingMode::Off {
            return SampleStatus::Disabled;
        }
        if self.remaining_budget == 0 {
            self.aggregate.budget_dropped = self.aggregate.budget_dropped.saturating_add(1);
            return SampleStatus::BudgetExhausted;
        }
        self.remaining_budget -= 1;
        match sample_fn() {
            Ok(Some(stats)) => {
                if stats.algorithm != ALGORITHM_ID || stats.best_units > stats.reference_units {
                    self.aggregate.denied = self.aggregate.denied.saturating_add(1);
                    return SampleStatus::Denied(KernelErrorCode::InternalCorruption);
                }
                let saved = stats.reference_units - stats.best_units;
                self.aggregate.sampled = self.aggregate.sampled.saturating_add(1);
                if stats.reference_units == 0 {
                    self.aggregate.zero_ref_cases = self.aggregate.zero_ref_cases.saturating_add(1);
                }
                self.aggregate.sum_ref_units = self
                    .aggregate
                    .sum_ref_units
                    .saturating_add(u64::from(stats.reference_units));
                self.aggregate.sum_best_units = self
                    .aggregate
                    .sum_best_units
                    .saturating_add(u64::from(stats.best_units));
                self.aggregate.sum_saved_units = self
                    .aggregate
                    .sum_saved_units
                    .saturating_add(u64::from(saved));
                if saved > self.aggregate.max_saved_units {
                    self.aggregate.max_saved_units = saved;
                }
                SampleStatus::Recorded
            }
            Ok(None) => {
                self.aggregate.skipped = self.aggregate.skipped.saturating_add(1);
                SampleStatus::Skipped
            }
            Err(err) => {
                self.aggregate.denied = self.aggregate.denied.saturating_add(1);
                SampleStatus::Denied(err)
            }
        }
    }
}
