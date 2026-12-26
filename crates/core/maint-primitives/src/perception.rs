//! OS-agnostic host perception models and generalized monotonic leak-trend detector.
//!
//! All thresholds are explicitly caller/config-driven with neutral compiled defaults.
//! Zero Windows FFI, zero heap allocations in trend evaluation when using borrowed slices.

use serde::{Deserialize, Serialize};

/// Effective Windows Efficiency Mode (EcoQoS) / execution-speed throttling state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessPowerState {
    /// No execution-speed throttling active.
    Normal,
    /// Explicitly opted into execution-speed throttling (`ControlMask & StateMask & SPEED != 0`).
    ExplicitEcoQos,
    /// Throttled automatically by the OS scheduler (`StateMask & SPEED != 0`, control bit unset).
    AutoThrottled,
    /// Query denied, unsupported, or process exited before inspection.
    Unknown,
}

/// Classification of a physical storage controller service driver before issuing raw IOCTLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageDriverSafety {
    /// Controller driver is present in the caller-supplied allowlist.
    Allowed,
    /// Controller driver is known/resolved but absent from the allowlist (fail-closed).
    UnsafeBlocked,
    /// Controller driver could not be resolved reliably (fail-closed).
    Unknown,
}

/// Runtime D-state of a graphics adapter read without waking sleeping hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuPowerState {
    /// Adapter is powered on (`PowerDeviceD0`).
    ActiveD0,
    /// Adapter is in a low-power sleep state (`PowerDeviceD1..=D3`); skip invasive polling.
    LowPowerSleep,
    /// Power state unavailable or unsupported.
    Unknown,
}

/// Hybrid CPU core topology grouped by `EfficiencyClass` (performance vs efficiency cores).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HybridCpuTopology {
    pub total_cores: u32,
    pub logical_procs: u32,
    pub max_efficiency_class: u8,
    pub perf_cores: u32,
    pub efficiency_cores: u32,
}

impl HybridCpuTopology {
    /// True when the processor reports more than one efficiency class (hybrid P/E layout).
    #[inline]
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        self.max_efficiency_class > 0 && self.perf_cores > 0 && self.efficiency_cores > 0
    }
}

/// Evaluate whether a storage controller service name is permitted by a config-driven allowlist.
///
/// Fails closed (`Unknown` when missing/empty, `UnsafeBlocked` when not matched).
#[must_use]
pub fn classify_storage_driver(
    service_name: Option<&str>,
    allowlist: &[&str],
) -> StorageDriverSafety {
    let Some(raw) = service_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return StorageDriverSafety::Unknown;
    };
    if allowlist
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(raw))
    {
        StorageDriverSafety::Allowed
    } else {
        StorageDriverSafety::UnsafeBlocked
    }
}

/// Config-driven parameters for monotonic resource-leak trend detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LeakTrendPolicy {
    pub min_span_ms: u64,
    pub bucket_count: usize,
    /// Minimum OLS coefficient of determination (`R^2`) in basis points (`8000` = `0.80`).
    pub min_r_squared_bp: u32,
    /// Minimum absolute rise between the first and last bucket floors.
    pub min_rise_abs: u64,
    /// Minimum relative rise in basis points of the first bucket floor (`5000` = `50%`).
    pub min_rise_ratio_bp: u32,
}

impl Default for LeakTrendPolicy {
    fn default() -> Self {
        Self {
            min_span_ms: 600_000, // 10 minutes
            bucket_count: 5,
            min_r_squared_bp: 8_000, // R^2 >= 0.80
            min_rise_abs: 1_000,
            min_rise_ratio_bp: 5_000, // >= 50%
        }
    }
}

/// Single timestamped resource count sample (`ts_ms` monotonic or Unix epoch milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrendSample {
    pub ts_ms: u64,
    pub value: u64,
}

/// Structured result of evaluating a sample slice against [`LeakTrendPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrendVerdict {
    pub is_growing: bool,
    pub span_ms: u64,
    pub first_floor: u64,
    pub last_floor: u64,
    /// Centered OLS `R^2` expressed in basis points (`0..=10_000`), `0` if non-positive slope or degenerate.
    pub r_squared_bp: u32,
}

/// Evaluate whether an ordered (non-decreasing `ts_ms`) series exhibits a sustained monotonic leak trend.
///
/// Requires:
/// 1. Span `>= policy.min_span_ms` and no clock rollback (`ts_ms` monotonic);
/// 2. `policy.bucket_count` equal time segments, each containing at least one sample;
/// 3. Non-decreasing segment minimum (`floor`) values;
/// 4. Total floor rise `>= max(min_rise_abs, first_floor * min_rise_ratio_bp / 10_000)`;
/// 5. Positive slope and centered OLS `R^2 >= policy.min_r_squared_bp / 10_000`.
#[must_use]
pub fn evaluate_monotonic_trend(samples: &[TrendSample], policy: &LeakTrendPolicy) -> TrendVerdict {
    let buckets = policy.bucket_count;
    if buckets < 2 || samples.len() < buckets {
        return TrendVerdict::default();
    }
    let first = samples[0];
    let last = samples[samples.len() - 1];
    if last.ts_ms <= first.ts_ms {
        return TrendVerdict::default();
    }
    // Reject clock rollbacks or unsorted input deterministically.
    for pair in samples.windows(2) {
        if pair[1].ts_ms < pair[0].ts_ms {
            return TrendVerdict::default();
        }
    }
    let span_ms = last.ts_ms - first.ts_ms;
    if span_ms < policy.min_span_ms {
        return TrendVerdict::default();
    }

    let mut first_floor = 0u64;
    let mut prev_floor = 0u64;
    let mut last_floor = 0u64;
    let mut has_prev = false;
    let mut idx = 0usize;

    for b in 0..buckets {
        let mut bucket_min: Option<u64> = None;
        while idx < samples.len() {
            let rel = (samples[idx].ts_ms - first.ts_ms) as u128;
            let raw_b = (rel.saturating_mul(buckets as u128)) / (span_ms as u128);
            let sample_b = (raw_b as usize).min(buckets - 1);
            if sample_b != b {
                break;
            }
            let v = samples[idx].value;
            bucket_min = Some(bucket_min.map_or(v, |m| m.min(v)));
            idx += 1;
        }
        let Some(floor) = bucket_min else {
            return TrendVerdict {
                span_ms,
                ..TrendVerdict::default()
            };
        };
        if has_prev && floor < prev_floor {
            return TrendVerdict {
                span_ms,
                first_floor,
                last_floor: floor,
                ..TrendVerdict::default()
            };
        }
        if !has_prev {
            first_floor = floor;
            has_prev = true;
        }
        prev_floor = floor;
        last_floor = floor;
    }

    let r_squared_bp = centered_ols_r_squared_bp(samples, first.ts_ms);
    let ratio_rise = ((first_floor as u128).saturating_mul(u128::from(policy.min_rise_ratio_bp))
        / 10_000u128) as u64;
    let required_rise = policy.min_rise_abs.max(ratio_rise);
    let rise = last_floor.saturating_sub(first_floor);
    let is_growing = rise >= required_rise && r_squared_bp >= policy.min_r_squared_bp;

    TrendVerdict {
        is_growing,
        span_ms,
        first_floor,
        last_floor,
        r_squared_bp,
    }
}

fn centered_ols_r_squared_bp(samples: &[TrendSample], origin_ms: u64) -> u32 {
    let n = samples.len() as f64;
    if n < 2.0 {
        return 0;
    }
    let (mut sum_x, mut sum_y) = (0.0_f64, 0.0_f64);
    for s in samples {
        sum_x += (s.ts_ms - origin_ms) as f64;
        sum_y += s.value as f64;
    }
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;

    let (mut cov, mut var_x, mut var_y) = (0.0_f64, 0.0_f64, 0.0_f64);
    for s in samples {
        let dx = (s.ts_ms - origin_ms) as f64 - mean_x;
        let dy = s.value as f64 - mean_y;
        cov += dx * dy;
        var_x += dx * dx;
        var_y += dy * dy;
    }
    if !cov.is_finite() || !var_x.is_finite() || !var_y.is_finite() || cov <= 0.0 {
        return 0;
    }
    let denom = var_x * var_y;
    if denom <= 0.0 || !denom.is_finite() {
        return 0;
    }
    let r2 = ((cov * cov) / denom).clamp(0.0, 1.0);
    (r2 * 10_000.0) as u32
}
