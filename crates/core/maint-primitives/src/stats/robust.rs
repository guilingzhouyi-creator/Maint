//! Pure `#![no_std]` `#![forbid(unsafe_code)]` robust distribution statistics.
//!
//! Designed for noisy CI and host telemetry where mean/stddev are skewed by outliers:
//! - Linear-interpolated quantiles (`q1`, `median`, `q3`, `p95`, `p99`)
//! - Median Absolute Deviation (`MAD = median(|x_i - median(x)|)`)
//! - Interquartile Range (`IQR = q3 - q1`)
//! - Normalized robust CV (`1.4826 * MAD / median * 100`)
//! - Symmetric trimmed mean (drops outer 10% tails when `samples >= 5`)

/// Normal-consistency scale factor converting `MAD` to an asymptotic standard deviation estimate.
pub const MAD_TO_SIGMA: f64 = 1.4826;

/// Summary statistics computed over a non-empty sample set.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RobustSummary {
    pub samples: usize,
    pub min: f64,
    pub q1: f64,
    pub median: f64,
    pub q3: f64,
    pub iqr: f64,
    pub mad: f64,
    pub trimmed_mean: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    /// Normalized robust coefficient of variation (`100 * 1.4826 * MAD / median`).
    pub robust_cv_pct: f64,
}

/// Linear-interpolated quantile over an ascending-sorted slice (`p` clamped to `[0.0, 1.0]`).
#[must_use]
pub fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = super::no_std_math::floor_f64(idx) as usize;
    let hi = super::no_std_math::ceil_f64(idx) as usize;
    let lo = lo.min(sorted.len() - 1);
    let hi = hi.min(sorted.len() - 1);
    if lo == hi {
        sorted[lo]
    } else {
        let frac = idx - (lo as f64);
        sorted[lo] + frac * (sorted[hi] - sorted[lo])
    }
}

/// Compute robust summary statistics from an **ascending-sorted** non-empty slice.
///
/// Uses `scratch` (first `sorted.len()` elements) to compute `MAD` without heap allocation.
/// Returns `None` if `sorted` is empty or `scratch.len() < sorted.len()`.
#[must_use]
pub fn summarize_sorted(sorted: &[f64], scratch: &mut [f64]) -> Option<RobustSummary> {
    let n = sorted.len();
    if n == 0 || scratch.len() < n {
        return None;
    }
    let min = sorted[0];
    let max = sorted[n - 1];
    let q1 = percentile_sorted(sorted, 0.25);
    let median = percentile_sorted(sorted, 0.50);
    let q3 = percentile_sorted(sorted, 0.75);
    let p95 = percentile_sorted(sorted, 0.95);
    let p99 = percentile_sorted(sorted, 0.99);
    let iqr = (q3 - q1).max(0.0);

    let devs = &mut scratch[..n];
    for (dst, &val) in devs.iter_mut().zip(sorted.iter()) {
        *dst = (val - median).abs();
    }
    devs.sort_unstable_by(f64::total_cmp);
    let mad = percentile_sorted(devs, 0.50);

    let trim = if n >= 5 { n / 10 } else { 0 };
    let trim_count = n.saturating_sub(trim.saturating_mul(2)).max(1);
    let trimmed_slice = &sorted[trim..trim.saturating_add(trim_count).min(n)];
    let mut sum = 0.0;
    for &v in trimmed_slice {
        sum += v;
    }
    let trimmed_mean = if trimmed_slice.is_empty() {
        median
    } else {
        sum / (trimmed_slice.len() as f64)
    };

    let robust_cv_pct = if median > 0.0 && median.is_finite() && mad.is_finite() {
        ((MAD_TO_SIGMA * mad) / median) * 100.0
    } else {
        0.0
    };

    Some(RobustSummary {
        samples: n,
        min,
        q1,
        median,
        q3,
        iqr,
        mad,
        trimmed_mean,
        p95,
        p99,
        max,
        robust_cv_pct,
    })
}
