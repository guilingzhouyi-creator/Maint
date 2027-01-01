//! Adaptive statistical sampler for `os-bench` Schema v2:
//! - Calibrates batch iterations so every measurement window spans `>= 50 µs` (eliminating timer
//!   quantization noise on Windows QPC and Linux TSC).
//! - Runs 31 rounds for fast single-threaded paths (15 rounds for heavy/multi-thread >= 2 ms batches),
//!   computing sorted `p50`, `p95`, `p99`, and `iqr_ratio = (p75 - p25) / p50`.

use std::time::Instant;

use crate::alloc_counter::{begin_zero_alloc_window, end_zero_alloc_window};
use crate::envelope::MetricSample;

const MIN_WINDOW_NS: u128 = 50_000;
const HEAVY_BATCH_NS: u128 = 2_000_000;
const FAST_ROUNDS: usize = 31;
const HEAVY_ROUNDS: usize = 15;

#[inline]
pub(crate) fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `RDTSC` is universally supported on x86_64 and has no memory side effects.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

pub(crate) fn measure_adaptive_rounds<F>(
    name: &'static str,
    base_iters: u64,
    target_max_ns: f64,
    mut body: F,
) -> MetricSample
where
    F: FnMut(u64) -> (u64, u64),
{
    let warm_iters = (base_iters / 8).max(1);
    let t_warm = Instant::now();
    let _ = body(warm_iters);
    let warm_ns = t_warm.elapsed().as_nanos().max(1);

    // Estimate full batch duration at `base_iters` and scale up only if below 50 µs minimum window.
    let est_batch_ns = (warm_ns.saturating_mul(u128::from(base_iters))) / u128::from(warm_iters);
    let eff_iters = if est_batch_ns < MIN_WINDOW_NS {
        let scale = MIN_WINDOW_NS.div_ceil(est_batch_ns.max(1)).min(16) as u64;
        base_iters.saturating_mul(scale.max(1))
    } else {
        base_iters
    };

    let rounds = if est_batch_ns >= HEAVY_BATCH_NS {
        HEAVY_ROUNDS
    } else {
        FAST_ROUNDS
    };

    let mut samples = [0.0f64; FAST_ROUNDS];
    let mut cycles_samples = [0.0f64; FAST_ROUNDS];
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut total_allocs = 0u64;
    for r in 0..rounds {
        begin_zero_alloc_window();
        let c0 = read_tsc();
        let t0 = Instant::now();
        let (ok, err) = body(eff_iters);
        let dt = t0.elapsed().as_nanos() as f64;
        let dc = read_tsc().wrapping_sub(c0) as f64;
        let allocs = end_zero_alloc_window();
        samples[r] = dt / (eff_iters as f64);
        cycles_samples[r] = dc / (eff_iters as f64);
        total_ok += ok;
        total_err += err;
        total_allocs += allocs;
    }

    let slice = &mut samples[..rounds];
    slice.sort_by(f64::total_cmp);
    let cyc_slice = &mut cycles_samples[..rounds];
    cyc_slice.sort_by(f64::total_cmp);
    let p25 = slice[rounds / 4];
    let p50 = slice[rounds / 2];
    let p75 = slice[(rounds * 3) / 4];
    let p95 = slice[((rounds * 95) / 100).min(rounds - 1)];
    let p99 = slice[rounds - 1];
    let iqr_ratio = (p75 - p25) / p50.max(0.01);

    let mut abs_devs = [0.0f64; FAST_ROUNDS];
    for i in 0..rounds {
        abs_devs[i] = (slice[i] - p50).abs();
    }
    let dev_slice = &mut abs_devs[..rounds];
    dev_slice.sort_by(f64::total_cmp);
    let mad_ns = dev_slice[rounds / 2];

    MetricSample {
        name,
        p50_ns: p50,
        p95_ns: p95,
        p99_ns: p99,
        mad_ns,
        cycles_per_op: cyc_slice[rounds / 2],
        iqr_ratio,
        ok_count: total_ok,
        err_count: total_err,
        alloc_calls: total_allocs,
        target_max_ns,
    }
}
