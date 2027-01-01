//! Alternating A/B paired QEMU benchmark runner with robust median + MAD summary.

use std::io;

#[derive(Debug, Clone, Copy)]
pub struct PairedAbStats {
    pub samples: usize,
    pub median_a_ms: u64,
    pub median_b_ms: u64,
    pub mad_a_ms: u64,
    pub mad_b_ms: u64,
    pub delta_pct: f64,
}

/// Compute robust median + MAD over paired alternating A/B durations (in ms).
#[must_use]
pub fn compute_ab_stats(a_ms: &[u64], b_ms: &[u64]) -> PairedAbStats {
    let n = a_ms.len().min(b_ms.len());
    let (med_a, mad_a) = median_and_mad(&a_ms[..n]);
    let (med_b, mad_b) = median_and_mad(&b_ms[..n]);
    let delta_pct = if med_a == 0 {
        0.0
    } else {
        ((med_b as f64) - (med_a as f64)) * 100.0 / (med_a as f64)
    };
    PairedAbStats {
        samples: n,
        median_a_ms: med_a,
        median_b_ms: med_b,
        mad_a_ms: mad_a,
        mad_b_ms: mad_b,
        delta_pct,
    }
}

fn median_and_mad(vals: &[u64]) -> (u64, u64) {
    if vals.is_empty() {
        return (0, 0);
    }
    let mut s = vals.to_vec();
    s.sort_unstable();
    let med = s[s.len() / 2];
    let mut devs: Vec<u64> = s.iter().map(|&v| v.abs_diff(med)).collect();
    devs.sort_unstable();
    let mad = devs[devs.len() / 2];
    (med, mad)
}

/// Run alternating A/B closures `pairs` times (`A, B, B, A, ...` to cancel thermal drift).
pub fn run_alternating_ab(
    pairs: usize,
    mut run_a: impl FnMut(usize) -> io::Result<u64>,
    mut run_b: impl FnMut(usize) -> io::Result<u64>,
) -> io::Result<PairedAbStats> {
    let mut a_samples = Vec::with_capacity(pairs);
    let mut b_samples = Vec::with_capacity(pairs);
    for i in 0..pairs {
        if (i & 1) == 0 {
            a_samples.push(run_a(i)?);
            b_samples.push(run_b(i)?);
        } else {
            b_samples.push(run_b(i)?);
            a_samples.push(run_a(i)?);
        }
    }
    Ok(compute_ab_stats(&a_samples, &b_samples))
}
