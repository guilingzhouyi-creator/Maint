//! Alternating A/B paired QEMU benchmark runner with robust median + MAD summary
//! and noise-floor-guarded verdict classification.

use std::fmt::Write as _;
use std::io;

use crate::engine::audit::{EXIT_CLEAN, escape_json_str};
use crate::modes::{ModeOutcome, ModeRunConfig, run_single_mode};

/// Exit code emitted when a paired A/B run regresses or suffers any execution/audit failure
/// (matches `os-obs diff` regression exit code `10`).
pub const EXIT_AB_REGRESSED: i32 = 10;

/// Robust summary statistics over paired A/B elapsed durations (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PairedAbStats {
    pub samples: usize,
    pub median_a_ms: u64,
    pub median_b_ms: u64,
    pub mad_a_ms: u64,
    pub mad_b_ms: u64,
    pub delta_pct: f64,
}

impl PairedAbStats {
    /// Robust noise floor (`2 * max(mad_a, mad_b)`, guaranteed `>= 1` when either MAD is non-zero).
    #[must_use]
    pub const fn noise_floor_ms(&self) -> u64 {
        let max_mad = if self.mad_a_ms >= self.mad_b_ms {
            self.mad_a_ms
        } else {
            self.mad_b_ms
        };
        if max_mad == 0 {
            0
        } else {
            let scaled = max_mad.saturating_mul(2);
            if scaled == 0 { 1 } else { scaled }
        }
    }
}

/// Verdict for a paired alternating A/B benchmark comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbVerdict {
    Improved,
    WithinTolerance,
    Regressed,
    Inconclusive,
}

impl AbVerdict {
    /// Canonical lowercase JSON and CLI verdict string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::WithinTolerance => "within_tolerance",
            Self::Regressed => "regressed",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// CLI exit code (`10` on regression; `0` on improvement, within-tolerance, or inconclusive).
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Regressed => EXIT_AB_REGRESSED,
            Self::Improved | Self::WithinTolerance | Self::Inconclusive => EXIT_CLEAN,
        }
    }
}

/// Per-run execution metrics collected for a single A or B variant invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbSampleMetrics {
    pub elapsed_ms: u64,
    pub gos1_frames: u64,
    pub audit_exit_code: i32,
    pub passed: bool,
}

impl AbSampleMetrics {
    /// Returns `true` only when mode assertions passed and `GOS1` audit exited cleanly (`0`).
    #[must_use]
    pub const fn is_clean_pass(&self) -> bool {
        self.passed && self.audit_exit_code == EXIT_CLEAN
    }
}

/// Strict alternating execution order within one A/B pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairOrder {
    /// Variant A executed first, followed by variant B.
    AB,
    /// Variant B executed first, followed by variant A.
    BA,
}

impl PairOrder {
    /// Canonical schedule token (`"A,B"` or `"B,A"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AB => "A,B",
            Self::BA => "B,A",
        }
    }

    /// Deterministic alternating schedule for zero-based pair index (`0 -> A,B`, `1 -> B,A`, ...).
    #[must_use]
    pub const fn for_pair_index(pair_index: usize) -> Self {
        if (pair_index & 1) == 0 {
            Self::AB
        } else {
            Self::BA
        }
    }
}

/// Recorded execution order and metrics for one paired A/B iteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairedAbSample {
    pub pair_index: usize,
    pub order: PairOrder,
    pub sample_a: AbSampleMetrics,
    pub sample_b: AbSampleMetrics,
}

/// Full paired alternating A/B run summary with duration/frame medians, failures, and verdict.
#[derive(Debug, Clone)]
pub struct PairedAbRunSummary {
    pub label: String,
    pub mode_id: Option<u8>,
    pub schedule: Vec<&'static str>,
    pub pairs: Vec<PairedAbSample>,
    pub duration_stats: PairedAbStats,
    pub noise_floor_ms: u64,
    pub median_gos1_frames_a: u64,
    pub median_gos1_frames_b: u64,
    pub failed_a: usize,
    pub failed_b: usize,
    pub tolerance_pct: f64,
    pub verdict: AbVerdict,
}

impl PairedAbRunSummary {
    /// Serialize the full paired A/B summary as deterministic UTF-8 JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512 + self.pairs.len() * 140);
        let tol = finite_or_zero(self.tolerance_pct);
        let delta = finite_or_zero(self.duration_stats.delta_pct);

        out.push_str("{\n");
        let _ = writeln!(out, "  \"label\": \"{}\",", escape_json_str(&self.label));
        match self.mode_id {
            Some(id) => {
                let _ = writeln!(out, "  \"mode_id\": {id},");
            }
            None => {
                out.push_str("  \"mode_id\": null,\n");
            }
        }
        let _ = writeln!(
            out,
            "  \"verdict\": \"{}\",",
            escape_json_str(self.verdict.as_str())
        );
        let _ = writeln!(out, "  \"exit_code\": {},", self.verdict.exit_code());
        let _ = writeln!(out, "  \"tolerance_pct\": {tol:.3},");
        let _ = writeln!(out, "  \"samples\": {},", self.duration_stats.samples);
        let _ = writeln!(
            out,
            "  \"median_a_ms\": {},",
            self.duration_stats.median_a_ms
        );
        let _ = writeln!(
            out,
            "  \"median_b_ms\": {},",
            self.duration_stats.median_b_ms
        );
        let _ = writeln!(out, "  \"mad_a_ms\": {},", self.duration_stats.mad_a_ms);
        let _ = writeln!(out, "  \"mad_b_ms\": {},", self.duration_stats.mad_b_ms);
        let _ = writeln!(out, "  \"noise_floor_ms\": {},", self.noise_floor_ms);
        let _ = writeln!(out, "  \"delta_pct\": {delta:.3},");
        let _ = writeln!(
            out,
            "  \"median_gos1_frames_a\": {},",
            self.median_gos1_frames_a
        );
        let _ = writeln!(
            out,
            "  \"median_gos1_frames_b\": {},",
            self.median_gos1_frames_b
        );
        let _ = writeln!(out, "  \"failed_a\": {},", self.failed_a);
        let _ = writeln!(out, "  \"failed_b\": {},", self.failed_b);

        out.push_str("  \"schedule\": [");
        for (i, token) in self.schedule.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", escape_json_str(token));
        }
        out.push_str("],\n");

        out.push_str("  \"pairs\": [");
        for (i, p) in self.pairs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "\n    {{\"pair_index\":{},\"order\":\"{}\",\"a\":{{\"elapsed_ms\":{},\"gos1_frames\":{},\"audit_exit_code\":{},\"passed\":{}}},\"b\":{{\"elapsed_ms\":{},\"gos1_frames\":{},\"audit_exit_code\":{},\"passed\":{}}}}}",
                p.pair_index,
                escape_json_str(p.order.as_str()),
                p.sample_a.elapsed_ms,
                p.sample_a.gos1_frames,
                p.sample_a.audit_exit_code,
                p.sample_a.passed,
                p.sample_b.elapsed_ms,
                p.sample_b.gos1_frames,
                p.sample_b.audit_exit_code,
                p.sample_b.passed,
            );
        }
        if !self.pairs.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }

    /// Format a concise human-readable multi-line CLI report.
    #[must_use]
    pub fn format_human(&self) -> String {
        let mut out = String::with_capacity(256);
        let delta = finite_or_zero(self.duration_stats.delta_pct);
        let tol = finite_or_zero(self.tolerance_pct);
        let _ = writeln!(
            out,
            "[bench-ab] {} verdict={} pairs={} delta={delta:+.2}% (tol=+/-{tol:.2}%)",
            self.label,
            self.verdict.as_str(),
            self.duration_stats.samples,
        );
        let _ = writeln!(
            out,
            "  duration_ms: A median={} (MAD={}) | B median={} (MAD={}) | noise_floor={}",
            self.duration_stats.median_a_ms,
            self.duration_stats.mad_a_ms,
            self.duration_stats.median_b_ms,
            self.duration_stats.mad_b_ms,
            self.noise_floor_ms,
        );
        let _ = writeln!(
            out,
            "  gos1_frames: A median={} | B median={} | failed: A={} B={}",
            self.median_gos1_frames_a, self.median_gos1_frames_b, self.failed_a, self.failed_b,
        );
        let _ = writeln!(out, "  schedule: [{}]", self.schedule.join(" -> "));
        out
    }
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

/// Classify a paired A/B comparison with honest MAD noise-floor guarding.
///
/// Any failure (`any_failed`) forces `AbVerdict::Regressed`. Non-finite `delta_pct`
/// (`NaN`, `-∞`) classifies as `Inconclusive` (`+∞` as `Regressed`), `median_a == 0`
/// with `median_b > 0` respects the MAD noise floor before marking `Regressed`, and
/// negative `tol_pct` clamps to `0.0`.
#[must_use]
pub fn classify_ab_verdict(stats: &PairedAbStats, tol_pct: f64, any_failed: bool) -> AbVerdict {
    if any_failed {
        return AbVerdict::Regressed;
    }
    if stats.samples == 0 {
        return AbVerdict::Inconclusive;
    }
    if !stats.delta_pct.is_finite() {
        return if stats.delta_pct.is_infinite() && stats.delta_pct.is_sign_positive() {
            AbVerdict::Regressed
        } else {
            AbVerdict::Inconclusive
        };
    }
    let tol = if tol_pct.is_finite() && tol_pct > 0.0 {
        tol_pct
    } else {
        0.0
    };
    let noise_floor_ms = stats.noise_floor_ms();
    if stats.median_a_ms == 0 && stats.median_b_ms > 0 {
        return if noise_floor_ms > 0 && stats.median_b_ms <= noise_floor_ms {
            AbVerdict::Inconclusive
        } else {
            AbVerdict::Regressed
        };
    }
    let abs_diff_ms = stats.median_b_ms.abs_diff(stats.median_a_ms);
    if noise_floor_ms > 0 && abs_diff_ms <= noise_floor_ms && stats.delta_pct.abs() > tol {
        return AbVerdict::Inconclusive;
    }
    if stats.delta_pct > tol {
        AbVerdict::Regressed
    } else if stats.delta_pct < -tol {
        AbVerdict::Improved
    } else {
        AbVerdict::WithinTolerance
    }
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

/// Execute alternating `(A,B), (B,A), ...` metric samplers and summarize results.
pub fn run_alternating_metrics_ab(
    label: impl Into<String>,
    mode_id: Option<u8>,
    pairs: usize,
    tol_pct: f64,
    mut run_a: impl FnMut(usize) -> AbSampleMetrics,
    mut run_b: impl FnMut(usize) -> AbSampleMetrics,
) -> PairedAbRunSummary {
    let mut records = Vec::with_capacity(pairs);
    for i in 0..pairs {
        let order = PairOrder::for_pair_index(i);
        let (sample_a, sample_b) = match order {
            PairOrder::AB => {
                let a = run_a(i);
                let b = run_b(i);
                (a, b)
            }
            PairOrder::BA => {
                let b = run_b(i);
                let a = run_a(i);
                (a, b)
            }
        };
        records.push(PairedAbSample {
            pair_index: i,
            order,
            sample_a,
            sample_b,
        });
    }
    summarize_ab_pairs(label, mode_id, records, tol_pct)
}

/// Execute a GateOS QEMU CI mode in strict alternating `(A,B), (B,A), ...` order to cancel
/// host thermal drift while checking `passed && audit_exit_code == 0` for every run.
#[must_use]
pub fn run_alternating_mode_ab(
    pairs: usize,
    mode_id: u8,
    cfg_a: &ModeRunConfig,
    cfg_b: &ModeRunConfig,
    tol_pct: f64,
) -> PairedAbRunSummary {
    run_alternating_metrics_ab(
        format!("mode-{mode_id}"),
        Some(mode_id),
        pairs,
        tol_pct,
        |_| sample_from_outcome(&run_single_mode(cfg_a, mode_id)),
        |_| sample_from_outcome(&run_single_mode(cfg_b, mode_id)),
    )
}

/// Summarize already-collected paired samples into a `PairedAbRunSummary`.
#[must_use]
pub fn summarize_ab_pairs(
    label: impl Into<String>,
    mode_id: Option<u8>,
    pairs: Vec<PairedAbSample>,
    tol_pct: f64,
) -> PairedAbRunSummary {
    let n = pairs.len();
    let mut a_ms = Vec::with_capacity(n);
    let mut b_ms = Vec::with_capacity(n);
    let mut frames_a = Vec::with_capacity(n);
    let mut frames_b = Vec::with_capacity(n);
    let mut schedule = Vec::with_capacity(n);
    let mut failed_a = 0usize;
    let mut failed_b = 0usize;

    for pair in &pairs {
        a_ms.push(pair.sample_a.elapsed_ms);
        b_ms.push(pair.sample_b.elapsed_ms);
        frames_a.push(pair.sample_a.gos1_frames);
        frames_b.push(pair.sample_b.gos1_frames);
        schedule.push(pair.order.as_str());
        if !pair.sample_a.is_clean_pass() {
            failed_a += 1;
        }
        if !pair.sample_b.is_clean_pass() {
            failed_b += 1;
        }
    }

    let duration_stats = compute_ab_stats(&a_ms, &b_ms);
    let noise_floor_ms = duration_stats.noise_floor_ms();
    let (median_gos1_frames_a, _) = median_and_mad(&frames_a);
    let (median_gos1_frames_b, _) = median_and_mad(&frames_b);
    let clean_tol = if tol_pct.is_finite() && tol_pct > 0.0 {
        tol_pct
    } else {
        0.0
    };
    let any_failed = failed_a > 0 || failed_b > 0;
    let verdict = classify_ab_verdict(&duration_stats, clean_tol, any_failed);

    PairedAbRunSummary {
        label: label.into(),
        mode_id,
        schedule,
        pairs,
        duration_stats,
        noise_floor_ms,
        median_gos1_frames_a,
        median_gos1_frames_b,
        failed_a,
        failed_b,
        tolerance_pct: clean_tol,
        verdict,
    }
}

/// Build a deterministic offline `PairedAbRunSummary` from pre-recorded A/B duration slices.
#[must_use]
pub fn summarize_offline_samples(
    label: impl Into<String>,
    a_ms: &[u64],
    b_ms: &[u64],
    tol_pct: f64,
) -> PairedAbRunSummary {
    let n = a_ms.len().min(b_ms.len());
    let mut pairs = Vec::with_capacity(n);
    for i in 0..n {
        pairs.push(PairedAbSample {
            pair_index: i,
            order: PairOrder::for_pair_index(i),
            sample_a: AbSampleMetrics {
                elapsed_ms: a_ms[i],
                gos1_frames: 0,
                audit_exit_code: EXIT_CLEAN,
                passed: true,
            },
            sample_b: AbSampleMetrics {
                elapsed_ms: b_ms[i],
                gos1_frames: 0,
                audit_exit_code: EXIT_CLEAN,
                passed: true,
            },
        });
    }
    summarize_ab_pairs(label, None, pairs, tol_pct)
}

/// Parse a non-empty comma-separated list of unsigned millisecond samples (`"100,102,99"`).
pub fn parse_u64_csv(raw: &str) -> io::Result<Vec<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sample list must not be empty",
        ));
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        let val = token.parse::<u64>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid u64 sample `{token}`"),
            )
        })?;
        out.push(val);
    }
    Ok(out)
}

/// Parse and validate a paired offline sample invocation (`--samples-a`, `--samples-b`).
pub fn parse_offline_sample_pair(raw_a: &str, raw_b: &str) -> io::Result<(Vec<u64>, Vec<u64>)> {
    let samples_a = parse_u64_csv(raw_a)?;
    let samples_b = parse_u64_csv(raw_b)?;
    if samples_a.len() != samples_b.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--samples-a ({}) and --samples-b ({}) must have equal lengths",
                samples_a.len(),
                samples_b.len()
            ),
        ));
    }
    Ok((samples_a, samples_b))
}

/// Parse a finite non-negative tolerance percentage (default `5.0`).
pub fn parse_tol_pct(raw: Option<&str>) -> io::Result<f64> {
    let Some(text) = raw else {
        return Ok(5.0);
    };
    let val = text.parse::<f64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --tol-pct `{text}` (expected non-negative float)"),
        )
    })?;
    if !val.is_finite() || val < 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --tol-pct `{text}` (must be finite and >= 0.0)"),
        ));
    }
    Ok(val)
}

/// Parse and validate a GateOS CI mode identifier (`1, 2, 4|5, 6..=21`, default `1`).
pub fn parse_bench_mode_id(raw: Option<&str>) -> io::Result<u8> {
    let Some(text) = raw else {
        return Ok(1);
    };
    let id = text.parse::<u8>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --mode `{text}` (expected 1..=21)"),
        )
    })?;
    if !(1..=21).contains(&id) || id == 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported --mode `{id}` (valid: 1, 2, 4|5, 6..=21)"),
        ));
    }
    Ok(id)
}

/// Parse and validate the alternating pair count (`>= 1`, default `4`).
pub fn parse_bench_pairs(raw: Option<&str>) -> io::Result<usize> {
    let Some(text) = raw else {
        return Ok(4);
    };
    let n = text.parse::<usize>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --pairs `{text}` (expected integer >= 1)"),
        )
    })?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--pairs must be >= 1",
        ));
    }
    Ok(n)
}

const fn sample_from_outcome(outcome: &ModeOutcome) -> AbSampleMetrics {
    AbSampleMetrics {
        elapsed_ms: outcome.elapsed_ms,
        gos1_frames: outcome.gos1_frames,
        audit_exit_code: outcome.audit_exit_code,
        passed: outcome.passed,
    }
}

fn median_u64(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    if (n & 1) == 1 {
        sorted[n / 2]
    } else {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        lo + (hi - lo) / 2
    }
}

fn median_and_mad(vals: &[u64]) -> (u64, u64) {
    if vals.is_empty() {
        return (0, 0);
    }
    let mut s = vals.to_vec();
    s.sort_unstable();
    let med = median_u64(&s);
    let mut devs: Vec<u64> = s.iter().map(|&v| v.abs_diff(med)).collect();
    devs.sort_unstable();
    let mad = median_u64(&devs);
    (med, mad)
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}
