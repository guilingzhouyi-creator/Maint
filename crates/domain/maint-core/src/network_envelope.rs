//! OS-agnostic statistical network probe envelope backed by `DdSketch`, `EwmaTracker`, and `CusumDetector`.

use crate::error::Result;
use crate::math::round_n;
use crate::store::RollingStore;
use crate::{OutPaths, UtcTimestamp, now_iso_utc, parse_rfc3339};
use maint_primitives::stats::{CusumDetector, DdSketch, EwmaTracker};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Relative dataset filename under `<out_dir>/analytics/`.
pub const FILE_NETWORK_ENVELOPE_JSONL: &str = "network-envelope.jsonl";
/// Maximum bounded rows retained in `network-envelope.jsonl`.
pub const MAX_NETWORK_ENVELOPE_ROWS: usize = 2_000;

/// Single probe latency & availability sample persisted to `<out_dir>/analytics/network-envelope.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProbeSample {
    pub ts_utc: String,
    pub target_id: String,
    pub probe_kind: String,
    pub ok: bool,
    pub elapsed_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// Statistical latency and change-point envelope for a single network target.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTargetEnvelope {
    pub target_id: String,
    pub probe_kind: String,
    pub sample_count: u64,
    pub ok_count: u64,
    pub error_count: u64,
    pub timeout_count: u64,
    pub availability_pct: f64,
    pub last_ms: f64,
    pub ewma_ms: f64,
    pub jitter_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f64>,
    pub cusum_drift_alerts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sampled_utc: Option<String>,
}

/// Aggregated network probe envelope summary across all observed targets in a time window.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProbeEnvelopeSummary {
    pub total_samples: u64,
    pub ok_samples: u64,
    pub error_samples: u64,
    pub timeout_samples: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f64>,
    pub cusum_drift_alerts: u64,
    #[serde(default)]
    pub targets: Vec<NetworkTargetEnvelope>,
    #[serde(skip)]
    pub raw_latency_samples: Vec<(f64, Option<String>)>,
}

/// Resolve `<out_dir>/analytics/network-envelope.jsonl`.
#[must_use]
pub fn network_envelope_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir)
        .analytics_dir()
        .join(FILE_NETWORK_ENVELOPE_JSONL)
}

/// Append a bounded redacted probe sample to `<out_dir>/analytics/network-envelope.jsonl`.
pub fn append_network_probe_sample(out_dir: &Path, mut sample: NetworkProbeSample) -> Result<()> {
    if sample.ts_utc.trim().is_empty() {
        sample.ts_utc = now_iso_utc();
    }
    sample.target_id = crate::redaction::redact_text_cow(&sample.target_id).into_owned();
    if let Some(ref err) = sample.error_code {
        sample.error_code = Some(crate::redaction::redact_text_cow(err).into_owned());
    }
    if !sample.elapsed_ms.is_finite() || sample.elapsed_ms < 0.0 {
        sample.elapsed_ms = 0.0;
    }
    let path = network_envelope_path(out_dir);
    let store = RollingStore::<NetworkProbeSample>::new(&path, MAX_NETWORK_ENVELOPE_ROWS);
    let _ = store.append_serialized_capped(&sample)?;
    Ok(())
}

struct TargetAcc {
    probe_kind: String,
    sample_count: u64,
    ok_count: u64,
    error_count: u64,
    timeout_count: u64,
    last_ms: f64,
    sketch: DdSketch,
    ewma: EwmaTracker,
    cusum: CusumDetector,
    cusum_alerts: u64,
    last_error_code: Option<String>,
    last_sampled_utc: Option<String>,
}

impl TargetAcc {
    fn new(probe_kind: String) -> Self {
        Self {
            probe_kind,
            sample_count: 0,
            ok_count: 0,
            error_count: 0,
            timeout_count: 0,
            last_ms: 0.0,
            sketch: DdSketch::default(),
            ewma: EwmaTracker::new(0.25),
            cusum: CusumDetector::new(5, 0.5, 4.0),
            cusum_alerts: 0,
            last_error_code: None,
            last_sampled_utc: None,
        }
    }

    fn observe(&mut self, s: &NetworkProbeSample) {
        self.sample_count = self.sample_count.saturating_add(1);
        self.last_sampled_utc = Some(s.ts_utc.clone());
        if s.ok {
            self.ok_count = self.ok_count.saturating_add(1);
        } else {
            self.error_count = self.error_count.saturating_add(1);
            let is_timeout = s
                .error_code
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("timeout"));
            if is_timeout {
                self.timeout_count = self.timeout_count.saturating_add(1);
            }
            if let Some(ref e) = s.error_code {
                self.last_error_code = Some(e.clone());
            }
        }
        if s.elapsed_ms.is_finite() && s.elapsed_ms >= 0.0 {
            self.last_ms = s.elapsed_ms;
            self.sketch.add(s.elapsed_ms);
            let _ = self.ewma.observe(s.elapsed_ms);
            if self.cusum.observe(s.elapsed_ms).is_some() {
                self.cusum_alerts = self.cusum_alerts.saturating_add(1);
            }
        }
    }

    fn finish(self, target_id: String) -> NetworkTargetEnvelope {
        let availability_pct = if self.sample_count > 0 {
            round_n(
                (self.ok_count as f64) * 100.0 / (self.sample_count as f64),
                2,
            )
        } else {
            0.0
        };
        NetworkTargetEnvelope {
            target_id,
            probe_kind: self.probe_kind,
            sample_count: self.sample_count,
            ok_count: self.ok_count,
            error_count: self.error_count,
            timeout_count: self.timeout_count,
            availability_pct,
            last_ms: round_n(self.last_ms, 2),
            ewma_ms: round_n(self.ewma.mean().unwrap_or(0.0), 2),
            jitter_ms: round_n(self.ewma.std_dev(), 2),
            p50_ms: self.sketch.quantile(0.50).map(|v| round_n(v, 2)),
            p95_ms: self.sketch.quantile(0.95).map(|v| round_n(v, 2)),
            p99_ms: self.sketch.quantile(0.99).map(|v| round_n(v, 2)),
            cusum_drift_alerts: self.cusum_alerts,
            last_error_code: self.last_error_code,
            last_sampled_utc: self.last_sampled_utc,
        }
    }
}

/// Pure read-only statistical aggregation over `<out_dir>/analytics/network-envelope.jsonl`.
#[must_use]
pub fn summarize_network_probe_envelope(
    out_dir: &Path,
    from_utc: Option<UtcTimestamp>,
    to_utc: Option<UtcTimestamp>,
) -> NetworkProbeEnvelopeSummary {
    let path = network_envelope_path(out_dir);
    let Ok(file) = File::open(&path) else {
        return NetworkProbeEnvelopeSummary::default();
    };
    let reader = BufReader::new(file);
    let mut by_target: BTreeMap<(String, String), TargetAcc> = BTreeMap::new();
    let mut global_sketch = DdSketch::default();
    let mut total_samples = 0u64;
    let mut ok_samples = 0u64;
    let mut error_samples = 0u64;
    let mut timeout_samples = 0u64;
    let mut raw_latency_samples: Vec<(f64, Option<String>)> = Vec::new();

    for line in reader.lines().map_while(std::result::Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(sample) = crate::from_json_bytes::<NetworkProbeSample>(trimmed.as_bytes()) else {
            continue;
        };
        if (from_utc.is_some() || to_utc.is_some())
            && let Some(ts) = parse_rfc3339(&sample.ts_utc)
            && (from_utc.is_some_and(|lo| ts < lo) || to_utc.is_some_and(|hi| ts > hi))
        {
            continue;
        }
        total_samples = total_samples.saturating_add(1);
        if sample.ok {
            ok_samples = ok_samples.saturating_add(1);
        } else {
            error_samples = error_samples.saturating_add(1);
            if sample
                .error_code
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("timeout"))
            {
                timeout_samples = timeout_samples.saturating_add(1);
            }
        }
        if sample.elapsed_ms.is_finite() && sample.elapsed_ms >= 0.0 {
            global_sketch.add(sample.elapsed_ms);
            if raw_latency_samples.len() < 512 {
                raw_latency_samples.push((sample.elapsed_ms, sample.trace_id.clone()));
            }
        }
        let key = (sample.target_id.clone(), sample.probe_kind.clone());
        by_target
            .entry(key)
            .or_insert_with(|| TargetAcc::new(sample.probe_kind.clone()))
            .observe(&sample);
    }

    let mut targets = Vec::with_capacity(by_target.len());
    let mut cusum_drift_alerts = 0u64;
    for ((target_id, _), acc) in by_target {
        cusum_drift_alerts = cusum_drift_alerts.saturating_add(acc.cusum_alerts);
        targets.push(acc.finish(target_id));
    }
    let availability_pct = (total_samples > 0)
        .then(|| round_n((ok_samples as f64) * 100.0 / (total_samples as f64), 2));

    NetworkProbeEnvelopeSummary {
        total_samples,
        ok_samples,
        error_samples,
        timeout_samples,
        availability_pct,
        p50_ms: global_sketch.quantile(0.50).map(|v| round_n(v, 2)),
        p95_ms: global_sketch.quantile(0.95).map(|v| round_n(v, 2)),
        p99_ms: global_sketch.quantile(0.99).map(|v| round_n(v, 2)),
        cusum_drift_alerts,
        targets,
        raw_latency_samples,
    }
}
