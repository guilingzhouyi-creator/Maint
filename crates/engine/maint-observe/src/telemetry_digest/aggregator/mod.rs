pub mod ai;
pub mod audit;
pub mod insights;
pub mod mem;
pub mod storage;

use super::types::{
    CurvePoint, CurveSummaryStats, DigestArtifactRefs, DigestDomains, DigestKpis,
    DigestWindowQuery, MaintTelemetryDigestV1,
};
use super::window::{ComputedWindowBounds, resolve_digest_window};
use ai::aggregate_ai_domain;
use audit::aggregate_audit_history;
use insights::synthesize_insights;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::{OutPaths, UtcTimestamp, now_iso_utc};
use mem::aggregate_memory_and_cache;
use std::path::Path;
use storage::aggregate_storage_and_reclaim;

pub(super) fn short_bucket_label(bucket_key: &str, bucket_kind: &str) -> String {
    if bucket_kind == "hour" {
        bucket_key
            .get(5..16)
            .unwrap_or(bucket_key)
            .replace('T', " ")
    } else {
        bucket_key.get(5..10).unwrap_or(bucket_key).to_owned()
    }
}

pub(super) fn delta_pct(cur: f64, prev: f64) -> Option<f64> {
    if prev.abs() < 1e-6 {
        None
    } else {
        Some(round_n((cur - prev) / prev.abs() * 100.0, 1))
    }
}

pub(super) fn summarize_series(
    points: &[CurvePoint],
    total_mode: bool,
    prev_total: Option<f64>,
    prev_mean: Option<f64>,
) -> CurveSummaryStats {
    let mut cnt = 0usize;
    let mut sum = 0.0_f64;
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut latest = None;
    let mut sketch = maint_core::DdSketch::default();
    for p in points {
        if let Some(v) = p.value {
            cnt += 1;
            sum += v;
            min_v = min_v.min(v);
            max_v = max_v.max(v);
            latest = Some(v);
            sketch.add(v);
        }
    }
    if cnt == 0 {
        return CurveSummaryStats {
            prev_total,
            prev_mean,
            ..Default::default()
        };
    }
    let mean = round_n(sum / cnt as f64, 4);
    let p95 = (cnt >= 3)
        .then(|| sketch.quantile(0.95).map(|v| round_n(v, 4)))
        .flatten();
    let min_r = round_n(min_v, 4);
    let max_r = round_n(max_v, 4);
    let latest_r = latest.map(|v| round_n(v, 4));
    let tot = total_mode.then(|| round_n(sum, 4));
    let delta = if total_mode {
        prev_total.and_then(|pt| delta_pct(sum, pt))
    } else {
        prev_mean.and_then(|pm| delta_pct(mean, pm))
    };
    CurveSummaryStats {
        min: Some(min_r),
        max: Some(max_r),
        mean: Some(mean),
        p95,
        latest: latest_r,
        total: tot,
        prev_total: prev_total.map(|v| round_n(v, 4)),
        prev_mean: prev_mean.map(|v| round_n(v, 4)),
        delta_pct_vs_prev: delta,
    }
}

/// O(1) arithmetic timestamp-to-bucket index eliminating per-sample `String` allocation and `HashMap` lookup.
#[doc(hidden)]
pub struct DenseBucketIndex {
    tz_secs: i64,
    step_secs: i64,
    first_unit: i64,
    len: usize,
}

impl DenseBucketIndex {
    pub fn from_window(win: &ComputedWindowBounds) -> Self {
        let step_secs = if win.bucket_kind == "hour" {
            3600
        } else {
            86_400
        };
        let tz_secs = i64::from(win.tz_offset_minutes) * 60;
        let first_unit = (win.from_utc.timestamp() + tz_secs).div_euclid(step_secs);
        Self {
            tz_secs,
            step_secs,
            first_unit,
            len: win.resolved.bucket_keys.len(),
        }
    }

    #[inline]
    pub fn index_of(&self, dt: UtcTimestamp) -> Option<usize> {
        let unit = (dt.timestamp() + self.tz_secs).div_euclid(self.step_secs);
        let rel = unit - self.first_unit;
        if rel < 0 {
            return None;
        }
        let idx = rel as usize;
        (idx < self.len).then_some(idx)
    }
}

/// Aggregate storage reclaim, memory/file cache, audit constraints, and AI sessions/token ledger across `[from, to]`.
pub fn compute_telemetry_digest(
    out_dir: &Path,
    main_dir: &Path,
    query: &DigestWindowQuery,
    now_override: Option<UtcTimestamp>,
) -> Result<MaintTelemetryDigestV1> {
    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    let obs = maint_core::cached_logging_policy(main_dir);
    let now_utc = now_override.unwrap_or_else(UtcTimestamp::now);
    let win = resolve_digest_window(query, &obs.telemetry_digest, now_utc)?;
    let paths = OutPaths::new(out_dir);

    let (storage_reclaim, mut storage_curves, mem_reclaim_gib) = aggregate_storage_and_reclaim(
        out_dir,
        main_dir,
        &pol,
        obs.telemetry_digest.compare_previous_period,
        &win,
    )?;
    let (memory_file_cache, mem_curves) = aggregate_memory_and_cache(
        out_dir,
        &pol,
        obs.telemetry_digest.compare_previous_period,
        &win,
    );
    let (audit_health, audit_curves) =
        aggregate_audit_history(out_dir, &pol, &win, &mut storage_curves);
    let (ai_sessions, ai_curves) =
        aggregate_ai_domain(out_dir, &win, obs.telemetry_digest.compare_previous_period);
    let net_env = maint_core::network_envelope::summarize_network_probe_envelope(
        out_dir,
        Some(win.from_utc),
        Some(win.to_utc),
    );
    let network_health = super::types::DigestNetworkDomain {
        total_samples: net_env.total_samples,
        ok_samples: net_env.ok_samples,
        error_samples: net_env.error_samples,
        timeout_samples: net_env.timeout_samples,
        availability_pct: net_env.availability_pct,
        p50_ms: net_env.p50_ms,
        p95_ms: net_env.p95_ms,
        p99_ms: net_env.p99_ms,
        cusum_drift_alerts: net_env.cusum_drift_alerts,
        targets: net_env.targets,
        raw_latency_samples: net_env.raw_latency_samples,
    };

    let mut curves = Vec::new();
    curves.extend(storage_curves);
    curves.extend(mem_curves);
    curves.extend(audit_curves);
    curves.extend(ai_curves);

    let kpis = DigestKpis {
        storage_reclaimed_gib: storage_reclaim.reclaimed_gib,
        storage_delta_pct: storage_reclaim.delta_pct,
        lzx_saved_gib: storage_reclaim.lzx_saved_gib,
        mem_vram_reclaimed_gib: mem_reclaim_gib,
        avg_copy_hit_pct: memory_file_cache.avg_copy_hit_pct,
        audit_healthy_pct: audit_health.healthy_rate_pct,
        ai_requests: ai_sessions.requests,
        ai_cache_hit_pct: ai_sessions.cache_hit_pct,
        ai_cost_usd: ai_sessions.cost_usd,
        ai_cost_delta_pct: ai_sessions.cost_delta_pct,
    };

    let insights = synthesize_insights(
        &storage_reclaim,
        &memory_file_cache,
        &audit_health,
        &ai_sessions,
        &curves,
    );

    Ok(MaintTelemetryDigestV1 {
        schema_version: "1.0".to_owned(),
        generated_at_utc: now_iso_utc(),
        window: win.resolved,
        kpis,
        domains: DigestDomains {
            storage_reclaim,
            memory_file_cache,
            audit_health,
            ai_sessions,
            network_health,
        },
        curves,
        insights,
        artifacts: DigestArtifactRefs {
            json: paths.telemetry_digest_latest_json().display().to_string(),
            openmetrics: paths.telemetry_openmetrics_prom().display().to_string(),
            otlp_json: paths.telemetry_otlp_latest_json().display().to_string(),
            history_jsonl: paths.telemetry_digest_history_jsonl().display().to_string(),
        },
    })
}
