//! Pure read-only telemetry digest report builder, TTL memory cache, and structured agent summary (zero disk writes, zero Markdown).

use super::aggregator::compute_telemetry_digest;
use super::types::{BuiltTelemetryDigest, DigestWindowQuery, MaintTelemetryDigestV1};
use maint_core::error::Result;
use maint_core::{FastHashMap, OutPaths, UtcTimestamp};
use serde_json::Value;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct CachedDigestEntry {
    stat_sig: u128,
    cached_at: Instant,
    built: std::sync::Arc<BuiltTelemetryDigest>,
}

static DIGEST_REPORT_CACHE: OnceLock<Mutex<FastHashMap<String, CachedDigestEntry>>> =
    OnceLock::new();

pub(crate) fn shrink_digest_report_cache() -> usize {
    let Some(lock) = DIGEST_REPORT_CACHE.get() else {
        return 0;
    };
    let Ok(mut g) = lock.lock() else {
        return 0;
    };
    let before = g.len();
    g.retain(|_, v| v.cached_at.elapsed().as_secs() < 60);
    if g.is_empty() && before > 0 {
        g.shrink_to_fit();
    }
    before.saturating_sub(g.len())
}

/// Fast metadata-only signature of telemetry digest inputs (`O(1)` stat calls, zero body reads).
#[must_use]
pub fn digest_inputs_stat_sig(out_dir: &Path, main_dir: &Path) -> u128 {
    let paths = OutPaths::new(out_dir);
    let hp = maint_core::HomePaths::new(main_dir);
    maint_core::pool::files_stat_sig(&[
        &paths
            .analytics_dir()
            .join(maint_core::config::catalog::FILE_GC_LEDGER_JSONL),
        &paths.runtime_trend(),
        &paths.history_metrics(),
        &paths.token_analytics_latest(),
        &paths.sessions_analytics_latest(),
        &hp.policy(),
        &hp.policy_local(),
    ])
}

fn digest_cache_key(out_dir: &Path, main_dir: &Path, q: &DigestWindowQuery) -> String {
    format!(
        "{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        maint_core::config::normalize_win_path(out_dir).to_ascii_lowercase(),
        maint_core::config::normalize_win_path(main_dir).to_ascii_lowercase(),
        q.preset,
        q.days,
        q.hours,
        q.from_utc,
        q.to_utc,
        q.bucket,
        q.tz_offset_minutes,
        q.week_start_day
    )
}

/// Build an in-memory [`BuiltTelemetryDigest`] DTO (pure read-only; artifact persistence lives in `maint-ops`).
pub fn build_telemetry_digest_report(
    out_dir: &Path,
    main_dir: &Path,
    query: &DigestWindowQuery,
    now_override: Option<UtcTimestamp>,
    force_refresh: bool,
) -> Result<BuiltTelemetryDigest> {
    build_telemetry_digest_report_arc(out_dir, main_dir, query, now_override, force_refresh)
        .map(std::sync::Arc::unwrap_or_clone)
}

/// Shared `Arc`-cached variant of [`build_telemetry_digest_report`] avoiding deep clones on warm reads.
pub fn build_telemetry_digest_report_arc(
    out_dir: &Path,
    main_dir: &Path,
    query: &DigestWindowQuery,
    now_override: Option<UtcTimestamp>,
    force_refresh: bool,
) -> Result<std::sync::Arc<BuiltTelemetryDigest>> {
    let stat_sig = digest_inputs_stat_sig(out_dir, main_dir);
    let cache_key = digest_cache_key(out_dir, main_dir, query);
    if !force_refresh && now_override.is_none() {
        let map = DIGEST_REPORT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
        if let Ok(guard) = map.lock()
            && let Some(hit) = guard.get(&cache_key)
            && hit.stat_sig == stat_sig
            && hit.cached_at.elapsed().as_secs() < 10
        {
            return Ok(std::sync::Arc::clone(&hit.built));
        }
    }

    let digest = compute_telemetry_digest(out_dir, main_dir, query, now_override)?;
    let built = std::sync::Arc::new(BuiltTelemetryDigest { digest });
    if now_override.is_none() {
        let map = DIGEST_REPORT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
        if let Ok(mut guard) = map.lock() {
            if !guard.contains_key(&cache_key) && guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedDigestEntry {
                    stat_sig,
                    cached_at: Instant::now(),
                    built: std::sync::Arc::clone(&built),
                },
            );
        }
    }
    Ok(built)
}

/// Compact token-efficient JSON payload for `--agent-summary` and MCP digest summaries.
#[must_use]
pub fn format_digest_agent_summary(d: &MaintTelemetryDigestV1) -> Value {
    use serde::Serialize;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CompactCurve<'a> {
        id: &'a str,
        metric_kind: &'a str,
        unit: &'a str,
        points: usize,
        latest: Option<f64>,
        mean: Option<f64>,
        total: Option<f64>,
        delta_pct: Option<f64>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CompactWindow<'a> {
        kind: &'a str,
        label: &'a str,
        from_utc: &'a str,
        to_utc: &'a str,
        bucket_kind: &'a str,
        buckets: usize,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DigestAgentSummary<'a> {
        ok: bool,
        schema_version: &'a str,
        generated_at_utc: &'a str,
        window: CompactWindow<'a>,
        kpis: &'a super::types::DigestKpis,
        by_volume_gib: &'a std::collections::BTreeMap<String, f64>,
        curves: Vec<CompactCurve<'a>>,
        volume_forecasts: &'a [super::types::DigestVolumeForecast],
        insights: &'a [super::types::DigestInsightItem],
        artifacts: &'a super::types::DigestArtifactRefs,
    }
    let curves_compact: Vec<CompactCurve<'_>> = d
        .curves
        .iter()
        .map(|c| CompactCurve {
            id: &c.id,
            metric_kind: &c.metric_kind,
            unit: &c.unit,
            points: c.points.len(),
            latest: c.stats.latest,
            mean: c.stats.mean,
            total: c.stats.total,
            delta_pct: c.stats.delta_pct_vs_prev,
        })
        .collect();
    let payload = DigestAgentSummary {
        ok: true,
        schema_version: &d.schema_version,
        generated_at_utc: &d.generated_at_utc,
        window: CompactWindow {
            kind: &d.window.kind,
            label: &d.window.label,
            from_utc: &d.window.from_utc,
            to_utc: &d.window.to_utc,
            bucket_kind: &d.window.bucket_kind,
            buckets: d.window.bucket_keys.len(),
        },
        kpis: &d.kpis,
        by_volume_gib: &d.domains.storage_reclaim.by_volume_gib,
        curves: curves_compact,
        volume_forecasts: &d.domains.storage_reclaim.volume_forecasts,
        insights: &d.insights,
        artifacts: &d.artifacts,
    };
    maint_core::to_json_value(payload).unwrap_or(Value::Null)
}
