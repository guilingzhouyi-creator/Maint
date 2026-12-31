use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct DigestWindowQuery {
    pub preset: Option<String>,
    pub days: Option<f64>,
    pub hours: Option<i64>,
    #[serde(rename = "fromUtc")]
    pub from_utc: Option<String>,
    #[serde(rename = "toUtc")]
    pub to_utc: Option<String>,
    pub bucket: Option<String>,
    #[serde(rename = "tzOffsetMinutes")]
    pub tz_offset_minutes: Option<i32>,
    #[serde(rename = "weekStartDay")]
    pub week_start_day: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedDigestWindow {
    pub kind: String,
    pub label: String,
    #[serde(rename = "fromUtc")]
    pub from_utc: String,
    #[serde(rename = "toUtc")]
    pub to_utc: String,
    #[serde(rename = "prevFromUtc")]
    pub prev_from_utc: String,
    #[serde(rename = "prevToUtc")]
    pub prev_to_utc: String,
    #[serde(rename = "durationHours")]
    pub duration_hours: f64,
    #[serde(rename = "bucketKind")]
    pub bucket_kind: String,
    #[serde(rename = "tzOffsetMinutes")]
    pub tz_offset_minutes: i32,
    #[serde(rename = "bucketKeys")]
    pub bucket_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurveThreshold {
    pub label: String,
    pub value: f64,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurvePoint {
    pub bucket: String,
    pub label: String,
    pub value: Option<f64>,
    #[serde(rename = "prevValue", skip_serializing_if = "Option::is_none")]
    pub prev_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CurveSummaryStats {
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub mean: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95: Option<f64>,
    pub latest: Option<f64>,
    pub total: Option<f64>,
    #[serde(rename = "prevTotal", skip_serializing_if = "Option::is_none")]
    pub prev_total: Option<f64>,
    #[serde(rename = "prevMean", skip_serializing_if = "Option::is_none")]
    pub prev_mean: Option<f64>,
    #[serde(rename = "deltaPctVsPrev", skip_serializing_if = "Option::is_none")]
    pub delta_pct_vs_prev: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantitativeCurve {
    pub id: String,
    pub title: String,
    pub domain: String,
    #[serde(rename = "metricKind")]
    pub metric_kind: String,
    pub aggregation: String,
    pub unit: String,
    #[serde(rename = "secondaryUnit", skip_serializing_if = "Option::is_none")]
    pub secondary_unit: Option<String>,
    pub thresholds: Vec<CurveThreshold>,
    pub points: Vec<CurvePoint>,
    pub stats: CurveSummaryStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestVolumeForecast {
    #[serde(rename = "volumeId")]
    pub volume_id: String,
    pub role: String,
    #[serde(rename = "freeGib")]
    pub free_gib: f64,
    #[serde(rename = "yellowGib")]
    pub yellow_gib: f64,
    #[serde(rename = "redGib")]
    pub red_gib: f64,
    #[serde(rename = "burnGibPerDay")]
    pub burn_gib_per_day: Option<f64>,
    #[serde(rename = "daysToYellow")]
    pub days_to_yellow: Option<f64>,
    pub watermark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestCategorySummary {
    pub category: String,
    pub mib: f64,
    pub gib: f64,
    #[serde(rename = "sharePct")]
    pub share_pct: f64,
    pub count: usize,
    #[serde(rename = "maxMib")]
    pub max_mib: f64,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestStorageReclaimDomain {
    pub runs: usize,
    #[serde(rename = "reclaimedGib")]
    pub reclaimed_gib: f64,
    #[serde(rename = "reclaimedPrevGib")]
    pub reclaimed_prev_gib: f64,
    #[serde(rename = "deltaPct")]
    pub delta_pct: Option<f64>,
    #[serde(rename = "byVolumeGib")]
    pub by_volume_gib: BTreeMap<String, f64>,
    #[serde(rename = "lzxSavedGib")]
    pub lzx_saved_gib: f64,
    #[serde(rename = "avgDailyGib")]
    pub avg_daily_gib: f64,
    #[serde(rename = "pendingSafeGib")]
    pub pending_safe_gib: Option<f64>,
    #[serde(rename = "volumeForecasts")]
    pub volume_forecasts: Vec<DigestVolumeForecast>,
    #[serde(rename = "topCategories")]
    pub top_categories: Vec<DigestCategorySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestMemoryFileCacheDomain {
    pub samples: usize,
    #[serde(rename = "activeCopySamples")]
    pub active_copy_samples: usize,
    #[serde(rename = "avgUsedRamGib")]
    pub avg_used_ram_gib: Option<f64>,
    #[serde(rename = "maxUsedRamGib")]
    pub max_used_ram_gib: Option<f64>,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: Option<f64>,
    #[serde(rename = "minStandbyGib")]
    pub min_standby_gib: Option<f64>,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "p10CopyHitPct")]
    pub p10_copy_hit_pct: Option<f64>,
    #[serde(rename = "avgSoftHitPct")]
    pub avg_soft_hit_pct: Option<f64>,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "spikeEvents")]
    pub spike_events: usize,
    #[serde(rename = "memVramReclaimedGib")]
    pub mem_vram_reclaimed_gib: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestAuditDomain {
    pub runs: usize,
    #[serde(rename = "healthyRuns")]
    pub healthy_runs: usize,
    #[serde(rename = "healthyRatePct")]
    pub healthy_rate_pct: Option<f64>,
    #[serde(rename = "avgPassRatioPct")]
    pub avg_pass_ratio_pct: Option<f64>,
    #[serde(rename = "latestVerdict")]
    pub latest_verdict: Option<String>,
    #[serde(rename = "verdictBreakdown")]
    pub verdict_breakdown: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestAiAgentSlice {
    pub agent: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestAiDomain {
    #[serde(rename = "dataSource")]
    pub data_source: String,
    pub requests: i64,
    #[serde(rename = "errorRequests")]
    pub error_requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "reasoningTokens")]
    pub reasoning_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
    #[serde(rename = "prevCostUsd")]
    pub prev_cost_usd: f64,
    #[serde(rename = "costDeltaPct")]
    pub cost_delta_pct: Option<f64>,
    #[serde(rename = "distilledSessions")]
    pub distilled_sessions: usize,
    #[serde(rename = "totalSessions")]
    pub total_sessions: usize,
    #[serde(rename = "sessionsPhysicalGib")]
    pub sessions_physical_gib: f64,
    #[serde(rename = "topAgents")]
    pub top_agents: Vec<DigestAiAgentSlice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DigestKpis {
    #[serde(rename = "storageReclaimedGib")]
    pub storage_reclaimed_gib: f64,
    #[serde(rename = "storageDeltaPct")]
    pub storage_delta_pct: Option<f64>,
    #[serde(rename = "lzxSavedGib")]
    pub lzx_saved_gib: f64,
    #[serde(rename = "memVramReclaimedGib")]
    pub mem_vram_reclaimed_gib: f64,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "auditHealthyPct")]
    pub audit_healthy_pct: Option<f64>,
    #[serde(rename = "aiRequests")]
    pub ai_requests: i64,
    #[serde(rename = "aiCacheHitPct")]
    pub ai_cache_hit_pct: f64,
    #[serde(rename = "aiCostUsd")]
    pub ai_cost_usd: f64,
    #[serde(rename = "aiCostDeltaPct")]
    pub ai_cost_delta_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestInsightItem {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DigestNetworkDomain {
    pub total_samples: u64,
    pub ok_samples: u64,
    pub error_samples: u64,
    pub timeout_samples: u64,
    pub availability_pct: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub cusum_drift_alerts: u64,
    pub targets: Vec<maint_core::network_envelope::NetworkTargetEnvelope>,
    #[serde(skip)]
    pub raw_latency_samples: Vec<(f64, Option<String>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestDomains {
    #[serde(rename = "storageReclaim")]
    pub storage_reclaim: DigestStorageReclaimDomain,
    #[serde(rename = "memoryFileCache")]
    pub memory_file_cache: DigestMemoryFileCacheDomain,
    #[serde(rename = "auditHealth")]
    pub audit_health: DigestAuditDomain,
    #[serde(rename = "aiSessions")]
    pub ai_sessions: DigestAiDomain,
    #[serde(rename = "networkHealth", default)]
    pub network_health: DigestNetworkDomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestArtifactRefs {
    pub json: String,
    pub openmetrics: String,
    #[serde(rename = "otlpJson")]
    pub otlp_json: String,
    #[serde(rename = "historyJsonl")]
    pub history_jsonl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintTelemetryDigestV1 {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAtUtc")]
    pub generated_at_utc: String,
    pub window: ResolvedDigestWindow,
    pub kpis: DigestKpis,
    pub domains: DigestDomains,
    pub curves: Vec<QuantitativeCurve>,
    pub insights: Vec<DigestInsightItem>,
    pub artifacts: DigestArtifactRefs,
}

#[derive(Debug, Clone)]
pub struct BuiltTelemetryDigest {
    pub digest: MaintTelemetryDigestV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryCloudEventDataV1 {
    #[serde(rename = "windowKind")]
    pub window_kind: String,
    #[serde(rename = "windowLabel")]
    pub window_label: String,
    pub kpis: DigestKpis,
    #[serde(rename = "seriesIds")]
    pub series_ids: Vec<String>,
    #[serde(rename = "deltaHighlights")]
    pub delta_highlights: Vec<String>,
}

/// CNCF CloudEvents v1.0.2 compliant envelope DTO emitted over NDJSON, SSE, IPC streams, and HTTP Webhooks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryCloudEventV1 {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub dataschema: String,
    pub maintseq: u64,
    pub data: TelemetryCloudEventDataV1,
}

/// Pure telemetry delivery health metrics DTO (populated by `maint-bus` transport runtime).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PushTelemetryStats {
    pub delivered_total: u64,
    pub dropped_total: u64,
    pub dlq_written_total: u64,
    pub last_latency_us: u64,
}
