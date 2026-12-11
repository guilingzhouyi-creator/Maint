use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistillSummary {
    #[serde(rename = "bundlesCreated")]
    pub bundles_created: usize,
    #[serde(rename = "anomaliesSeen")]
    pub anomalies_seen: usize,
    #[serde(rename = "skippedExisting")]
    pub skipped_existing: usize,
    #[serde(rename = "structuredIndex")]
    pub structured_index: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentMeta {
    pub id: String,
    pub day: String,
    pub origin: String,
    pub domains: Vec<String>,
    #[serde(rename = "hitsRaw")]
    pub hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    pub hits_unique: usize,
    #[serde(rename = "topSignature")]
    pub top_signature: String,
    #[serde(rename = "bundleFile")]
    pub bundle_file: String,
    #[serde(rename = "mtimeUtc")]
    pub mtime_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DistillStatsEntry {
    #[serde(rename = "hitsRaw")]
    pub(super) hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    pub(super) hits_unique: usize,
    #[serde(rename = "updatedUtc")]
    pub(super) updated_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DistillFileCursor {
    pub(super) len: u64,
    #[serde(rename = "mtimeNs")]
    pub(super) mtime_ns: u128,
    #[serde(rename = "daysSeen")]
    pub(super) days_seen: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DistillIndex {
    pub(super) schema: u32,
    #[serde(rename = "updatedUtc")]
    pub(super) updated_utc: String,
    #[serde(rename = "extractedDays")]
    pub(super) extracted_days: Vec<String>,
    #[serde(rename = "extractedStats")]
    pub(super) extracted_stats: BTreeMap<String, DistillStatsEntry>,
    #[serde(rename = "fileCursors")]
    pub(super) file_cursors: BTreeMap<String, DistillFileCursor>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct IncidentsIndex {
    pub(super) schema: u32,
    #[serde(rename = "updatedUtc")]
    pub(super) updated_utc: String,
    #[serde(rename = "totalBundles")]
    pub(super) total_bundles: usize,
    pub(super) incidents: Vec<IncidentMeta>,
}

pub(super) struct SigAgg {
    pub(super) signature: String,
    pub(super) domain: String,
    pub(super) count: usize,
    pub(super) first_utc: DateTime<Utc>,
    pub(super) last_utc: DateTime<Utc>,
    pub(super) op_ids: BTreeSet<String>,
    pub(super) sample: String,
}

pub(super) struct DayOriginGroup {
    pub(super) day_utc: DateTime<Utc>,
    pub(super) day_str: String,
    pub(super) origin: String,
    pub(super) sig_map: HashMap<String, SigAgg>,
    pub(super) domains: BTreeSet<String>,
    pub(super) raw_hits: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SpikeMemData {
    pub(super) used_gb: f64,
    pub(super) commit_pct: f64,
    pub(super) standby_gb: f64,
    pub(super) rt_ok: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SpikeCpuData {
    pub(super) load_pct: f64,
    pub(super) queue: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SpikeGpuData {
    pub(super) temp_c: f64,
    pub(super) vram_pct: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SpikeDiskData {
    pub(super) max_lat_ms: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct SpikePayload {
    pub(super) ts: String,
    pub(super) triggers: Vec<String>,
    pub(super) mem: Option<SpikeMemData>,
    pub(super) cpu: Option<SpikeCpuData>,
    pub(super) gpu: Option<SpikeGpuData>,
    pub(super) disk: Option<SpikeDiskData>,
}

pub(super) struct SpikeRow {
    pub(super) utc: DateTime<Utc>,
    pub(super) ts_iso: String,
    pub(super) data: SpikePayload,
}

pub(super) struct ClusterAccum {
    pub(super) sig_id: String,
    pub(super) domain: String,
    pub(super) level: String,
    pub(super) component: String,
    pub(super) event: String,
    pub(super) count: usize,
    pub(super) suppressed_total: u64,
    pub(super) first_ts: String,
    pub(super) last_ts: String,
    pub(super) latest_op_id: String,
    pub(super) op_ids: maint_core::FastHashSet<String>,
    pub(super) sample_msg: String,
    pub(super) hint_cmd: String,
    pub(super) source_scope: String,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilterOpts {
    pub hours: i64,
    pub levels: Vec<String>,
    pub components: Vec<String>,
    pub domains: Vec<String>,
    pub op_id: String,
    pub trace_id: String,
    pub include_external: bool,
    pub source_scope: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub total: usize,
    #[serde(rename = "warnError")]
    pub warn_error: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogCluster {
    #[serde(rename = "sigId")]
    pub sig_id: String,
    pub domain: String,
    pub level: String,
    pub component: String,
    pub event: String,
    pub count: usize,
    #[serde(rename = "suppressedTotal")]
    pub suppressed_total: u64,
    #[serde(rename = "firstTs")]
    pub first_ts: String,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    #[serde(rename = "latestOpId")]
    pub latest_op_id: String,
    #[serde(rename = "opCount")]
    pub op_count: usize,
    #[serde(rename = "sampleMsg")]
    pub sample_msg: String,
    #[serde(rename = "hintCmd")]
    pub hint_cmd: String,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentWarnErr {
    pub ts: String,
    pub level: String,
    pub domain: String,
    pub component: String,
    pub event: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "suppressedCount", skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<u64>,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelatedSpikeSummary {
    pub ts: String,
    pub triggers: Vec<String>,
    #[serde(rename = "memUsedGb")]
    pub mem_used_gb: Option<f64>,
    #[serde(rename = "commitPct")]
    pub commit_pct: Option<f64>,
    #[serde(rename = "standbyGb")]
    pub standby_gb: Option<f64>,
    #[serde(rename = "rtOk")]
    pub rt_ok: Option<bool>,
    #[serde(rename = "cpuPct")]
    pub cpu_pct: Option<f64>,
    #[serde(rename = "gpuTempC")]
    pub gpu_temp_c: Option<f64>,
    #[serde(rename = "diskLatMs")]
    pub disk_lat_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtAnomaly {
    pub origin: String,
    pub file: String,
    pub domain: String,
    pub count: usize,
    #[serde(rename = "firstTs")]
    pub first_ts: String,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    pub sample: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpTraceEntry {
    pub ts: String,
    pub source: String,
    pub level: String,
    pub domain: String,
    pub component: String,
    pub event: String,
    #[serde(rename = "opId", skip_serializing_if = "String::is_empty")]
    pub op_id: String,
    #[serde(rename = "traceId", skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(rename = "parentOpId", skip_serializing_if = "Option::is_none")]
    pub parent_op_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(rename = "durationMs", skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(rename = "suppressedCount", skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<u64>,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogHealthSnapshot {
    #[serde(rename = "totalStorageMb")]
    pub total_storage_mb: f64,
    #[serde(rename = "budgetMb")]
    pub budget_mb: f64,
    #[serde(rename = "budgetUsedPct")]
    pub budget_used_pct: f64,
    #[serde(rename = "centralJsonlBytes")]
    pub central_jsonl_bytes: u64,
    #[serde(rename = "pendingCompressFiles")]
    pub pending_compress_files: usize,
    #[serde(rename = "thirdPartyStorageMb", default)]
    pub third_party_storage_mb: f64,
    #[serde(rename = "thirdPartyLogFiles", default)]
    pub third_party_log_files: usize,
    #[serde(rename = "runtimeMetrics")]
    pub runtime_metrics: maint_core::logging::LogRuntimeSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastByComponentEntry {
    pub ts: String,
    pub event: String,
    pub level: String,
    pub domain: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: String,
    pub msg: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogAnalyticsReport {
    pub schema: u32,
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    pub contract: String,
    #[serde(rename = "windowHours")]
    pub window_hours: i64,
    #[serde(rename = "triageVerdict")]
    pub triage_verdict: String,
    #[serde(rename = "totalMatchedEvents")]
    pub total_matched_events: usize,
    #[serde(rename = "byLevel")]
    pub by_level: BTreeMap<String, usize>,
    #[serde(rename = "byComponent")]
    pub by_component: BTreeMap<String, usize>,
    #[serde(rename = "byDomain")]
    pub by_domain: BTreeMap<String, DomainCount>,
    #[serde(rename = "bySourceScope", default)]
    pub by_source_scope: BTreeMap<String, usize>,
    #[serde(rename = "warnErrorCount")]
    pub warn_error_count: usize,
    #[serde(rename = "uniqueClustersCount")]
    pub unique_clusters_count: usize,
    #[serde(rename = "warnErrorClusters")]
    pub warn_error_clusters: Vec<LogCluster>,
    #[serde(rename = "recentWarnErrors")]
    pub recent_warn_errors: Vec<RecentWarnErr>,
    #[serde(rename = "correlatedSpikes")]
    pub correlated_spikes: Vec<CorrelatedSpikeSummary>,
    #[serde(rename = "externalAnomalies")]
    pub external_anomalies: Vec<ExtAnomaly>,
    #[serde(rename = "opTrace")]
    pub op_trace: Vec<OpTraceEntry>,
    #[serde(rename = "lastByComponent")]
    pub last_by_component: BTreeMap<String, LastByComponentEntry>,
    #[serde(rename = "recentIncidents")]
    pub recent_incidents: Vec<IncidentMeta>,
    #[serde(rename = "logHealth")]
    pub log_health: LogHealthSnapshot,
    #[serde(rename = "topNextCmd")]
    pub top_next_cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootSnapshotSaveResult {
    pub changed: bool,
    pub rows: usize,
    pub before: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionSummary {
    #[serde(rename = "distilledBundles")]
    pub distilled_bundles: usize,
    pub compressed: usize,
    pub reclaimed: usize,
    #[serde(rename = "savedKb")]
    pub saved_kb: f64,
}
