pub mod aggregator;
pub mod cloud_event;
pub mod discovery;
mod replay;
pub use replay::{PushReplay, read_latest_push_seq, read_push_resource, read_push_stream_since};
pub mod report;
pub mod types;
pub mod window;
pub mod wire_standards;

pub use aggregator::compute_telemetry_digest;
pub use cloud_event::{
    DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI, build_cloud_event_dataschema, build_cloud_event_envelope,
    build_digest_cloud_event_data, serialize_cloud_event_json,
};
pub use discovery::{
    build_open_bus_discovery_json, build_open_bus_discovery_payload, filter_curves_by_domain,
};
pub use report::{
    build_telemetry_digest_report, build_telemetry_digest_report_arc, digest_inputs_stat_sig,
    format_digest_agent_summary,
};
pub use types::{
    BuiltTelemetryDigest, CurvePoint, CurveSummaryStats, CurveThreshold, DigestAiAgentSlice,
    DigestAiDomain, DigestArtifactRefs, DigestAuditDomain, DigestCategorySummary, DigestDomains,
    DigestInsightItem, DigestKpis, DigestMemoryFileCacheDomain, DigestStorageReclaimDomain,
    DigestVolumeForecast, DigestWindowQuery, MaintTelemetryDigestV1, PushTelemetryStats,
    QuantitativeCurve, ResolvedDigestWindow, TelemetryCloudEventDataV1, TelemetryCloudEventV1,
};
pub use window::{ComputedWindowBounds, bucket_key_for_dt, resolve_digest_window};
pub use wire_standards::{
    TELEMETRY_JSON_SCHEMA_2020_12_STR, build_otlp_latency_histogram, build_otlp_logs_json,
    build_otlp_metrics_json, build_otlp_traces_json, build_telemetry_asyncapi_3_1,
    build_telemetry_asyncapi_3_1_with, build_telemetry_json_schema_2020_12, render_openmetrics_1_0,
    render_openmetrics_1_0_with_push_stats, telemetry_json_schema_2020_12_raw,
};
