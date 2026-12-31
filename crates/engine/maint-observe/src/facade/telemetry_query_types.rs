//! Shared typed serde envelopes for `telemetry_query.rs` (zero dynamic `json!()` construction).

use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
pub(super) struct OkEnvelope<'a, T: ?Sized + Serialize> {
    pub(super) ok: bool,
    #[serde(flatten)]
    pub(super) body: &'a T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CachedSessionPayload<'a> {
    pub(super) ok: bool,
    pub(super) data_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) agent: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) agents: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) filtered_agents: Option<Vec<&'a Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reclaim: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) totals: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) report: Option<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CachedSessionAgentFilter<'a> {
    pub(super) ok: bool,
    pub(super) data_source: &'static str,
    pub(super) agent: &'a str,
    pub(super) agents: Vec<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SimpleOkField<C: Serialize, D: Serialize, R: Serialize> {
    pub(super) ok: bool,
    #[serde(rename = "byCategory", skip_serializing_if = "Option::is_none")]
    pub(super) by_category: Option<C>,
    #[serde(rename = "dailySeries", skip_serializing_if = "Option::is_none")]
    pub(super) daily_series: Option<D>,
    #[serde(rename = "recentRuns", skip_serializing_if = "Option::is_none")]
    pub(super) recent_runs: Option<R>,
}

#[cfg(not(feature = "memory-file-cache-report"))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MemcacheValSection<'a> {
    pub(super) ok: bool,
    pub(super) hours: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) verdict: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) healthy: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) slopes: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) hourly_series: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) daily_series: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) boot_baseline: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) recent_spikes: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_drivers: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) insights: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_actions: Option<Value>,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DigestSectionEnvelope<'a> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) generated_at_utc: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) window: Option<&'a crate::telemetry_digest::ResolvedDigestWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) kpis: Option<&'a crate::telemetry_digest::DigestKpis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) curves: Option<Vec<crate::telemetry_digest::QuantitativeCurve>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) domains: Option<&'a crate::telemetry_digest::DigestDomains>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) insights: Option<&'a [crate::telemetry_digest::DigestInsightItem]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) openmetrics: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) otlp: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) schema: Option<Option<&'static serde_json::value::RawValue>>,
}
