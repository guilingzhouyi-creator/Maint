use super::super::*;
use serde::Serialize;
use serde_json::Value;

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
pub(super) struct DigestDisabledReply {
    pub(super) ok: bool,
    pub(super) enabled: bool,
    pub(super) skipped: bool,
    pub(super) reason: &'static str,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DigestArtifactsOut {
    pub(super) json_path: String,
    pub(super) openmetrics_path: String,
    pub(super) otlp_json_path: String,
    pub(super) history_jsonl: String,
    pub(super) push_stream_path: String,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DigestSectionReply<'a> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) schema_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) content_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) generated_at_utc: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) window: Option<&'a maint_observe::telemetry_digest::ResolvedDigestWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) kpis: Option<&'a maint_observe::telemetry_digest::DigestKpis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) curves: Option<&'a [maint_observe::telemetry_digest::QuantitativeCurve]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) domains: Option<&'a maint_observe::telemetry_digest::DigestDomains>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) insights: Option<&'a [maint_observe::telemetry_digest::DigestInsightItem]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) openmetrics: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) otlp: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) schema: Option<Option<&'static serde_json::value::RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) artifacts: Option<DigestArtifactsOut>,
}

#[derive(Default)]
pub(super) struct ReportsArgs {
    pub(super) kind: Option<String>,
    pub(super) section: Option<String>,
    pub(super) limit: Option<u64>,
    pub(super) hours: Option<i64>,
    pub(super) compact: Option<bool>,
    pub(super) domain: Option<String>,
    pub(super) level: Option<String>,
    pub(super) component: Option<String>,
    pub(super) op_id: Option<String>,
    pub(super) trace_id: Option<String>,
    pub(super) scope: Option<String>,
    pub(super) include_external: Option<bool>,
    pub(super) include_live: Option<bool>,
    pub(super) sync_history: Option<bool>,
    pub(super) query: Option<String>,
    pub(super) agent: Option<String>,
    pub(super) window: Option<String>,
    pub(super) days: Option<f64>,
    pub(super) from_utc: Option<String>,
    pub(super) to_utc: Option<String>,
    pub(super) bucket: Option<String>,
    pub(super) tz_offset_minutes: Option<i64>,
    pub(super) refresh: Option<bool>,
    pub(super) push: Option<bool>,
}

impl FromJsonArgs for ReportsArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            kind: a.opt_str("kind")?,
            section: a.opt_str("section")?,
            limit: a.opt_u64("limit")?,
            hours: a.opt_i64("hours")?,
            compact: a.opt_bool("compact")?,
            domain: a.opt_str("domain")?,
            level: a.opt_str("level")?,
            component: a.opt_str("component")?,
            op_id: a.opt_str("opId")?,
            trace_id: a.opt_str("traceId")?,
            scope: a.opt_str("scope")?,
            include_external: a.opt_bool("includeExternal")?,
            include_live: a.opt_bool("includeLive")?,
            sync_history: a.opt_bool("syncHistory")?,
            query: a.opt_str("query")?,
            agent: a.opt_str("agent")?,
            window: a.opt_str("window")?,
            days: a.opt_f64("days")?,
            from_utc: a.opt_str("fromUtc")?,
            to_utc: a.opt_str("toUtc")?,
            bucket: a.opt_str("bucket")?,
            tz_offset_minutes: a.opt_i64("tzOffsetMinutes")?,
            refresh: a.opt_bool("refresh")?,
            push: a.opt_bool("push")?,
        })
    }
}
