//! Shared typed OTLP/HTTP JSON wire structs (zero dynamic `json!()` construction).

use serde::Serialize;
use std::borrow::Cow;

#[derive(Serialize)]
pub(super) struct OtlpStringVal<'a> {
    #[serde(rename = "stringValue")]
    pub(super) string_value: &'a str,
}

#[derive(Serialize)]
pub(super) struct OtlpAttr<'a> {
    pub(super) key: &'a str,
    pub(super) value: OtlpStringVal<'a>,
}

#[derive(Serialize)]
pub(super) struct OtlpResource<'a> {
    pub(super) attributes: [OtlpAttr<'a>; 4],
}

#[derive(Serialize)]
pub(super) struct OtlpScope<'a> {
    pub(super) name: &'a str,
    pub(super) version: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpDataPoint<'a> {
    pub(super) attributes: Vec<OtlpAttr<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) start_time_unix_nano: Option<&'a str>,
    pub(super) time_unix_nano: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) as_double: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) as_int: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpSum<'a> {
    pub(super) data_points: Vec<OtlpDataPoint<'a>>,
    pub(super) aggregation_temporality: u8,
    pub(super) is_monotonic: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpGauge<'a> {
    pub(super) data_points: Vec<OtlpDataPoint<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpExemplar<'a> {
    pub(super) time_unix_nano: &'a str,
    pub(super) as_double: f64,
    pub(super) trace_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) span_id: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpHistogramDataPoint<'a> {
    pub(super) start_time_unix_nano: &'a str,
    pub(super) time_unix_nano: &'a str,
    pub(super) count: String,
    pub(super) sum: f64,
    pub(super) explicit_bounds: &'static [f64; 8],
    pub(super) bucket_counts: [String; 9],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) max: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) exemplars: Vec<OtlpExemplar<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpHistogram<'a> {
    pub(super) data_points: [OtlpHistogramDataPoint<'a>; 1],
    pub(super) aggregation_temporality: u8,
}

#[derive(Serialize)]
pub(super) struct OtlpMetric<'a> {
    pub(super) name: Cow<'a, str>,
    pub(super) description: &'a str,
    pub(super) unit: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sum: Option<OtlpSum<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) gauge: Option<OtlpGauge<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) histogram: Option<OtlpHistogram<'a>>,
}

#[derive(Serialize)]
pub(super) struct OtlpScopeMetrics<'a> {
    pub(super) scope: OtlpScope<'a>,
    pub(super) metrics: Vec<OtlpMetric<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpResourceMetrics<'a> {
    pub(super) resource: OtlpResource<'a>,
    pub(super) scope_metrics: [OtlpScopeMetrics<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtlpMetricsRequest<'a> {
    pub(super) resource_metrics: [OtlpResourceMetrics<'a>; 1],
}
