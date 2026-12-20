use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TelemetrySeriesReply<'a, W: Serialize, K: Serialize, S: Serialize> {
    pub(super) ok: bool,
    pub(super) schema_version: &'a str,
    pub(super) generated_at_utc: &'a str,
    pub(super) domain_filter: Option<&'a str>,
    pub(super) window: &'a W,
    pub(super) kpis: &'a K,
    pub(super) series: S,
}

#[derive(Serialize)]
pub(super) struct AuditHistoryRowsReply<'a, T: Serialize> {
    pub(super) ok: bool,
    pub(super) count: usize,
    pub(super) limit: usize,
    pub(super) rows: &'a [T],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LogHealthReply<T: Serialize> {
    pub(super) ok: bool,
    pub(super) schema_version: &'static str,
    pub(super) log_health: T,
}
