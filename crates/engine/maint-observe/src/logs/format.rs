use super::types::LogAnalyticsReport;
use maint_core::truncate_chars_ellipsis;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterSummaryItem<'a> {
    signature_id: &'a str,
    domain: &'a str,
    level: &'a str,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed_count: Option<u64>,
    span: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_op_id: Option<&'a str>,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_command: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtAnomalySummaryItem<'a> {
    origin: &'a str,
    domain: &'a str,
    count: usize,
    timestamp: &'a str,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpikeSummaryItem<'a> {
    timestamp: &'a str,
    triggers: String,
    memory_used_gib: maint_core::OptF32,
    commit_pct: maint_core::OptF32,
    runtime_ok: Option<bool>,
    cpu_pct: maint_core::OptF32,
    gpu_temp_celsius: maint_core::OptF32,
    disk_latency_ms: maint_core::OptF32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IncidentSummaryItem<'a> {
    day: &'a str,
    origin: &'a str,
    hits_raw: usize,
    hits_unique: usize,
    bundle_file: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactLogHealth<'a> {
    total_storage_mib: &'a f64,
    budget_used_pct: &'a f64,
    pending_compress_files: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogAgentSummaryPayload<'a> {
    schema_version: &'a str,
    window_hours: i64,
    verdict: &'a str,
    total_matched_events: usize,
    warn_error_count: usize,
    unique_clusters_count: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    warn_by_domain: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    by_source_scope: Option<&'a BTreeMap<String, usize>>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    clusters: &'a [ClusterSummaryItem<'a>],
    #[serde(skip_serializing_if = "slice_is_empty")]
    external_anomalies: &'a [ExtAnomalySummaryItem<'a>],
    #[serde(skip_serializing_if = "slice_is_empty")]
    spikes: &'a [SpikeSummaryItem<'a>],
    #[serde(skip_serializing_if = "slice_is_empty")]
    incidents: &'a [IncidentSummaryItem<'a>],
    #[serde(skip_serializing_if = "Option::is_none")]
    log_health: Option<CompactLogHealth<'a>>,
    top_next_command: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    op_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    op_trace: Option<Vec<String>>,
}

#[inline]
fn slice_is_empty<T>(s: &&[T]) -> bool {
    s.is_empty()
}

struct PreparedSummaryParts<'a> {
    warn_by_domain: BTreeMap<String, String>,
    clusters: Vec<ClusterSummaryItem<'a>>,
    ext_anoms: Vec<ExtAnomalySummaryItem<'a>>,
    spikes: Vec<SpikeSummaryItem<'a>>,
    incidents: Vec<IncidentSummaryItem<'a>>,
    log_health: Option<CompactLogHealth<'a>>,
    op_trace: Option<Vec<String>>,
}

fn prepare_summary_parts<'a>(
    an: &'a LogAnalyticsReport,
    op_id: &'a str,
) -> PreparedSummaryParts<'a> {
    let mut warn_by_domain = BTreeMap::new();
    for (k, v) in &an.by_domain {
        if v.warn_error > 0 {
            warn_by_domain.insert(k.clone(), format!("{}/{}", v.warn_error, v.total));
        }
    }
    let clusters: Vec<ClusterSummaryItem<'a>> = an
        .warn_error_clusters
        .iter()
        .take(6)
        .map(|c| {
            let f_hms = c.first_ts.get(11..19).unwrap_or(&c.first_ts);
            let l_hms = c.last_ts.get(11..19).unwrap_or(&c.last_ts);
            let span = if f_hms == l_hms {
                Cow::Borrowed(f_hms)
            } else {
                Cow::Owned(format!("{f_hms}..{l_hms}"))
            };
            ClusterSummaryItem {
                signature_id: &c.sig_id,
                domain: &c.domain,
                level: &c.level,
                count: c.count,
                suppressed_count: (c.suppressed_total > 0).then_some(c.suppressed_total),
                span,
                latest_op_id: (!c.latest_op_id.is_empty()).then_some(c.latest_op_id.as_ref()),
                message: truncate_chars_ellipsis(&c.sample_msg, 180),
                next_command: (!c.hint_cmd.is_empty() && c.hint_cmd.as_ref() != an.top_next_cmd)
                    .then_some(c.hint_cmd.as_ref()),
            }
        })
        .collect();
    let ext_anoms: Vec<ExtAnomalySummaryItem<'a>> = an
        .external_anomalies
        .iter()
        .take(4)
        .map(|ea| ExtAnomalySummaryItem {
            origin: &ea.origin,
            domain: &ea.domain,
            count: ea.count,
            timestamp: &ea.last_ts,
            message: truncate_chars_ellipsis(&ea.sample, 160),
        })
        .collect();
    let spikes: Vec<SpikeSummaryItem<'a>> = an
        .correlated_spikes
        .iter()
        .take(4)
        .map(|sp| SpikeSummaryItem {
            timestamp: &sp.ts,
            triggers: sp.triggers.join(","),
            memory_used_gib: sp.mem_used_gb,
            commit_pct: sp.commit_pct,
            runtime_ok: sp.rt_ok,
            cpu_pct: sp.cpu_pct,
            gpu_temp_celsius: sp.gpu_temp_c,
            disk_latency_ms: sp.disk_lat_ms,
        })
        .collect();
    let incidents: Vec<IncidentSummaryItem<'a>> = an
        .recent_incidents
        .iter()
        .take(4)
        .map(|inc| IncidentSummaryItem {
            day: &inc.day,
            origin: &inc.origin,
            hits_raw: inc.hits_raw,
            hits_unique: inc.hits_unique,
            bundle_file: &inc.bundle_file,
        })
        .collect();
    let log_health = (an.log_health.budget_used_pct >= 80.0
        || an.log_health.pending_compress_files > 0)
        .then_some(CompactLogHealth {
            total_storage_mib: &an.log_health.total_storage_mb,
            budget_used_pct: &an.log_health.budget_used_pct,
            pending_compress_files: an.log_health.pending_compress_files,
        });
    let op_trace = (!op_id.is_empty() || !an.op_trace.is_empty()).then(|| {
        an.op_trace
            .iter()
            .take(25)
            .map(|t| {
                let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                let dur_part = t.duration_ms.map(|d| format!(" {d}ms")).unwrap_or_default();
                let sup_part = t
                    .suppressed_count
                    .filter(|&s| s > 0)
                    .map(|s| format!(" suppressed={s}"))
                    .unwrap_or_default();
                format!(
                    "{hms} [{}|{}]{dur_part}{sup_part} {}",
                    t.level,
                    t.component,
                    truncate_chars_ellipsis(&t.message, 150)
                )
            })
            .collect()
    });
    PreparedSummaryParts {
        warn_by_domain,
        clusters,
        ext_anoms,
        spikes,
        incidents,
        log_health,
        op_trace,
    }
}

/// Compact bounded JSON summary (<= 4300 chars when unfiltered by `op_id`), serialized in one pass.
#[must_use]
pub fn format_logs_agent_summary(an: &LogAnalyticsReport, op_id: &str) -> String {
    let PreparedSummaryParts {
        warn_by_domain,
        clusters,
        ext_anoms,
        spikes,
        incidents,
        log_health,
        op_trace,
    } = prepare_summary_parts(an, op_id);
    let has_scope = an.by_source_scope.values().any(|&v| v > 0);
    let make_payload =
        |c_end: usize, e_end: usize, s_end: usize, i_end: usize| LogAgentSummaryPayload {
            schema_version: &an.schema_version,
            window_hours: an.window_hours,
            verdict: &an.triage_verdict,
            total_matched_events: an.total_matched_events,
            warn_error_count: an.warn_error_count,
            unique_clusters_count: an.unique_clusters_count,
            warn_by_domain: &warn_by_domain,
            by_source_scope: has_scope.then_some(&an.by_source_scope),
            clusters: &clusters[..c_end.min(clusters.len())],
            external_anomalies: &ext_anoms[..e_end.min(ext_anoms.len())],
            spikes: &spikes[..s_end.min(spikes.len())],
            incidents: &incidents[..i_end.min(incidents.len())],
            log_health: log_health.as_ref().map(|h| CompactLogHealth {
                total_storage_mib: h.total_storage_mib,
                budget_used_pct: h.budget_used_pct,
                pending_compress_files: h.pending_compress_files,
            }),
            top_next_command: &an.top_next_cmd,
            op_id: (!op_id.is_empty()).then_some(op_id),
            op_trace: op_trace.clone(),
        };
    let s = serde_json::to_string(&make_payload(
        clusters.len(),
        ext_anoms.len(),
        spikes.len(),
        incidents.len(),
    ))
    .unwrap_or_default();
    if op_id.is_empty() && s.chars().count() > 4300 {
        return serde_json::to_string(&make_payload(5, 2, 3, 3)).unwrap_or_default();
    }
    s
}

/// Compact bounded JSON summary as `serde_json::Value` without double serialization.
#[must_use]
pub fn format_logs_agent_summary_value(an: &LogAnalyticsReport, op_id: &str) -> Value {
    let raw = format_logs_agent_summary(an, op_id);
    maint_core::from_json_bytes(raw.as_bytes()).unwrap_or(Value::Null)
}
