use super::otlp_metrics::otlp_resource;
use super::otlp_types::{OtlpResource, OtlpScope};
use crate::logs::analytics_ingest::MaintLogRow;
use maint_core::logging::{LogLevel, parse_utc_datetime};
use maint_core::redaction::{anomaly_domain, redact_text_cow};
use maint_core::store::read_tail_lines;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Serialize)]
struct OwnedOtlpStringVal {
    #[serde(rename = "stringValue")]
    string_value: String,
}

#[derive(Serialize)]
struct OwnedOtlpAttr {
    key: &'static str,
    value: OwnedOtlpStringVal,
}

#[inline]
fn owned_attr(key: &'static str, val: &str) -> OwnedOtlpAttr {
    OwnedOtlpAttr {
        key,
        value: OwnedOtlpStringVal {
            string_value: val.to_owned(),
        },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpLogRecord {
    time_unix_nano: String,
    severity_number: u64,
    severity_text: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: Option<String>,
    body: OwnedOtlpStringVal,
    attributes: Vec<OwnedOtlpAttr>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpScopeLogs {
    scope: OtlpScope<'static>,
    log_records: Vec<OtlpLogRecord>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpResourceLogs {
    resource: OtlpResource<'static>,
    scope_logs: [OtlpScopeLogs; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpLogsRequest {
    resource_logs: [OtlpResourceLogs; 1],
}

#[derive(Serialize)]
struct OtlpSpanStatus {
    code: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpSpan {
    trace_id: String,
    span_id: String,
    name: String,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: [OwnedOtlpAttr; 4],
    status: OtlpSpanStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpScopeSpans {
    scope: OtlpScope<'static>,
    spans: Vec<OtlpSpan>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpResourceSpans {
    resource: OtlpResource<'static>,
    scope_spans: [OtlpScopeSpans; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpTracesRequest {
    resource_spans: Vec<OtlpResourceSpans>,
}

fn collect_otlp_log_records(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    limit: usize,
) -> Vec<OtlpLogRecord> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let jsonl_p = maint_core::OutPaths::new(out_dir)
        .logs_dir()
        .join(&cfg.central_jsonl);
    let max_rows = limit.clamp(1, 500);
    let lines = read_tail_lines(&jsonl_p, max_rows.saturating_mul(4).max(256));
    if lines.is_empty() {
        return Vec::new();
    }
    let cutoff =
        maint_core::UtcTimestamp::now() - maint_core::TimeDelta::hours(hours.clamp(1, 24 * 30));
    let mut records = Vec::new();
    for raw in lines.into_iter().rev() {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(row) = maint_core::from_json_bytes::<MaintLogRow<'_>>(raw.as_bytes()) else {
            continue;
        };
        let Some(dt) = parse_utc_datetime(row.ts.unwrap_or("")) else {
            continue;
        };
        if dt < cutoff {
            continue;
        }
        let lvl_raw = row.level.filter(|s| !s.is_empty()).unwrap_or("INFO");
        let parsed_lvl = LogLevel::parse_lossy(lvl_raw);
        let sev_num = row
            .sev
            .unwrap_or_else(|| u64::from(parsed_lvl.otel_severity_number()));
        let msg_raw = row.message.unwrap_or("");
        let comp_raw = row.component.unwrap_or("");
        let event_raw = row.event.unwrap_or("");
        let op_id_raw = row.op_id.unwrap_or("");
        let clean_msg = redact_text_cow(msg_raw);
        let dom = row
            .domain
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| anomaly_domain(comp_raw, clean_msg.as_ref()));

        let mut attrs = vec![
            owned_attr("maint.component", comp_raw),
            owned_attr("maint.event", event_raw),
            owned_attr("maint.op_id", op_id_raw),
            owned_attr("maint.domain", dom),
        ];
        if let Some(sig) = row.sig_id {
            attrs.push(owned_attr("maint.sig_id", sig));
        }
        if let Some(outc) = row.outcome {
            attrs.push(owned_attr("maint.outcome", outc));
        }
        if let Some(pid) = row.parent_op_id {
            attrs.push(owned_attr("maint.parent_op_id", pid));
        }

        records.push(OtlpLogRecord {
            time_unix_nano: dt.to_unix_nanos().to_string(),
            severity_number: sev_num,
            severity_text: parsed_lvl.as_str(),
            trace_id: row
                .trace_id
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            span_id: row.span_id.filter(|s| !s.is_empty()).map(ToOwned::to_owned),
            body: OwnedOtlpStringVal {
                string_value: clean_msg.into_owned(),
            },
            attributes: attrs,
        });
        if records.len() >= max_rows {
            break;
        }
    }
    records.reverse();
    records
}

/// Build an OpenTelemetry OTLP/HTTP JSON (`v1` `ExportLogsServiceRequest`) payload from central JSONL records.
#[must_use]
pub fn build_otlp_logs_json(out_dir: &Path, main_dir: &Path, hours: i64, limit: usize) -> Value {
    let req = OtlpLogsRequest {
        resource_logs: [OtlpResourceLogs {
            resource: otlp_resource(),
            scope_logs: [OtlpScopeLogs {
                scope: OtlpScope {
                    name: "maint_core::logging",
                    version: env!("CARGO_PKG_VERSION"),
                },
                log_records: collect_otlp_log_records(out_dir, main_dir, hours, limit),
            }],
        }],
    };
    maint_core::to_json_value(req).unwrap_or(Value::Null)
}

/// Build an OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest` strictly from real trace/span records
/// (never fabricates synthetic FNV-1a trace/span IDs or 1ms durations).
#[must_use]
pub fn build_otlp_traces_json(out_dir: &Path, main_dir: &Path, hours: i64, limit: usize) -> Value {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let jsonl_p = maint_core::OutPaths::new(out_dir)
        .logs_dir()
        .join(&cfg.central_jsonl);
    let max_spans = limit.clamp(1, 256);
    let lines = read_tail_lines(&jsonl_p, max_spans.saturating_mul(6).max(256));
    if lines.is_empty() {
        return maint_core::to_json_value(OtlpTracesRequest {
            resource_spans: Vec::new(),
        })
        .unwrap_or(Value::Null);
    }
    let cutoff =
        maint_core::UtcTimestamp::now() - maint_core::TimeDelta::hours(hours.clamp(1, 24 * 30));
    let mut spans: Vec<OtlpSpan> = Vec::new();
    for raw in lines.into_iter().rev() {
        if spans.len() >= max_spans || raw.trim().is_empty() {
            continue;
        }
        let Ok(row) = maint_core::from_json_bytes::<MaintLogRow<'_>>(raw.as_bytes()) else {
            continue;
        };
        let (Some(tid), Some(sid)) = (
            row.trace_id
                .map(str::trim)
                .filter(|s| maint_core::is_nonzero_ascii_hex_id(s, 32)),
            row.span_id
                .map(str::trim)
                .filter(|s| maint_core::is_nonzero_ascii_hex_id(s, 16)),
        ) else {
            continue;
        };
        let Some(dt) = parse_utc_datetime(row.ts.unwrap_or("")) else {
            continue;
        };
        if dt < cutoff {
            continue;
        }
        let end_ns = dt.to_unix_nanos().max(0);
        let dur_ns = row
            .duration_ms
            .map_or(0i128, |ms| i128::from(ms).saturating_mul(1_000_000));
        let start_ns = end_ns.saturating_sub(dur_ns);
        let lvl_raw = row.level.unwrap_or("");
        let status_code = if matches!(LogLevel::parse_lossy(lvl_raw), LogLevel::Error) {
            2
        } else {
            0
        };
        let comp_raw = row.component.unwrap_or("");
        let msg_raw = row.message.unwrap_or("");
        let event_raw = row.event.unwrap_or("");
        let op_id_raw = row.op_id.unwrap_or("");
        let scope_raw = row.source_scope.unwrap_or("");
        let dom = row
            .domain
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| anomaly_domain(comp_raw, msg_raw));
        spans.push(OtlpSpan {
            trace_id: tid.to_owned(),
            span_id: sid.to_owned(),
            name: format!("{dom}.{event_raw}"),
            kind: 1,
            start_time_unix_nano: start_ns.to_string(),
            end_time_unix_nano: end_ns.to_string(),
            attributes: [
                owned_attr("maint.domain", dom),
                owned_attr("maint.level", lvl_raw),
                owned_attr("maint.op_id", op_id_raw),
                owned_attr("maint.source_scope", scope_raw),
            ],
            status: OtlpSpanStatus { code: status_code },
        });
    }
    if spans.is_empty() {
        return maint_core::to_json_value(OtlpTracesRequest {
            resource_spans: Vec::new(),
        })
        .unwrap_or(Value::Null);
    }
    spans.reverse();
    let req = OtlpTracesRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource: otlp_resource(),
            scope_spans: [OtlpScopeSpans {
                scope: OtlpScope {
                    name: "maint.telemetry.traces",
                    version: env!("CARGO_PKG_VERSION"),
                },
                spans,
            }],
        }],
    };
    maint_core::to_json_value(req).unwrap_or(Value::Null)
}
