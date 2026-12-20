use super::otlp_metrics::{otlp_attr, otlp_resource_attributes};
use maint_core::logging::{LogLevel, parse_utc_datetime};
use maint_core::redaction::{anomaly_domain, redact_text_cow};
use maint_core::store::read_tail_lines;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OtlpRawLogRow<'a> {
    #[serde(borrow, default)]
    ts: &'a str,
    #[serde(borrow, default)]
    level: &'a str,
    #[serde(default)]
    sev: Option<u64>,
    #[serde(borrow, default)]
    component: &'a str,
    #[serde(borrow, default)]
    event: &'a str,
    #[serde(borrow, default)]
    op_id: &'a str,
    #[serde(borrow, default)]
    message: &'a str,
    #[serde(borrow, default)]
    domain: &'a str,
    #[serde(borrow, default)]
    sig_id: Option<&'a str>,
    #[serde(borrow, default)]
    outcome: Option<&'a str>,
    #[serde(borrow, default)]
    parent_op_id: Option<&'a str>,
    #[serde(borrow, default)]
    trace_id: Option<&'a str>,
    #[serde(borrow, default)]
    span_id: Option<&'a str>,
    #[serde(default)]
    duration_ms: Option<f64>,
    #[serde(borrow, default)]
    source_scope: &'a str,
}

fn collect_otlp_log_records(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    limit: usize,
) -> Vec<Value> {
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
        let Ok(row) = serde_json::from_str::<OtlpRawLogRow<'_>>(&raw) else {
            continue;
        };
        let Some(dt) = parse_utc_datetime(row.ts) else {
            continue;
        };
        if dt < cutoff {
            continue;
        }
        let lvl_raw = if row.level.is_empty() {
            "INFO"
        } else {
            row.level
        };
        let parsed_lvl = LogLevel::parse_lossy(lvl_raw);
        let sev_num = row
            .sev
            .unwrap_or_else(|| u64::from(parsed_lvl.otel_severity_number()));
        let clean_msg = redact_text_cow(row.message);
        let dom = if !row.domain.is_empty() {
            row.domain
        } else {
            anomaly_domain(row.component, clean_msg.as_ref())
        };

        let mut attrs = vec![
            otlp_attr("maint.component", row.component),
            otlp_attr("maint.event", row.event),
            otlp_attr("maint.op_id", row.op_id),
            otlp_attr("maint.domain", dom),
        ];
        if let Some(sig) = row.sig_id {
            attrs.push(otlp_attr("maint.sig_id", sig));
        }
        if let Some(outc) = row.outcome {
            attrs.push(otlp_attr("maint.outcome", outc));
        }
        if let Some(pid) = row.parent_op_id {
            attrs.push(otlp_attr("maint.parent_op_id", pid));
        }

        let time_nano = dt.to_unix_nanos().to_string();
        let mut rec = serde_json::Map::new();
        rec.insert("timeUnixNano".to_owned(), json!(time_nano));
        rec.insert("severityNumber".to_owned(), json!(sev_num));
        rec.insert("severityText".to_owned(), json!(parsed_lvl.as_str()));
        if let Some(tid) = row.trace_id.filter(|s| !s.is_empty()) {
            rec.insert("traceId".to_owned(), json!(tid));
        }
        if let Some(sid) = row.span_id.filter(|s| !s.is_empty()) {
            rec.insert("spanId".to_owned(), json!(sid));
        }
        rec.insert(
            "body".to_owned(),
            json!({ "stringValue": clean_msg.as_ref() }),
        );
        rec.insert("attributes".to_owned(), Value::Array(attrs));
        records.push(Value::Object(rec));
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
    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": otlp_resource_attributes(),
            },
            "scopeLogs": [{
                "scope": {
                    "name": "maint_core::logging",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "logRecords": collect_otlp_log_records(out_dir, main_dir, hours, limit),
            }]
        }]
    })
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
        return json!({ "resourceSpans": [] });
    }
    let cutoff =
        maint_core::UtcTimestamp::now() - maint_core::TimeDelta::hours(hours.clamp(1, 24 * 30));
    let mut spans: Vec<Value> = Vec::new();
    for raw in lines.into_iter().rev() {
        if spans.len() >= max_spans || raw.trim().is_empty() {
            continue;
        }
        let Ok(row) = serde_json::from_str::<OtlpRawLogRow<'_>>(&raw) else {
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
        let Some(dt) = parse_utc_datetime(row.ts) else {
            continue;
        };
        if dt < cutoff {
            continue;
        }
        let end_ns = dt.to_unix_nanos().max(0);
        let dur_ns = row
            .duration_ms
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(0i128, |ms| (ms * 1_000_000.0).round() as i128);
        let start_ns = end_ns.saturating_sub(dur_ns);
        let status_code = if matches!(LogLevel::parse_lossy(row.level), LogLevel::Error) {
            2
        } else {
            0
        };
        let dom = if !row.domain.is_empty() {
            row.domain
        } else {
            anomaly_domain(row.component, row.message)
        };
        spans.push(json!({
            "traceId": tid,
            "spanId": sid,
            "name": format!("{dom}.{}", row.event),
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                otlp_attr("maint.domain", dom),
                otlp_attr("maint.level", row.level),
                otlp_attr("maint.op_id", row.op_id),
                otlp_attr("maint.source_scope", row.source_scope),
            ],
            "status": { "code": status_code }
        }));
    }
    if spans.is_empty() {
        return json!({ "resourceSpans": [] });
    }
    spans.reverse();
    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": otlp_resource_attributes(),
            },
            "scopeSpans": [{
                "scope": {
                    "name": "maint.telemetry.traces",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": spans
            }]
        }]
    })
}
