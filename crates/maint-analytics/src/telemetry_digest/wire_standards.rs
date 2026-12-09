use super::types::{MaintTelemetryDigestV1, QuantitativeCurve};
use maint_core::logging::{log_metrics_snapshot, parse_utc_datetime, LogLevel};
use maint_core::redaction::{anomaly_domain, redact_text_cow};
use maint_core::store::read_tail_lines;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::path::Path;

fn escape_label_value(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn sanitize_metric_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "series".to_owned()
    } else {
        out
    }
}

fn openmetrics_unit_suffix(unit: &str) -> (&'static str, f64) {
    match unit.trim() {
        "GB" => ("bytes", 1_073_741_824.0),
        "MB" => ("bytes", 1_048_576.0),
        "%" => ("ratio", 0.01),
        "USD" => ("usd", 1.0),
        _ => ("1", 1.0),
    }
}

fn otlp_unit_str(unit: &str) -> &str {
    match unit.trim() {
        "GB" | "GiB" => "GiBy",
        "MB" | "MiB" => "MiBy",
        other => other,
    }
}

/// Render [`MaintTelemetryDigestV1`] as CNCF OpenMetrics 1.0 exposition text (`application/openmetrics-text; version=1.0.0; charset=utf-8`).
#[must_use]
pub fn render_openmetrics_1_0(d: &MaintTelemetryDigestV1) -> String {
    let mut out = String::with_capacity(4096);
    let wk = escape_label_value(&d.window.kind);

    let _ = writeln!(out, "# TYPE maint_disk_gc_reclaimed_bytes gauge");
    let _ = writeln!(out, "# UNIT maint_disk_gc_reclaimed_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_disk_gc_reclaimed_bytes Disk space reclaimed in rolling window (bytes)."
    );
    for (vol, gb) in &d.domains.disk_gc.by_volume_gb {
        let bytes = (*gb * 1_073_741_824.0).round();
        let _ = writeln!(
            out,
            "maint_disk_gc_reclaimed_bytes{{window=\"{}\",volume=\"{}\"}} {:.0}",
            wk,
            escape_label_value(vol),
            bytes
        );
    }
    if d.domains.disk_gc.by_volume_gb.is_empty() {
        let bytes = (d.kpis.disk_reclaimed_gb * 1_073_741_824.0).round();
        let _ = writeln!(
            out,
            "maint_disk_gc_reclaimed_bytes{{window=\"{wk}\",volume=\"all\"}} {bytes:.0}"
        );
    }

    let _ = writeln!(out, "# TYPE maint_disk_gc_lzx_saved_bytes gauge");
    let _ = writeln!(out, "# UNIT maint_disk_gc_lzx_saved_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_disk_gc_lzx_saved_bytes Net bytes saved via WOF LZX compression in rolling window."
    );
    let _ = writeln!(
        out,
        "maint_disk_gc_lzx_saved_bytes{{window=\"{wk}\"}} {:.0}",
        (d.kpis.lzx_saved_gb * 1_073_741_824.0).round()
    );

    if !d.domains.disk_gc.volume_forecasts.is_empty() {
        let _ = writeln!(out, "# TYPE maint_volume_free_bytes gauge");
        let _ = writeln!(out, "# UNIT maint_volume_free_bytes bytes");
        let _ = writeln!(
            out,
            "# HELP maint_volume_free_bytes Current free bytes on monitored fixed volumes."
        );
        for vf in &d.domains.disk_gc.volume_forecasts {
            let bytes = (vf.free_gb * 1_073_741_824.0).round();
            let _ = writeln!(
                out,
                "maint_volume_free_bytes{{volume=\"{}\",role=\"{}\",watermark=\"{}\"}} {:.0}",
                escape_label_value(&vf.drive),
                escape_label_value(&vf.role),
                escape_label_value(&vf.watermark),
                bytes
            );
        }
    }

    let _ = writeln!(out, "# TYPE maint_memory_vram_reclaimed_bytes gauge");
    let _ = writeln!(out, "# UNIT maint_memory_vram_reclaimed_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_memory_vram_reclaimed_bytes RAM/VRAM reclaimed in rolling window (bytes)."
    );
    let _ = writeln!(
        out,
        "maint_memory_vram_reclaimed_bytes{{window=\"{wk}\"}} {:.0}",
        (d.kpis.mem_vram_reclaimed_gb * 1_073_741_824.0).round()
    );

    if let Some(hit) = d.kpis.avg_copy_hit_pct {
        let _ = writeln!(out, "# TYPE maint_memcache_copy_hit_ratio gauge");
        let _ = writeln!(out, "# UNIT maint_memcache_copy_hit_ratio ratio");
        let _ = writeln!(
            out,
            "# HELP maint_memcache_copy_hit_ratio Average Windows file-cache CopyRead hit ratio (0..1)."
        );
        let _ = writeln!(
            out,
            "maint_memcache_copy_hit_ratio{{window=\"{wk}\"}} {:.4}",
            hit / 100.0
        );
    }

    if let Some(healthy) = d.kpis.audit_healthy_pct {
        let _ = writeln!(out, "# TYPE maint_audit_healthy_ratio gauge");
        let _ = writeln!(out, "# UNIT maint_audit_healthy_ratio ratio");
        let _ = writeln!(
            out,
            "# HELP maint_audit_healthy_ratio Ratio of HEALTHY governance audits in window (0..1)."
        );
        let _ = writeln!(
            out,
            "maint_audit_healthy_ratio{{window=\"{wk}\"}} {:.4}",
            healthy / 100.0
        );
    }

    let _ = writeln!(out, "# TYPE maint_ai_requests gauge");
    let _ = writeln!(
        out,
        "# HELP maint_ai_requests Tracked AI assistant API requests in rolling window."
    );
    let _ = writeln!(
        out,
        "maint_ai_requests{{window=\"{wk}\"}} {}",
        d.kpis.ai_requests
    );

    let _ = writeln!(out, "# TYPE maint_ai_cost_usd gauge");
    let _ = writeln!(out, "# UNIT maint_ai_cost_usd usd");
    let _ = writeln!(
        out,
        "# HELP maint_ai_cost_usd Aggregated AI token cost in USD."
    );
    let _ = writeln!(
        out,
        "maint_ai_cost_usd{{window=\"{wk}\"}} {:.4}",
        d.kpis.ai_cost_usd
    );

    for s in &d.curves {
        if let Some(latest) = s.stats.latest {
            let sid = sanitize_metric_id(&s.id);
            let (om_unit, scale) = openmetrics_unit_suffix(&s.unit);
            let family_name = if om_unit == "1" {
                format!("maint_series_{sid}")
            } else {
                format!("maint_series_{sid}_{om_unit}")
            };
            let is_counter = s.metric_kind == "cumulative";
            let om_type = if is_counter { "counter" } else { "gauge" };
            let sample_name = if is_counter {
                format!("{family_name}_total")
            } else {
                family_name.clone()
            };
            let _ = writeln!(out, "# TYPE {family_name} {om_type}");
            if om_unit != "1" {
                let _ = writeln!(out, "# UNIT {family_name} {om_unit}");
            }
            let _ = writeln!(out, "# HELP {family_name} {}", s.title);
            let _ = writeln!(
                out,
                "{sample_name}{{window=\"{wk}\",domain=\"{}\"}} {:.4}",
                escape_label_value(&s.domain),
                latest * scale
            );
        }
    }

    let lm = log_metrics_snapshot();
    let _ = writeln!(out, "# TYPE maint_log_events counter");
    let _ = writeln!(
        out,
        "# HELP maint_log_events Structured central JSONL log events written in current process."
    );
    let _ = writeln!(out, "maint_log_events_total {}", lm.written);

    let _ = writeln!(out, "# TYPE maint_log_component_writes counter");
    let _ = writeln!(
        out,
        "# HELP maint_log_component_writes Redacted component log writes in current process."
    );
    let _ = writeln!(
        out,
        "maint_log_component_writes_total {}",
        lm.component_writes
    );

    let _ = writeln!(out, "# TYPE maint_log_suppressed counter");
    let _ = writeln!(
        out,
        "# HELP maint_log_suppressed Duplicate burst log events collapsed by storm guard."
    );
    let _ = writeln!(out, "maint_log_suppressed_total {}", lm.suppressed_storm);

    let _ = writeln!(out, "# TYPE maint_log_dropped counter");
    let _ = writeln!(
        out,
        "# HELP maint_log_dropped Log writes dropped due to cross-process lock timeout."
    );
    let _ = writeln!(out, "maint_log_dropped_total {}", lm.dropped_lock_timeout);

    let _ = writeln!(out, "# EOF");
    out
}

fn otlp_attr(key: &str, val: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": val }
    })
}

fn curve_to_otlp_metric(
    s: &QuantitativeCurve,
    start_time_nano: &str,
    time_nano: &str,
    wk: &str,
) -> Value {
    let latest_val = s.stats.latest.or(s.stats.mean).unwrap_or(0.0);
    let unit = otlp_unit_str(&s.unit);
    if s.metric_kind == "cumulative" {
        let dp = json!({
            "attributes": [
                otlp_attr("maint.window.kind", wk),
                otlp_attr("maint.domain", &s.domain),
                otlp_attr("maint.aggregation", &s.aggregation),
            ],
            "startTimeUnixNano": start_time_nano,
            "timeUnixNano": time_nano,
            "asDouble": latest_val,
        });
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": unit,
            "sum": {
                "dataPoints": [dp],
                "aggregationTemporality": 2,
                "isMonotonic": true,
            }
        })
    } else {
        let dp = json!({
            "attributes": [
                otlp_attr("maint.window.kind", wk),
                otlp_attr("maint.domain", &s.domain),
                otlp_attr("maint.aggregation", &s.aggregation),
            ],
            "timeUnixNano": time_nano,
            "asDouble": latest_val,
        });
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": unit,
            "gauge": {
                "dataPoints": [dp],
            }
        })
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON (`v1` `ExportMetricsServiceRequest`) payload cleanly without heavy proto crates.
#[must_use]
pub fn build_otlp_metrics_json(d: &MaintTelemetryDigestV1) -> Value {
    let start_time_nano = chrono::DateTime::parse_from_rfc3339(&d.window.from_utc)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
        .unwrap_or(0)
        .to_string();
    let time_nano = chrono::DateTime::parse_from_rfc3339(&d.generated_at_utc)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
        .unwrap_or(0)
        .to_string();
    let wk = &d.window.kind;
    let mut metrics: Vec<Value> = vec![
        json!({
            "name": "maint.disk.gc.reclaimed",
            "description": "Total reclaimed disk space in window",
            "unit": "GiBy",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.disk_reclaimed_gb,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.disk.gc.lzx_saved",
            "description": "Net space saved by WOF LZX compression",
            "unit": "GiBy",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.lzx_saved_gb,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.memory_vram.reclaimed",
            "description": "RAM/VRAM reclaimed in window",
            "unit": "GiBy",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.mem_vram_reclaimed_gb,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.ai.requests",
            "description": "Tracked AI assistant API requests in window",
            "unit": "1",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asInt": d.kpis.ai_requests.to_string(),
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.ai.cost",
            "description": "Aggregated AI API token cost in window",
            "unit": "USD",
            "gauge": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.ai_cost_usd,
                }]
            }
        }),
    ];

    let mut vol_points = Vec::new();
    for vf in &d.domains.disk_gc.volume_forecasts {
        vol_points.push(json!({
            "attributes": [
                otlp_attr("system.filesystem.volume", &vf.drive),
                otlp_attr("maint.volume.role", &vf.role),
                otlp_attr("maint.volume.watermark", &vf.watermark),
            ],
            "timeUnixNano": &time_nano,
            "asDouble": vf.free_gb,
        }));
    }
    if !vol_points.is_empty() {
        metrics.push(json!({
            "name": "maint.volume.free_space",
            "description": "Current free space across monitored fixed volumes",
            "unit": "GiBy",
            "gauge": { "dataPoints": vol_points }
        }));
    }

    for c in &d.curves {
        metrics.push(curve_to_otlp_metric(c, &start_time_nano, &time_nano, wk));
    }

    json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": [
                    otlp_attr("service.name", "maint-kernel"),
                    otlp_attr("service.version", env!("CARGO_PKG_VERSION")),
                    otlp_attr("os.type", "windows"),
                    otlp_attr("maint.window.kind", wk),
                ]
            },
            "scopeMetrics": [{
                "scope": {
                    "name": "maint_analytics::telemetry_digest",
                    "version": d.schema_version,
                },
                "metrics": metrics,
            }]
        }]
    })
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
    let cutoff = chrono::Utc::now() - chrono::Duration::hours(hours.clamp(1, 24 * 30));
    let mut records = Vec::new();
    for raw in lines.into_iter().rev() {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let ts_str = row.get("ts").and_then(Value::as_str).unwrap_or("");
        let Some(dt) = parse_utc_datetime(ts_str) else {
            continue;
        };
        if dt < cutoff {
            continue;
        }
        let lvl_raw = row.get("level").and_then(Value::as_str).unwrap_or("INFO");
        let parsed_lvl = LogLevel::parse_lossy(lvl_raw);
        let sev_num = row
            .get("sev")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| u64::from(parsed_lvl.otel_severity_number()));
        let comp = row.get("component").and_then(Value::as_str).unwrap_or("");
        let event = row.get("event").and_then(Value::as_str).unwrap_or("");
        let op_id = row.get("opId").and_then(Value::as_str).unwrap_or("");
        let msg_raw = row.get("message").and_then(Value::as_str).unwrap_or("");
        let clean_msg = redact_text_cow(msg_raw);
        let dom = row
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| anomaly_domain(comp, clean_msg.as_ref()));

        let mut attrs = vec![
            otlp_attr("maint.component", comp),
            otlp_attr("maint.event", event),
            otlp_attr("maint.op_id", op_id),
            otlp_attr("maint.domain", dom),
        ];
        if let Some(sig) = row.get("sigId").and_then(Value::as_str) {
            attrs.push(otlp_attr("maint.sig_id", sig));
        }
        if let Some(outc) = row.get("outcome").and_then(Value::as_str) {
            attrs.push(otlp_attr("maint.outcome", outc));
        }
        if let Some(pid) = row.get("parentOpId").and_then(Value::as_str) {
            attrs.push(otlp_attr("maint.parent_op_id", pid));
        }

        let time_nano = dt.timestamp_nanos_opt().unwrap_or(0).to_string();
        let mut rec = serde_json::Map::new();
        rec.insert("timeUnixNano".to_owned(), json!(time_nano));
        rec.insert("severityNumber".to_owned(), json!(sev_num));
        rec.insert("severityText".to_owned(), json!(parsed_lvl.as_str()));
        if let Some(tid) = row
            .get("traceId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            rec.insert("traceId".to_owned(), json!(tid));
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
    build_otlp_logs_json_inner(out_dir, main_dir, hours, limit)
}

fn build_otlp_logs_json_inner(out_dir: &Path, main_dir: &Path, hours: i64, limit: usize) -> Value {
    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    otlp_attr("service.name", "maint"),
                    otlp_attr("service.version", env!("CARGO_PKG_VERSION")),
                    otlp_attr("telemetry.sdk.language", "rust"),
                ]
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

fn domains_schema() -> Value {
    json!({
        "type": "object",
        "required": ["diskGc", "memoryCache", "auditHealth", "aiSessions"],
        "properties": {
            "diskGc": disk_gc_domain_schema(),
            "memoryCache": memory_cache_domain_schema(),
            "auditHealth": audit_health_domain_schema(),
            "aiSessions": ai_sessions_domain_schema()
        }
    })
}

fn disk_gc_domain_schema() -> Value {
    json!({
        "type": "object",
        "required": ["runs", "reclaimedGb", "reclaimedPrevGb", "byVolumeGb", "lzxSavedGb", "avgDailyGb", "volumeForecasts", "topCategories"],
        "properties": {
            "runs": { "type": "integer" },
            "reclaimedGb": { "type": "number" },
            "reclaimedPrevGb": { "type": "number" },
            "deltaPct": { "type": ["number", "null"] },
            "byVolumeGb": { "type": "object" },
            "lzxSavedGb": { "type": "number" },
            "avgDailyGb": { "type": "number" },
            "pendingSafeGb": { "type": ["number", "null"] },
            "volumeForecasts": { "type": "array" },
            "topCategories": { "type": "array" }
        }
    })
}

fn memory_cache_domain_schema() -> Value {
    json!({
        "type": "object",
        "required": ["samples", "activeCopySamples", "avgUsedRamGb", "maxUsedRamGb", "avgCommitPct", "minStandbyGb", "avgCopyHitPct", "p10CopyHitPct", "avgSoftHitPct", "maxPagesInSec", "spikeEvents", "memVramReclaimedGb"],
        "properties": {
            "samples": { "type": "integer" },
            "activeCopySamples": { "type": "integer" },
            "avgUsedRamGb": { "type": ["number", "null"] },
            "maxUsedRamGb": { "type": ["number", "null"] },
            "avgCommitPct": { "type": ["number", "null"] },
            "minStandbyGb": { "type": ["number", "null"] },
            "avgCopyHitPct": { "type": ["number", "null"] },
            "p10CopyHitPct": { "type": ["number", "null"] },
            "avgSoftHitPct": { "type": ["number", "null"] },
            "maxPagesInSec": { "type": "number" },
            "spikeEvents": { "type": "integer" },
            "memVramReclaimedGb": { "type": "number" }
        }
    })
}

fn audit_health_domain_schema() -> Value {
    json!({
        "type": "object",
        "required": ["runs", "healthyRuns", "healthyRatePct", "avgPassRatioPct", "latestVerdict", "verdictBreakdown"],
        "properties": {
            "runs": { "type": "integer" },
            "healthyRuns": { "type": "integer" },
            "healthyRatePct": { "type": ["number", "null"] },
            "avgPassRatioPct": { "type": ["number", "null"] },
            "latestVerdict": { "type": ["string", "null"] },
            "verdictBreakdown": { "type": "object" }
        }
    })
}

fn ai_sessions_domain_schema() -> Value {
    json!({
        "type": "object",
        "required": ["dataSource", "requests", "errorRequests", "inTokens", "outTokens", "cacheReadTokens", "reasoningTokens", "cacheHitPct", "costUsd", "prevCostUsd", "distilledSessions", "totalSessions", "sessionsPhysicalGb", "topAgents"],
        "properties": {
            "dataSource": { "type": "string" },
            "requests": { "type": "integer" },
            "errorRequests": { "type": "integer" },
            "inTokens": { "type": "integer" },
            "outTokens": { "type": "integer" },
            "cacheReadTokens": { "type": "integer" },
            "reasoningTokens": { "type": "integer" },
            "cacheHitPct": { "type": "number" },
            "costUsd": { "type": "number" },
            "prevCostUsd": { "type": "number" },
            "costDeltaPct": { "type": ["number", "null"] },
            "distilledSessions": { "type": "integer" },
            "totalSessions": { "type": "integer" },
            "sessionsPhysicalGb": { "type": "number" },
            "topAgents": { "type": "array" }
        }
    })
}

fn open_bus_discovery_schema() -> Value {
    json!({
        "type": "object",
        "required": ["ok", "schemaVersion", "maintHome", "outDir", "enabled", "protocols", "auth", "routes", "mcpResources", "cloudEventTypes", "enableHint"],
        "properties": {
            "ok": { "type": "boolean" },
            "schemaVersion": { "type": "string" },
            "maintHome": { "type": "string" },
            "outDir": { "type": "string" },
            "enabled": { "type": "boolean" },
            "sseEnabled": { "type": "boolean" },
            "namedPipeEnabled": { "type": "boolean" },
            "endpoint": { "type": ["string", "null"] },
            "configuredEndpoint": { "type": "string" },
            "pipeName": { "type": ["string", "null"] },
            "configuredPipeName": { "type": "string" },
            "latestSeq": { "type": "integer", "minimum": 0 },
            "protocols": { "type": "array", "items": { "type": "string" } },
            "auth": { "type": "object" },
            "routes": { "type": "object" },
            "mcpResources": { "type": "array", "items": { "type": "string" } },
            "cloudEventTypes": { "type": "array", "items": { "type": "string" } },
            "enableHint": { "type": "string" }
        }
    })
}

fn log_health_schema() -> Value {
    json!({
        "type": "object",
        "required": [
            "totalStorageMb",
            "budgetMb",
            "budgetUsedPct",
            "centralJsonlBytes",
            "pendingCompressFiles",
            "thirdPartyStorageMb",
            "thirdPartyLogFiles",
            "runtimeMetrics"
        ],
        "properties": {
            "totalStorageMb": { "type": "number" },
            "budgetMb": { "type": "number" },
            "budgetUsedPct": { "type": "number" },
            "centralJsonlBytes": { "type": "integer" },
            "pendingCompressFiles": { "type": "integer" },
            "thirdPartyStorageMb": { "type": "number" },
            "thirdPartyLogFiles": { "type": "integer" },
            "runtimeMetrics": {
                "type": "object",
                "required": [
                    "written",
                    "componentWrites",
                    "suppressedStorm",
                    "droppedLockTimeout",
                    "ioErrors",
                    "asyncRingDropped",
                    "rotations",
                    "compressionErrors",
                    "redactedHits",
                    "winEventWrites"
                ]
            }
        }
    })
}

/// Emit a JSON Schema Draft 2020-12 contract describing `MaintTelemetryDigestV1` and CloudEvents v1.0 push frames.
#[must_use]
pub fn build_telemetry_json_schema_2020_12() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://maint.local/schemas/telemetry-v1.schema.json",
        "title": "Maint Open Telemetry Wire Contracts v1",
        "oneOf": [
            { "$ref": "#/$defs/MaintTelemetrySnapshotV1" },
            { "$ref": "#/$defs/TelemetryCloudEventV1" }
        ],
        "$defs": {
            "DigestKpisV1": {
                "type": "object",
                "required": [
                    "diskReclaimedGb",
                    "lzxSavedGb",
                    "memVramReclaimedGb",
                    "aiRequests",
                    "aiCacheHitPct",
                    "aiCostUsd"
                ],
                "properties": {
                    "diskReclaimedGb": { "type": "number" },
                    "diskDeltaPct": { "type": ["number", "null"] },
                    "lzxSavedGb": { "type": "number" },
                    "memVramReclaimedGb": { "type": "number" },
                    "avgCopyHitPct": { "type": ["number", "null"] },
                    "auditHealthyPct": { "type": ["number", "null"] },
                    "aiRequests": { "type": "integer", "minimum": 0 },
                    "aiCacheHitPct": { "type": "number" },
                    "aiCostUsd": { "type": "number" },
                    "aiCostDeltaPct": { "type": ["number", "null"] }
                }
            },
            "MaintTelemetrySnapshotV1": {
                "type": "object",
                "required": [
                    "schemaVersion",
                    "generatedAtUtc",
                    "window",
                    "kpis",
                    "domains",
                    "curves",
                    "insights",
                    "artifacts"
                ],
                "properties": {
                    "schemaVersion": { "type": "string", "const": "1.0" },
                    "generatedAtUtc": { "type": "string", "format": "date-time" },
                    "window": {
                        "type": "object",
                        "required": [
                            "kind",
                            "label",
                            "fromUtc",
                            "toUtc",
                            "prevFromUtc",
                            "prevToUtc",
                            "durationHours",
                            "bucketKind",
                            "tzOffsetMinutes",
                            "bucketKeys"
                        ],
                        "properties": {
                            "kind": { "type": "string" },
                            "label": { "type": "string" },
                            "fromUtc": { "type": "string", "format": "date-time" },
                            "toUtc": { "type": "string", "format": "date-time" },
                            "prevFromUtc": { "type": "string", "format": "date-time" },
                            "prevToUtc": { "type": "string", "format": "date-time" },
                            "durationHours": { "type": "number" },
                            "bucketKind": { "type": "string", "enum": ["hour", "day"] },
                            "tzOffsetMinutes": { "type": "integer" },
                            "bucketKeys": { "type": "array", "items": { "type": "string" } }
                        }
                    },
                    "kpis": { "$ref": "#/$defs/DigestKpisV1" },
                    "domains": domains_schema(),
                    "curves": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["id", "title", "domain", "metricKind", "aggregation", "unit", "thresholds", "points", "stats"],
                            "properties": {
                                "id": { "type": "string" },
                                "title": { "type": "string" },
                                "domain": { "type": "string" },
                                "metricKind": { "type": "string" },
                                "aggregation": { "type": "string" },
                                "unit": { "type": "string" },
                                "secondaryUnit": { "type": ["string", "null"] },
                                "thresholds": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "required": ["label", "value", "severity"],
                                        "properties": {
                                            "label": { "type": "string" },
                                            "value": { "type": "number" },
                                            "severity": { "type": "string" }
                                        }
                                    }
                                },
                                "points": {
                                    "type": "array",
                                    "items": { "$ref": "#/$defs/CurvePointV1" }
                                },
                                "stats": { "$ref": "#/$defs/CurveStatsV1" }
                            }
                        }
                    },
                    "insights": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["code", "severity", "message"],
                            "properties": {
                                "code": { "type": "string" },
                                "severity": { "type": "string" },
                                "message": { "type": "string" }
                            }
                        }
                    },
                    "artifacts": {
                        "type": "object",
                        "required": ["json", "markdown", "openmetrics", "otlpJson", "historyJsonl"],
                        "properties": {
                            "json": { "type": "string" },
                            "markdown": { "type": "string" },
                            "openmetrics": { "type": "string" },
                            "otlpJson": { "type": "string" },
                            "historyJsonl": { "type": "string" }
                        }
                    }
                }
            },
            "CurvePointV1": {
                "type": "object",
                "required": ["bucket", "label", "value"],
                "properties": {
                    "bucket": { "type": "string" },
                    "label": { "type": "string" },
                    "value": { "type": ["number", "null"] },
                    "prevValue": { "type": ["number", "null"] },
                    "secondary": { "type": ["number", "null"] },
                    "min": { "type": ["number", "null"] },
                    "max": { "type": ["number", "null"] }
                }
            },
            "CurveStatsV1": {
                "type": "object",
                "properties": {
                    "min": { "type": ["number", "null"] },
                    "max": { "type": ["number", "null"] },
                    "mean": { "type": ["number", "null"] },
                    "latest": { "type": ["number", "null"] },
                    "total": { "type": ["number", "null"] },
                    "prevTotal": { "type": ["number", "null"] },
                    "prevMean": { "type": ["number", "null"] },
                    "deltaPctVsPrev": { "type": ["number", "null"] }
                }
            },
            "OpenBusDiscoveryV1": open_bus_discovery_schema(),
            "TelemetryCloudEventDataV1": {
                "type": "object",
                "required": ["windowKind", "windowLabel", "kpis", "seriesIds", "deltaHighlights"],
                "properties": {
                    "windowKind": { "type": "string" },
                    "windowLabel": { "type": "string" },
                    "kpis": { "$ref": "#/$defs/DigestKpisV1" },
                    "seriesIds": { "type": "array", "items": { "type": "string" } },
                    "deltaHighlights": { "type": "array", "items": { "type": "string" } }
                }
            },
            "TelemetryCloudEventV1": {
                "type": "object",
                "required": [
                    "specversion",
                    "id",
                    "source",
                    "type",
                    "subject",
                    "time",
                    "datacontenttype",
                    "dataschema",
                    "maintseq",
                    "data"
                ],
                "properties": {
                    "specversion": { "type": "string", "const": "1.0" },
                    "id": { "type": "string" },
                    "source": { "type": "string", "format": "uri-reference" },
                    "type": { "type": "string" },
                    "subject": { "type": "string" },
                    "time": { "type": "string", "format": "date-time" },
                    "datacontenttype": { "type": "string", "const": "application/json" },
                    "dataschema": { "type": "string", "format": "uri-reference" },
                    "maintseq": { "type": "integer", "minimum": 1 },
                    "data": { "$ref": "#/$defs/TelemetryCloudEventDataV1" }
                }
            },
            "LogHealthV1": log_health_schema()
        }
    })
}

/// Emit an AsyncAPI 3.0 contract describing all push/streaming/pull channels exposed by Maint kernel with explicit host/pipe bindings.
#[must_use]
pub fn build_telemetry_asyncapi_3_0_with(http_host: &str, pipe_name: &str) -> String {
    let clean_host = http_host
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let eff_host = if clean_host.is_empty() {
        "127.0.0.1:34020"
    } else {
        clean_host
    };
    let clean_pipe = pipe_name.trim();
    let eff_pipe = if clean_pipe.is_empty() {
        r"\\.\pipe\MaintTelemetryV1"
    } else {
        clean_pipe
    };
    format!(
        "asyncapi: '3.0.0'\n\
info:\n\
  title: Maint Headless Telemetry Open Bus\n\
  version: '{}'\n\
  description: Zero-rendering Windows host telemetry kernel exposing CloudEvents v1.0, OpenMetrics 1.0, OTLP/HTTP JSON, runtime status, and historical curve routes.\n\
servers:\n\
  loopbackHttp:\n\
    host: {eff_host}\n\
    protocol: http\n\
    security:\n\
      - $ref: '#/components/securitySchemes/bearerAuth'\n\
  namedPipe:\n\
    host: '{eff_pipe}'\n\
    protocol: windows-named-pipe\n\
channels:\n\
  telemetryHealth:\n\
    address: /v1/telemetry/health\n\
    messages:\n\
      health:\n\
        contentType: application/json\n\
  telemetryDiscovery:\n\
    address: /v1/telemetry/discovery\n\
    messages:\n\
      discovery:\n\
        contentType: application/json\n\
  telemetrySnapshot:\n\
    address: /v1/telemetry/snapshot\n\
    messages:\n\
      snapshot:\n\
        $ref: '#/components/messages/MaintTelemetrySnapshotV1'\n\
  telemetrySeries:\n\
    address: /v1/telemetry/series\n\
    messages:\n\
      series:\n\
        contentType: application/json\n\
  runtimeDaemons:\n\
    address: /v1/runtime/daemons\n\
    messages:\n\
      daemons:\n\
        contentType: application/json\n\
  runtimeCapabilities:\n\
    address: /v1/runtime/capabilities\n\
    messages:\n\
      capabilities:\n\
        contentType: application/json\n\
  reportsAuditLatest:\n\
    address: /v1/reports/audit-latest\n\
    messages:\n\
      auditLatest:\n\
        contentType: application/json\n\
  reportsMemcache:\n\
    address: /v1/reports/memcache\n\
    messages:\n\
      memcache:\n\
        contentType: application/json\n\
  reportsGcTrend:\n\
    address: /v1/reports/gc-trend\n\
    messages:\n\
      gcTrend:\n\
        contentType: application/json\n\
  reportsAuditHistory:\n\
    address: /v1/reports/audit-history\n\
    messages:\n\
      auditHistory:\n\
        contentType: application/json\n\
  reportsLogs:\n\
    address: /v1/reports/logs\n\
    messages:\n\
      logReport:\n\
        contentType: application/json\n\
  logsHealth:\n\
    address: /v1/logs/health\n\
    messages:\n\
      logHealth:\n\
        contentType: application/json\n\
  otlpLogs:\n\
    address: /v1/otlp/logs\n\
    messages:\n\
      otlpLogsJson:\n\
        contentType: application/json\n\
  telemetrySchema:\n\
    address: /v1/telemetry/schema\n\
    messages:\n\
      jsonSchema:\n\
        contentType: application/schema+json\n\
  telemetryAsyncApi:\n\
    address: /v1/telemetry/asyncapi\n\
    messages:\n\
      asyncApiYaml:\n\
        contentType: application/yaml\n\
  telemetryStream:\n\
    address: /v1/telemetry/stream\n\
    messages:\n\
      cloudEventSse:\n\
        $ref: '#/components/messages/TelemetryCloudEventSseV1'\n\
  namedPipeStream:\n\
    address: '{eff_pipe}'\n\
    servers:\n\
      - $ref: '#/servers/namedPipe'\n\
    messages:\n\
      cloudEventNdjson:\n\
        $ref: '#/components/messages/TelemetryCloudEventV1'\n\
  openmetricsScrape:\n\
    address: /metrics\n\
    messages:\n\
      openmetrics:\n\
        contentType: application/openmetrics-text; version=1.0.0; charset=utf-8\n\
  otlpMetrics:\n\
    address: /v1/otlp/metrics\n\
    messages:\n\
      otlpJson:\n\
        contentType: application/json\n\
operations:\n\
  receiveTelemetryStream:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/telemetryStream'\n\
  receiveNamedPipeStream:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/namedPipeStream'\n\
  queryTelemetrySnapshot:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/telemetrySnapshot'\n\
  queryRuntimeDaemons:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/runtimeDaemons'\n\
  scrapeOpenMetrics:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/openmetricsScrape'\n\
  scrapeOtlpMetrics:\n\
    action: receive\n\
    channel:\n\
      $ref: '#/channels/otlpMetrics'\n\
components:\n\
  securitySchemes:\n\
    bearerAuth:\n\
      type: http\n\
      scheme: bearer\n\
      description: Per-boot token stored in %LOCALAPPDATA%\\Maint\\state\\telemetry-push-token\n\
  messages:\n\
    MaintTelemetrySnapshotV1:\n\
      contentType: application/json\n\
      payload:\n\
        $ref: '/v1/telemetry/schema#/$defs/MaintTelemetrySnapshotV1'\n\
    TelemetryCloudEventV1:\n\
      contentType: application/cloudevents+json\n\
      payload:\n\
        $ref: '/v1/telemetry/schema#/$defs/TelemetryCloudEventV1'\n\
    TelemetryCloudEventSseV1:\n\
      contentType: text/event-stream\n\
      payload:\n\
        $ref: '/v1/telemetry/schema#/$defs/TelemetryCloudEventV1'\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Emit an AsyncAPI 3.0 contract describing all push/streaming/pull channels exposed by Maint kernel.
#[must_use]
pub fn build_telemetry_asyncapi_3_0() -> String {
    build_telemetry_asyncapi_3_0_with(
        "127.0.0.1:34020",
        maint_core::config::DEFAULT_DIGEST_PIPE_NAME,
    )
}
