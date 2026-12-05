use super::types::{MaintTelemetryDigestV1, QuantitativeCurve};
use serde_json::{json, Value};
use std::fmt::Write as _;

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

/// Render [`MaintTelemetryDigestV1`] as CNCF OpenMetrics 1.0 exposition text (`application/openmetrics-text; version=1.0.0; charset=utf-8`).
#[must_use]
pub fn render_openmetrics_1_0(d: &MaintTelemetryDigestV1) -> String {
    let mut out = String::with_capacity(4096);
    let wk = escape_label_value(&d.window.kind);

    let _ = writeln!(out, "# TYPE maint_disk_gc_reclaimed_bytes counter");
    let _ = writeln!(out, "# UNIT maint_disk_gc_reclaimed_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_disk_gc_reclaimed_bytes Total disk space reclaimed in window (bytes)."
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

    let _ = writeln!(out, "# TYPE maint_disk_gc_lzx_saved_bytes counter");
    let _ = writeln!(out, "# UNIT maint_disk_gc_lzx_saved_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_disk_gc_lzx_saved_bytes Net bytes saved via WOF LZX compression."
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

    let _ = writeln!(out, "# TYPE maint_memory_vram_reclaimed_bytes counter");
    let _ = writeln!(out, "# UNIT maint_memory_vram_reclaimed_bytes bytes");
    let _ = writeln!(
        out,
        "# HELP maint_memory_vram_reclaimed_bytes RAM/VRAM reclaimed in window (bytes)."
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

    let _ = writeln!(out, "# TYPE maint_ai_requests counter");
    let _ = writeln!(
        out,
        "# HELP maint_ai_requests Total tracked AI assistant API requests in window."
    );
    let _ = writeln!(
        out,
        "maint_ai_requests{{window=\"{wk}\"}} {}",
        d.kpis.ai_requests
    );

    let _ = writeln!(out, "# TYPE maint_ai_cost_usd gauge");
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
            let mname = if om_unit == "1" {
                format!("maint_series_{sid}")
            } else {
                format!("maint_series_{sid}_{om_unit}")
            };
            let om_type = if s.metric_kind == "cumulative" {
                "counter"
            } else {
                "gauge"
            };
            let _ = writeln!(out, "# TYPE {mname} {om_type}");
            if om_unit != "1" {
                let _ = writeln!(out, "# UNIT {mname} {om_unit}");
            }
            let _ = writeln!(out, "# HELP {mname} {}", s.title);
            let _ = writeln!(
                out,
                "{mname}{{window=\"{wk}\",domain=\"{}\"}} {:.4}",
                escape_label_value(&s.domain),
                latest * scale
            );
        }
    }

    let _ = writeln!(out, "# EOF");
    out
}

fn otlp_attr(key: &str, val: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": val }
    })
}

fn curve_to_otlp_metric(s: &QuantitativeCurve, time_nano: &str, wk: &str) -> Value {
    let latest_val = s.stats.latest.or(s.stats.mean).unwrap_or(0.0);
    let dp = json!({
        "attributes": [
            otlp_attr("maint.window.kind", wk),
            otlp_attr("maint.domain", &s.domain),
            otlp_attr("maint.aggregation", &s.aggregation),
        ],
        "timeUnixNano": time_nano,
        "asDouble": latest_val,
    });
    if s.metric_kind == "cumulative" {
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": s.unit,
            "sum": {
                "dataPoints": [dp],
                "aggregationTemporality": 2,
                "isMonotonic": true,
            }
        })
    } else {
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": s.unit,
            "gauge": {
                "dataPoints": [dp],
            }
        })
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON (`v1` `ExportMetricsServiceRequest`) payload cleanly without heavy proto crates.
#[must_use]
pub fn build_otlp_metrics_json(d: &MaintTelemetryDigestV1) -> Value {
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
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.lzx_saved_gb,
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
        metrics.push(curve_to_otlp_metric(c, &time_nano, wk));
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

/// Emit a JSON Schema Draft 2020-12 contract describing `MaintTelemetryDigestV1` and CloudEvents v1.0 push frames.
#[must_use]
pub fn build_telemetry_json_schema_2020_12() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://maint.local/schemas/telemetry-v1.schema.json",
        "title": "Maint Open Telemetry Wire Contracts v1",
        "type": "object",
        "properties": {
            "snapshot": { "$ref": "#/$defs/MaintTelemetrySnapshotV1" },
            "cloudEvent": { "$ref": "#/$defs/TelemetryCloudEventV1" }
        },
        "$defs": {
            "MaintTelemetrySnapshotV1": {
                "type": "object",
                "required": ["schemaVersion", "generatedAtUtc", "window", "kpis", "domains", "curves", "insights"],
                "properties": {
                    "schemaVersion": { "type": "string", "const": "1.0" },
                    "generatedAtUtc": { "type": "string", "format": "date-time" },
                    "window": { "type": "object" },
                    "kpis": { "type": "object" },
                    "domains": {
                        "type": "object",
                        "properties": {
                            "diskGc": {
                                "type": "object",
                                "required": ["byVolumeGb", "volumeForecasts"]
                            },
                            "memoryCache": { "type": "object" },
                            "auditHealth": { "type": "object" },
                            "aiSessions": { "type": "object" }
                        }
                    },
                    "curves": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["id", "domain", "metricKind", "aggregation", "unit", "points", "stats"]
                        }
                    },
                    "insights": { "type": "array" }
                }
            },
            "TelemetryCloudEventV1": {
                "type": "object",
                "required": ["specversion", "id", "source", "type", "time", "datacontenttype", "maintseq", "data"],
                "properties": {
                    "specversion": { "type": "string", "const": "1.0" },
                    "id": { "type": "string" },
                    "source": { "type": "string", "format": "uri-reference" },
                    "type": { "type": "string" },
                    "subject": { "type": "string" },
                    "time": { "type": "string", "format": "date-time" },
                    "datacontenttype": { "type": "string", "const": "application/json" },
                    "dataschema": { "type": "string" },
                    "maintseq": { "type": "integer", "minimum": 1 },
                    "data": { "type": "object" }
                }
            }
        }
    })
}

/// Emit an AsyncAPI 3.0 contract describing all push/streaming/pull channels exposed by Maint kernel.
#[must_use]
pub fn build_telemetry_asyncapi_3_0() -> String {
    format!(
        "asyncapi: '3.0.0'\n\
         info:\n\
         \x20 title: Maint Headless Telemetry Open Bus\n\
         \x20 version: '{}'\n\
         \x20 description: Zero-rendering Windows host telemetry kernel exposing CloudEvents v1.0, OpenMetrics 1.0, and OTLP/HTTP JSON.\n\
         servers:\n\
         \x20 loopbackSse:\n\
         \x20   host: 127.0.0.1:34020\n\
         \x20   protocol: http\n\
         \x20 namedPipe:\n\
         \x20   host: '\\\\\\\\.\\\\pipe\\\\MaintTelemetryV1'\n\
         \x20   protocol: windows-named-pipe\n\
         channels:\n\
         \x20 telemetryStream:\n\
         \x20   address: /v1/telemetry/stream\n\
         \x20   messages:\n\
         \x20     cloudEvent:\n\
         \x20       $ref: '#/components/messages/TelemetryCloudEventV1'\n\
         \x20 openmetricsScrape:\n\
         \x20   address: /metrics\n\
         \x20   messages:\n\
         \x20     openmetrics:\n\
         \x20       contentType: application/openmetrics-text; version=1.0.0; charset=utf-8\n\
         \x20 otlpMetrics:\n\
         \x20   address: /v1/otlp/metrics\n\
         \x20   messages:\n\
         \x20     otlpJson:\n\
         \x20       contentType: application/json\n\
         components:\n\
         \x20 messages:\n\
         \x20   TelemetryCloudEventV1:\n\
         \x20     contentType: application/cloudevents+json\n\
         \x20     payload:\n\
         \x20       $ref: 'maint://telemetry/schema#/$defs/TelemetryCloudEventV1'\n",
        env!("CARGO_PKG_VERSION")
    )
}
