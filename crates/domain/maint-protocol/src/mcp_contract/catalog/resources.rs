//! Canonical Open Bus MCP resource URI registry, URI template parser,
//! and cached resource/template projection lists.

use maint_core::math::percent_decode;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Canonical list of all 16 Open Bus read-only MCP resource URIs (includes `maint://telemetry/push-stream`).
pub use crate::open_bus_contract::canonical_open_bus_resource_uris;

/// Parsed `maint://...{?...}` resource URI splitting canonical base URI and decoded query parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMaintResourceUri<'a> {
    pub raw: &'a str,
    pub base: &'a str,
    pub query: BTreeMap<String, String>,
}

/// Parse an exact or templated `maint://...` URI (supporting RFC 6570 `{?...}` runtime queries).
#[must_use]
pub fn parse_maint_resource_uri(uri: &str) -> ParsedMaintResourceUri<'_> {
    let mut query = BTreeMap::new();
    let base = match uri.split_once('?') {
        Some((b, q)) => {
            for pair in q.split('&') {
                if pair.trim().is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let key = percent_decode(k);
                let val = percent_decode(v);
                if !key.trim().is_empty() {
                    query.insert(key, val);
                }
            }
            b
        }
        None => uri,
    };
    ParsedMaintResourceUri {
        raw: uri,
        base,
        query,
    }
}

/// Canonical Open Bus telemetry resources list shared across HTTP `/mcp` and stdio discovery alignment.
#[must_use]
pub fn canonical_open_bus_resources(
    telemetry_enabled: bool,
    schema_discovery_enabled: bool,
) -> Value {
    static RES_OFF: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static RES_TEL: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static RES_ALL: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    const BASE_JSON: &str = r#"[
{"uri":"maint://protocol/catalog","name":"protocol_catalog","title":"MCP 6-Cluster Protocol & Tool Matrix","mimeType":"application/json"},
{"uri":"maint://runtime/daemons","name":"runtime_daemons","title":"User and System Daemon Live Status & Queue","mimeType":"application/json"},
{"uri":"maint://config/capabilities","name":"capabilities","title":"Host Capabilities & Tool Cache Paths","mimeType":"application/json"},
{"uri":"maint://config/domains","name":"config_domains","title":"8-Domain Configuration Plane & Generations","mimeType":"application/json"},
{"uri":"maint://logs/health","name":"logs_health","title":"Logging Storage Budget, Rotation & Self-Telemetry Health","mimeType":"application/json"},
{"uri":"maint://reports/audit-latest","name":"audit_latest","title":"Latest Host Audit Report","mimeType":"application/json"}
]"#;
    const TEL_JSON: &str = r#"[
{"uri":"maint://telemetry/discovery","name":"telemetry_discovery","title":"Open Bus Endpoint & Discovery Manifest","mimeType":"application/json"},
{"uri":"maint://telemetry/endpoints","name":"telemetry_endpoints","title":"Open Bus HTTP/SSE & Local IPC Endpoints","mimeType":"application/json"},
{"uri":"maint://telemetry/snapshot","name":"telemetry_snapshot","title":"Headless Telemetry Snapshot V1 (JSON)","mimeType":"application/json"},
{"uri":"maint://telemetry/series","name":"telemetry_series","title":"Normalized Quantitative Series V1 (JSON)","mimeType":"application/json"},
{"uri":"maint://telemetry/openmetrics","name":"telemetry_openmetrics","title":"CNCF OpenMetrics 1.0 Exposition Text","mimeType":"application/openmetrics-text; version=1.0.0; charset=utf-8"},
{"uri":"maint://telemetry/otlp-metrics","name":"telemetry_otlp","title":"OpenTelemetry OTLP/HTTP JSON Metrics V1","mimeType":"application/json"},
{"uri":"maint://telemetry/otlp-logs","name":"telemetry_otlp_logs","title":"OpenTelemetry OTLP/HTTP JSON Logs V1","mimeType":"application/json"}
]"#;
    const SCHEMA_JSON: &str = r#"[
{"uri":"maint://telemetry/schema","name":"telemetry_schema","title":"Telemetry JSON Schema Draft 2020-12 Contract","mimeType":"application/schema+json"},
{"uri":"maint://telemetry/asyncapi","name":"telemetry_asyncapi","title":"Maint Open Telemetry Bus AsyncAPI Spec","mimeType":"application/yaml"}
]"#;
    let slot = match (telemetry_enabled, schema_discovery_enabled) {
        (false, _) => &RES_OFF,
        (true, false) => &RES_TEL,
        (true, true) => &RES_ALL,
    };
    slot.get_or_init(|| {
        let mut out =
            maint_core::from_json_bytes::<Vec<Value>>(BASE_JSON.as_bytes()).unwrap_or_default();
        if telemetry_enabled {
            out.extend(
                maint_core::from_json_bytes::<Vec<Value>>(TEL_JSON.as_bytes()).unwrap_or_default(),
            );
            out.push(json!({
                "uri": crate::strings::URI_TELEMETRY_PUSH_STREAM,
                "name": "telemetry_push_stream",
                "title": "Open Bus Event Push Stream Log",
                "mimeType": crate::strings::MIME_APPLICATION_NDJSON
            }));
            if schema_discovery_enabled {
                out.extend(
                    maint_core::from_json_bytes::<Vec<Value>>(SCHEMA_JSON.as_bytes())
                        .unwrap_or_default(),
                );
            }
        }
        Value::Array(out)
    })
    .clone()
}

/// Canonical Open Bus MCP Resource Templates list shared across HTTP `/mcp` and stdio.
#[must_use]
pub fn canonical_open_bus_resource_templates(telemetry_enabled: bool) -> Value {
    static TPL_OFF: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static TPL_ON: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    const TPL_BASE_JSON: &str = r#"[{"uriTemplate":"maint://reports/logs{?hours,domain,level,component,opId,traceId}","name":"reports_logs_filtered","title":"Filtered Maint Log Analytics","mimeType":"application/json"}]"#;
    const TPL_TEL_JSON: &str = r#"[{"uriTemplate":"maint://telemetry/snapshot{?window,bucket,hours}","name":"telemetry_snapshot_window","title":"Windowed Telemetry Snapshot","mimeType":"application/json"},{"uriTemplate":"maint://telemetry/series{?window,bucket,domain}","name":"filtered_telemetry_series","title":"Domain-Filtered Telemetry Quantitative Series","mimeType":"application/json"}]"#;
    let slot = if telemetry_enabled { &TPL_ON } else { &TPL_OFF };
    slot.get_or_init(|| {
        let mut out =
            maint_core::from_json_bytes::<Vec<Value>>(TPL_BASE_JSON.as_bytes()).unwrap_or_default();
        if telemetry_enabled {
            out.extend(
                maint_core::from_json_bytes::<Vec<Value>>(TPL_TEL_JSON.as_bytes())
                    .unwrap_or_default(),
            );
            let mut push = Value::Object(Default::default());
            push["uriTemplate"] = format!(
                "{}{{?{},limit}}",
                crate::strings::URI_TELEMETRY_PUSH_STREAM,
                maint_core::open_bus::PUSH_CURSOR
            )
            .into();
            push["name"] = "telemetry_push_page".into();
            push["title"] = "Telemetry events after an exclusive sequence".into();
            push["mimeType"] = crate::strings::MIME_APPLICATION_NDJSON.into();
            out.push(push);
        }
        Value::Array(out)
    })
    .clone()
}
