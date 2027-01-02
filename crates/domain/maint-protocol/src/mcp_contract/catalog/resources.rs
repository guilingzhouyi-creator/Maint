//! Canonical Open Bus MCP resource URI registry, URI template parser,
//! and cached resource/template projection lists.

use maint_core::math::percent_decode;
use serde_json::Value;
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

fn make_resource(uri: &str, name: &str, title: &str, mime: &str) -> Value {
    let mut obj = serde_json::Map::with_capacity(4);
    obj.insert("uri".to_owned(), Value::String(uri.to_owned()));
    obj.insert("name".to_owned(), Value::String(name.to_owned()));
    obj.insert("title".to_owned(), Value::String(title.to_owned()));
    obj.insert("mimeType".to_owned(), Value::String(mime.to_owned()));
    Value::Object(obj)
}

fn make_template(uri_tpl: &str, name: &str, title: &str, mime: &str) -> Value {
    let mut obj = serde_json::Map::with_capacity(4);
    obj.insert("uriTemplate".to_owned(), Value::String(uri_tpl.to_owned()));
    obj.insert("name".to_owned(), Value::String(name.to_owned()));
    obj.insert("title".to_owned(), Value::String(title.to_owned()));
    obj.insert("mimeType".to_owned(), Value::String(mime.to_owned()));
    Value::Object(obj)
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
    const JSON_MIME: &str = "application/json";
    let slot = match (telemetry_enabled, schema_discovery_enabled) {
        (false, _) => &RES_OFF,
        (true, false) => &RES_TEL,
        (true, true) => &RES_ALL,
    };
    slot.get_or_init(|| {
        let mut out = vec![
            make_resource(
                "maint://protocol/catalog",
                "protocol_catalog",
                "MCP 6-Cluster Protocol & Tool Matrix",
                JSON_MIME,
            ),
            make_resource(
                "maint://runtime/daemons",
                "runtime_daemons",
                "User and System Daemon Live Status & Queue",
                JSON_MIME,
            ),
            make_resource(
                "maint://config/capabilities",
                "capabilities",
                "Host Capabilities & Tool Cache Paths",
                JSON_MIME,
            ),
            make_resource(
                "maint://config/domains",
                "config_domains",
                "8-Domain Configuration Plane & Generations",
                JSON_MIME,
            ),
            make_resource(
                "maint://logs/health",
                "logs_health",
                "Logging Storage Budget, Rotation & Self-Telemetry Health",
                JSON_MIME,
            ),
            make_resource(
                "maint://reports/audit-latest",
                "audit_latest",
                "Latest Host Audit Report",
                JSON_MIME,
            ),
        ];
        if telemetry_enabled {
            out.extend([
                make_resource(
                    "maint://telemetry/discovery",
                    "telemetry_discovery",
                    "Open Bus Endpoint & Discovery Manifest",
                    JSON_MIME,
                ),
                make_resource(
                    "maint://telemetry/endpoints",
                    "telemetry_endpoints",
                    "Open Bus HTTP/SSE & Local IPC Endpoints",
                    JSON_MIME,
                ),
                make_resource(
                    "maint://telemetry/snapshot",
                    "telemetry_snapshot",
                    "Headless Telemetry Snapshot V1 (JSON)",
                    JSON_MIME,
                ),
                make_resource(
                    "maint://telemetry/series",
                    "telemetry_series",
                    "Normalized Quantitative Series V1 (JSON)",
                    JSON_MIME,
                ),
                make_resource(
                    "maint://telemetry/openmetrics",
                    "telemetry_openmetrics",
                    "CNCF OpenMetrics 1.0 Exposition Text",
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                ),
                make_resource(
                    "maint://telemetry/otlp-metrics",
                    "telemetry_otlp",
                    "OpenTelemetry OTLP/HTTP JSON Metrics V1",
                    JSON_MIME,
                ),
                make_resource(
                    "maint://telemetry/otlp-logs",
                    "telemetry_otlp_logs",
                    "OpenTelemetry OTLP/HTTP JSON Logs V1",
                    JSON_MIME,
                ),
                make_resource(
                    crate::strings::URI_TELEMETRY_PUSH_STREAM,
                    "telemetry_push_stream",
                    "Open Bus Event Push Stream Log",
                    crate::strings::MIME_APPLICATION_NDJSON,
                ),
            ]);
            if schema_discovery_enabled {
                out.extend([
                    make_resource(
                        "maint://telemetry/schema",
                        "telemetry_schema",
                        "Telemetry JSON Schema Draft 2020-12 Contract",
                        "application/schema+json",
                    ),
                    make_resource(
                        "maint://telemetry/asyncapi",
                        "telemetry_asyncapi",
                        "Maint Open Telemetry Bus AsyncAPI Spec",
                        "application/yaml",
                    ),
                ]);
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
    const JSON_MIME: &str = "application/json";
    let slot = if telemetry_enabled { &TPL_ON } else { &TPL_OFF };
    slot.get_or_init(|| {
        let mut out = vec![make_template(
            "maint://reports/logs{?hours,domain,level,component,opId,traceId}",
            "reports_logs_filtered",
            "Filtered Maint Log Analytics",
            JSON_MIME,
        )];
        if telemetry_enabled {
            let push_tpl = format!(
                "{}{{?{},limit}}",
                crate::strings::URI_TELEMETRY_PUSH_STREAM,
                maint_core::open_bus::PUSH_CURSOR
            );
            out.extend([
                make_template(
                    "maint://telemetry/snapshot{?window,bucket,hours}",
                    "telemetry_snapshot_window",
                    "Windowed Telemetry Snapshot",
                    JSON_MIME,
                ),
                make_template(
                    "maint://telemetry/series{?window,bucket,domain}",
                    "filtered_telemetry_series",
                    "Domain-Filtered Telemetry Quantitative Series",
                    JSON_MIME,
                ),
                make_template(
                    &push_tpl,
                    "telemetry_push_page",
                    "Telemetry events after an exclusive sequence",
                    crate::strings::MIME_APPLICATION_NDJSON,
                ),
            ]);
        }
        Value::Array(out)
    })
    .clone()
}
