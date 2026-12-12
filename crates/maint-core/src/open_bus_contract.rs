//! Single Source of Truth (SSOT) for Open Telemetry Bus HTTP routes, protocols, and CloudEvent types.

use serde::Serialize;

/// Canonical static prefix / schema version for Open Bus discovery payloads.
pub const OPEN_BUS_DISCOVERY_SCHEMA_VERSION: &str = "1.0";

/// Supported Open Telemetry Bus protocols advertised in `/v1/telemetry/discovery` and `/v1/telemetry/health`.
pub const OPEN_BUS_PROTOCOLS: [&str; 6] = [
    "cloudevents/1.0",
    "openmetrics/1.0",
    "otlp-http-json/1.0",
    "json-schema/2020-12",
    "asyncapi/3.0",
    "mcp/2025-11-25",
];

pub const CLOUD_EVENT_CONNECTED: &str = "dev.maint.telemetry.connected.v1";
pub const CLOUD_EVENT_DIGEST_READY: &str = "dev.maint.telemetry.digest.ready.v1";
pub const CLOUD_EVENT_AUDIT_COMPLETED: &str = "dev.maint.telemetry.audit.completed.v1";
pub const CLOUD_EVENT_GC_COMPLETED: &str = "dev.maint.telemetry.gc.completed.v1";
pub const CLOUD_EVENT_CONFIG_RELOADED: &str = "dev.maint.telemetry.config.reloaded.v1";
pub const CLOUD_EVENT_LOG_ALERT: &str = "dev.maint.telemetry.log.alert.v1";
pub const CLOUD_EVENT_OVERRUN: &str = "dev.maint.telemetry.overrun.v1";

/// Canonical CloudEvents v1.0 type identifiers emitted on SSE (`sse.rs`) and Named Pipe (`maint.pipe.ctrl.v1`).
pub const OPEN_BUS_CLOUD_EVENT_TYPES: [&str; 7] = [
    CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY,
    CLOUD_EVENT_AUDIT_COMPLETED,
    CLOUD_EVENT_GC_COMPLETED,
    CLOUD_EVENT_CONFIG_RELOADED,
    CLOUD_EVENT_LOG_ALERT,
    CLOUD_EVENT_OVERRUN,
];

/// Alias for consumers expecting `CLOUD_EVENT_TYPES`.
pub const CLOUD_EVENT_TYPES: [&str; 7] = OPEN_BUS_CLOUD_EVENT_TYPES;

/// Canonical MCP resource URIs associated with the Open Telemetry Bus discovery manifest.
pub const OPEN_BUS_DISCOVERY_MCP_RESOURCES: [&str; 21] = [
    "maint://runtime/daemons",
    "maint://config/capabilities",
    "maint://config/domains",
    "maint://config/catalog",
    "maint://extensions/topology",
    "maint://reports/audit-latest",
    "maint://reports/autogc-latest",
    "maint://reports/memcache",
    "maint://reports/gc-trend",
    "maint://reports/audit-history",
    "maint://reports/logs",
    "maint://logs/health",
    "maint://telemetry/endpoints",
    "maint://telemetry/discovery",
    "maint://telemetry/snapshot",
    "maint://telemetry/series",
    "maint://telemetry/openmetrics",
    "maint://telemetry/otlp-metrics",
    "maint://telemetry/otlp-logs",
    "maint://telemetry/push-stream",
    "maint://telemetry/asyncapi",
];

/// Canonical HTTP route descriptor shared across `http_router`, AsyncAPI 3.0, OpenAPI 3.1, and `maint schema`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenBusRouteSpec {
    pub key: &'static str,
    pub template: &'static str,
    pub path: &'static str,
    pub method: &'static str,
    pub content_type: &'static str,
    pub summary: &'static str,
}

/// Complete Open Telemetry Bus HTTP route table (25 live routes).
pub const OPEN_BUS_ROUTES: [OpenBusRouteSpec; 25] = [
    OpenBusRouteSpec {
        key: "health",
        template: "/v1/telemetry/health",
        path: "/v1/telemetry/health",
        method: "GET",
        content_type: "application/json",
        summary: "Open Telemetry Bus liveness & supported protocols",
    },
    OpenBusRouteSpec {
        key: "discovery",
        template: "/v1/telemetry/discovery",
        path: "/v1/telemetry/discovery",
        method: "GET",
        content_type: "application/json",
        summary: "Dynamic endpoint, route, resource, and CloudEvents discovery manifest",
    },
    OpenBusRouteSpec {
        key: "mcp",
        template: "/mcp",
        path: "/mcp",
        method: "POST",
        content_type: "application/json",
        summary: "MCP 2025-11-25 Streamable HTTP T0 read-only JSON-RPC / SSE endpoint",
    },
    OpenBusRouteSpec {
        key: "snapshot",
        template: "/v1/telemetry/snapshot{?window,bucket,days,hours}",
        path: "/v1/telemetry/snapshot",
        method: "GET",
        content_type: "application/json",
        summary: "Headless Telemetry Snapshot V1 over preset or custom time window",
    },
    OpenBusRouteSpec {
        key: "series",
        template: "/v1/telemetry/series{?window,bucket,domain}",
        path: "/v1/telemetry/series",
        method: "GET",
        content_type: "application/json",
        summary: "Normalized quantitative KPI series optionally filtered by domain",
    },
    OpenBusRouteSpec {
        key: "streamSse",
        template: "/v1/telemetry/stream{?lastEventId,types,includeSnapshot}",
        path: "/v1/telemetry/stream",
        method: "GET",
        content_type: "text/event-stream",
        summary: "CNCF CloudEvents v1.0 Server-Sent Events push stream",
    },
    OpenBusRouteSpec {
        key: "schema",
        template: "/v1/telemetry/schema",
        path: "/v1/telemetry/schema",
        method: "GET",
        content_type: "application/schema+json",
        summary: "Telemetry JSON Schema Draft 2020-12 contract",
    },
    OpenBusRouteSpec {
        key: "openapi",
        template: "/v1/telemetry/openapi.json",
        path: "/v1/telemetry/openapi.json",
        method: "GET",
        content_type: "application/openapi+json",
        summary: "OpenAPI 3.1.0 specification for Open Telemetry Bus routes",
    },
    OpenBusRouteSpec {
        key: "asyncapi",
        template: "/v1/telemetry/asyncapi",
        path: "/v1/telemetry/asyncapi",
        method: "GET",
        content_type: "application/yaml",
        summary: "AsyncAPI 3.0 specification for SSE & Named Pipe channels",
    },
    OpenBusRouteSpec {
        key: "openmetrics",
        template: "/metrics",
        path: "/metrics",
        method: "GET",
        content_type: "application/openmetrics-text; version=1.0.0; charset=utf-8",
        summary: "CNCF OpenMetrics 1.0 exposition metrics",
    },
    OpenBusRouteSpec {
        key: "otlpMetrics",
        template: "/v1/otlp/metrics",
        path: "/v1/otlp/metrics",
        method: "GET",
        content_type: "application/json",
        summary: "OpenTelemetry OTLP/HTTP JSON metrics snapshot",
    },
    OpenBusRouteSpec {
        key: "runtimeDaemons",
        template: "/v1/runtime/daemons",
        path: "/v1/runtime/daemons",
        method: "GET",
        content_type: "application/json",
        summary: "Dual-IL daemon liveness and queue telemetry",
    },
    OpenBusRouteSpec {
        key: "runtimeCapabilities",
        template: "/v1/runtime/capabilities",
        path: "/v1/runtime/capabilities",
        method: "GET",
        content_type: "application/json",
        summary: "Canonical host capability probe & tool cache matrix",
    },
    OpenBusRouteSpec {
        key: "configDomains",
        template: "/v1/config/domains",
        path: "/v1/config/domains",
        method: "GET",
        content_type: "application/json",
        summary: "Consolidated 8-domain configuration plane inventory",
    },
    OpenBusRouteSpec {
        key: "reportsAuditLatest",
        template: "/v1/reports/audit-latest",
        path: "/v1/reports/audit-latest",
        method: "GET",
        content_type: "application/json",
        summary: "Latest persisted host audit verdict",
    },
    OpenBusRouteSpec {
        key: "reportsMemcache",
        template: "/v1/reports/memcache{?hours}",
        path: "/v1/reports/memcache",
        method: "GET",
        content_type: "application/json",
        summary: "Memory cache & standby footprint analytics",
    },
    OpenBusRouteSpec {
        key: "reportsGcTrend",
        template: "/v1/reports/gc-trend",
        path: "/v1/reports/gc-trend",
        method: "GET",
        content_type: "application/json",
        summary: "AutoGC & clean reclaim history trend",
    },
    OpenBusRouteSpec {
        key: "reportsAuditHistory",
        template: "/v1/reports/audit-history{?limit}",
        path: "/v1/reports/audit-history",
        method: "GET",
        content_type: "application/json",
        summary: "Persisted audit history time-series",
    },
    OpenBusRouteSpec {
        key: "reportsLogs",
        template: "/v1/reports/logs{?hours,domain,level,component,opId,traceId,compact}",
        path: "/v1/reports/logs",
        method: "GET",
        content_type: "application/json",
        summary: "Compact structured runtime log triage summary",
    },
    OpenBusRouteSpec {
        key: "streamsLogs",
        template: "/v1/streams/logs{?hours,level,domain,component,limit,cursor}",
        path: "/v1/streams/logs",
        method: "GET",
        content_type: "application/x-ndjson",
        summary: "Redacted chunked NDJSON runtime log stream (maint.stream.v1)",
    },
    OpenBusRouteSpec {
        key: "streamsAuditHistory",
        template: "/v1/streams/audit-history{?afterSeq,limit}",
        path: "/v1/streams/audit-history",
        method: "GET",
        content_type: "application/x-ndjson",
        summary: "Redacted chunked NDJSON audit history stream (maint.stream.v1)",
    },
    OpenBusRouteSpec {
        key: "logsHealth",
        template: "/v1/logs/health",
        path: "/v1/logs/health",
        method: "GET",
        content_type: "application/json",
        summary: "Logging disk budget, rotation, and self-telemetry health",
    },
    OpenBusRouteSpec {
        key: "otlpLogs",
        template: "/v1/otlp/logs{?hours,limit}",
        path: "/v1/otlp/logs",
        method: "GET",
        content_type: "application/json",
        summary: "OpenTelemetry OTLP/HTTP JSON logs export",
    },
    OpenBusRouteSpec {
        key: "extensionsTopology",
        template: "/v1/extensions/topology",
        path: "/v1/extensions/topology",
        method: "GET",
        content_type: "application/json",
        summary: "Extension dependency DAG and live companion topology",
    },
    OpenBusRouteSpec {
        key: "networkCompiled",
        template: "/v1/network/compiled",
        path: "/v1/network/compiled",
        method: "GET",
        content_type: "application/json",
        summary: "Compiled network stack rules and LKG shadow diagnostics",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn open_bus_routes_and_cloud_events_are_unique() {
        let keys: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.key).collect();
        let paths: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();
        assert_eq!(keys.len(), OPEN_BUS_ROUTES.len());
        assert_eq!(paths.len(), OPEN_BUS_ROUTES.len());
        assert!(OPEN_BUS_CLOUD_EVENT_TYPES.contains(&"dev.maint.telemetry.overrun.v1"));
        assert!(OPEN_BUS_PROTOCOLS.contains(&"mcp/2025-11-25"));
    }
}
