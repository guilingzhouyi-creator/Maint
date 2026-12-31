//! Pure OS-agnostic Open Telemetry Bus route descriptors, CloudEvent type identifiers,
//! and telemetry report section validator (SSOT shared across `maint-observe` and `maint-protocol`).

use serde::Serialize;
pub mod ipc;
pub const TELEMETRY_PAGE_SIZE: usize = 64;

/// Canonical static prefix / schema version for Open Bus discovery payloads.
pub const OPEN_BUS_DISCOVERY_SCHEMA_VERSION: &str = "1.0";

/// Canonical well-known discovery paths for AI Agent & MCP clients.
pub const WELL_KNOWN_MCP_PATH: &str = "/.well-known/mcp.json";
pub const WELL_KNOWN_AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// Supported Open Telemetry Bus protocols advertised in `/v1/telemetry/discovery` and `/v1/telemetry/health`.
pub const OPEN_BUS_PROTOCOLS: [&str; 8] = [
    "cloudevents/1.0",
    "openmetrics/1.0",
    "otlp-http-json/1.0",
    "json-schema/2020-12",
    crate::STREAM_SCHEMA_V1,
    "asyncapi/3.1",
    "openapi/3.2",
    "mcp/2026-07-28",
];

pub const CLOUD_EVENT_CONNECTED: &str = "dev.maint.telemetry.connected.v1";
pub const CLOUD_EVENT_DIGEST_READY: &str = "dev.maint.telemetry.digest.ready.v1";
pub const CLOUD_EVENT_AUDIT_COMPLETED: &str = "dev.maint.telemetry.audit.completed.v1";
pub const CLOUD_EVENT_GC_COMPLETED: &str = "dev.maint.telemetry.gc.completed.v1";
pub const CLOUD_EVENT_CONFIG_RELOADED: &str = "dev.maint.telemetry.config.reloaded.v1";
pub const CLOUD_EVENT_LOG_ALERT: &str = "dev.maint.telemetry.log.alert.v1";
pub const CLOUD_EVENT_OVERRUN: &str = "dev.maint.telemetry.overrun.v1";

/// Canonical CloudEvents v1.0 payload emitted when a subscriber observes a telemetry sequence gap.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryOverrunEvent<'a> {
    pub specversion: &'static str,
    #[serde(rename = "type")]
    pub event_type: &'static str,
    pub time: &'a str,
    pub expected_seq: u64,
    pub observed_seq: u64,
}

impl<'a> TelemetryOverrunEvent<'a> {
    #[must_use]
    pub const fn new(time: &'a str, expected_seq: u64, observed_seq: u64) -> Self {
        Self {
            specversion: "1.0",
            event_type: CLOUD_EVENT_OVERRUN,
            time,
            expected_seq,
            observed_seq,
        }
    }
}

/// Canonical CloudEvents v1.0 type identifiers emitted on SSE and local IPC push streams.
pub const OPEN_BUS_CLOUD_EVENT_TYPES: [&str; 8] = [
    CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY,
    CLOUD_EVENT_AUDIT_COMPLETED,
    CLOUD_EVENT_GC_COMPLETED,
    CLOUD_EVENT_CONFIG_RELOADED,
    CLOUD_EVENT_LOG_ALERT,
    CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_PEER_WAKE,
];

/// The same bounded filter set is used by all subscription transports.
pub const MAX_EVENT_FILTERS: usize = 32;
pub const MAX_EVENT_TYPE_BYTES: usize = 255;
pub const MCP_EVENT_BATCH: usize = 16;
pub const URI_TELEMETRY_PUSH_STREAM: &str = "maint://telemetry/push-stream";
pub const PUSH_CURSOR: &str = "afterSeq";
pub const CLOUD_EVENT_PEER_WAKE: &str = "dev.maint.peer.wake.v1";
pub const CLOUD_EVENT_NETWORK_ALERT: &str = "dev.maint.telemetry.network.alert.v1";

pub fn valid_event_type(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_EVENT_TYPE_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
pub fn event_filters<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<Vec<String>> {
    let mut filters = Vec::new();
    for name in names {
        if filters.len() >= MAX_EVENT_FILTERS
            || !valid_event_type(name)
            || filters.iter().any(|v| v == name)
        {
            return None;
        }
        filters.push(name.to_owned());
    }
    Some(filters)
}

pub fn matches_event_type(filters: &[String], name: &str) -> bool {
    valid_event_type(name) && (filters.is_empty() || filters.iter().any(|f| f == name))
}

/// Canonical list of all 16 Open Bus T0 MCP resource URIs (SSOT shared across observe & protocol).
#[must_use]
pub const fn canonical_open_bus_resource_uris() -> [&'static str; 16] {
    [
        "maint://protocol/catalog",
        "maint://runtime/daemons",
        "maint://config/capabilities",
        "maint://config/domains",
        "maint://logs/health",
        "maint://reports/audit-latest",
        "maint://telemetry/discovery",
        "maint://telemetry/endpoints",
        "maint://telemetry/snapshot",
        "maint://telemetry/series",
        "maint://telemetry/openmetrics",
        "maint://telemetry/otlp-metrics",
        "maint://telemetry/otlp-logs",
        URI_TELEMETRY_PUSH_STREAM,
        "maint://telemetry/schema",
        "maint://telemetry/asyncapi",
    ]
}

/// Canonical MCP resource URIs associated with the Open Telemetry Bus discovery manifest.
pub const OPEN_BUS_DISCOVERY_MCP_RESOURCES: [&str; 16] = canonical_open_bus_resource_uris();

/// Canonical HTTP route descriptor shared across `http_router`, AsyncAPI 3.1, OpenAPI 3.2, and `maint schema`.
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

pub const NETWORK_SAMPLE_PATH: &str = "/v1/network/traffic/sample";
pub const NETWORK_SAMPLE_SCHEMA: &str = "maint.network.traffic.sample.v1";
pub const NETWORK_TRAFFIC_PATH: &str = "/v1/network/traffic";
pub const NETWORK_TRAFFIC_SCHEMA: &str = "maint.network.traffic.v1";

/// Bounded, request-scoped HTTP pages of Maint NDJSON frames.
pub const STREAM_PAGE_MAX_ITEMS: usize = 500;
pub const STREAM_PAGE_DEFAULT_ITEMS: usize = 100;
pub const STREAM_OPERATION_HEADER: &str = "X-Op-Id";
pub const STREAM_SCHEMA_HEADER: &str = "X-Stream-Schema";
pub const STREAM_LOGS_CURSOR: &str = "cursor";
pub const STREAM_HISTORY_CURSOR: &str = "afterSeq";
pub const STREAM_NDJSON_MEDIA: &str = "application/x-ndjson";

/// Complete Open Telemetry Bus HTTP route table.
pub const OPEN_BUS_ROUTES: [OpenBusRouteSpec; 31] = [
    OpenBusRouteSpec {
        key: "wellKnownMcp",
        template: WELL_KNOWN_MCP_PATH,
        path: WELL_KNOWN_MCP_PATH,
        method: "GET",
        content_type: "application/json",
        summary: "Standardized MCP 2026-07-28 server discovery document",
    },
    OpenBusRouteSpec {
        key: "wellKnownAgentCard",
        template: WELL_KNOWN_AGENT_CARD_PATH,
        path: WELL_KNOWN_AGENT_CARD_PATH,
        method: "GET",
        content_type: "application/json",
        summary: "AI Agent capability card linking MCP, OpenAPI, AsyncAPI, and telemetry contracts",
    },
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
        summary: "MCP 2026-07-28 Streamable HTTP T0 read-only JSON-RPC / SSE endpoint",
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
        summary: "OpenAPI specification for Open Telemetry Bus routes",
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
        summary: "Standard and elevated daemon liveness and queue telemetry",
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
        key: "reportsDigest",
        template: "/v1/reports/digest{?window,hours}",
        path: "/v1/reports/digest",
        method: "GET",
        content_type: "application/json",
        summary: "Headless telemetry digest summary",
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
        key: "reportsMemoryFileCache",
        template: "/v1/reports/memory-file-cache{?hours}",
        path: "/v1/reports/memory-file-cache",
        method: "GET",
        content_type: "application/json",
        summary: "Memory file-cache and standby footprint analytics",
    },
    OpenBusRouteSpec {
        key: "reportsStorageReclaim",
        template: "/v1/reports/storage-reclaim",
        path: "/v1/reports/storage-reclaim",
        method: "GET",
        content_type: "application/json",
        summary: "Storage reclaim history and category analytics",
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
        content_type: STREAM_NDJSON_MEDIA,
        summary: "Redacted chunked NDJSON runtime log stream (maint.stream.v1)",
    },
    OpenBusRouteSpec {
        key: "streamsAuditHistory",
        template: "/v1/streams/audit-history{?afterSeq,limit}",
        path: "/v1/streams/audit-history",
        method: "GET",
        content_type: STREAM_NDJSON_MEDIA,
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
        key: "otlpTraces",
        template: "/v1/otlp/traces{?hours,limit}",
        path: "/v1/otlp/traces",
        method: "GET",
        content_type: "application/json",
        summary: "OpenTelemetry OTLP/HTTP JSON causal trace spans export",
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
    OpenBusRouteSpec {
        key: "networkTrafficSample",
        template: NETWORK_SAMPLE_PATH,
        path: NETWORK_SAMPLE_PATH,
        method: "GET",
        content_type: "application/json",
        summary: "Timed aggregate byte counters and valid deltas between consecutive samples",
    },
    OpenBusRouteSpec {
        key: "networkTraffic",
        template: NETWORK_TRAFFIC_PATH,
        path: NETWORK_TRAFFIC_PATH,
        method: "GET",
        content_type: "application/json",
        summary: "Cumulative receive and transmit bytes across non-loopback interfaces",
    },
];

/// Canonical SSOT validation for `maint_telemetry(kind, section)` across stdio MCP and Open Bus HTTP.
pub fn validate_reports_kind_section(kind: &str, section: &str) -> std::result::Result<(), String> {
    let valid: &[&str] = match kind {
        "logs" => &[
            "summary",
            "agent",
            "trace",
            "categories",
            "recent",
            "insights",
            "health",
            "all",
        ],
        "memory_file_cache" => &["summary", "kpis", "curves", "recent", "insights", "all"],
        "storage_reclaim" => &[
            "summary",
            "categories",
            "daily",
            "recent",
            "insights",
            "all",
        ],
        "sessions" => &[
            "summary",
            "agent",
            "tiers",
            "reclaim",
            "subagents",
            "search",
            "archives",
            "gateway",
            "all",
        ],
        "digest" => &[
            "summary",
            "kpis",
            "curves",
            "domains",
            "insights",
            "openmetrics",
            "otlp",
            "schema",
            "all",
        ],
        "network" => &["summary", "targets", "all"],
        other => {
            return Err(format!(
                "unknown report kind `{other}`; expected one of: logs, memory_file_cache, storage_reclaim, sessions, digest, network"
            ));
        }
    };
    if valid.contains(&section) {
        Ok(())
    } else {
        Err(format!(
            "section `{section}` is invalid for kind `{kind}`; valid sections: {}",
            valid.join(", ")
        ))
    }
}
