//! Pure read-only Open Bus discovery payload builder and curve domain filter (zero sockets/transport).

use super::{QuantitativeCurve, read_latest_push_seq};
use maint_core::OutPaths;
use maint_core::config::TelemetryDigestCfg;
use maint_core::open_bus::{
    CLOUD_EVENT_OVERRUN, STREAM_HISTORY_CURSOR, STREAM_LOGS_CURSOR, STREAM_NDJSON_MEDIA,
    STREAM_OPERATION_HEADER, STREAM_PAGE_MAX_ITEMS,
};
use maint_core::open_bus::{
    OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES,
};
use serde::Serialize;
use serde::ser::SerializeMap;
use serde_json::Value;
use std::borrow::Cow;
use std::path::Path;

/// Filter [`QuantitativeCurve`] items by domain identifier (`storage_reclaim`, `memory_file_cache`, `audit_health`, `ai_sessions`).
#[must_use]
pub fn filter_curves_by_domain(
    curves: &[QuantitativeCurve],
    domain: Option<&str>,
) -> Vec<QuantitativeCurve> {
    let Some(dom) = domain.map(str::trim).filter(|s| !s.is_empty()) else {
        return curves.to_vec();
    };
    curves
        .iter()
        .filter(|c| c.domain.eq_ignore_ascii_case(dom))
        .cloned()
        .collect()
}

/// Serialize route URLs directly into either JSON representation.
struct RouteTemplates<'a>(Cow<'a, str>);

impl Serialize for RouteTemplates<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(OPEN_BUS_ROUTES.len()))?;
        for route in &OPEN_BUS_ROUTES {
            map.serialize_entry(route.key, &format_args!("{}{}", self.0, route.template))?;
        }
        map.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamContracts {
    ndjson: PageContract,
    telemetry: TelemetryContract,
    mcp: McpContract,
    ipc: IpcContract,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PageContract {
    schema: &'static str,
    content_type: &'static str,
    operation_header: &'static str,
    first_seq: u64,
    first_frame: maint_core::StreamFrameKind,
    final_frame: maint_core::StreamFrameKind,
    max_items: usize,
    cursor_params: CursorParams,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CursorParams {
    streams_logs: &'static str,
    streams_audit_history: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryContract {
    route: &'static str,
    resume_header: &'static str,
    resume_param: &'static str,
    filter_param: &'static str,
    filter_match: &'static str,
    max_filters: usize,
    max_type_bytes: usize,
    overrun_event: &'static str,
}

#[derive(Serialize)]
struct McpContract {
    route: &'static str,
    method: &'static str,
    resumable: bool,
    #[serde(rename = "pushResource")]
    push_resource: PushResourceContract,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PushResourceContract {
    uri: &'static str,
    cursor: &'static str,
    default_limit: usize,
    max_limit: usize,
    max_bytes: usize,
    async_batch: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IpcContract {
    schema: &'static str,
    max_control_bytes: usize,
    max_filters: usize,
    max_replay_items: usize,
    batch_items: usize,
    replay_cursor: &'static str,
    request_cursor: &'static str,
    overrun_event: &'static str,
}

use maint_core::open_bus::{TELEMETRY_PAGE_SIZE, ipc};
const STREAM_CONTRACTS: StreamContracts = StreamContracts {
    ndjson: PageContract {
        schema: maint_core::STREAM_SCHEMA_V1,
        content_type: STREAM_NDJSON_MEDIA,
        operation_header: STREAM_OPERATION_HEADER,
        first_seq: 1,
        first_frame: maint_core::StreamFrameKind::Meta,
        final_frame: maint_core::StreamFrameKind::Summary,
        max_items: STREAM_PAGE_MAX_ITEMS,
        cursor_params: CursorParams {
            streams_logs: STREAM_LOGS_CURSOR,
            streams_audit_history: STREAM_HISTORY_CURSOR,
        },
    },
    telemetry: TelemetryContract {
        route: "streamSse",
        resume_header: "Last-Event-ID",
        resume_param: "lastEventId",
        filter_param: "types",
        filter_match: "exact",
        max_filters: maint_core::open_bus::MAX_EVENT_FILTERS,
        max_type_bytes: maint_core::open_bus::MAX_EVENT_TYPE_BYTES,
        overrun_event: CLOUD_EVENT_OVERRUN,
    },
    ipc: IpcContract {
        schema: ipc::CONTROL_SCHEMA,
        max_control_bytes: ipc::MAX_CONTROL_BYTES,
        max_filters: ipc::MAX_FILTERS,
        max_replay_items: ipc::MAX_REPLAY_ITEMS,
        batch_items: TELEMETRY_PAGE_SIZE,
        replay_cursor: "lastSeq",
        request_cursor: "since",
        overrun_event: CLOUD_EVENT_OVERRUN,
    },
    mcp: McpContract {
        route: "mcp",
        method: "POST",
        resumable: false,
        push_resource: PushResourceContract {
            uri: maint_core::open_bus::URI_TELEMETRY_PUSH_STREAM,
            cursor: maint_core::open_bus::PUSH_CURSOR,
            default_limit: TELEMETRY_PAGE_SIZE,
            max_limit: STREAM_PAGE_MAX_ITEMS,
            max_bytes: maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES,
            async_batch: maint_core::open_bus::MCP_EVENT_BATCH,
        },
    },
};

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenBusAuthPayload {
    bearer_required: bool,
    token_file: String,
    token_file_exists: bool,
    loopback_cors_only: bool,
    methods: [&'static str; 3],
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenBusDiscoveryPayload<'a> {
    #[serde(flatten)]
    endpoints: EndpointPayload<'a>,
    latest_seq: u64,
    protocols: &'static [&'static str],
    mcp_resources: &'static [&'static str],
    cloud_event_types: &'static [&'static str],
    enable_hint: &'static str,
    maint_home: String,
    out_dir: String,
    stream_contracts: &'static StreamContracts,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointPayload<'a> {
    ok: bool,
    schema_version: &'static str,
    enabled: bool,
    sse_enabled: bool,
    named_pipe_enabled: bool,
    ipc_control_rps: u32,
    endpoint: Option<&'a str>,
    configured_endpoint: String,
    pipe_name: Option<&'a str>,
    configured_pipe_name: &'a str,

    auth: OpenBusAuthPayload,
    routes: RouteTemplates<'a>,
}

/// Route and authentication metadata without journal I/O or capability catalogs.
pub fn build_open_bus_endpoints_json(
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> serde_json::Result<String> {
    serde_json::to_string(&endpoints(out_dir, cfg, live_endpoint, live_pipe))
}

/// Build the canonical headless Open Bus discovery payload (`OpenBusDiscoveryV1`) without exposing raw Bearer secrets.
#[must_use]
pub fn build_open_bus_discovery_payload(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> Value {
    maint_core::to_json_value(discovery(main_dir, out_dir, cfg, live_endpoint, live_pipe))
        .unwrap_or(Value::Null)
}

/// Build the canonical headless Open Bus discovery JSON (`OpenBusDiscoveryV1`) without exposing raw Bearer secrets.
#[must_use]
pub fn build_open_bus_discovery_json(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> String {
    serde_json::to_string(&discovery(main_dir, out_dir, cfg, live_endpoint, live_pipe))
        .unwrap_or_else(|_| "{}".to_owned())
}

fn discovery<'a>(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &'a TelemetryDigestCfg,
    live_endpoint: Option<&'a str>,
    live_pipe: Option<&'a str>,
) -> OpenBusDiscoveryPayload<'a> {
    OpenBusDiscoveryPayload {
        stream_contracts: &STREAM_CONTRACTS,
        endpoints: endpoints(out_dir, cfg, live_endpoint, live_pipe),
        latest_seq: read_latest_push_seq(out_dir),
        protocols: &OPEN_BUS_PROTOCOLS,
        mcp_resources: &OPEN_BUS_DISCOVERY_MCP_RESOURCES,
        cloud_event_types: &OPEN_BUS_CLOUD_EVENT_TYPES,
        enable_hint: "maint config patch --target logging_policy --pointer /telemetryDigest/push/sse_enabled --json-value true --approve",
        maint_home: main_dir.display().to_string(),
        out_dir: out_dir.display().to_string(),
    }
}

fn endpoints<'a>(
    out_dir: &Path,
    cfg: &'a TelemetryDigestCfg,
    live_endpoint: Option<&'a str>,
    live_pipe: Option<&'a str>,
) -> EndpointPayload<'a> {
    let outp = OutPaths::new(out_dir);
    let configured_ep = format!(
        "http://{}:{}",
        cfg.push.resolved_bind_addr(),
        cfg.push.sse_port
    );

    let token_p = outp.telemetry_push_token_file();
    let routes = RouteTemplates(
        live_endpoint.map_or_else(|| Cow::Owned(configured_ep.clone()), Cow::Borrowed),
    );
    let sse_on = cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled;
    let pipe_on = cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled;
    EndpointPayload {
        ok: true,
        schema_version: OPEN_BUS_DISCOVERY_SCHEMA_VERSION,
        enabled: cfg.enabled,
        sse_enabled: sse_on,
        named_pipe_enabled: pipe_on,
        ipc_control_rps: cfg.push.rate_limit_rps,
        endpoint: live_endpoint,
        configured_endpoint: configured_ep,
        pipe_name: live_pipe,
        configured_pipe_name: cfg.push.resolved_pipe_name(),

        auth: OpenBusAuthPayload {
            bearer_required: cfg.push.sse_require_bearer,
            token_file: token_p.display().to_string(),
            token_file_exists: token_p.is_file(),
            loopback_cors_only: true,
            methods: ["GET", "POST", "OPTIONS"],
        },
        routes,
    }
}
