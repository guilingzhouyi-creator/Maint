//! Unauthenticated discovery routes (`/.well-known/mcp.json`, `/.well-known/agent-card.json`)
//! and Open Telemetry Bus metadata/contract routes (`/v1/telemetry/health|discovery|openapi.json|schema|asyncapi`).

use crate::PushRuntimeState;
use crate::http_io::{
    write_http_err_json, write_http_response, write_http_response_with_etag, write_json_response,
};
use crate::openapi::cached_openapi_3_1_json;
use maint_core::OutPaths;
use maint_core::config::TelemetryDigestCfg;
use maint_observe::telemetry_digest::{
    build_open_bus_discovery_json, build_telemetry_asyncapi_3_1_with, wire_standards,
};
use maint_protocol::{
    OPEN_BUS_PROTOCOLS, SUPPORTED_MCP_VERSIONS, WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH,
};
use serde::Serialize;
use std::net::TcpStream;
use std::sync::atomic::Ordering;

#[derive(Serialize)]
struct ServerInfoOut {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WellKnownMcpEndpoints {
    mcp: String,
    discovery: String,
    openapi: String,
    asyncapi: String,
    agent_card: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WellKnownMcpAuth {
    #[serde(rename = "type")]
    kind: &'static str,
    loopback_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WellKnownMcpReply {
    schema: &'static str,
    server_info: ServerInfoOut,
    protocol_versions: &'static [&'static str],
    default_protocol_version: &'static str,
    stateless: bool,
    telemetry_enabled: bool,
    endpoints: WellKnownMcpEndpoints,
    auth: WellKnownMcpAuth,
    access_tier: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentCardMcp {
    endpoint: String,
    well_known: String,
    supported_versions: &'static [&'static str],
    stateless: bool,
    tools: [&'static str; 3],
    read_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentCardContracts {
    openapi: String,
    asyncapi: String,
    json_schema: String,
    openmetrics: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WellKnownAgentCardReply {
    schema: &'static str,
    name: &'static str,
    version: &'static str,
    protocols: &'static [&'static str],
    telemetry_enabled: bool,
    mcp: AgentCardMcp,
    contracts: AgentCardContracts,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthMetricsOut {
    http_requests_total: u64,
    http_rejected_total: u64,
    active_sse_clients: usize,
    active_http_conns: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryHealthReply {
    ok: bool,
    enabled: bool,
    schema: &'static str,
    protocols: &'static [&'static str],
    seq: u64,
    endpoint: Option<String>,
    pipe_name: Option<String>,
    sse_require_bearer: bool,
    token_file: String,
    discovery_path: &'static str,
    openapi_path: &'static str,
    runtime_status_path: &'static str,
    metrics: HealthMetricsOut,
}

fn resolved_base_endpoint(shared: &PushRuntimeState, cfg: &TelemetryDigestCfg) -> String {
    shared
        .live_endpoint
        .read()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| {
            format!(
                "http://{}:{}",
                cfg.push.resolved_bind_addr(),
                cfg.push.sse_port
            )
        })
}

/// Serve unauthenticated `/healthz` (liveness) and `/readyz` (readiness) probes.
pub(crate) fn try_handle_liveness_readiness(
    stream: &mut TcpStream,
    path: &str,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    cors_origin: Option<&str>,
) -> bool {
    match path {
        "/healthz" => {
            let body = br#"{"ok":true,"status":"alive"}"#;
            write_http_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                body,
                cors_origin,
            );
            true
        }
        "/readyz" => {
            let has_endpoint = shared
                .live_endpoint
                .read()
                .ok()
                .is_some_and(|g| g.is_some());
            if cfg.enabled && has_endpoint {
                let body = br#"{"ok":true,"status":"ready"}"#;
                write_http_response(
                    stream,
                    "200 OK",
                    "application/json; charset=utf-8",
                    body,
                    cors_origin,
                );
            } else {
                let body = br#"{"ok":false,"status":"not_ready"}"#;
                write_http_response(
                    stream,
                    "503 Service Unavailable",
                    "application/json; charset=utf-8",
                    body,
                    cors_origin,
                );
            }
            true
        }
        _ => false,
    }
}

/// Serve unauthenticated well-known discovery routes decoupled from bearer auth and `telemetry_digest.enabled`.
pub(crate) fn try_handle_well_known(
    stream: &mut TcpStream,
    path: &str,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    cors_origin: Option<&str>,
) -> bool {
    match path {
        WELL_KNOWN_MCP_PATH | "/.well-known/mcp" => {
            let base = resolved_base_endpoint(shared, cfg);
            let payload = WellKnownMcpReply {
                schema: "maint.well_known.mcp.v1",
                server_info: ServerInfoOut {
                    name: maint_core::config::catalog::OPEN_BUS_SERVER_NAME,
                    version: env!("CARGO_PKG_VERSION"),
                },
                protocol_versions: &SUPPORTED_MCP_VERSIONS,
                default_protocol_version: SUPPORTED_MCP_VERSIONS[0],
                stateless: true,
                telemetry_enabled: cfg.enabled,
                endpoints: WellKnownMcpEndpoints {
                    mcp: format!("{base}/mcp"),
                    discovery: format!("{base}/v1/telemetry/discovery"),
                    openapi: format!("{base}/v1/telemetry/openapi.json"),
                    asyncapi: format!("{base}/v1/telemetry/asyncapi"),
                    agent_card: format!("{base}{WELL_KNOWN_AGENT_CARD_PATH}"),
                },
                auth: WellKnownMcpAuth {
                    kind: if cfg.push.sse_require_bearer {
                        "bearer"
                    } else {
                        "none"
                    },
                    loopback_only: true,
                },
                access_tier: "read_only",
            };
            write_json_response(stream, "200 OK", &payload, cors_origin);
            true
        }
        WELL_KNOWN_AGENT_CARD_PATH => {
            let base = resolved_base_endpoint(shared, cfg);
            let payload = WellKnownAgentCardReply {
                schema: "maint.well_known.agent_card.v1",
                name: "Maint Host Governance & Telemetry Bus",
                version: env!("CARGO_PKG_VERSION"),
                protocols: &OPEN_BUS_PROTOCOLS,
                telemetry_enabled: cfg.enabled,
                mcp: AgentCardMcp {
                    endpoint: format!("{base}/mcp"),
                    well_known: format!("{base}{WELL_KNOWN_MCP_PATH}"),
                    supported_versions: &SUPPORTED_MCP_VERSIONS,
                    stateless: true,
                    tools: ["maint_observe", "maint_telemetry", "maint_control_plane"],
                    read_only: true,
                },
                contracts: AgentCardContracts {
                    openapi: format!("{base}/v1/telemetry/openapi.json"),
                    asyncapi: format!("{base}/v1/telemetry/asyncapi"),
                    json_schema: format!("{base}/v1/telemetry/schema"),
                    openmetrics: format!("{base}/metrics"),
                },
            };
            write_json_response(stream, "200 OK", &payload, cors_origin);
            true
        }
        _ => false,
    }
}

pub(crate) fn try_handle_discovery_route(
    stream: &mut TcpStream,
    path: &str,
    if_none_match: Option<&str>,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    cors_origin: Option<&str>,
) -> bool {
    match path {
        "/v1/telemetry/health" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let outp = OutPaths::new(&shared.out_dir);
            let payload = TelemetryHealthReply {
                ok: true,
                enabled: cfg.enabled,
                schema: "maint.telemetry.open_bus.v1",
                protocols: &OPEN_BUS_PROTOCOLS,
                seq: shared.latest_seq.load(Ordering::Relaxed),
                endpoint: ep,
                pipe_name: pipe,
                sse_require_bearer: cfg.push.sse_require_bearer,
                token_file: outp.telemetry_push_token_file().display().to_string(),
                discovery_path: "/v1/telemetry/discovery",
                openapi_path: "/v1/telemetry/openapi.json",
                runtime_status_path: "/v1/runtime/daemons",
                metrics: HealthMetricsOut {
                    http_requests_total: shared.http_requests_total.load(Ordering::Relaxed),
                    http_rejected_total: shared.http_rejected_total.load(Ordering::Relaxed),
                    active_sse_clients: shared.active_sse_clients.load(Ordering::Relaxed),
                    active_http_conns: shared.active_http_conns.load(Ordering::Relaxed),
                },
            };
            write_json_response(stream, "200 OK", &payload, cors_origin);
            true
        }
        "/v1/telemetry/discovery" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let body = build_open_bus_discovery_json(
                &shared.main_dir,
                &shared.out_dir,
                cfg,
                ep.as_deref(),
                pipe.as_deref(),
            );
            write_http_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                cors_origin,
            );
            true
        }
        "/v1/telemetry/openapi.json" => {
            let base = resolved_base_endpoint(shared, cfg);
            let spec = cached_openapi_3_1_json(shared, &base);
            write_http_response_with_etag(
                stream,
                "application/openapi+json; charset=utf-8",
                spec.as_bytes(),
                if_none_match,
                cors_origin,
            );
            true
        }
        "/v1/telemetry/schema" => {
            if !cfg.schema_discovery_enabled {
                write_http_err_json(
                    stream,
                    "404 Not Found",
                    "E_SCHEMA_DISCOVERY_DISABLED",
                    "schema_discovery_disabled",
                    cors_origin,
                );
                return true;
            }
            write_http_response_with_etag(
                stream,
                "application/schema+json; charset=utf-8",
                wire_standards::TELEMETRY_JSON_SCHEMA_2020_12_STR.as_bytes(),
                if_none_match,
                cors_origin,
            );
            true
        }
        "/v1/telemetry/asyncapi" => {
            if !cfg.schema_discovery_enabled {
                write_http_err_json(
                    stream,
                    "404 Not Found",
                    "E_SCHEMA_DISCOVERY_DISABLED",
                    "schema_discovery_disabled",
                    cors_origin,
                );
                return true;
            }
            let live_ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let fallback_ep = format!("{}:{}", cfg.push.resolved_bind_addr(), cfg.push.sse_port);
            let live_pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let pipe = live_pipe
                .as_deref()
                .unwrap_or_else(|| cfg.push.resolved_pipe_name());
            let body =
                build_telemetry_asyncapi_3_1_with(live_ep.as_deref().unwrap_or(&fallback_ep), pipe)
                    .into_bytes();
            write_http_response_with_etag(
                stream,
                "application/yaml; charset=utf-8",
                &body,
                if_none_match,
                cors_origin,
            );
            true
        }
        _ => false,
    }
}
