//! OS-agnostic Single Source of Truth (SSOT) for stateless MCP `2026-07-28` tool clusters,
//! canonical `outputSchema` definitions, parameter validation, bounded single-pass serialization,
//! secret-safe error envelopes, and JSON-RPC 2.0 dispatch.

pub mod catalog;
mod collect;
pub mod project_cache;
pub use collect::{collect_probes, parse_probes};
mod discovery;
pub mod dispatch;
pub mod envelope;
pub mod output_schema;
pub mod rpc_error;
pub mod schema;
pub mod stateless;
pub mod writer;

use serde::Serialize;

/// Maximum line size (bytes) accepted from `maint mcp-serve` stdio JSON-RPC input.
pub const MAX_MCP_STDIO_LINE_BYTES: usize = 1024 * 1024;

/// Maximum serialized `structuredContent` payload ceiling before truncation + resource spillover.
pub const MAX_MCP_RESPONSE_BYTES: usize = 1536 * 1024;

/// Supported stateless MCP protocol version (`2026-07-28` only).
pub const SUPPORTED_MCP_VERSIONS: [&str; 1] = ["2026-07-28"];

/// Official MCP `2026-07-28` async Tasks extension identifier.
pub const MCP_TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";

/// Default client/gateway cache TTL (ms) advertised on catalog list responses (`tools/list`, `resources/list`, `prompts/list`).
pub const MCP_CATALOG_TTL_MS: u64 = 60_000;

/// Canonical orthogonal capability clusters governing all 6 physical `maint_*` MCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolCluster {
    Observe,
    Telemetry,
    Remediate,
    StoragePolicy,
    ControlPlane,
    Extensions,
}

impl McpToolCluster {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Telemetry => "telemetry",
            Self::Remediate => "remediate",
            Self::StoragePolicy => "storage_policy",
            Self::ControlPlane => "control_plane",
            Self::Extensions => "extensions",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Observe => "Read-only host/repo audits, capabilities, and hardware probes",
            Self::Telemetry => {
                "Read-only log, report, digest telemetry, context budget, and OpenTelemetry export"
            }
            Self::Remediate => {
                "Dry-run and approval-gated cleanup, storage reclaim, BLAKE3/ReFS dedup, quarantine plans, and elevated batches"
            }
            Self::StoragePolicy => {
                "Recognition zones, storage reclaim path policies, and agent session lifecycle settings"
            }
            Self::ControlPlane => {
                "Configuration plane, user and system daemon orchestration, scheduled tasks, and network stacks"
            }
            Self::Extensions => {
                "Third-party companion process supervision, health probes, and pause/resume controls"
            }
        }
    }
}

/// All canonical MCP capability clusters in deterministic catalog order.
pub const ALL_MCP_CLUSTERS: [McpToolCluster; 6] = [
    McpToolCluster::Observe,
    McpToolCluster::Telemetry,
    McpToolCluster::Remediate,
    McpToolCluster::StoragePolicy,
    McpToolCluster::ControlPlane,
    McpToolCluster::Extensions,
];

pub use catalog::{
    MCP_TOOL_CATALOG, McpToolCatalogEntry, McpToolProjection, ParsedMaintResourceUri,
    canonical_open_bus_resource_templates, canonical_open_bus_resource_uris,
    canonical_open_bus_resources, mcp_catalog_entry, mcp_tool_cluster, parse_maint_resource_uri,
    project_mcp_tools, project_open_bus_tools_arc, project_open_bus_tools_cached,
};
pub use dispatch::{McpBackendEngine, build_discover_result, dispatch_mcp_jsonrpc_with_ctx};
pub use envelope::{
    McpToolCallErr, McpToolCallResult, build_mcp_protocol_catalog_payload,
    build_redacted_error_envelope, build_rpc_protocol_err, filter_mcp_tools, filter_mcp_tools_ref,
    format_mcp_resource_read_ok, format_mcp_tool_call_err, format_mcp_tool_call_ok,
    negotiate_mcp_protocol_version, paginate_mcp_array, redact_error_envelope,
};
pub use schema::{
    build_output_schema, canonical_tool_output_schema, validate_clustered_action_args,
    validate_reports_kind_section,
};
pub use stateless::{
    McpRequestMeta, McpResultType, build_input_required_result, extract_mcp_request_meta,
    hmac_sha256, require_client_capability, seal_request_state, stamp_mcp_result_type,
    validate_mcp_http_headers, validate_mcp_protocol_version, verify_request_state,
};
pub use writer::{
    LimitedStringWriter, bound_mcp_response_payload, bound_mcp_response_payload_with_text,
    serialized_json_len, try_to_json_string_bounded,
};
