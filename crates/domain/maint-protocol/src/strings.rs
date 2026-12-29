//! Centralized protocol-layer string constants, RPC error descriptors, and MCP resource URIs (SSOT).

pub use maint_core::config::catalog::{
    ACCESS_TIER_ELEVATED_BATCH, ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_READ_ONLY,
    ACCESS_TIER_REVERSIBLE_LOCAL, ERROR_CODE_CANCELLED, ERROR_CODE_INVALID_ARGS,
    ERROR_CODE_RESOURCE_NOT_FOUND, ERROR_CODE_RPC_INTERNAL, ERROR_CODE_RPC_INVALID_REQUEST,
    ERROR_CODE_RPC_METHOD_NOT_FOUND, ERROR_CODE_RPC_PARSE, ERROR_CODE_RUNTIME, EXIT_CODE_ATTENTION,
    EXIT_CODE_CANCELLED, EXIT_CODE_CRITICAL_OR_AUTH, EXIT_CODE_INVALID_ARGS, EXIT_CODE_OK,
    EXIT_CODE_RUNTIME_ERROR, HINT_INSPECT_RUNTIME_LOGS, HINT_PARSE_ARGS,
};
pub use maint_core::strings::{EMPTY_JSON_OBJECT, OUTCOME_ALLOW, OUTCOME_DENY};

pub const URI_MCP_PROTOCOL_CATALOG: &str = "maint://protocol/catalog";
pub const URI_TELEMETRY_PUSH_STREAM: &str = "maint://telemetry/push-stream";
pub const MIME_APPLICATION_JSON: &str = "application/json";
pub const MIME_APPLICATION_SCHEMA_JSON: &str = "application/schema+json";
pub const MIME_APPLICATION_NDJSON: &str = maint_core::open_bus::STREAM_NDJSON_MEDIA;
pub const MIME_TEXT_PLAIN: &str = "text/plain";
pub const MIME_TEXT_EVENT_STREAM: &str = "text/event-stream";
pub const MIME_TEXT_EVENT_STREAM_UTF8: &str = "text/event-stream; charset=utf-8";
pub const MIME_OPENMETRICS_UTF8: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";
pub const MIME_YAML: &str = "application/yaml";
pub const MIME_OPENMETRICS_PREFIX: &str = "application/openmetrics-text";
pub const EXT_JSON: &str = ".json";
pub const EXT_JSONL: &str = ".jsonl";
pub const MCP_CURSOR_OFFSET_PREFIX: &str = "off:";
pub const TRUNCATE_REASON_CEILING: &str = "payload_ceiling";
pub const TRUNCATE_REASON_SUMMARY: &str = "payload_ceiling_summary";
pub const NON_UTF8_JSON_CHUNK_ERR: &str = "non_utf8_json_chunk";
pub const AUDIENCE_ASSISTANT: &str = "assistant";
pub const RESOURCE_LINK_TYPE: &str = "resource_link";
pub const CONTENT_TYPE_TEXT: &str = "text";

/// Canonical stateless MCP `2026-07-28` HTTP transport headers.
pub const MCP_HEADER_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";
pub const MCP_HEADER_METHOD: &str = "Mcp-Method";
pub const MCP_HEADER_NAME: &str = "Mcp-Name";

/// Official MCP `2026-07-28` namespaced `_meta` keys.
pub const MCP_META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const MCP_META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const MCP_META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const MCP_META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const MCP_META_EXTENSIONS: &str = "io.modelcontextprotocol/extensions";
pub const MCP_META_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// MCP `2026-07-28` stateless cache scopes (`session` is forbidden).
pub const CACHE_SCOPE_PUBLIC: &str = "public";
pub const CACHE_SCOPE_PRIVATE: &str = "private";

/// Official MCP `2026-07-28` stateless `resultType` discriminators.
pub const MCP_RESULT_TYPE_COMPLETE: &str = "complete";
pub const MCP_RESULT_TYPE_TASK: &str = "task";
pub const MCP_RESULT_TYPE_INPUT_REQUIRED: &str = "input_required";

/// Protocol JSON-RPC error codes for stateless MCP `2026-07-28`.
pub const ERROR_CODE_MCP_NOT_FOUND: i64 = -32004;
pub const ERROR_CODE_MCP_HEADER_MISMATCH: i64 = -32020;
pub const ERROR_CODE_MCP_MISSING_CAPABILITY: i64 = -32021;
pub const ERROR_CODE_MCP_UNSUPPORTED_VERSION: i64 = -32022;

pub const CODE_MCP_NOT_FOUND: &str = "E_NOT_FOUND";
pub const CODE_MCP_HEADER_MISMATCH: &str = "E_MCP_HEADER_MISMATCH";
pub const CODE_MCP_MISSING_CAPABILITY: &str = "E_MCP_MISSING_CAPABILITY";
pub const CODE_MCP_UNSUPPORTED_VERSION: &str = "E_MCP_UNSUPPORTED_VERSION";

pub const HINT_RPC_PARSE: &str = "Verify valid UTF-8 JSON-RPC 2.0 syntax.";
pub const HINT_RPC_INVALID_REQUEST: &str = "Include jsonrpc='2.0' and a non-empty method field.";
pub const HINT_RPC_METHOD_NOT_FOUND: &str =
    "Call `server/discover` to inspect supported methods, capabilities, and extensions.";
pub const HINT_RPC_INVALID_ARGS: &str =
    "Inspect the tool or method schema via `tools/list` or `maint://protocol/catalog`.";
pub const HINT_RPC_RESOURCE_NOT_FOUND: &str =
    "List available URIs via `resources/list` or `resources/templates/list`.";
pub const HINT_RPC_NOT_FOUND: &str =
    "Verify the referenced operation, task, or extension identifier exists.";
pub const HINT_RPC_CANCELLED: &str = "Operation was cooperatively cancelled; retry when ready.";
pub const HINT_RPC_INTERNAL: &str = "Inspect runtime logs via `maint_telemetry(kind='logs')`.";
pub const HINT_MCP_HEADER_MISMATCH: &str =
    "Send matching MCP-Protocol-Version, Mcp-Method, and Mcp-Name request headers.";
pub const HINT_MCP_MISSING_CAPABILITY: &str = "Declare required client capabilities in params._meta[\"io.modelcontextprotocol/clientCapabilities\"] on every request.";
pub const HINT_MCP_UNSUPPORTED_VERSION: &str = "Specify supported protocol version `2026-07-28` in MCP-Protocol-Version or params._meta[\"io.modelcontextprotocol/protocolVersion\"].";
