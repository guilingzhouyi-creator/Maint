//! MCP 2026-07-28 / 2025-11-25 message types, capability negotiation and strict parsers.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ProtoError;
use crate::json::JsonValue;
use crate::limits::{
    MAX_APPROVAL_SUMMARY_BYTES, MAX_CURSOR_BYTES, MAX_LOG_LEVEL_BYTES, MAX_TOOL_NAME_BYTES,
};

/// Supported MCP protocol revisions (newest first).
pub const MCP_PROTOCOL_VERSIONS: [&str; 2] = ["2026-07-28", "2025-11-25"];

pub const METHOD_INITIALIZE: &str = "initialize";
pub const METHOD_INITIALIZED: &str = "notifications/initialized";
pub const METHOD_PING: &str = "ping";
pub const METHOD_TOOLS_LIST: &str = "tools/list";
pub const METHOD_TOOLS_CALL: &str = "tools/call";
pub const METHOD_RESOURCES_LIST: &str = "resources/list";
pub const METHOD_RESOURCES_READ: &str = "resources/read";
pub const METHOD_ELICITATION_CREATE: &str = "elicitation/create";
pub const METHOD_CANCELLED: &str = "notifications/cancelled";
pub const METHOD_LOGGING_SET_LEVEL: &str = "logging/setLevel";
pub const METHOD_SHUTDOWN: &str = "shutdown";

/// Closed allowlist for `logging/setLevel` (RFC 5424 syslog severities).
pub const LOG_LEVELS: [&str; 8] = [
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCapabilities {
    /// True only when the client advertised a valid `elicitation` capability object.
    pub elicitation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitializeParams {
    pub protocol_version: String,
    pub capabilities: ClientCapabilities,
    pub client_name: String,
    pub client_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCapabilities {
    pub tools: bool,
    pub resources: bool,
    pub logging: bool,
    /// Advertised ONLY when a real approval channel is connected (D7).
    pub elicitation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsListParams {
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallParams {
    pub name: String,
    pub arguments: JsonValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelId {
    Number(i64),
    String(String),
}

impl CancelId {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Number(v) => JsonValue::i64(*v),
            Self::String(s) => JsonValue::String(s.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledParams {
    pub request_id: CancelId,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceReadParams {
    pub uri_raw: String,
    pub canonical_uri: os_abi::uri::CanonicalUri,
}

/// Negotiate an MCP protocol revision; unsupported client versions fail closed.
pub fn negotiate_protocol_version(requested: &str) -> Result<&'static str, ProtoError> {
    for version in MCP_PROTOCOL_VERSIONS {
        if version == requested {
            return Ok(version);
        }
    }
    Err(ProtoError::UnsupportedProtocolVersion)
}

/// Strict parser for `initialize` params.
pub fn parse_initialize_params(params: Option<&JsonValue>) -> Result<InitializeParams, ProtoError> {
    let Some(params) = params else {
        return Err(ProtoError::InvalidParams("missing initialize params"));
    };
    params.reject_unknown_keys(&["protocolVersion", "capabilities", "clientInfo"])?;
    let protocol_version = params
        .get("protocolVersion")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("protocolVersion"))?;
    let caps = params
        .get("capabilities")
        .ok_or(ProtoError::InvalidParams("capabilities"))?;
    caps.reject_unknown_keys(&["elicitation", "roots", "sampling"])?;
    // `elicitation` capability is negotiated only when it is an actual JSON object.
    let elicitation = match caps.get("elicitation") {
        Some(JsonValue::Object(_)) => true,
        None => false,
        Some(_) => return Err(ProtoError::InvalidParams("capabilities.elicitation")),
    };
    let info = params
        .get("clientInfo")
        .ok_or(ProtoError::InvalidParams("clientInfo"))?;
    info.reject_unknown_keys(&["name", "version"])?;
    let client_name = info
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("clientInfo.name"))?;
    let client_version = info
        .get("version")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("clientInfo.version"))?;
    if client_name.is_empty()
        || client_name.len() > MAX_TOOL_NAME_BYTES
        || client_version.is_empty()
        || client_version.len() > 64
        || protocol_version.len() > 32
    {
        return Err(ProtoError::InvalidParams("clientInfo bounds"));
    }
    Ok(InitializeParams {
        protocol_version: String::from(protocol_version),
        capabilities: ClientCapabilities { elicitation },
        client_name: String::from(client_name),
        client_version: String::from(client_version),
    })
}

/// Strict parser for `tools/list` params.
pub fn parse_tools_list_params(params: Option<&JsonValue>) -> Result<ToolsListParams, ProtoError> {
    let Some(params) = params else {
        return Ok(ToolsListParams { cursor: None });
    };
    if params.is_null() {
        return Ok(ToolsListParams { cursor: None });
    }
    params.reject_unknown_keys(&["cursor"])?;
    match params.get("cursor") {
        None => Ok(ToolsListParams { cursor: None }),
        Some(JsonValue::String(cursor)) => {
            if cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES {
                return Err(ProtoError::InvalidCursor);
            }
            Ok(ToolsListParams {
                cursor: Some(cursor.clone()),
            })
        }
        Some(_) => Err(ProtoError::InvalidCursor),
    }
}

/// Strict parser for `tools/call` params.
pub fn parse_tool_call_params(params: Option<&JsonValue>) -> Result<ToolCallParams, ProtoError> {
    let Some(params) = params else {
        return Err(ProtoError::InvalidParams("missing tools/call params"));
    };
    params.reject_unknown_keys(&["name", "arguments", "_meta"])?;
    let name = params
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("name"))?;
    if name.is_empty() || name.len() > MAX_TOOL_NAME_BYTES {
        return Err(ProtoError::InvalidParams("name bounds"));
    }
    for ch in name.bytes() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b'-' | b'/')) {
            return Err(ProtoError::InvalidParams("name charset"));
        }
    }
    let arguments = match params.get("arguments") {
        None => JsonValue::Object(Vec::new()),
        Some(v @ JsonValue::Object(_)) => v.clone(),
        Some(_) => return Err(ProtoError::InvalidParams("arguments must be object")),
    };
    Ok(ToolCallParams {
        name: String::from(name),
        arguments,
    })
}

/// Strict parser for `notifications/cancelled` params (numeric and string request ids).
pub fn parse_cancelled_params(params: Option<&JsonValue>) -> Result<CancelledParams, ProtoError> {
    let Some(params) = params else {
        return Err(ProtoError::InvalidParams("missing cancelled params"));
    };
    params.reject_unknown_keys(&["requestId", "reason"])?;
    let request_id = match params.get("requestId") {
        Some(JsonValue::Number(n)) => CancelId::Number(
            n.as_i64()
                .ok_or(ProtoError::InvalidParams("requestId number"))?,
        ),
        Some(JsonValue::String(s)) if !s.is_empty() && s.len() <= 128 => {
            CancelId::String(s.clone())
        }
        _ => return Err(ProtoError::InvalidParams("requestId")),
    };
    let reason = match params.get("reason") {
        None => None,
        Some(JsonValue::String(s)) if s.len() <= 256 => Some(s.clone()),
        Some(_) => return Err(ProtoError::InvalidParams("reason")),
    };
    Ok(CancelledParams { request_id, reason })
}

/// Validate and parse `logging/setLevel` params against the strict allowlist.
pub fn parse_log_level(params: Option<&JsonValue>) -> Result<&'static str, ProtoError> {
    let Some(params) = params else {
        return Err(ProtoError::InvalidParams("missing level"));
    };
    params.reject_unknown_keys(&["level"])?;
    let level = params
        .get("level")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("level"))?;
    if level.is_empty() || level.len() > MAX_LOG_LEVEL_BYTES {
        return Err(ProtoError::InvalidParams("level bounds"));
    }
    for allowed in LOG_LEVELS {
        if allowed == level {
            return Ok(allowed);
        }
    }
    Err(ProtoError::InvalidParams("level not allowlisted"))
}

/// Parse and canonicalize `resources/read` params.
pub fn parse_resource_read_params(
    params: Option<&JsonValue>,
) -> Result<ResourceReadParams, ProtoError> {
    let Some(params) = params else {
        return Err(ProtoError::InvalidParams("missing resources/read params"));
    };
    params.reject_unknown_keys(&["uri"])?;
    let uri_raw = params
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::InvalidParams("uri"))?;
    if uri_raw.is_empty() || uri_raw.len() > MAX_APPROVAL_SUMMARY_BYTES {
        return Err(ProtoError::InvalidParams("uri bounds"));
    }
    let canonical_uri = os_abi::uri::CanonicalUri::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
    Ok(ResourceReadParams {
        uri_raw: String::from(uri_raw),
        canonical_uri,
    })
}

/// Description-only constant used by bridge logging without unbounded strings.
pub const MCP_SERVER_NAME: &str = "os-mcp-bridge";
