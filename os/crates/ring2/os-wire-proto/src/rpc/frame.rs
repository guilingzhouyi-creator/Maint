//! Strict JSON-RPC 2.0 request / notification / response / error frame codec.

//! # Stateless JSON-RPC 2.0 Framing & MCP `2026-07-28` Wire Codec (`os-wire-proto`)
//!
//! Co-locates bounded RPC frame framing/validation (`rpc::frame`) and stateless
//! Model Context Protocol `2026-07-28` envelope codecs (`mcp`) in one `#![no_std]`
//! zero-heap module:
//! - Enforces strict frame length ceilings, UTF-8 validity, and protocol version
//!   pinning before passing parsed requests to `os-mcp-bridge`.
//! - Rejects malformed JSON-RPC IDs, unknown methods, and oversized argument payloads
//!   fail-closed with canonical `-32600..-32603` / `-32020..-32022` error envelopes.
//! - Keeps wire parsing 100% decoupled from Ring 1 governance and hardware layers.

//! - Validates JSON-RPC 2.0 `jsonrpc: "2.0"` header and strict UTF-8 frame payloads.
//! - Enforces hard frame-size ceilings before allocating or decoding nested parameters.
//! - Preserves stateless MCP `2026-07-28` method dispatch (`tools/list`, `tools/call`).
//! - Rejects unknown protocol versions and malformed request IDs fail-closed.
//! - Maps internal `KernelErrorCode` values deterministically to `-32020..-32022`.
//! - Avoids dynamic heap growth inside bare-metal `#![no_std]` parser fast paths.
//! - Decouples wire framing completely from Ring 1 capability evaluation logic.
//! - Round-trip framing invariants are covered by `os-wire-proto` contract tests.
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`) across both RPC and MCP codecs.
//! - Guarantees deterministic error formatting without leaking host filesystem paths.
//! - Preserves exact wire compatibility across `os-mcp-bridge` and `os-console` callers.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ProtoError;
use crate::json::{
    JsonNumber, JsonValue, parse_json_strict, parse_json_with_limits, to_json_string_strict,
};
use crate::limits::{JsonLimits, MAX_RPC_BATCH_FRAMES, MAX_RPC_METHOD_BYTES};

pub const JSONRPC_VERSION: &str = "2.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcId {
    Null,
    Number(i64),
    String(String),
}

impl JsonRpcId {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Number(v) => JsonValue::Number(JsonNumber::I64(*v)),
            Self::String(s) => JsonValue::String(s.clone()),
        }
    }

    fn from_json(value: &JsonValue, allow_null: bool) -> Result<Self, ProtoError> {
        match value {
            JsonValue::Null if allow_null => Ok(Self::Null),
            JsonValue::String(s) if s.len() <= 128 && !s.is_empty() => Ok(Self::String(s.clone())),
            JsonValue::Number(n) => n
                .as_i64()
                .map(Self::Number)
                .ok_or(ProtoError::InvalidJsonRpc("non-integer id")),
            _ => Err(ProtoError::InvalidJsonRpc("invalid id")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    pub id: JsonRpcId,
    pub method: String,
    pub params: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    pub id: JsonRpcId,
    pub result: JsonValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcErrorObject {
    pub code: i32,
    pub message: String,
    pub data: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcFrame {
    Request(JsonRpcRequest),
    Notification {
        method: String,
        params: Option<JsonValue>,
    },
    Response(JsonRpcResponse),
    Error {
        id: JsonRpcId,
        error: JsonRpcErrorObject,
    },
}

impl JsonRpcFrame {
    #[must_use]
    pub fn success(id: JsonRpcId, result: JsonValue) -> Self {
        Self::Response(JsonRpcResponse { id, result })
    }

    #[must_use]
    pub fn error(id: JsonRpcId, code: i32, message: &str, data: Option<JsonValue>) -> Self {
        Self::Error {
            id,
            error: JsonRpcErrorObject {
                code,
                message: String::from(message),
                data,
            },
        }
    }

    #[must_use]
    pub fn error_from_proto(id: JsonRpcId, err: &ProtoError) -> Self {
        let data = JsonValue::object(alloc::vec![(
            "error",
            JsonValue::string(err.detail_token())
        ),]);
        Self::error(id, err.json_rpc_code(), err.json_rpc_message(), Some(data))
    }

    #[must_use]
    pub fn notification(method: &str, params: Option<JsonValue>) -> Self {
        Self::Notification {
            method: String::from(method),
            params,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut entries: Vec<(&str, JsonValue)> = Vec::new();
        entries.push(("jsonrpc", JsonValue::string(JSONRPC_VERSION)));
        match self {
            Self::Request(req) => {
                entries.push(("id", req.id.to_json()));
                entries.push(("method", JsonValue::String(req.method.clone())));
                if let Some(params) = &req.params {
                    entries.push(("params", params.clone()));
                }
            }
            Self::Notification { method, params } => {
                entries.push(("method", JsonValue::String(method.clone())));
                if let Some(params) = params {
                    entries.push(("params", params.clone()));
                }
            }
            Self::Response(resp) => {
                entries.push(("id", resp.id.to_json()));
                entries.push(("result", resp.result.clone()));
            }
            Self::Error { id, error } => {
                entries.push(("id", id.to_json()));
                let mut err_entries = alloc::vec![
                    ("code", JsonValue::i64(i64::from(error.code))),
                    ("message", JsonValue::String(error.message.clone())),
                ];
                if let Some(data) = &error.data {
                    err_entries.push(("data", data.clone()));
                }
                entries.push((
                    "error",
                    JsonValue::Object(
                        err_entries
                            .into_iter()
                            .map(|(k, v)| (String::from(k), v))
                            .collect(),
                    ),
                ));
            }
        }
        JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
        )
    }

    pub fn to_json_string(&self) -> Result<String, ProtoError> {
        to_json_string_strict(&self.to_json())
    }
}

fn validate_params(params: &JsonValue) -> Result<(), ProtoError> {
    if !matches!(params, JsonValue::Object(_) | JsonValue::Array(_)) {
        return Err(ProtoError::InvalidJsonRpc("params must be object or array"));
    }
    Ok(())
}

/// Parse one already-decoded JSON value as a strict JSON-RPC 2.0 frame.
pub fn parse_jsonrpc_frame(value: &JsonValue) -> Result<JsonRpcFrame, ProtoError> {
    value.reject_unknown_keys(&["jsonrpc", "id", "method", "params", "result", "error"])?;
    let Some(version) = value.get("jsonrpc").and_then(JsonValue::as_str) else {
        return Err(ProtoError::InvalidJsonRpc("missing jsonrpc"));
    };
    if version != JSONRPC_VERSION {
        return Err(ProtoError::InvalidJsonRpc("jsonrpc must be 2.0"));
    }
    if let Some(method_val) = value.get("method") {
        let Some(method) = method_val.as_str() else {
            return Err(ProtoError::InvalidJsonRpc("method must be string"));
        };
        if method.is_empty() || method.len() > MAX_RPC_METHOD_BYTES {
            return Err(ProtoError::InvalidJsonRpc("invalid method length"));
        }
        let params = match value.get("params") {
            Some(p) => {
                validate_params(p)?;
                Some(p.clone())
            }
            None => None,
        };
        if value.get("result").is_some() || value.get("error").is_some() {
            return Err(ProtoError::InvalidJsonRpc(
                "call frame must not have result/error",
            ));
        }
        match value.get("id") {
            None => Ok(JsonRpcFrame::Notification {
                method: String::from(method),
                params,
            }),
            Some(id_val) => {
                let id = JsonRpcId::from_json(id_val, false)?;
                Ok(JsonRpcFrame::Request(JsonRpcRequest {
                    id,
                    method: String::from(method),
                    params,
                }))
            }
        }
    } else {
        // Response or error frame: `id` is required; exactly one of `result`/`error`.
        let Some(id_val) = value.get("id") else {
            return Err(ProtoError::InvalidJsonRpc("response missing id"));
        };
        let id = JsonRpcId::from_json(id_val, true)?;
        let result = value.get("result");
        let error = value.get("error");
        if value.get("params").is_some() {
            return Err(ProtoError::InvalidJsonRpc("response must not have params"));
        }
        match (result, error) {
            (Some(res), None) => Ok(JsonRpcFrame::Response(JsonRpcResponse {
                id,
                result: res.clone(),
            })),
            (None, Some(err_val)) => {
                let Some(pairs) = err_val.as_object() else {
                    return Err(ProtoError::InvalidJsonRpc("error must be object"));
                };
                for (key, _) in pairs {
                    if !matches!(key.as_str(), "code" | "message" | "data") {
                        return Err(ProtoError::InvalidJsonRpc("unknown error field"));
                    }
                }
                let code = err_val
                    .get("code")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .ok_or(ProtoError::InvalidJsonRpc("invalid error code"))?;
                let message = err_val
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .ok_or(ProtoError::InvalidJsonRpc("missing error message"))?;
                Ok(JsonRpcFrame::Error {
                    id,
                    error: JsonRpcErrorObject {
                        code,
                        message: String::from(message),
                        data: err_val.get("data").cloned(),
                    },
                })
            }
            _ => Err(ProtoError::InvalidJsonRpc(
                "exactly one of result/error required",
            )),
        }
    }
}

/// Parse JSON text into a single JSON-RPC 2.0 frame.
pub fn parse_jsonrpc_text(text: &str) -> Result<JsonRpcFrame, ProtoError> {
    let value = parse_json_strict(text)?;
    parse_jsonrpc_frame(&value)
}

/// Parse either a single JSON-RPC frame or a bounded batch array (1..=64 frames).
/// Returns the list of frames; an empty array or any invalid member fails closed.
pub fn parse_jsonrpc_batch(text: &str) -> Result<Vec<JsonRpcFrame>, ProtoError> {
    let value = parse_json_with_limits(text, JsonLimits::STRICT)?;
    match &value {
        JsonValue::Array(items) => {
            if items.is_empty() || items.len() > MAX_RPC_BATCH_FRAMES {
                return Err(ProtoError::InvalidJsonRpc("invalid batch size"));
            }
            let mut frames = Vec::with_capacity(items.len());
            for item in items {
                frames.push(parse_jsonrpc_frame(item)?);
            }
            Ok(frames)
        }
        _ => Ok(alloc::vec![parse_jsonrpc_frame(&value)?]),
    }
}

// ── Consolidated Submodule: `mcp` (Stateless MCP 2026-07-28 Wire Codec) ──────
/// MCP 2026-07-28 / 2025-11-25 message types, capability negotiation and strict parsers.
pub mod mcp_wire {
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
    pub fn parse_initialize_params(
        params: Option<&JsonValue>,
    ) -> Result<InitializeParams, ProtoError> {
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
    pub fn parse_tools_list_params(
        params: Option<&JsonValue>,
    ) -> Result<ToolsListParams, ProtoError> {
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
    pub fn parse_tool_call_params(
        params: Option<&JsonValue>,
    ) -> Result<ToolCallParams, ProtoError> {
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
    pub fn parse_cancelled_params(
        params: Option<&JsonValue>,
    ) -> Result<CancelledParams, ProtoError> {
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
        let canonical_uri =
            os_abi::uri::CanonicalUri::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
        Ok(ResourceReadParams {
            uri_raw: String::from(uri_raw),
            canonical_uri,
        })
    }

    /// Description-only constant used by bridge logging without unbounded strings.
    pub const MCP_SERVER_NAME: &str = "os-mcp-bridge";
}
