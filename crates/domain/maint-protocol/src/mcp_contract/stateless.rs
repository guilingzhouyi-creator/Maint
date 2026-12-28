//! Strict stateless MCP `2026-07-28` request metadata, transport header validators,
//! client capability checks, async task helpers, and tamper-evident HMAC-SHA256 MRTR `requestState`.

use super::SUPPORTED_MCP_VERSIONS;
use super::rpc_error::sanitize_requested_mcp_version;
use crate::strings::{
    ERROR_CODE_MCP_HEADER_MISMATCH, ERROR_CODE_MCP_MISSING_CAPABILITY,
    ERROR_CODE_MCP_UNSUPPORTED_VERSION, MCP_HEADER_METHOD, MCP_HEADER_NAME,
    MCP_HEADER_PROTOCOL_VERSION, MCP_META_CLIENT_CAPABILITIES, MCP_META_CLIENT_INFO,
    MCP_META_EXTENSIONS, MCP_META_PROTOCOL_VERSION, MCP_RESULT_TYPE_COMPLETE,
    MCP_RESULT_TYPE_INPUT_REQUIRED, MCP_RESULT_TYPE_TASK,
};

const RPC_INVALID_PARAMS: i64 = -32602;
use maint_core::ct_eq_bytes;
use maint_core::sync::StreamingSha256;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MRTR_TOKEN_PREFIX: &str = "maint-mrtr.v1.";

/// Stateless per-request MCP `2026-07-28` metadata extracted from `params._meta`
/// (`io.modelcontextprotocol/*`) and top-level MRTR `params.{requestState,inputResponses}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpRequestMeta {
    pub protocol_version: Option<String>,
    pub client_info: Option<Value>,
    pub capabilities: Value,
    pub extensions: Vec<String>,
    pub request_state: Option<String>,
    pub input_responses: Value,
}

/// MCP `2026-07-28` unified tool result classification discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpResultType {
    Complete,
    Task,
    InputRequired,
}

impl McpResultType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => MCP_RESULT_TYPE_COMPLETE,
            Self::Task => MCP_RESULT_TYPE_TASK,
            Self::InputRequired => MCP_RESULT_TYPE_INPUT_REQUIRED,
        }
    }
}

/// Borrow only the declared protocol version for transport and dispatch checks.
/// This deliberately leaves capabilities, client info and input responses untouched.
#[must_use]
pub fn mcp_request_protocol_version(req: &Value) -> Option<&str> {
    let meta = req.get("params")?.get("_meta")?.as_object()?;
    protocol_version_from_meta(meta)
}

fn protocol_version_from_meta(meta: &serde_json::Map<String, Value>) -> Option<&str> {
    meta.get(MCP_META_PROTOCOL_VERSION)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Extract self-describing protocol version, client info, capabilities, extensions from
/// `params._meta["io.modelcontextprotocol/*"]`, plus MRTR `params.{requestState,inputResponses}`.
#[must_use]
pub fn extract_mcp_request_meta(req: &Value) -> McpRequestMeta {
    let params = req.get("params").and_then(Value::as_object);
    let request_state = params
        .and_then(|p| p.get("requestState"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let input_responses = params
        .and_then(|p| p.get("inputResponses"))
        .cloned()
        .unwrap_or(Value::Null);
    let Some(meta) = params
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
    else {
        return McpRequestMeta {
            capabilities: Value::Null,
            request_state,
            input_responses,
            ..Default::default()
        };
    };
    let protocol_version = protocol_version_from_meta(meta).map(str::to_owned);
    let client_info = meta.get(MCP_META_CLIENT_INFO).cloned();
    let capabilities = meta
        .get(MCP_META_CLIENT_CAPABILITIES)
        .cloned()
        .unwrap_or(Value::Null);
    let mut extensions = Vec::new();
    match meta.get(MCP_META_EXTENSIONS) {
        Some(Value::Array(arr)) => {
            for v in arr {
                if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    extensions.push(s.to_owned());
                }
            }
        }
        Some(Value::Object(map)) => {
            for (k, v) in map {
                if !v.is_null() && v.as_bool() != Some(false) {
                    extensions.push(k.clone());
                }
            }
        }
        _ => {}
    }
    McpRequestMeta {
        protocol_version,
        client_info,
        capabilities,
        extensions,
        request_state,
        input_responses,
    }
}

/// Validate that a declared MCP protocol version is supported (`2026-07-28` only).
pub fn validate_mcp_protocol_version(version: &str) -> std::result::Result<(), (i64, String)> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            format!("missing required `{MCP_HEADER_PROTOCOL_VERSION}` version"),
        ));
    }
    if SUPPORTED_MCP_VERSIONS.contains(&trimmed) {
        Ok(())
    } else {
        let displayed = sanitize_requested_mcp_version(trimmed).unwrap_or_default();
        Err((
            ERROR_CODE_MCP_UNSUPPORTED_VERSION,
            format!(
                "unsupported MCP protocol version `{displayed}` (supported: {})",
                SUPPORTED_MCP_VERSIONS.join(", ")
            ),
        ))
    }
}

/// Validate stateless MCP `2026-07-28` HTTP routing headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`)
/// against the parsed JSON-RPC method and optional target name (tool/resource/prompt).
pub fn validate_mcp_http_headers(
    protocol_version: Option<&str>,
    mcp_method: Option<&str>,
    mcp_name: Option<&str>,
    rpc_method: &str,
    rpc_name: Option<&str>,
) -> std::result::Result<(), (i64, String)> {
    let proto = protocol_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                ERROR_CODE_MCP_HEADER_MISMATCH,
                format!("missing required `{MCP_HEADER_PROTOCOL_VERSION}` header"),
            )
        })?;
    validate_mcp_protocol_version(proto)?;

    let hdr_method = mcp_method
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                ERROR_CODE_MCP_HEADER_MISMATCH,
                format!("missing required `{MCP_HEADER_METHOD}` header"),
            )
        })?;
    if hdr_method != rpc_method {
        return Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            format!("`{MCP_HEADER_METHOD}` mismatch: header `{hdr_method}` != body `{rpc_method}`"),
        ));
    }

    match (
        rpc_name.map(str::trim).filter(|s| !s.is_empty()),
        mcp_name.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(expected), Some(actual)) if actual != expected => Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            format!("`{MCP_HEADER_NAME}` mismatch: header `{actual}` != body `{expected}`"),
        )),
        (Some(expected), None) => Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            format!("missing required `{MCP_HEADER_NAME}` header for `{expected}`"),
        )),
        (None, Some(unexpected)) => Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            format!("unexpected `{MCP_HEADER_NAME}` header `{unexpected}` for `{rpc_method}`"),
        )),
        _ => Ok(()),
    }
}

/// Enforce that stateless `params._meta` declares the requested client capability or extension.
pub fn require_client_capability(
    meta: &McpRequestMeta,
    capability: &str,
) -> std::result::Result<(), (i64, String)> {
    let cap = capability.trim();
    if cap.is_empty() {
        return Ok(());
    }
    if meta.extensions.iter().any(|e| e == cap) {
        return Ok(());
    }
    if let Some(root) = meta.capabilities.as_object() {
        if let Some(direct) = root.get(cap)
            && !direct.is_null()
            && direct.as_bool() != Some(false)
        {
            return Ok(());
        }
        let mut cursor = &meta.capabilities;
        let mut found = true;
        for seg in cap.split('.') {
            if let Some(next) = cursor.as_object().and_then(|o| o.get(seg)) {
                cursor = next;
            } else {
                found = false;
                break;
            }
        }
        if found && !cursor.is_null() && cursor.as_bool() != Some(false) {
            return Ok(());
        }
    }
    Err((
        ERROR_CODE_MCP_MISSING_CAPABILITY,
        format!(
            "missing required client capability `{cap}` in params._meta[\"{MCP_META_CLIENT_CAPABILITIES}\"]"
        ),
    ))
}

/// Stamp `resultType` (`"complete" | "task" | "input_required"`) onto a tool result object.
pub fn stamp_mcp_result_type(result: &mut Value, result_type: McpResultType) {
    if let Some(obj) = result.as_object_mut() {
        obj.insert(
            "resultType".to_owned(),
            Value::String(result_type.as_str().to_owned()),
        );
    }
}

/// Construct a stateless MCP `2026-07-28` MRTR `input_required` tool response (`basic/patterns/mrtr.mdx`)
/// embedding an `elicitation/create` form prompt in `inputRequests.confirm` and opaque `requestState`.
#[must_use]
pub fn build_input_required_result(
    prompt: &str,
    requested_schema: Value,
    request_state: &str,
) -> Value {
    json!({
        "resultType": MCP_RESULT_TYPE_INPUT_REQUIRED,
        "inputRequests": {
            "confirm": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": prompt,
                    "requestedSchema": requested_schema
                }
            }
        },
        "requestState": request_state
    })
}

/// Pure-safe RFC 2104 HMAC-SHA256 implementation over [`StreamingSha256`].
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut kh = StreamingSha256::new();
        kh.update(key);
        let digest = kh.finalize_raw();
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = StreamingSha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize_raw();

    let mut outer = StreamingSha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize_raw()
}

fn hex_decode_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn push_hex_lower_bytes(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

/// Seal opaque MRTR `requestState` with expiration timestamp and HMAC-SHA256 tag.
pub fn seal_request_state(
    hmac_key: &[u8],
    state: &Value,
    expires_at_unix_sec: u64,
) -> std::result::Result<String, String> {
    let payload_bytes =
        serde_json::to_vec(state).map_err(|e| format!("failed to serialize requestState: {e}"))?;
    let mut payload_hex = String::with_capacity(payload_bytes.len().saturating_mul(2));
    push_hex_lower_bytes(&payload_bytes, &mut payload_hex);

    let body = format!("{MRTR_TOKEN_PREFIX}{expires_at_unix_sec}.{payload_hex}");
    let mac = hmac_sha256(hmac_key, body.as_bytes());
    let mut mac_hex = String::with_capacity(64);
    push_hex_lower_bytes(&mac, &mut mac_hex);
    Ok(format!("{body}.{mac_hex}"))
}

/// Verify HMAC-SHA256 signature and expiration of an opaque MRTR `requestState` token.
pub fn verify_request_state(
    hmac_key: &[u8],
    token: &str,
    now_unix_sec: u64,
) -> std::result::Result<Value, (i64, String)> {
    let rest = token.strip_prefix(MRTR_TOKEN_PREFIX).ok_or_else(|| {
        (
            RPC_INVALID_PARAMS,
            "invalid requestState token prefix".to_owned(),
        )
    })?;
    let (exp_str, tail) = rest.split_once('.').ok_or_else(|| {
        (
            RPC_INVALID_PARAMS,
            "malformed requestState envelope".to_owned(),
        )
    })?;
    let (payload_hex, sig_hex) = tail.split_once('.').ok_or_else(|| {
        (
            RPC_INVALID_PARAMS,
            "malformed requestState signature".to_owned(),
        )
    })?;
    let exp_unix_sec: u64 = exp_str.parse().map_err(|_| {
        (
            RPC_INVALID_PARAMS,
            "invalid requestState expiration".to_owned(),
        )
    })?;
    let body = format!("{MRTR_TOKEN_PREFIX}{exp_str}.{payload_hex}");
    let expected_mac = hmac_sha256(hmac_key, body.as_bytes());
    let provided_mac = hex_decode_bytes(sig_hex).ok_or_else(|| {
        (
            RPC_INVALID_PARAMS,
            "invalid requestState HMAC encoding".to_owned(),
        )
    })?;
    if provided_mac.len() != 32 || !ct_eq_bytes(&expected_mac, &provided_mac) {
        return Err((
            ERROR_CODE_MCP_HEADER_MISMATCH,
            "requestState signature verification failed".to_owned(),
        ));
    }
    if now_unix_sec > exp_unix_sec {
        return Err((
            RPC_INVALID_PARAMS,
            "requestState token has expired".to_owned(),
        ));
    }
    let payload_bytes = hex_decode_bytes(payload_hex).ok_or_else(|| {
        (
            RPC_INVALID_PARAMS,
            "invalid requestState payload encoding".to_owned(),
        )
    })?;
    maint_core::from_json_bytes(&payload_bytes).map_err(|e| {
        (
            RPC_INVALID_PARAMS,
            format!("invalid requestState JSON: {e}"),
        )
    })
}
