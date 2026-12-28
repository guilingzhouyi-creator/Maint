//! Secret-redacted error envelopes and JSON-RPC 2.0 protocol error builders.

use super::SUPPORTED_MCP_VERSIONS;
use maint_core::error::MaintErrorEnvelope;
use maint_core::exec_ctx::ExecutionContext;
use maint_core::json_val::rpc_err_with_data;
use maint_core::redaction::redact_text_cow;
use serde_json::{Value, json};

/// Shared transport-neutral error for [`super::dispatch::McpBackendEngine::call_tool`].
pub enum McpToolCallErr {
    Protocol(i64, String),
    Envelope(Box<MaintErrorEnvelope>),
}

impl McpToolCallErr {
    /// Wrap a [`MaintErrorEnvelope`] on the heap to keep `Result` stack frames compact.
    #[must_use]
    pub fn envelope(env: MaintErrorEnvelope) -> Self {
        Self::Envelope(Box::new(env))
    }
}

/// Shared transport-neutral return type for [`super::dispatch::McpBackendEngine::call_tool`].
pub type McpToolCallResult =
    std::result::Result<(Value, Option<(&'static str, &'static str)>), McpToolCallErr>;

/// Redact secret/credential fragments inside a typed [`MaintErrorEnvelope`].
#[must_use]
pub fn redact_error_envelope(mut env: MaintErrorEnvelope) -> MaintErrorEnvelope {
    env.message = redact_text_cow(&env.message).into_owned();
    env.hint = redact_text_cow(&env.hint).into_owned();
    env
}

/// Build and redact a [`MaintErrorEnvelope`] from an optional downcast [`maint_core::error::MaintError`],
/// falling back cleanly for untyped errors without duplicating boilerplate across frontends.
#[must_use]
pub fn build_redacted_error_envelope(
    me_opt: Option<&maint_core::error::MaintError>,
    fallback_msg: impl FnOnce() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let mut slot = Some(fallback_msg);
    build_redacted_error_envelope_dyn(
        me_opt,
        &mut || slot.take().map_or_else(String::new, |f| f()),
        fallback_hint,
    )
}

#[inline(never)]
fn build_redacted_error_envelope_dyn(
    me_opt: Option<&maint_core::error::MaintError>,
    fallback_msg: &mut dyn FnMut() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let raw = match me_opt {
        Some(me) => me.to_envelope(),
        None => {
            let tc = maint_core::current_trace_context();
            MaintErrorEnvelope {
                ok: false,
                exit_code: crate::strings::EXIT_CODE_RUNTIME_ERROR,
                error_code: crate::strings::ERROR_CODE_RUNTIME.to_owned(),
                message: fallback_msg(),
                retryable: false,
                hint: fallback_hint.to_owned(),
                trace_id: tc.trace_id,
                op_id: tc.parent_op_id,
            }
        }
    };
    redact_error_envelope(raw)
}

/// Build a JSON-RPC 2.0 protocol error carrying structured machine-readable `error.data`
/// (`errorCode`, `exitCode`, `retryable`, `hint`, `traceId`, `opId`, plus `supported` on `-32022`).
#[must_use]
pub fn build_rpc_protocol_err(
    id: Value,
    code: i64,
    message: &str,
    ctx: &ExecutionContext<'_>,
) -> Value {
    build_mcp_validation_err(id, code, message, ctx, None)
}

/// Maximum UTF-8 byte length reflected for a client-supplied MCP protocol version.
const MAX_ECHOED_MCP_VERSION_BYTES: usize = 64;

/// Trim, redact, and truncate a client-supplied MCP protocol version on a UTF-8 char boundary
/// before reflecting it in error messages or `error.data.requested`.
#[must_use]
pub(super) fn sanitize_requested_mcp_version(version: &str) -> Option<String> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let redacted = redact_text_cow(trimmed);
    if redacted.len() <= MAX_ECHOED_MCP_VERSION_BYTES {
        return Some(redacted.into_owned());
    }
    let mut end = MAX_ECHOED_MCP_VERSION_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&redacted[..end]);
    out.push_str("...");
    Some(out)
}

/// Include the offending version only on UnsupportedProtocolVersionError.
/// Transport adapters supply the source value, never a parsed error message.
#[must_use]
pub fn build_mcp_validation_err(
    id: Value,
    code: i64,
    message: &str,
    ctx: &ExecutionContext<'_>,
    requested_version: Option<&str>,
) -> Value {
    let clean_msg = redact_text_cow(message);
    let (error_code, exit_code, retryable, hint) = match code {
        -32700 => (
            crate::strings::ERROR_CODE_RPC_PARSE,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_PARSE,
        ),
        -32600 => (
            crate::strings::ERROR_CODE_RPC_INVALID_REQUEST,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_INVALID_REQUEST,
        ),
        -32601 => (
            crate::strings::ERROR_CODE_RPC_METHOD_NOT_FOUND,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_METHOD_NOT_FOUND,
        ),
        -32602 => (
            crate::strings::ERROR_CODE_INVALID_ARGS,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_INVALID_ARGS,
        ),
        -32002 => (
            crate::strings::ERROR_CODE_RESOURCE_NOT_FOUND,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_RESOURCE_NOT_FOUND,
        ),
        -32003 => (
            crate::strings::ERROR_CODE_CANCELLED,
            crate::strings::EXIT_CODE_CANCELLED,
            true,
            crate::strings::HINT_RPC_CANCELLED,
        ),
        -32004 => (
            crate::strings::CODE_MCP_NOT_FOUND,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_NOT_FOUND,
        ),
        crate::strings::ERROR_CODE_MCP_HEADER_MISMATCH => (
            crate::strings::CODE_MCP_HEADER_MISMATCH,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_MCP_HEADER_MISMATCH,
        ),
        crate::strings::ERROR_CODE_MCP_MISSING_CAPABILITY => (
            crate::strings::CODE_MCP_MISSING_CAPABILITY,
            crate::strings::EXIT_CODE_CRITICAL_OR_AUTH,
            false,
            crate::strings::HINT_MCP_MISSING_CAPABILITY,
        ),
        crate::strings::ERROR_CODE_MCP_UNSUPPORTED_VERSION => (
            crate::strings::CODE_MCP_UNSUPPORTED_VERSION,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_MCP_UNSUPPORTED_VERSION,
        ),
        _ => (
            crate::strings::ERROR_CODE_RPC_INTERNAL,
            crate::strings::EXIT_CODE_RUNTIME_ERROR,
            false,
            crate::strings::HINT_RPC_INTERNAL,
        ),
    };
    let mut data = json!({
        "errorCode": error_code,
        "exitCode": exit_code,
        "retryable": retryable,
        "hint": hint,
        "traceId": ctx.trace_id,
        "opId": ctx.op_id,
    });
    if code == crate::strings::ERROR_CODE_MCP_UNSUPPORTED_VERSION
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert("supported".to_owned(), json!(SUPPORTED_MCP_VERSIONS));
        if let Some(version) = requested_version.and_then(sanitize_requested_mcp_version) {
            obj.insert("requested".to_owned(), Value::String(version));
        }
    }
    rpc_err_with_data(id, code, clean_msg.as_ref(), data)
}
