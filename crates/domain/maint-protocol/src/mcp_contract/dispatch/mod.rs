//! Strict stateless MCP `2026-07-28` JSON-RPC 2.0 backend trait and request dispatcher.

mod handlers;

use super::envelope::{build_rpc_protocol_err, format_mcp_tool_call_err, format_mcp_tool_call_ok};
use super::rpc_error::build_mcp_validation_err;
use super::stateless::{
    McpRequestMeta, McpResultType, extract_mcp_request_meta, mcp_request_protocol_version,
    stamp_mcp_result_type, validate_mcp_protocol_version,
};
use super::{MCP_CATALOG_TTL_MS, MCP_TASKS_EXTENSION_ID, SUPPORTED_MCP_VERSIONS};
use crate::strings::{
    CACHE_SCOPE_PUBLIC, ERROR_CODE_MCP_HEADER_MISMATCH, MCP_META_PROTOCOL_VERSION,
    MCP_META_SERVER_INFO, MCP_META_SUBSCRIPTION_ID, MCP_RESULT_TYPE_COMPLETE,
    MCP_RESULT_TYPE_INPUT_REQUIRED,
};
use maint_core::exec_ctx::ExecutionContext;
use maint_core::json_val::rpc_ok;
use serde_json::{Value, json};

/// Transport-neutral stateless MCP `2026-07-28` server backend implemented by stdio `maint mcp-serve`,
/// Open Bus `POST /mcp`, and custom OS [`crate::transport::AgentMessageChannel`] hosts.
pub trait McpBackendEngine {
    /// Stateless self-describing server discovery metadata returned by `server/discover`.
    fn discover_result(&mut self) -> Value;

    fn list_tools(&mut self) -> Value;

    fn list_tools_arc(&mut self) -> Option<std::sync::Arc<Value>> {
        None
    }

    /// Indicates whether `tools/list` output is filtered by caller policy (`"private"`) vs static (`"public"`).
    fn tools_cache_scope(&self) -> &'static str {
        crate::strings::CACHE_SCOPE_PRIVATE
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> super::envelope::McpToolCallResult;

    fn call_tool_with_ctx(
        &mut self,
        _ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> super::envelope::McpToolCallResult {
        self.call_tool(name, args)
    }

    /// Stateless per-request variant receiving self-describing `params._meta` extracted on each frame.
    fn call_tool_with_meta(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        _meta: &McpRequestMeta,
        name: &str,
        args: &Value,
    ) -> super::envelope::McpToolCallResult {
        self.call_tool_with_ctx(ctx, name, args)
    }

    fn call_tool_as_task(
        &mut self,
        _name: &str,
        _args: &Value,
        _ttl_ms: Option<u64>,
    ) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks augmentation not supported on this transport".to_owned(),
        ))
    }

    fn task_page(&mut self, _id: &str, _after: u64, _limit: usize) -> Result<Value, (i64, String)> {
        Err((-32601, "task streams unavailable".into()))
    }
    fn task_get(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/get not supported on this transport".to_owned(),
        ))
    }

    fn task_result(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/result not supported on this transport".to_owned(),
        ))
    }

    fn task_list(&mut self, _cursor: Option<&str>) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/list not supported on this transport".to_owned(),
        ))
    }

    fn task_cancel(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/cancel not supported on this transport".to_owned(),
        ))
    }

    fn task_update(
        &mut self,
        _task_id: &str,
        _patch: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/update not supported on this transport".to_owned(),
        ))
    }

    fn complete(
        &mut self,
        _ref_obj: &Value,
        _arg_name: &str,
        _arg_value: &str,
    ) -> std::result::Result<Value, (i64, String)> {
        Ok(json!({ "completion": { "values": [], "total": 0, "hasMore": false } }))
    }

    fn list_resources(&mut self) -> Value;
    fn list_resource_templates(&mut self) -> Value;
    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)>;
    fn list_prompts(&mut self) -> Value;
    fn get_prompt(&mut self, name: &str, args: &Value)
    -> std::result::Result<Value, (i64, String)>;

    fn subscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/subscribe not supported on this transport".to_owned(),
        ))
    }

    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/unsubscribe not supported on this transport".to_owned(),
        ))
    }
}

/// Build a canonical stateless MCP `2026-07-28` `server/discover` `DiscoverResult` object
/// (`supportedVersions`, `resultType`, `ttlMs`, `cacheScope`, and `_meta["io.modelcontextprotocol/serverInfo"]`).
#[must_use]
pub fn build_discover_result(
    server_name: &str,
    server_version: &str,
    capabilities: Value,
) -> Value {
    let has_tasks = capabilities.get("tasks").is_some();
    let mut extensions = Vec::new();
    if has_tasks {
        extensions.push(MCP_TASKS_EXTENSION_ID);
    }
    json!({
        "resultType": MCP_RESULT_TYPE_COMPLETE,
        "supportedVersions": SUPPORTED_MCP_VERSIONS,
        "capabilities": capabilities,
        "extensions": extensions,
        "platform": maint_core::platform_ports().capability_summary(),
        "stateless": true,
        "ttlMs": MCP_CATALOG_TTL_MS,
        "cacheScope": CACHE_SCOPE_PUBLIC,
        "_meta": {
            MCP_META_SERVER_INFO: {
                "name": server_name,
                "version": server_version
            }
        }
    })
}

/// Transport-neutral stateless JSON-RPC 2.0 dispatcher bound to [`ExecutionContext`].
/// Extracts `params._meta["io.modelcontextprotocol/*"]` and MRTR `params.{requestState,inputResponses}`
/// on every request and rejects stateful `initialize` and deprecated `logging/setLevel` with `-32601`.
pub fn dispatch_mcp_jsonrpc_with_ctx(
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &mut ExecutionContext<'_>,
    timestamp_iso: &str,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(build_rpc_protocol_err(
            Value::Null,
            -32600,
            "invalid JSON-RPC request",
            ctx,
        ));
    };
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let id = obj.get("id").cloned()?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(build_rpc_protocol_err(
            id,
            -32600,
            "invalid JSON-RPC version (expected 2.0)",
            ctx,
        ));
    }

    let protocol_version = mcp_request_protocol_version(req);
    if let Some(proto) = protocol_version
        && let Err((code, msg)) = validate_mcp_protocol_version(proto)
    {
        return Some(build_mcp_validation_err(id, code, &msg, ctx, Some(proto)));
    }
    if let Some(hdr_proto) = req
        .pointer("/params/_meta/headers/mcpProtocolVersion")
        .and_then(Value::as_str)
    {
        let matches_meta = protocol_version.is_none_or(|m| m == hdr_proto.trim());
        if !matches_meta {
            return Some(build_rpc_protocol_err(
                id,
                ERROR_CODE_MCP_HEADER_MISMATCH,
                &format!(
                    "MCP-Protocol-Version header disagrees with params._meta[\"{MCP_META_PROTOCOL_VERSION}\"]"
                ),
                ctx,
            ));
        }
        if let Err((code, msg)) = validate_mcp_protocol_version(hdr_proto) {
            return Some(build_mcp_validation_err(
                id,
                code,
                &msg,
                ctx,
                Some(hdr_proto),
            ));
        }
    }

    let resp = match method {
        "ping" => rpc_ok(id, json!({})),
        "server/discover" => rpc_ok(id, backend.discover_result()),
        "subscriptions/listen" => {
            let notifications = req
                .pointer("/params/notifications")
                .cloned()
                .unwrap_or_else(|| json!({}));
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "_meta": {
                        MCP_META_SUBSCRIPTION_ID: id
                    },
                    "notifications": notifications
                }
            })
        }
        "tools/list" => handlers::handle_tools_list(id, req, backend, ctx),
        "tools/call" => handle_tools_call(id, req, backend, ctx, timestamp_iso),
        "tasks/get" | "tasks/result" | "tasks/list" | "tasks/cancel" | "tasks/update" => {
            handlers::handle_tasks_method(method, id, req, backend, ctx)
        }
        "completion/complete"
        | "resources/list"
        | "resources/templates/list"
        | "resources/read"
        | "resources/subscribe"
        | "resources/unsubscribe"
        | "prompts/list"
        | "prompts/get" => handlers::handle_resource_prompt_method(method, id, req, backend, ctx),
        "" => build_rpc_protocol_err(id, -32600, "missing JSON-RPC method", ctx),
        _ => build_rpc_protocol_err(id, -32601, &format!("method not found: {method}"), ctx),
    };
    Some(resp)
}

fn handle_tools_call(
    id: Value,
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &mut ExecutionContext<'_>,
    timestamp_iso: &str,
) -> Value {
    let params = req.get("params").unwrap_or(&Value::Null);
    let Some(tname) = params.get("name").and_then(Value::as_str) else {
        return build_rpc_protocol_err(id, -32602, "missing params.name", ctx);
    };
    let targs = params.get("arguments").unwrap_or(&Value::Null);
    if let Some(task_spec) = params.get("task").and_then(Value::as_object) {
        let ttl_ms = task_spec.get("ttl").and_then(Value::as_u64);
        match backend.call_tool_as_task(tname, targs, ttl_ms) {
            Ok(mut created) => {
                stamp_mcp_result_type(&mut created, McpResultType::Task);
                rpc_ok(id, created)
            }
            Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
        }
    } else {
        let meta = extract_mcp_request_meta(req);
        match backend.call_tool_with_meta(ctx, &meta, tname, targs) {
            Ok((raw_payload, link_info)) => {
                if raw_payload.get("resultType").and_then(Value::as_str)
                    == Some(MCP_RESULT_TYPE_INPUT_REQUIRED)
                {
                    return rpc_ok(id, raw_payload);
                }
                let mut formatted = format_mcp_tool_call_ok(raw_payload, link_info, timestamp_iso);
                if formatted.get("resultType").is_none() {
                    stamp_mcp_result_type(&mut formatted, McpResultType::Complete);
                }
                rpc_ok(id, formatted)
            }
            Err(super::envelope::McpToolCallErr::Protocol(code, msg)) => {
                build_rpc_protocol_err(id, code, &msg, ctx)
            }
            Err(super::envelope::McpToolCallErr::Envelope(env)) => {
                let mut formatted = format_mcp_tool_call_err(*env);
                stamp_mcp_result_type(&mut formatted, McpResultType::Complete);
                rpc_ok(id, formatted)
            }
        }
    }
}
