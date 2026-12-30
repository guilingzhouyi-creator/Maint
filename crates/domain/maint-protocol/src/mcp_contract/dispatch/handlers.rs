//! Secondary JSON-RPC 2.0 handlers for `tools/list`, `tasks/*`, `resources/*`, and `prompts/*`.

use super::super::MCP_CATALOG_TTL_MS;
use super::super::envelope::{
    build_rpc_protocol_err, filter_mcp_tools, filter_mcp_tools_ref, format_mcp_resource_read_ok,
    paginate_mcp_array,
};
use super::McpBackendEngine;
use crate::strings::{CACHE_SCOPE_PRIVATE, CACHE_SCOPE_PUBLIC};
use maint_core::exec_ctx::ExecutionContext;
use maint_core::json_val::rpc_ok;
use serde_json::{Value, json};

fn paginated_list_response(
    id: Value,
    key: &str,
    items: Value,
    cursor: Option<&str>,
    page_size: usize,
    cache_scope: &str,
    ctx: &ExecutionContext<'_>,
) -> Value {
    match paginate_mcp_array(items, cursor, page_size) {
        Ok((page, next_cursor)) => {
            let mut meta = serde_json::Map::with_capacity(2);
            meta.insert("ttlMs".into(), Value::from(MCP_CATALOG_TTL_MS));
            meta.insert("cacheScope".into(), Value::from(cache_scope));
            let mut fields = serde_json::Map::with_capacity(2 + usize::from(next_cursor.is_some()));
            fields.insert(key.into(), page);
            fields.insert("_meta".into(), Value::Object(meta));
            if let Some(cursor) = next_cursor {
                fields.insert("nextCursor".into(), Value::String(cursor));
            }
            let out = Value::Object(fields);
            rpc_ok(id, out)
        }
        Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
    }
}

pub(super) fn handle_tools_list(
    id: Value,
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &ExecutionContext<'_>,
) -> Value {
    let params = req.get("params").unwrap_or(&Value::Null);
    let cluster = params
        .get("cluster")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let compact = params
        .get("compact")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cursor = params.get("cursor").and_then(Value::as_str);
    let page_size = params
        .get("pageSize")
        .and_then(Value::as_u64)
        .map_or(64usize, |n| (n as usize).clamp(1, 64));
    let filtered_res = if let Some(action) = params.get("action") {
        let project = |tools: &Value| {
            super::super::collect::project(
                tools,
                cluster,
                action.as_str().unwrap_or_default(),
                compact,
            )
        };
        if let Some(tools) = backend.list_tools_arc() {
            project(&tools)
        } else {
            project(&backend.list_tools())
        }
    } else if let Some(arc_tools) = backend.list_tools_arc() {
        filter_mcp_tools_ref(&arc_tools, cluster, compact)
    } else {
        filter_mcp_tools(backend.list_tools(), cluster, compact)
    };
    let scope =
        if cluster.is_some() || compact || backend.tools_cache_scope() == CACHE_SCOPE_PRIVATE {
            CACHE_SCOPE_PRIVATE
        } else {
            CACHE_SCOPE_PUBLIC
        };
    match filtered_res {
        Ok(items) => paginated_list_response(id, "tools", items, cursor, page_size, scope, ctx),
        Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
    }
}

pub(super) fn handle_tasks_method(
    method: &str,
    id: Value,
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &ExecutionContext<'_>,
) -> Value {
    match method {
        "tasks/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            match backend.task_list(cursor) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "tasks/get" | "tasks/result" | "tasks/cancel" | "tasks/update" => {
            let Some(tid) = req.pointer("/params/taskId").and_then(Value::as_str) else {
                return build_rpc_protocol_err(id, -32602, "missing params.taskId", ctx);
            };
            let res = match method {
                "tasks/get"
                    if req.pointer("/params/afterSeq").is_some()
                        || req.pointer("/params/limit").is_some() =>
                {
                    let limit = req
                        .pointer("/params/limit")
                        .map_or(Some(1), Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok());
                    match (
                        req.pointer("/params/afterSeq").and_then(Value::as_u64),
                        limit,
                    ) {
                        (Some(after), Some(n)) => backend.task_page(tid, after, n),
                        _ => Err((-32602, "expected afterSeq and optional limit".into())),
                    }
                }
                "tasks/get" => backend.task_get(tid),
                "tasks/result" => backend.task_result(tid),
                "tasks/cancel" => backend.task_cancel(tid),
                _ => backend.task_update(tid, req.get("params").unwrap_or(&Value::Null)),
            };
            match res {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        _ => build_rpc_protocol_err(id, -32601, &format!("method not found: {method}"), ctx),
    }
}

pub(super) fn handle_resource_prompt_method(
    method: &str,
    id: Value,
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &ExecutionContext<'_>,
) -> Value {
    match method {
        "completion/complete" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let ref_obj = params.get("ref").unwrap_or(&Value::Null);
            let Some(arg_name) = params.pointer("/argument/name").and_then(Value::as_str) else {
                return build_rpc_protocol_err(id, -32602, "missing params.argument.name", ctx);
            };
            let arg_value = params
                .pointer("/argument/value")
                .and_then(Value::as_str)
                .unwrap_or("");
            match backend.complete(ref_obj, arg_name, arg_value) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "resources/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            paginated_list_response(
                id,
                "resources",
                backend.list_resources(),
                cursor,
                page_size,
                CACHE_SCOPE_PUBLIC,
                ctx,
            )
        }
        "resources/templates/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            paginated_list_response(
                id,
                "resourceTemplates",
                backend.list_resource_templates(),
                cursor,
                page_size,
                CACHE_SCOPE_PUBLIC,
                ctx,
            )
        }
        "resources/read" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return build_rpc_protocol_err(id, -32602, "missing params.uri", ctx);
            };
            match backend.read_resource(uri) {
                Ok((mime, text)) => rpc_ok(id, format_mcp_resource_read_ok(uri, &mime, text)),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "resources/subscribe" | "resources/unsubscribe" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return build_rpc_protocol_err(id, -32602, "missing params.uri", ctx);
            };
            let res = if method == "resources/subscribe" {
                backend.subscribe_resource(uri)
            } else {
                backend.unsubscribe_resource(uri)
            };
            match res {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "prompts/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            paginated_list_response(
                id,
                "prompts",
                backend.list_prompts(),
                cursor,
                page_size,
                CACHE_SCOPE_PUBLIC,
                ctx,
            )
        }
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(pname) = params.get("name").and_then(Value::as_str) else {
                return build_rpc_protocol_err(id, -32602, "missing params.name", ctx);
            };
            let pargs = params.get("arguments").unwrap_or(&Value::Null);
            match backend.get_prompt(pname, pargs) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        _ => build_rpc_protocol_err(id, -32601, &format!("method not found: {method}"), ctx),
    }
}
