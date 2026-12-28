//! Stateless MCP `2026-07-28` Streamable HTTP (`POST /mcp`) handler for the Open Telemetry Bus.
//! Modularized into `sse_sink`, `prompts`, `tool_dispatch`, and `resources` (`<= 300` lines each).

mod prompts;
mod resources;
mod sse_sink;
mod tool_dispatch;

use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use maint_core::config::TelemetryDigestCfg;
use maint_core::{
    AccessTier, ExecutionContext, ExposurePolicy, current_trace_context, now_iso_utc_stack,
};
use maint_protocol::mcp_contract::rpc_error::build_mcp_validation_err;
use maint_protocol::mcp_contract::stateless::{
    McpRequestMeta, mcp_request_protocol_version, validate_mcp_http_headers,
    validate_mcp_protocol_version,
};
use maint_protocol::{
    McpBackendEngine, McpToolCallResult, SUPPORTED_MCP_VERSIONS, build_discover_result,
    build_rpc_protocol_err, canonical_open_bus_resource_templates, canonical_open_bus_resources,
    dispatch_mcp_jsonrpc_with_ctx, project_open_bus_tools_arc, project_open_bus_tools_cached,
};
use serde_json::{Value, json};

use self::prompts::{open_bus_get_prompt, open_bus_prompts_list};
use self::resources::read_resource;
use self::sse_sink::ChunkedSseStreamSink;
use self::tool_dispatch::call_tool;
use super::PushRuntimeState;

pub(super) struct McpHttpOutcome {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub negotiated_version: &'static str,
    pub is_notification: bool,
    pub streamed_sse: bool,
    pub progress_events: Vec<String>,
}

pub(crate) fn extract_rpc_target_name<'a>(req: &'a Value, method: &str) -> Option<&'a str> {
    match method {
        "tools/call" | "prompts/get" => req.pointer("/params/name").and_then(Value::as_str),
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => {
            req.pointer("/params/uri").and_then(Value::as_str)
        }
        "tasks/get" | "tasks/result" | "tasks/cancel" | "tasks/update" => {
            req.pointer("/params/taskId").and_then(Value::as_str)
        }
        _ => None,
    }
}

struct OpenBusMcpBackend<'a> {
    shared: &'a PushRuntimeState,
    cfg: &'a TelemetryDigestCfg,
    live_ep: Option<&'a str>,
    live_pipe: Option<&'a str>,
}

impl McpBackendEngine for OpenBusMcpBackend<'_> {
    fn discover_result(&mut self) -> Value {
        build_discover_result(
            maint_core::config::catalog::OPEN_BUS_SERVER_NAME,
            env!("CARGO_PKG_VERSION"),
            json!({
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false }
            }),
        )
    }

    fn tools_cache_scope(&self) -> &'static str {
        maint_protocol::strings::CACHE_SCOPE_PUBLIC
    }

    fn list_tools(&mut self) -> Value {
        project_open_bus_tools_cached().clone()
    }

    fn list_tools_arc(&mut self) -> Option<Arc<Value>> {
        Some(Arc::clone(project_open_bus_tools_arc()))
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        call_tool(
            name,
            args,
            self.shared,
            self.cfg,
            self.live_ep,
            self.live_pipe,
            ctx,
        )
    }

    fn call_tool_with_meta(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        _meta: &McpRequestMeta,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        self.call_tool_with_ctx(ctx, name, args)
    }

    fn list_resources(&mut self) -> Value {
        canonical_open_bus_resources(self.cfg.enabled, self.cfg.schema_discovery_enabled)
    }

    fn list_resource_templates(&mut self) -> Value {
        canonical_open_bus_resource_templates(self.cfg.enabled)
    }

    fn read_resource(&mut self, uri: &str) -> Result<(String, String), (i64, String)> {
        read_resource(uri, self.shared, self.cfg, self.live_ep, self.live_pipe)
            .map(|(mime, text)| (mime.to_owned(), text))
    }

    fn list_prompts(&mut self) -> Value {
        open_bus_prompts_list()
    }

    fn get_prompt(&mut self, name: &str, args: &Value) -> Result<Value, (i64, String)> {
        open_bus_get_prompt(name, args)
    }
}

pub(super) struct McpHttpPostCtx<'a> {
    pub op_id: String,
    pub protocol_version_header: Option<&'a str>,
    pub mcp_method_header: Option<&'a str>,
    pub mcp_name_header: Option<&'a str>,
    pub shared: &'a PushRuntimeState,
    pub cfg: &'a TelemetryDigestCfg,
    pub live_ep: Option<&'a str>,
    pub live_pipe: Option<&'a str>,
    pub cancel_flag: Arc<AtomicBool>,
    pub sse_writer: Option<(&'a mut TcpStream, String)>,
    pub force_sse: bool,
}

pub(super) fn handle_mcp_http_post(
    body_bytes: &[u8],
    post_ctx: McpHttpPostCtx<'_>,
) -> McpHttpOutcome {
    let McpHttpPostCtx {
        op_id,
        protocol_version_header,
        mcp_method_header,
        mcp_name_header,
        shared,
        cfg,
        live_ep,
        live_pipe,
        cancel_flag,
        sse_writer,
        force_sse,
    } = post_ctx;
    let policy = ExposurePolicy {
        tier: AccessTier::ReadOnly,
        dry_run: true,
        approve: false,
        telemetry_enabled: cfg.enabled,
        schema_discovery_enabled: cfg.schema_discovery_enabled,
    };
    let Ok(req) = maint_core::from_json_bytes::<Value>(body_bytes) else {
        let ctx = ExecutionContext::enter(None, Some(&op_id), None, policy, None);
        let body = serde_json::to_string(&build_rpc_protocol_err(
            Value::Null,
            -32700,
            "invalid JSON-RPC payload",
            &ctx,
        ))
        .unwrap_or_default()
        .into_bytes();
        return McpHttpOutcome {
            status: "400 Bad Request",
            body,
            negotiated_version: SUPPORTED_MCP_VERSIONS[0],
            is_notification: false,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let method_name = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method_name == "notifications/cancelled" {
        if let Some(req_id) = req.pointer("/params/requestId") {
            let key = req_id
                .as_str()
                .map_or_else(|| req_id.to_string(), ToOwned::to_owned);
            if let Ok(map) = shared.mcp_inflight_cancels.lock()
                && let Some(flag) = map.get(&key)
            {
                flag.store(true, Ordering::Release);
            }
        }
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            negotiated_version: SUPPORTED_MCP_VERSIONS[0],
            is_notification: true,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    }

    let req_id = req.get("id").cloned().unwrap_or(Value::Null);
    let rpc_name = extract_rpc_target_name(&req, method_name);
    if !method_name.is_empty()
        && let Err((code, msg)) = validate_mcp_http_headers(
            protocol_version_header,
            mcp_method_header,
            mcp_name_header,
            method_name,
            rpc_name,
        )
    {
        let ctx = ExecutionContext::enter(None, Some(&op_id), None, policy, None);
        let body = serde_json::to_string(&build_mcp_validation_err(
            req_id,
            code,
            &msg,
            &ctx,
            protocol_version_header,
        ))
        .unwrap_or_default()
        .into_bytes();
        return McpHttpOutcome {
            status: "400 Bad Request",
            body,
            negotiated_version: SUPPORTED_MCP_VERSIONS[0],
            is_notification: false,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    }

    if let Some(proto) = mcp_request_protocol_version(&req) {
        if let Err((code, msg)) = validate_mcp_protocol_version(proto) {
            let ctx = ExecutionContext::enter(None, Some(&op_id), None, policy, None);
            let body = serde_json::to_string(&build_mcp_validation_err(
                req_id,
                code,
                &msg,
                &ctx,
                Some(proto),
            ))
            .unwrap_or_default()
            .into_bytes();
            return McpHttpOutcome {
                status: "400 Bad Request",
                body,
                negotiated_version: SUPPORTED_MCP_VERSIONS[0],
                is_notification: false,
                streamed_sse: false,
                progress_events: Vec::new(),
            };
        }
        if let Some(hdr_proto) = protocol_version_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && hdr_proto != proto
        {
            let ctx = ExecutionContext::enter(None, Some(&op_id), None, policy, None);
            let body = serde_json::to_string(&build_rpc_protocol_err(
                req_id,
                maint_protocol::strings::ERROR_CODE_MCP_HEADER_MISMATCH,
                "MCP-Protocol-Version header disagrees with params._meta[\"io.modelcontextprotocol/protocolVersion\"]",
                &ctx,
            ))
            .unwrap_or_default()
            .into_bytes();
            return McpHttpOutcome {
                status: "400 Bad Request",
                body,
                negotiated_version: SUPPORTED_MCP_VERSIONS[0],
                is_notification: false,
                streamed_sse: false,
                progress_events: Vec::new(),
            };
        }
    }

    let req_cancel = Arc::new(AtomicBool::new(cancel_flag.load(Ordering::Acquire)));
    let req_id_key = req.get("id").map(|id| {
        id.as_str()
            .map_or_else(|| id.to_string(), ToOwned::to_owned)
    });
    if let Some(ref k) = req_id_key
        && let Ok(mut map) = shared.mcp_inflight_cancels.lock()
    {
        map.insert(k.clone(), Arc::clone(&req_cancel));
    }

    let req_trace = req
        .pointer("/params/_meta/traceId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| current_trace_context().trace_id);
    let progress_token = req.pointer("/params/_meta/progressToken").cloned();
    let mut progress_sink = ChunkedSseStreamSink {
        op_id: op_id.clone(),
        seq: 0,
        shared,
        cancel: Arc::clone(&req_cancel),
        progress_token,
        sse_writer,
        headers_written: false,
        io_failed: false,
        collected_events: Vec::new(),
    };
    let (resp_opt, final_version) = if let Some(ref bridge) = shared.ops_bridge {
        let reply = bridge.handle_mcp_request(
            super::McpBridgeCall {
                req: &req,
                main_dir: &shared.main_dir,
                out_dir: &shared.out_dir,
                trace_id: req_trace.as_deref(),
                op_id: &op_id,
                cancel: Arc::clone(&req_cancel),
            },
            Some(&mut progress_sink),
        );
        (reply.response, reply.negotiated_version)
    } else {
        let mut ctx = ExecutionContext::enter(
            req_trace.as_deref(),
            Some(&op_id),
            Some(Arc::clone(&req_cancel)),
            policy,
            Some(&mut progress_sink),
        );
        let mut backend = OpenBusMcpBackend {
            shared,
            cfg,
            live_ep,
            live_pipe,
        };
        let mut ts_buf = [0u8; 20];
        let resp_opt = dispatch_mcp_jsonrpc_with_ctx(
            &req,
            &mut backend,
            &mut ctx,
            now_iso_utc_stack(&mut ts_buf),
        );
        drop(ctx);
        (resp_opt, SUPPORTED_MCP_VERSIONS[0])
    };
    if let Some(ref k) = req_id_key
        && let Ok(mut map) = shared.mcp_inflight_cancels.lock()
    {
        map.remove(k);
    }

    let Some(resp) = resp_opt else {
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            negotiated_version: final_version,
            is_notification: true,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let resp_str = serde_json::to_string(&resp).unwrap_or_default();
    let streamed_sse = progress_sink.finish_with_response(&resp_str, force_sse);
    McpHttpOutcome {
        status: "200 OK",
        body: if streamed_sse {
            Vec::new()
        } else {
            resp_str.into_bytes()
        },
        negotiated_version: final_version,
        is_notification: false,
        streamed_sse,
        progress_events: progress_sink.collected_events,
    }
}
