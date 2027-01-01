//! Strict MCP bridge router: session gating, pagination, cancellation, logging allowlist,
//! atomic FrameBatch, and kernel-port adapters.

pub mod batch;
pub mod tool_call;

use os_abi::Ring0ClientPort;
use os_wire_proto::{
    ApprovalTransport, CancelId, JsonRpcFrame, JsonRpcId, JsonValue, MCP_ERR_REQUEST_CANCELLED,
    METHOD_CANCELLED, METHOD_INITIALIZE, METHOD_INITIALIZED, METHOD_LOGGING_SET_LEVEL, METHOD_PING,
    METHOD_RESOURCES_LIST, METHOD_RESOURCES_READ, METHOD_SHUTDOWN, METHOD_TOOLS_CALL,
    METHOD_TOOLS_LIST, ProtoError, RPC_ERR_INVALID_REQUEST, parse_cancelled_params,
    parse_jsonrpc_batch, parse_log_level, parse_resource_read_params, parse_tool_call_params,
    parse_tools_list_params,
};

use crate::provider::ProviderRegistry;
use crate::session::McpSession;

const PAGE_SIZE: usize = 32;
const MAX_CANCELLED_IDS: usize = 64;

/// Host Ring1 MCP bridge over an injected `Ring0ClientPort` and isolated approval channel.
pub struct KernelMcpBridge<P: Ring0ClientPort, A: ApprovalTransport> {
    pub session: McpSession,
    pub registry: ProviderRegistry,
    pub kernel_port: P,
    pub approval: A,
    pub session_badge: u64,
    next_request_id: u64,
    cancelled: Vec<CancelId>,
    init_error: Option<ProtoError>,
}

impl<P: Ring0ClientPort, A: ApprovalTransport> KernelMcpBridge<P, A> {
    #[must_use]
    pub fn new(kernel_port: P, approval: A, session_badge: u64) -> Self {
        Self {
            session: McpSession::new(),
            registry: ProviderRegistry::new(),
            kernel_port,
            approval,
            session_badge,
            next_request_id: 1,
            cancelled: Vec::new(),
            init_error: None,
        }
    }

    fn alloc_request_id(&mut self) -> u64 {
        let id = self.next_request_id.max(1);
        self.next_request_id = id.wrapping_add(1).max(1);
        id
    }

    /// Handle single or batched raw JSON text; returns JSON response text (None for pure
    /// notification input). Malformed or partially invalid batches fail atomically without
    /// mutating session state.
    pub fn handle_text(&mut self, text: &str) -> Option<String> {
        let frames = match parse_jsonrpc_batch(text) {
            Ok(frames) => frames,
            Err(err) => return Some(serialize_frame(&batch_error_frame(&err))),
        };
        if frames.len() > 1
            && let Err(err) = batch::prevalidate_batch(&frames)
                .and_then(|()| batch::reject_duplicate_initialize(&frames))
        {
            return Some(serialize_frame(&batch_error_frame(&err)));
        }
        if frames.len() > 1 {
            for id in batch::collect_cancel_ids(&frames) {
                self.record_cancel(id);
            }
        }
        let mut responses: Vec<JsonRpcFrame> = Vec::new();
        for frame in frames {
            match frame {
                JsonRpcFrame::Notification { method, params } => {
                    self.handle_notification(&method, params.as_ref());
                }
                JsonRpcFrame::Request(req) => {
                    responses.push(self.dispatch_request(req));
                }
                _other => responses.push(JsonRpcFrame::error(
                    JsonRpcId::Null,
                    RPC_ERR_INVALID_REQUEST,
                    "unsupported client frame",
                    Some(batch::invalid_batch_detail(&ProtoError::InvalidJsonRpc(
                        "unsupported client frame",
                    ))),
                )),
            }
        }
        if responses.is_empty() {
            return None;
        }
        if responses.len() == 1 {
            return responses.first().map(serialize_frame);
        }
        let json_items: Vec<JsonValue> = responses.iter().map(JsonRpcFrame::to_json).collect();
        match os_wire_proto::to_json_string_strict(&JsonValue::Array(json_items)) {
            Ok(text) => Some(text),
            Err(_) => Some(internal_error_json()),
        }
    }

    /// Last protocol error raised by `notifications/initialized`, if any.
    #[must_use]
    pub fn last_init_error(&self) -> Option<&ProtoError> {
        self.init_error.as_ref()
    }

    fn record_cancel(&mut self, id: CancelId) {
        if self.cancelled.contains(&id) {
            return;
        }
        if self.cancelled.len() >= MAX_CANCELLED_IDS {
            self.cancelled.remove(0);
        }
        self.cancelled.push(id);
    }

    fn is_cancelled(&self, id: &JsonRpcId) -> bool {
        self.cancelled.iter().any(|cancel| match (cancel, id) {
            (CancelId::Number(a), JsonRpcId::Number(b)) => a == b,
            (CancelId::String(a), JsonRpcId::String(b)) => a == b,
            _ => false,
        })
    }

    fn handle_notification(&mut self, method: &str, params: Option<&JsonValue>) {
        match method {
            METHOD_INITIALIZED => {
                if let Err(err) = self.session.handle_initialized() {
                    self.init_error = Some(err);
                } else {
                    self.init_error = None;
                }
            }
            METHOD_CANCELLED => {
                if let Ok(parsed) = parse_cancelled_params(params) {
                    self.record_cancel(parsed.request_id);
                }
            }
            _ => {}
        }
    }

    fn dispatch_request(&mut self, req: os_wire_proto::JsonRpcRequest) -> JsonRpcFrame {
        if self.is_cancelled(&req.id) {
            return JsonRpcFrame::error(
                req.id,
                MCP_ERR_REQUEST_CANCELLED,
                "Request cancelled",
                None,
            );
        }
        let id = req.id.clone();
        match self.dispatch_inner(&req) {
            Ok(result) => JsonRpcFrame::success(id, result),
            Err(err) => JsonRpcFrame::error_from_proto(id, &err),
        }
    }

    fn dispatch_inner(
        &mut self,
        req: &os_wire_proto::JsonRpcRequest,
    ) -> Result<JsonValue, ProtoError> {
        match req.method.as_str() {
            METHOD_INITIALIZE => {
                let connected = self.approval.is_connected();
                self.session
                    .handle_initialize(req.params.as_ref(), connected)
            }
            METHOD_PING => {
                self.session.require_pingable()?;
                Ok(JsonValue::object(Vec::new()))
            }
            METHOD_SHUTDOWN => {
                self.session.require_ready()?;
                self.session.shutdown();
                Ok(JsonValue::object(Vec::new()))
            }
            METHOD_TOOLS_LIST => {
                self.session.require_ready()?;
                let params = parse_tools_list_params(req.params.as_ref())?;
                let (all, view_epoch) = self.snapshot_tools_and_epoch()?;
                let offset = parse_bound_cursor(
                    params.cursor.as_deref(),
                    self.session_badge,
                    view_epoch,
                    't',
                )?;
                paginate_tools(&all, offset, self.session_badge, view_epoch)
            }
            METHOD_TOOLS_CALL => {
                self.session.require_ready()?;
                let params = parse_tool_call_params(req.params.as_ref())?;
                let req_id = self.alloc_request_id();
                let outcome = tool_call::route_tool_call(
                    &mut self.registry,
                    &mut self.kernel_port,
                    self.session_badge,
                    req_id,
                    &params.name,
                    &params.arguments,
                )?;
                let mut fields = vec![
                    ("content", JsonValue::Array(outcome.content.clone())),
                    ("isError", JsonValue::Bool(outcome.is_error)),
                ];
                if let Some(sc) = outcome
                    .content
                    .first()
                    .and_then(|c| c.get("structuredContent"))
                    .cloned()
                {
                    fields.push(("structuredContent", sc));
                }
                Ok(JsonValue::object(fields))
            }
            METHOD_RESOURCES_LIST => {
                self.session.require_ready()?;
                let params = parse_tools_list_params(req.params.as_ref())?;
                let (_, view_epoch) = self.snapshot_tools_and_epoch()?;
                let offset = parse_bound_cursor(
                    params.cursor.as_deref(),
                    self.session_badge,
                    view_epoch,
                    'r',
                )?;
                let mut resources: Vec<(String, String)> = Vec::new();
                for (name, spec) in tool_call::reserved_tools() {
                    resources.push((name, spec.description));
                }
                resources.sort_by(|a, b| a.0.cmp(&b.0));
                paginate_resources(&resources, offset, self.session_badge, view_epoch)
            }
            METHOD_RESOURCES_READ => {
                self.session.require_ready()?;
                let params = parse_resource_read_params(req.params.as_ref())?;
                let req_id = self.alloc_request_id();
                let content = tool_call::route_resource_read(
                    &mut self.registry,
                    &mut self.kernel_port,
                    self.session_badge,
                    req_id,
                    params.canonical_uri.as_str(),
                )?;
                Ok(JsonValue::object(vec![(
                    "contents",
                    JsonValue::Array(vec![content]),
                )]))
            }
            METHOD_LOGGING_SET_LEVEL => {
                self.session.require_ready()?;
                let level = parse_log_level(req.params.as_ref())?;
                self.session.set_log_level(level);
                Ok(JsonValue::object(Vec::new()))
            }
            METHOD_INITIALIZED | METHOD_CANCELLED => {
                Err(ProtoError::InvalidJsonRpc("notification sent as request"))
            }
            _ => Err(ProtoError::Kernel(
                os_abi::error::KernelErrorCode::UnknownOpcode,
            )),
        }
    }
    /// Capture a single immutable snapshot of ALL visible tools (dynamic + reserved),
    /// reject duplicate/colliding names fail-closed, and compute the matching cursor `view_epoch`.
    fn snapshot_tools_and_epoch(
        &self,
    ) -> Result<(Vec<(String, crate::ToolSpec)>, u64), ProtoError> {
        let mut raw = self.registry.list_tools_all();
        raw.extend(tool_call::reserved_tools());
        raw.sort_by(|a, b| a.0.cmp(&b.0));
        for pair in raw.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::ProviderConflict,
                ));
            }
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let feed = |state: &mut u64, bytes: &[u8]| {
            *state ^= bytes.len() as u64;
            *state = state.wrapping_mul(0x0100_0000_01b3);
            for &b in bytes {
                *state ^= u64::from(b);
                *state = state.wrapping_mul(0x0100_0000_01b3);
            }
        };
        let mut domains: Vec<&str> = self.registry.domains();
        domains.sort_unstable();
        for domain in domains {
            feed(&mut h, domain.as_bytes());
        }
        h ^= 0xFF;
        h = h.wrapping_mul(0x0100_0000_01b3);
        for (name, spec) in &raw {
            let schema_s = os_wire_proto::to_json_string_strict(&spec.input_schema)?;
            feed(&mut h, name.as_bytes());
            feed(&mut h, spec.description.as_bytes());
            feed(&mut h, schema_s.as_bytes());
        }
        Ok((raw, h))
    }
}

fn batch_error_frame(err: &ProtoError) -> JsonRpcFrame {
    JsonRpcFrame::error(
        JsonRpcId::Null,
        err.json_rpc_code(),
        err.json_rpc_message(),
        Some(batch::invalid_batch_detail(err)),
    )
}

fn serialize_frame(frame: &JsonRpcFrame) -> String {
    match frame.to_json_string() {
        Ok(text) => text,
        Err(_) => internal_error_json(),
    }
}

fn internal_error_json() -> String {
    String::from(
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}"#,
    )
}

fn format_bound_cursor(badge: u64, view_epoch: u64, kind: char, offset: usize) -> String {
    format!("s{badge}:v{view_epoch}:k{kind}:offset:{offset}")
}

fn parse_bound_cursor(
    cursor: Option<&str>,
    expected_badge: u64,
    expected_view_epoch: u64,
    expected_kind: char,
) -> Result<usize, ProtoError> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let expected_prefix =
        format!("s{expected_badge}:v{expected_view_epoch}:k{expected_kind}:offset:");
    let Some(rest) = cursor.strip_prefix(&expected_prefix) else {
        return Err(ProtoError::InvalidCursor);
    };
    if rest.is_empty() || rest.len() > 8 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidCursor);
    }
    rest.parse::<usize>().map_err(|_| ProtoError::InvalidCursor)
}

fn paginate_tools(
    all: &[(String, crate::provider::ToolSpec)],
    offset: usize,
    badge: u64,
    view_epoch: u64,
) -> Result<JsonValue, ProtoError> {
    if offset > all.len() {
        return Err(ProtoError::InvalidCursor);
    }
    let end = offset.saturating_add(PAGE_SIZE).min(all.len());
    let mut tools = Vec::new();
    for (full_name, spec) in &all[offset..end] {
        tools.push(JsonValue::object(vec![
            ("name", JsonValue::string(full_name.as_str())),
            ("description", JsonValue::string(spec.description.as_str())),
            ("inputSchema", spec.input_schema.clone()),
        ]));
    }
    let mut entries: Vec<(&str, JsonValue)> = vec![("tools", JsonValue::Array(tools))];
    if end < all.len() {
        entries.push((
            "nextCursor",
            JsonValue::string(format_bound_cursor(badge, view_epoch, 't', end)),
        ));
    }
    Ok(JsonValue::object(entries))
}

fn paginate_resources(
    all: &[(String, String)],
    offset: usize,
    badge: u64,
    view_epoch: u64,
) -> Result<JsonValue, ProtoError> {
    if offset > all.len() {
        return Err(ProtoError::InvalidCursor);
    }
    let end = offset.saturating_add(PAGE_SIZE).min(all.len());
    let mut resources = Vec::new();
    for (name, description) in &all[offset..end] {
        resources.push(JsonValue::object(vec![
            ("uri", JsonValue::string(format!("kern://tools/{name}"))),
            ("name", JsonValue::string(name.as_str())),
            ("description", JsonValue::string(description.as_str())),
        ]));
    }
    let mut entries: Vec<(&str, JsonValue)> = vec![("resources", JsonValue::Array(resources))];
    if end < all.len() {
        entries.push((
            "nextCursor",
            JsonValue::string(format_bound_cursor(badge, view_epoch, 'r', end)),
        ));
    }
    Ok(JsonValue::object(entries))
}
