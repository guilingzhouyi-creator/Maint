//! Bridge contract tests: session gating, capability negotiation, cancellation, cursors,
//! logging allowlist, URI normalization, atomic FrameBatch, provider isolation, T0 kernel
//! port routing, and D7 approval channel isolation.

use std::collections::VecDeque;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

mod common;
use common::InMemoryApprovalChannel;

use os_abi::Ring0ClientPort;
use os_abi::bus_reply::BusReplyHeader;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{ABI_BUS_REPLY_MAGIC, ABI_VERSION, SVC_PRINCIPAL_AI_AGENT};
use os_abi::error::KernelErrorCode;
use os_mcp_bridge::{
    AgentTransport, ApprovalTemplate, DomainProvider, HostSupervisorChannel, KernelMcpBridge,
    SessionState, ToolCallOutcome, ToolSpec, forward_one_approval, pump_once,
};

#[derive(Debug, Default)]
struct InMemoryAgentTransport {
    inbox: VecDeque<String>,
    outbox: VecDeque<String>,
}

impl InMemoryAgentTransport {
    fn new() -> Self {
        Self::default()
    }

    fn push_inbound(&mut self, text: impl Into<String>) {
        self.inbox.push_back(text.into());
    }

    fn drain_outbound(&mut self) -> Vec<String> {
        self.outbox.drain(..).collect()
    }
}

impl AgentTransport for InMemoryAgentTransport {
    fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.outbox.push_back(text.to_owned());
        Ok(())
    }

    fn recv_text(&mut self) -> Result<Option<String>, String> {
        Ok(self.inbox.pop_front())
    }
}
use os_wire_proto::{
    ApprovalDecision, ApprovalDecisionKind, ApprovalRequest, ApprovalTransport, JsonValue,
    MCP_ERR_GOVERNANCE_DENIED, MCP_ERR_NOT_INITIALIZED, MCP_ERR_REQUEST_CANCELLED, ProtoError,
    RPC_ERR_INVALID_PARAMS, parse_json_strict,
};

fn expect_some<T>(value: Option<T>, what: &str) -> T {
    match value {
        Some(v) => v,
        None => {
            eprintln!("{what}: missing value");
            std::process::exit(101);
        }
    }
}
fn expect_ok<T, E: core::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{what}: {e:?}");
            std::process::exit(101);
        }
    }
}

/// Mock Ring0 port returning deterministic valid replies and recording incoming bus frames.
#[derive(Debug, Default)]
struct MockKernelPort {
    requests: Vec<Vec<u8>>,
    next_status: u16,
    events: VecDeque<Vec<u8>>,
}

impl MockKernelPort {
    fn ok() -> Self {
        Self::default()
    }
}

impl Ring0ClientPort for MockKernelPort {
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode> {
        self.requests.push(request.to_vec());
        let domain_id = os_abi::codec::read_u16_le(request, 12);
        let request_id = os_abi::codec::read_u64_le(request, 24);
        let payload = [0xAAu8, 0xBB, 0xCC, 0xDD];
        let header = BusReplyHeader {
            magic: ABI_BUS_REPLY_MAGIC,
            abi_version: ABI_VERSION,
            status_code: self.next_status,
            flags: 0,
            schema_id: 0,
            domain_id,
            cap_slots_count: 0,
            request_id,
            policy_epoch: 1,
            receipt_seq: 1,
            payload_len: payload.len() as u32,
            reserved0: 0,
            reserved1: 0,
            payload_crc32c: crc32c_abi(&payload),
            audit_chain_prefix: 0,
            header_crc32c: 0,
            reserved2: 0,
        };
        let header_bytes = header.to_le_bytes();
        let total = 64 + payload.len();
        if out_reply.len() < total {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out_reply[..64].copy_from_slice(&header_bytes);
        out_reply[64..total].copy_from_slice(&payload);
        Ok(total)
    }

    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        let Some(frame) = self.events.pop_front() else {
            return Ok(None);
        };
        if out_frame.len() < frame.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out_frame[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }
}

fn init_text(elicitation_cap: bool) -> &'static str {
    if elicitation_cap {
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{"elicitation":{}},"clientInfo":{"name":"agent","version":"1.0"}}}"#
    } else {
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"agent","version":"1.0"}}}"#
    }
}

const INITIALIZED_NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn ready_bridge<A: ApprovalTransport>(approval: A) -> KernelMcpBridge<MockKernelPort, A> {
    let mut bridge = KernelMcpBridge::new(MockKernelPort::ok(), approval, 42);
    if bridge.handle_text(init_text(true)).is_none() {
        eprintln!("missing init response");
        std::process::exit(101);
    }
    let _ = bridge.handle_text(INITIALIZED_NOTE);
    bridge
}

fn rpc_error_code(response: &str) -> Option<i64> {
    let value = parse_json_strict(response).ok()?;
    value
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_i64)
}

struct MemoryProvider {
    domain: &'static str,
    reserved: bool,
    tool_count: usize,
    calls: Arc<AtomicUsize>,
}

impl DomainProvider for MemoryProvider {
    fn domain_name(&self) -> &str {
        self.domain
    }

    fn is_reserved(&self) -> bool {
        self.reserved
    }

    fn list_tools(&self) -> Vec<ToolSpec> {
        (0..self.tool_count)
            .map(|i| ToolSpec {
                name: format!("tool{i:02}"),
                description: "test tool".to_owned(),
                input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
            })
            .collect()
    }

    fn call_tool(
        &mut self,
        name: &str,
        _arguments: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(ToolCallOutcome::text(format!(
            "called {}.{}",
            self.domain, name
        )))
    }
}

#[test]
fn session_gating_and_elicitation_advertisement_are_strict() {
    let mut bridge =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    // Before initialize: -32002 not initialized.
    let response = expect_some(
        bridge.handle_text(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#),
        "pre-init tools/list",
    );
    assert_eq!(
        rpc_error_code(&response),
        Some(i64::from(MCP_ERR_NOT_INITIALIZED))
    );

    // Connected approval + client elicitation capability -> server advertises elicitation.
    let init = expect_some(bridge.handle_text(init_text(true)), "initialize");
    let init_json = expect_ok(parse_json_strict(&init), "init json");
    let caps = init_json.get("result").and_then(|r| r.get("capabilities"));
    assert!(caps.and_then(|c| c.get("elicitation")).is_some());
    assert!(bridge.session.elicitation_advertised());
    assert_eq!(bridge.session.state(), SessionState::Initializing);

    // Before notifications/initialized -> still -32002.
    let response = expect_some(
        bridge.handle_text(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#),
        "pre-ready tools/list",
    );
    assert_eq!(
        rpc_error_code(&response),
        Some(i64::from(MCP_ERR_NOT_INITIALIZED))
    );

    let _ = bridge.handle_text(INITIALIZED_NOTE);
    assert_eq!(bridge.session.state(), SessionState::Ready);
    let ok = expect_some(
        bridge.handle_text(r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#),
        "post-ready tools/list",
    );
    assert!(parse_json_strict(&ok).is_ok());

    // Duplicate initialize after Ready is rejected.
    let dup = expect_some(bridge.handle_text(init_text(true)), "dup initialize");
    assert_eq!(rpc_error_code(&dup), Some(-32600));

    // Disconnected approval channel must NOT advertise elicitation even if client supports it.
    let mut disconnected = KernelMcpBridge::new(
        MockKernelPort::ok(),
        InMemoryApprovalChannel::new(false),
        42,
    );
    let init = expect_some(
        disconnected.handle_text(init_text(true)),
        "init disconnected",
    );
    let init_json = expect_ok(parse_json_strict(&init), "init disconnected json");
    assert!(
        init_json
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .and_then(|c| c.get("elicitation"))
            .is_none()
    );
    // Client without elicitation capability -> not advertised even when connected.
    let mut no_client_cap =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    let init = expect_some(no_client_cap.handle_text(init_text(false)), "init no caps");
    let init_json = expect_ok(parse_json_strict(&init), "init no caps json");
    assert!(
        init_json
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .and_then(|c| c.get("elicitation"))
            .is_none()
    );

    // Unsupported protocol version fails -32602.
    let mut bad_ver =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    let bad = expect_some(
        bad_ver.handle_text(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-01-01","capabilities":{},"clientInfo":{"name":"a","version":"1"}}}"#,
        ),
        "bad version",
    );
    assert_eq!(
        rpc_error_code(&bad),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );
}

#[test]
fn batch_is_atomic_and_cancel_and_logging_allowlist_enforced() {
    let mut bridge =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    // Batch with valid initialize + invalid tools/call params: rejected atomically, session
    // remains Uninitialized.
    let bad_batch = format!(
        r#"[{},{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"bad name!","arguments":{{}}}}}}]"#,
        init_text(true)
    );
    let response = expect_some(bridge.handle_text(&bad_batch), "bad batch");
    assert_eq!(
        rpc_error_code(&response),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );
    assert_eq!(bridge.session.state(), SessionState::Uninitialized);

    // Valid batch: initialize + initialized + tools/list works in order.
    let good_batch = format!(
        r#"[{}, {}, {{"jsonrpc":"2.0","id":2,"method":"tools/list"}}]"#,
        init_text(true),
        INITIALIZED_NOTE
    );
    let response = expect_some(bridge.handle_text(&good_batch), "good batch");
    assert_eq!(bridge.session.state(), SessionState::Ready);
    assert!(
        response.starts_with('['),
        "batch response must be array: {response}"
    );

    // Cancellation of numeric and string ids inside a batch yields -32800.
    let calls = Arc::new(AtomicUsize::new(0));
    expect_ok(
        bridge.registry.register(Box::new(MemoryProvider {
            domain: "demo",
            reserved: false,
            tool_count: 1,
            calls: calls.clone(),
        })),
        "register demo",
    );
    let cancel_batch = r#"[
        {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"demo.tool00","arguments":{}}},
        {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}},
        {"jsonrpc":"2.0","id":"req-x","method":"tools/call","params":{"name":"demo.tool00","arguments":{}}},
        {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"req-x"}}
    ]"#;
    let response = expect_some(bridge.handle_text(cancel_batch), "cancel batch");
    let parsed = expect_ok(parse_json_strict(&response), "cancel batch json");
    let items = parsed.as_array().unwrap_or(&[]);
    assert_eq!(items.len(), 2);
    for item in items {
        let code = item
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64);
        assert_eq!(code, Some(i64::from(MCP_ERR_REQUEST_CANCELLED)));
    }
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "cancelled tools must not execute provider"
    );

    // Logging allowlist.
    let ok_log = expect_some(
        bridge.handle_text(
            r#"{"jsonrpc":"2.0","id":6,"method":"logging/setLevel","params":{"level":"debug"}}"#,
        ),
        "set level",
    );
    assert!(parse_json_strict(&ok_log).is_ok());
    assert_eq!(bridge.session.log_level(), "debug");
    let bad_log = expect_some(
        bridge.handle_text(
            r#"{"jsonrpc":"2.0","id":7,"method":"logging/setLevel","params":{"level":"verbose"}}"#,
        ),
        "bad level",
    );
    assert_eq!(
        rpc_error_code(&bad_log),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );
}

#[test]
fn pagination_cursor_uri_normalization_and_provider_isolation() {
    let mut bridge = ready_bridge(InMemoryApprovalChannel::new(true));
    let calls = Arc::new(AtomicUsize::new(0));
    expect_ok(
        bridge.registry.register(Box::new(MemoryProvider {
            domain: "demo",
            reserved: false,
            tool_count: 40,
            calls: calls.clone(),
        })),
        "register demo 40",
    );
    // Duplicate domain rejected.
    assert!(
        bridge
            .registry
            .register(Box::new(MemoryProvider {
                domain: "demo",
                reserved: false,
                tool_count: 1,
                calls: Arc::new(AtomicUsize::new(0)),
            }))
            .is_err()
    );
    // Reserved domain cannot be registered via ordinary path, can via trusted path once.
    assert!(
        bridge
            .registry
            .register(Box::new(MemoryProvider {
                domain: "kern.vfs",
                reserved: true,
                tool_count: 1,
                calls: Arc::new(AtomicUsize::new(0)),
            }))
            .is_err()
    );
    assert!(
        bridge
            .registry
            .register(Box::new(MemoryProvider {
                domain: "kern.gov",
                reserved: false,
                tool_count: 1,
                calls: Arc::new(AtomicUsize::new(0)),
            }))
            .is_err()
    );
    expect_ok(
        bridge.registry.register_trusted(Box::new(MemoryProvider {
            domain: "kern.extra",
            reserved: true,
            tool_count: 1,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
        "register trusted",
    );
    assert!(
        bridge
            .registry
            .register_trusted(Box::new(MemoryProvider {
                domain: "kern.extra",
                reserved: true,
                tool_count: 1,
                calls: Arc::new(AtomicUsize::new(0)),
            }))
            .is_err()
    );

    // Cursor > 256 rejected; malformed cursor rejected; valid pagination works.
    let long_cursor = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"cursor":"{}"}}}}"#,
        "c".repeat(300)
    );
    let resp = expect_some(bridge.handle_text(&long_cursor), "long cursor");
    assert_eq!(
        rpc_error_code(&resp),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );
    let resp = expect_some(
        bridge.handle_text(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"bogus"}}"#,
        ),
        "bad cursor",
    );
    assert_eq!(
        rpc_error_code(&resp),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );

    let page1 = expect_some(
        bridge.handle_text(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#),
        "page1",
    );
    let page1_json = expect_ok(parse_json_strict(&page1), "page1 json");
    let tools = page1_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    assert_eq!(tools.len(), 32);
    let next = page1_json
        .get("result")
        .and_then(|r| r.get("nextCursor"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(next.starts_with("s42:") && next.ends_with(":kt:offset:32"));
    let page2_req = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{{"cursor":"{next}"}}}}"#
    );
    let page2 = expect_some(bridge.handle_text(&page2_req), "page2");
    let page2_json = expect_ok(parse_json_strict(&page2), "page2 json");
    let rest = page2_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    assert!(rest.len() >= 8);

    // Cross-method cursor reuse (`tools/list` cursor on `resources/list`) fails closed!
    let cross_method = format!(
        r#"{{"jsonrpc":"2.0","id":41,"method":"resources/list","params":{{"cursor":"{next}"}}}}"#
    );
    let cross_resp = expect_some(bridge.handle_text(&cross_method), "cross method cursor");
    assert_eq!(
        rpc_error_code(&cross_resp),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );
    // Registering a new provider invalidates existing view-epoch cursor!
    expect_ok(
        bridge.registry.register(Box::new(MemoryProvider {
            domain: "demo2",
            reserved: false,
            tool_count: 1,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
        "register demo2",
    );
    let stale_resp = expect_some(bridge.handle_text(&page2_req), "stale view cursor");
    assert_eq!(
        rpc_error_code(&stale_resp),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );

    // URI normalization: traversal in resources/read rejected.
    let bad_uri = expect_some(bridge.handle_text(r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"kern.vfs://workspace/../secret"}}"#),
        "traversal read",
    );
    assert_eq!(
        rpc_error_code(&bad_uri),
        Some(i64::from(RPC_ERR_INVALID_PARAMS))
    );

    // Non-reserved provider tool executes locally (no kernel port request).
    let ok = expect_some(bridge.handle_text(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"demo.tool00","arguments":{}}}"#),
        "demo call",
    );
    assert!(parse_json_strict(&ok).is_ok());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(bridge.kernel_port.requests.is_empty());

    // Reserved domain tool routes to kernel port and returns decoded content.
    let ok = expect_some(bridge.handle_text(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"kern.vfs.stat","arguments":{"uri":"kern.vfs://workspace/a.log"}}}"#),
        "kern.vfs.stat",
    );
    let ok_json = expect_ok(parse_json_strict(&ok), "kern.vfs.stat json");
    assert!(ok_json.get("result").is_some());
    assert_eq!(bridge.kernel_port.requests.len(), 1);
    // Kernel denial surfaces as MCP governance denied error.
    bridge.kernel_port.next_status = KernelErrorCode::PermissionDenied as u16;
    let denied = expect_some(bridge.handle_text(r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"kern.vfs.stat","arguments":{"uri":"kern.vfs://workspace/a.log"}}}"#),
        "kern.vfs denied",
    );
    assert_eq!(
        rpc_error_code(&denied),
        Some(i64::from(MCP_ERR_GOVERNANCE_DENIED))
    );
}

#[test]
fn approval_channel_isolation_and_real_push_forwarding() {
    // HostSupervisorChannel: request lands in supervisor inbox; wrong badge fails; decision
    // forwards through the kernel approval sink; disconnected channel fails closed.
    let mut supervisor = HostSupervisorChannel::new(777);
    let template = ApprovalTemplate {
        approval_id: 9,
        session_badge: 42,
        domain_id: 1,
        manifest_id: 48,
        tool_name: "kern.vfs.clean".into(),
        target_uri: "kern.vfs://workspace/a.log".into(),
        principal_id_hash: [1; 32],
        args_sha256: [2; 32],
        uri_sha256: [3; 32],
        profile_sha256: [4; 32],
        policy_epoch: 1,
        budget_ctx_id: 1,
        budget_ctx_gen: 1,
        issued_tick: 1_000,
        expires_tick: 1_010,
        nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    };
    let request = template.to_request();
    expect_ok(supervisor.send_request(&request), "send approval request");
    let seen = supervisor.next_pending_request();
    assert_eq!(seen.as_ref().map(|r| r.approval_id), Some(9));

    let mut sink_port = MockKernelPort::ok();
    sink_port
        .events
        .push_back(vec![1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    let mut sink = os_mcp_bridge::PortApprovalSink::new(sink_port, 777);
    // No decision yet: forwarded=false, request stays pending with supervisor.
    assert!(!expect_ok(
        forward_one_approval(&mut sink, &mut supervisor, &template),
        "forward pending"
    ));
    assert_eq!(supervisor.pending_request_count(), 1);

    // Wrong approver badge rejected at the supervisor channel boundary.
    let wrong = ApprovalDecision {
        approval_id: 9,
        decision: ApprovalDecisionKind::Approve,
        decision_tick: 1_005,
        approver_badge: 42,
    };
    assert!(supervisor.submit_decision(wrong).is_err());

    // Correct badge decision: approved and forwarded via the approval channel port.
    let decision = ApprovalDecision {
        approval_id: 9,
        decision: ApprovalDecisionKind::Approve,
        decision_tick: 1_005,
        approver_badge: 777,
    };
    expect_ok(supervisor.submit_decision(decision), "submit decision");
    // Put a fresh kernel event so the coordinator sees a pending approval for the second call.
    sink.port_mut()
        .events
        .push_back(vec![1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    assert!(expect_ok(
        forward_one_approval(&mut sink, &mut supervisor, &template),
        "forward decision"
    ));
    assert_eq!(sink.port().requests.len(), 1);
    let first = sink.port().requests[0].clone();
    let mut hdr_buf = [0u8; 64];
    hdr_buf.copy_from_slice(&first[..64]);
    let hdr = os_abi::bus_frame::BusFrameHeader::from_le_bytes(&hdr_buf);
    assert!(hdr.validate_header().is_ok());
    assert_ne!(hdr.flags & os_abi::constants::BUS_FLAG_APPROVAL_CHANNEL, 0);
    assert_eq!(hdr.opcode, os_abi::constants::BUS_OP_ELICITATION_RESPOND);
    assert_eq!(hdr.session_badge, 777);
    assert_eq!(first.len(), 64 + 184);
    let parsed_elicit = os_abi::bus_payload::ElicitationRespondPayload::parse(&first[64..]);
    assert!(parsed_elicit.is_ok());
    if let Ok(p) = parsed_elicit {
        assert_eq!(p.approval_id, 9);
        assert_eq!(p.decision, os_abi::constants::SVC_APPROVAL_DECISION_APPROVE);
        assert_eq!(p.bound_profile_sha256, [4; 32]);
    }
    // Cancel decision MUST fail closed on elicitation respond instead of sending invalid byte 3.
    let cancel_dec = ApprovalDecision {
        approval_id: 9,
        decision: ApprovalDecisionKind::Cancel,
        decision_tick: 1_006,
        approver_badge: 777,
    };
    assert!(
        os_mcp_bridge::KernelApprovalSink::submit_approval_decision(
            &mut sink,
            &template,
            &cancel_dec
        )
        .is_err()
    );

    // Disconnected approval channel / missing badge: forward and poll fail closed.
    let mut disconnected_sink = os_mcp_bridge::PortApprovalSink::new(MockKernelPort::ok(), 0);
    assert!(matches!(
        os_mcp_bridge::KernelApprovalSink::poll_pending_approval(&mut disconnected_sink),
        Err(ProtoError::NotInitialized)
    ));
    supervisor.set_connected(false);
    assert!(forward_one_approval(&mut sink, &mut supervisor, &template).is_err());

    // Trait object usability check.
    let boxed: Box<dyn ApprovalTransport> = Box::new(InMemoryApprovalChannel::new(true));
    assert!(boxed.is_connected());
    let _ = ApprovalRequest::from_json_str(&expect_ok(request.to_json_string(), "request to json"));
}

#[test]
fn agent_transport_pump_roundtrip() {
    let mut bridge =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    let mut transport = InMemoryAgentTransport::new();
    transport.push_inbound(init_text(true));
    assert!(expect_ok(
        pump_once(&mut bridge, &mut transport),
        "pump init"
    ));
    let out = transport.drain_outbound();
    assert_eq!(out.len(), 1);
    assert!(out[0].contains("protocolVersion"));
    // Helper trait method direct exercise.
    expect_ok(transport.send_text("{}"), "send_text");
    assert!(expect_ok(transport.recv_text(), "recv_text").is_none());
    let _ = (ABI_VERSION, SVC_PRINCIPAL_AI_AGENT);
}

#[test]
fn tools_list_cursor_invalidates_when_same_domain_tool_removed() {
    use std::sync::atomic::AtomicBool;
    struct ShrinkingProvider {
        count: usize,
        drop_first: Arc<AtomicBool>,
    }
    impl DomainProvider for ShrinkingProvider {
        fn domain_name(&self) -> &str {
            "aaa"
        }
        fn is_reserved(&self) -> bool {
            false
        }
        fn list_tools(&self) -> Vec<ToolSpec> {
            let start = usize::from(self.drop_first.load(Ordering::Relaxed));
            (start..self.count)
                .map(|i| ToolSpec {
                    name: format!("tool{i:02}"),
                    description: "test tool".into(),
                    input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
                })
                .collect()
        }
        fn call_tool(
            &mut self,
            _tool: &str,
            _arguments: &JsonValue,
        ) -> Result<ToolCallOutcome, ProtoError> {
            Ok(ToolCallOutcome::text("ok"))
        }
    }
    let drop_first = Arc::new(AtomicBool::new(false));
    let mut bridge =
        KernelMcpBridge::new(MockKernelPort::ok(), InMemoryApprovalChannel::new(true), 42);
    expect_ok(
        bridge.registry.register(Box::new(ShrinkingProvider {
            count: 64,
            drop_first: Arc::clone(&drop_first),
        })),
        "register aaa",
    );
    let _ = bridge.handle_text(init_text(true));
    let _ = bridge.handle_text(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let page1_txt = expect_some(
        bridge.handle_text(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        "page 1",
    );
    let page1 = expect_ok(parse_json_strict(&page1_txt), "page1 json");
    let cursor = page1
        .get("result")
        .and_then(|r| r.get("nextCursor"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    assert!(cursor.is_some(), "expected nextCursor on 64-tool list");
    let Some(cursor) = cursor else { return };

    // Remove `tool00` inside the SAME domain `aaa` (domain set unchanged).
    drop_first.store(true, Ordering::Relaxed);
    let req2 = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{"cursor":"{cursor}"}}}}"#
    );
    let page2_txt = expect_some(bridge.handle_text(&req2), "page 2 after removal");
    assert!(
        rpc_error_code(&page2_txt).is_some(),
        "stale cursor MUST be invalidated when same-domain tool00 is removed (got: {page2_txt})"
    );
}
