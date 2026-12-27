//! Stage 4 contracts: `os-mcp-bridge` bidirectional catalog parity, full 64-tool same-domain
//! pagination mutation invalidation matrix, and session revocation precedence over cursor reuse.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

mod common;
use common::InMemoryApprovalChannel;

use os_abi::Ring0ClientPort;
use os_abi::bus_reply::BusReplyHeader;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{ABI_BUS_REPLY_MAGIC, ABI_VERSION};
use os_abi::error::KernelErrorCode;
use os_mcp_bridge::{DomainProvider, KernelMcpBridge, ToolCallOutcome, ToolSpec};
use os_wire_proto::{
    JsonValue, MCP_ERR_NOT_INITIALIZED, ProtoError, RPC_ERR_INVALID_PARAMS, parse_json_strict,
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

#[derive(Debug, Default)]
struct StubKernelPort {
    events: VecDeque<Vec<u8>>,
}

impl Ring0ClientPort for StubKernelPort {
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let domain_id = os_abi::codec::read_u16_le(request, 12);
        let request_id = os_abi::codec::read_u64_le(request, 24);
        let payload = [0x01u8, 0x02, 0x03, 0x04];
        let header = BusReplyHeader {
            magic: ABI_BUS_REPLY_MAGIC,
            abi_version: ABI_VERSION,
            status_code: 0,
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

const INIT_REQ: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{"elicitation":{}},"clientInfo":{"name":"agent","version":"1.0"}}}"#;
const INITIALIZED_NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

struct MutableCatalogProvider {
    domain: &'static str,
    tools: Arc<Mutex<Vec<ToolSpec>>>,
}

impl DomainProvider for MutableCatalogProvider {
    fn domain_name(&self) -> &str {
        self.domain
    }

    fn is_reserved(&self) -> bool {
        false
    }

    fn list_tools(&self) -> Vec<ToolSpec> {
        match self.tools.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        }
    }

    fn call_tool(
        &mut self,
        tool: &str,
        _arguments: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let known = self
            .tools
            .lock()
            .is_ok_and(|g| g.iter().any(|t| t.name == tool));
        if !known {
            return Err(ProtoError::Kernel(KernelErrorCode::ToolNotFound));
        }
        Ok(ToolCallOutcome::text(format!("called:{tool}")))
    }
}

fn make_tool(name: impl Into<String>, desc: &str, prop_type: &str) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: desc.to_owned(),
        input_schema: JsonValue::object(vec![
            ("type", JsonValue::string("object")),
            (
                "properties",
                JsonValue::object(vec![(
                    "arg",
                    JsonValue::object(vec![("type", JsonValue::string(prop_type))]),
                )]),
            ),
        ]),
    }
}

fn ready_bridge_with_mutable_catalog(
    initial: Vec<ToolSpec>,
) -> (
    KernelMcpBridge<StubKernelPort, InMemoryApprovalChannel>,
    Arc<Mutex<Vec<ToolSpec>>>,
) {
    let tools = Arc::new(Mutex::new(initial));
    let mut bridge = KernelMcpBridge::new(
        StubKernelPort::default(),
        InMemoryApprovalChannel::new(true),
        77,
    );
    expect_ok(
        bridge.registry.register(Box::new(MutableCatalogProvider {
            domain: "alpha",
            tools: Arc::clone(&tools),
        })),
        "register alpha",
    );
    let _ = expect_some(bridge.handle_text(INIT_REQ), "init");
    let _ = bridge.handle_text(INITIALIZED_NOTE);
    (bridge, tools)
}

fn list_page(
    bridge: &mut KernelMcpBridge<StubKernelPort, InMemoryApprovalChannel>,
    id: u64,
    cursor: Option<&str>,
) -> JsonValue {
    let req = match cursor {
        Some(c) => {
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list","params":{{"cursor":"{c}"}}}}"#
            )
        }
        None => format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"}}"#),
    };
    let raw = expect_some(bridge.handle_text(&req), "tools/list reply");
    expect_ok(parse_json_strict(&raw), "parse tools/list reply")
}

fn rpc_err_code(v: &JsonValue) -> Option<i64> {
    v.get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_i64)
}

#[test]
fn pagination_full_walk_covers_all_64_tools_and_invalidates_on_every_mutation() {
    let initial: Vec<ToolSpec> = (0..64)
        .map(|i| make_tool(format!("tool{i:02}"), "steady tool", "string"))
        .collect();

    // 1. Clean traversal: no duplicates, no skipped items across all pages.
    let (mut walk_bridge, _) = ready_bridge_with_mutable_catalog(initial.clone());
    let mut seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut req_id = 10u64;
    loop {
        let resp = list_page(&mut walk_bridge, req_id, cursor.as_deref());
        req_id += 1;
        assert!(rpc_err_code(&resp).is_none(), "clean page must succeed");
        let tools_arr = expect_some(
            resp.get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonValue::as_array),
            "tools array",
        );
        for item in tools_arr {
            let name = expect_some(item.get("name").and_then(JsonValue::as_str), "tool name");
            if name.starts_with("alpha.") {
                assert!(seen.insert(name.to_owned()), "duplicate tool {name}");
            }
        }
        cursor = resp
            .get("result")
            .and_then(|r| r.get("nextCursor"))
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen.len(), 64, "all 64 alpha tools must be yielded");

    type CatalogMutator = fn(&mut Vec<ToolSpec>);
    // 2. Mutation matrix: delete first item, add item, rename, description edit, schema edit, scope narrow.
    let mutations: [(&str, CatalogMutator); 6] = [
        ("delete_first", |v| {
            v.remove(0);
        }),
        ("add_tool", |v| {
            v.push(make_tool("tool64", "new tool", "string"));
        }),
        ("rename_tool", |v| {
            v[1].name = "tool01_renamed".to_owned();
        }),
        ("description_change", |v| {
            v[10].description = "mutated description".to_owned();
        }),
        ("schema_change", |v| {
            v[10] = make_tool("tool10", "steady tool", "integer");
        }),
        ("scope_narrow", |v| {
            v.truncate(32);
        }),
    ];
    for (label, mutate) in mutations {
        let (mut bridge, shared) = ready_bridge_with_mutable_catalog(initial.clone());
        let p1 = list_page(&mut bridge, 20, None);
        let cur = expect_some(
            p1.get("result")
                .and_then(|r| r.get("nextCursor"))
                .and_then(JsonValue::as_str)
                .map(str::to_owned),
            label,
        );
        if let Ok(mut guard) = shared.lock() {
            mutate(&mut guard);
        }
        let p2 = list_page(&mut bridge, 21, Some(&cur));
        assert_eq!(
            rpc_err_code(&p2),
            Some(i64::from(RPC_ERR_INVALID_PARAMS)),
            "mutation `{label}` MUST invalidate stale pagination cursor"
        );
    }

    // 3. Session revocation/shutdown takes strict precedence over cursor reuse.
    let (mut rev_bridge, _) = ready_bridge_with_mutable_catalog(initial);
    let p1 = list_page(&mut rev_bridge, 30, None);
    let cur = expect_some(
        p1.get("result")
            .and_then(|r| r.get("nextCursor"))
            .and_then(JsonValue::as_str)
            .map(str::to_owned),
        "revocation cursor",
    );
    let _ = expect_some(
        rev_bridge.handle_text(r#"{"jsonrpc":"2.0","id":31,"method":"shutdown"}"#),
        "shutdown",
    );
    let after_shutdown = list_page(&mut rev_bridge, 32, Some(&cur));
    assert_eq!(
        rpc_err_code(&after_shutdown),
        Some(i64::from(MCP_ERR_NOT_INITIALIZED)),
        "session revocation/shutdown MUST take precedence over cursor validation"
    );
}

#[test]
fn core_read_catalog_parity_and_undelegated_gui_action_rejection() {
    let core_read_verbs = [
        ("proc", "list"),
        ("sys", "status"),
        ("mem", "stats"),
        ("compositor", "stats"),
        ("storage", "list"),
        ("settings", "get"),
    ];
    let mut bridge = KernelMcpBridge::new(
        StubKernelPort::default(),
        InMemoryApprovalChannel::new(true),
        99,
    );
    for (dom, verb) in core_read_verbs {
        let tools = Arc::new(Mutex::new(vec![make_tool(verb, "core read", "string")]));
        expect_ok(
            bridge
                .registry
                .register(Box::new(MutableCatalogProvider { domain: dom, tools })),
            dom,
        );
    }
    let _ = expect_some(bridge.handle_text(INIT_REQ), "init");
    let _ = bridge.handle_text(INITIALIZED_NOTE);

    // Every core read-only verb executes cleanly via MCP tools/call.
    for (idx, (dom, verb)) in core_read_verbs.iter().enumerate() {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{dom}.{verb}","arguments":{{}}}}}}"#,
            100 + idx
        );
        let raw = expect_some(bridge.handle_text(&req), "core call");
        let parsed = expect_ok(parse_json_strict(&raw), "core call json");
        assert!(
            rpc_err_code(&parsed).is_none(),
            "core verb `{dom}.{verb}` must succeed"
        );
    }

    // Undelegated Agent MUST be rejected on session launch and out-of-scope Filesystem/Settings GUI calls.
    for (idx, forbidden) in [
        "session.launch-console",
        "files.open",
        "settings.open",
        "kern.session.launch",
    ]
    .iter()
    .enumerate()
    {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{forbidden}","arguments":{{}}}}}}"#,
            200 + idx
        );
        let raw = expect_some(bridge.handle_text(&req), "forbidden call");
        let parsed = expect_ok(parse_json_strict(&raw), "forbidden json");
        assert!(
            rpc_err_code(&parsed).is_some(),
            "undelegated Agent call `{forbidden}` MUST fail closed"
        );
    }
}

#[test]
fn tools_list_fails_closed_when_schema_serialization_errors() {
    use os_wire_proto::JsonNumber;

    let mut bridge = KernelMcpBridge::new(
        StubKernelPort::default(),
        InMemoryApprovalChannel::new(true),
        101,
    );
    let bad_spec = ToolSpec {
        name: "broken".to_owned(),
        description: "non-finite schema".to_owned(),
        input_schema: JsonValue::object(vec![(
            "bad",
            JsonValue::Number(JsonNumber::F64(f64::NAN)),
        )]),
    };
    let tools = Arc::new(Mutex::new(vec![bad_spec]));
    expect_ok(
        bridge.registry.register(Box::new(MutableCatalogProvider {
            domain: "bad",
            tools,
        })),
        "register bad schema",
    );
    let _ = expect_some(bridge.handle_text(INIT_REQ), "init");
    let _ = bridge.handle_text(INITIALIZED_NOTE);
    let resp = list_page(&mut bridge, 301, None);
    assert!(
        rpc_err_code(&resp).is_some(),
        "tools/list MUST fail closed on non-finite input_schema instead of hashing empty string"
    );
}

#[test]
fn tools_list_fails_closed_on_duplicate_or_reserved_tool_name_collision() {
    let dup_tools = vec![
        make_tool("dup", "first", "string"),
        make_tool("dup", "second", "string"),
    ];
    let (mut bridge, _) = ready_bridge_with_mutable_catalog(dup_tools);
    let resp = list_page(&mut bridge, 302, None);
    assert!(
        rpc_err_code(&resp).is_some(),
        "tools/list MUST fail closed when duplicate tool names exist in merged snapshot"
    );
}
