//! Comprehensive `Maint` v5.0.0 stateless MCP `2026-07-28`, token-efficiency,
//! Draft 2020-12 config schema, and single-pass serialization verification suite.

use maint_core::exec_ctx::{ExecutionContext, ExposurePolicy};
use maint_protocol::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;

struct StatelessTestBackend {
    last_meta: Option<McpRequestMeta>,
    last_task_update: Option<(String, Value)>,
}

impl StatelessTestBackend {
    fn new() -> Self {
        Self {
            last_meta: None,
            last_task_update: None,
        }
    }
}

impl McpBackendEngine for StatelessTestBackend {
    fn discover_result(&mut self) -> Value {
        build_discover_result(
            "Maint-Test",
            "5.0.0",
            json!({
                "tools": { "listChanged": false },
                "resources": { "subscribe": false },
                "tasks": { "list": {}, "cancel": {}, "requests": { "tools": { "call": {} } } }
            }),
        )
    }

    fn tools_cache_scope(&self) -> &'static str {
        maint_protocol::strings::CACHE_SCOPE_PRIVATE
    }

    fn list_tools(&mut self) -> Value {
        project_mcp_tools(McpToolProjection::OpenBusReadOnly)
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        Ok((
            json!({ "ok": true, "action": args.get("action").and_then(Value::as_str).unwrap_or(name) }),
            None,
        ))
    }

    fn call_tool_with_meta(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        meta: &McpRequestMeta,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        self.last_meta = Some(meta.clone());
        self.call_tool_with_ctx(ctx, name, args)
    }

    fn call_tool_as_task(
        &mut self,
        name: &str,
        _args: &Value,
        ttl_ms: Option<u64>,
    ) -> Result<Value, (i64, String)> {
        Ok(
            json!({ "task": { "taskId": format!("task-{name}"), "status": "working", "ttl": ttl_ms.unwrap_or(60_000) } }),
        )
    }

    fn task_update(&mut self, task_id: &str, patch: &Value) -> Result<Value, (i64, String)> {
        self.last_task_update = Some((task_id.to_owned(), patch.clone()));
        Ok(json!({ "task": { "taskId": task_id, "status": "working", "updated": true } }))
    }

    fn list_resources(&mut self) -> Value {
        canonical_open_bus_resources(true, true)
    }

    fn list_resource_templates(&mut self) -> Value {
        canonical_open_bus_resource_templates(true)
    }

    fn read_resource(&mut self, uri: &str) -> Result<(String, String), (i64, String)> {
        Err((-32002, format!("not found: {uri}")))
    }

    fn list_prompts(&mut self) -> Value {
        json!([])
    }

    fn get_prompt(&mut self, name: &str, _args: &Value) -> Result<Value, (i64, String)> {
        Err((-32602, format!("unknown prompt: {name}")))
    }
}

#[test]
fn stateless_mcp_rejects_initialize_and_logging_set_level() {
    let mut backend = StatelessTestBackend::new();
    let mut ctx = ExecutionContext::enter(None, Some("t1"), None, ExposurePolicy::default(), None);
    let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}});
    let init_resp =
        dispatch_mcp_jsonrpc_with_ctx(&init_req, &mut backend, &mut ctx, "2026-12-19T00:00:00Z")
            .unwrap_or(Value::Null);
    assert_eq!(
        init_resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32601)
    );

    let log_req =
        json!({"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"info"}});
    let log_resp =
        dispatch_mcp_jsonrpc_with_ctx(&log_req, &mut backend, &mut ctx, "2026-12-19T00:00:00Z")
            .unwrap_or(Value::Null);
    assert_eq!(
        log_resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32601)
    );
}

#[test]
fn stateless_protocol_headers_capabilities_and_error_codes_enforced() {
    assert!(
        validate_mcp_http_headers(
            Some("2026-07-28"),
            Some("tools/call"),
            Some("maint_observe"),
            "tools/call",
            Some("maint_observe"),
        )
        .is_ok()
    );

    assert_eq!(
        validate_mcp_http_headers(None, Some("tools/list"), None, "tools/list", None)
            .err()
            .map(|e| e.0),
        Some(-32020)
    );
    assert_eq!(
        validate_mcp_http_headers(
            Some("2026-07-28"),
            Some("resources/read"),
            Some("maint_observe"),
            "tools/call",
            Some("maint_observe"),
        )
        .err()
        .map(|e| e.0),
        Some(-32020)
    );
    assert_eq!(
        validate_mcp_http_headers(
            Some(concat!("2025-", "11-25")),
            Some("tools/list"),
            None,
            "tools/list",
            None,
        )
        .err()
        .map(|e| e.0),
        Some(-32022)
    );

    let meta = extract_mcp_request_meta(&json!({
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": { "name": "test-agent", "version": "1.0" },
                "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "form": {} } },
                "io.modelcontextprotocol/extensions": ["io.modelcontextprotocol/tasks"]
            }
        }
    }));
    assert!(require_client_capability(&meta, "elicitation.form").is_ok());
    assert!(require_client_capability(&meta, MCP_TASKS_EXTENSION_ID).is_ok());
    assert_eq!(
        require_client_capability(&meta, "sampling")
            .err()
            .map(|e| e.0),
        Some(-32021)
    );

    let mut ctx =
        ExecutionContext::enter(None, Some("t-err"), None, ExposurePolicy::default(), None);
    let r20 = build_rpc_protocol_err(json!(1), -32020, "mismatch", &ctx);
    assert_eq!(
        r20.pointer("/error/data/errorCode").and_then(Value::as_str),
        Some("E_MCP_HEADER_MISMATCH")
    );
    let r21 = build_rpc_protocol_err(json!(1), -32021, "missing cap", &ctx);
    assert_eq!(
        r21.pointer("/error/data/errorCode").and_then(Value::as_str),
        Some("E_MCP_MISSING_CAPABILITY")
    );
    let r22 = build_rpc_protocol_err(json!(1), -32022, "bad ver", &ctx);
    assert_eq!(
        r22.pointer("/error/data/errorCode").and_then(Value::as_str),
        Some("E_MCP_UNSUPPORTED_VERSION")
    );
    assert_eq!(
        r22.pointer("/error/data/supported"),
        Some(&json!(["2026-07-28"]))
    );
    let r04 = build_rpc_protocol_err(json!(1), -32004, "not found", &ctx);
    assert_eq!(
        r04.pointer("/error/data/errorCode").and_then(Value::as_str),
        Some("E_NOT_FOUND")
    );

    let mut backend = StatelessTestBackend::new();
    let bad_ver_req = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/list",
        "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": concat!("2025-", "11-25") } }
    });
    let bad_ver_resp =
        dispatch_mcp_jsonrpc_with_ctx(&bad_ver_req, &mut backend, &mut ctx, "2026-12-19T00:00:00Z")
            .unwrap_or(Value::Null);
    assert_eq!(
        bad_ver_resp.pointer("/error/data/requested"),
        bad_ver_req.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
    );
    assert_eq!(
        bad_ver_resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32022)
    );
}

#[test]
fn unsupported_version_error_truncates_utf8_and_redacts_requested() {
    use maint_protocol::mcp_contract::rpc_error::build_mcp_validation_err;
    let mut backend = StatelessTestBackend::new();
    let mut ctx = ExecutionContext::enter(
        None,
        Some("t-ver-cap"),
        None,
        ExposurePolicy::default(),
        None,
    );
    let ts = "2026-12-19T00:00:00Z";

    let exact_64 = "v".repeat(64);
    let exact_resp = dispatch_mcp_jsonrpc_with_ctx(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "ping",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": exact_64 } }
        }),
        &mut backend,
        &mut ctx,
        ts,
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        exact_resp
            .pointer("/error/data/requested")
            .and_then(Value::as_str),
        Some(exact_64.as_str())
    );

    let long_ascii = "x".repeat(120);
    let expected_ascii = format!("{}...", "x".repeat(64));
    let long_resp = dispatch_mcp_jsonrpc_with_ctx(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "ping",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": long_ascii } }
        }),
        &mut backend,
        &mut ctx,
        ts,
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        long_resp
            .pointer("/error/data/requested")
            .and_then(Value::as_str),
        Some(expected_ascii.as_str())
    );
    assert!(
        long_resp
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains(&expected_ascii) && !m.contains(&long_ascii))
    );

    let long_cjk = "版".repeat(30);
    let expected_cjk = format!("{}...", "版".repeat(21));
    let cjk_resp = dispatch_mcp_jsonrpc_with_ctx(
        &json!({
            "jsonrpc": "2.0", "id": 3, "method": "ping",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": long_cjk } }
        }),
        &mut backend,
        &mut ctx,
        ts,
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        cjk_resp
            .pointer("/error/data/requested")
            .and_then(Value::as_str),
        Some(expected_cjk.as_str())
    );

    let secret_ver = format!("Bearer {} {}", "sk-test-token-123456", "p".repeat(80));
    let secret_resp = dispatch_mcp_jsonrpc_with_ctx(
        &json!({
            "jsonrpc": "2.0", "id": 4, "method": "ping",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": secret_ver } }
        }),
        &mut backend,
        &mut ctx,
        ts,
    )
    .unwrap_or(Value::Null);
    let reflected = secret_resp
        .pointer("/error/data/requested")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!reflected.contains("sk-test-token-123456"));
    assert!(reflected.len() <= 67);

    let blank = build_mcp_validation_err(json!(5), -32022, "bad ver", &ctx, Some("   "));
    assert!(blank.pointer("/error/data/requested").is_none());
}

#[test]
fn version_probe_preserves_metadata_normalization() {
    use maint_protocol::mcp_contract::stateless::mcp_request_protocol_version;
    for (value, expected) in [
        (Value::Null, None),
        (json!(42), None),
        (json!({}), None),
        (json!("   "), None),
        (json!("  unsupported  "), Some("unsupported")),
        (
            json!(SUPPORTED_MCP_VERSIONS[0]),
            Some(SUPPORTED_MCP_VERSIONS[0]),
        ),
    ] {
        let req = json!({"params": {"_meta": {"io.modelcontextprotocol/protocolVersion": value}}});
        assert_eq!(mcp_request_protocol_version(&req), expected);
        assert_eq!(
            extract_mcp_request_meta(&req).protocol_version.as_deref(),
            expected
        );
    }
    for req in [
        json!({}),
        json!({"params": []}),
        json!({"params":{"_meta": false}}),
    ] {
        assert_eq!(mcp_request_protocol_version(&req), None);
    }
}

#[test]
fn version_checks_precede_tool_dispatch_and_preserve_client_metadata() {
    let mut backend = StatelessTestBackend::new();
    let mut ctx =
        ExecutionContext::enter(None, Some("t-meta"), None, ExposurePolicy::default(), None);
    let version = SUPPORTED_MCP_VERSIONS[0];
    let mut req = json!({"jsonrpc":"2.0","id":"meta","method":"tools/call","params":{
        "name": "inspect",
        "requestState": "opaque",
        "inputResponses":{"prompt":{"value":"ok"}},
        "_meta":{
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientInfo": {"name":"test","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":{"sampling":{}},
            "io.modelcontextprotocol/extensions":["example/test"],
            "headers":{"mcpProtocolVersion":"mismatch"}
        }
    }});
    let ts = "2026-12-19T00:00:00Z";
    let denied =
        dispatch_mcp_jsonrpc_with_ctx(&req, &mut backend, &mut ctx, ts).unwrap_or(Value::Null);
    assert_eq!(denied.pointer("/error/code"), Some(&json!(-32020)));
    assert!(denied.pointer("/error/data/requested").is_none());
    assert!(backend.last_meta.is_none());

    req["params"]["_meta"]["headers"]["mcpProtocolVersion"] = json!(version);
    let ok = dispatch_mcp_jsonrpc_with_ctx(&req, &mut backend, &mut ctx, ts).unwrap_or(Value::Null);
    assert!(ok.get("result").is_some());
    assert_eq!(backend.last_meta, Some(extract_mcp_request_meta(&req)));
}

#[test]
fn stateless_tasks_update_mrtr_and_never_session_cache_scope() {
    let mut backend = StatelessTestBackend::new();
    let mut ctx =
        ExecutionContext::enter(None, Some("t-task"), None, ExposurePolicy::default(), None);

    let list_res = dispatch_mcp_jsonrpc_with_ctx(
        &json!({"jsonrpc":"2.0","id":1,"method":"resources/list"}),
        &mut backend,
        &mut ctx,
        "2026-12-19T00:00:00Z",
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        list_res
            .pointer("/result/_meta/cacheScope")
            .and_then(Value::as_str),
        Some("public")
    );

    let tools_res = dispatch_mcp_jsonrpc_with_ctx(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        &mut backend,
        &mut ctx,
        "2026-12-19T00:00:00Z",
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        tools_res
            .pointer("/result/_meta/cacheScope")
            .and_then(Value::as_str),
        Some("private")
    );

    let task_upd = dispatch_mcp_jsonrpc_with_ctx(
        &json!({"jsonrpc":"2.0","id":3,"method":"tasks/update","params":{"taskId":"task-1","progress":0.5}}),
        &mut backend,
        &mut ctx,
        "2026-12-19T00:00:00Z",
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        task_upd
            .pointer("/result/task/updated")
            .and_then(Value::as_bool),
        Some(true)
    );

    let key = b"maint-v5-test-hmac-key-material-32bytes";
    let token = seal_request_state(key, &json!({"action":"clean","step":2}), 2_000_000_000)
        .unwrap_or_default();
    assert!(!token.is_empty());
    let decoded = verify_request_state(key, &token, 1_900_000_000);
    assert_eq!(decoded, Ok(json!({"action":"clean","step":2})));

    let mut tampered = token.clone();
    let last = tampered.pop().unwrap_or('0');
    tampered.push(if last == '0' { '1' } else { '0' });
    assert!(verify_request_state(key, &tampered, 1_900_000_000).is_err());

    let input_req = build_input_required_result(
        "Confirm destructive clean",
        json!({"type":"object","properties":{"confirm":{"type":"boolean"}},"required":["confirm"]}),
        &token,
    );
    assert_eq!(
        input_req.get("resultType").and_then(Value::as_str),
        Some("input_required")
    );
    assert_eq!(
        input_req
            .pointer("/inputRequests/confirm/method")
            .and_then(Value::as_str),
        Some("elicitation/create")
    );
    assert_eq!(
        input_req.get("requestState").and_then(Value::as_str),
        Some(token.as_str())
    );

    let sub_ack = dispatch_mcp_jsonrpc_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": "sub-1",
            "method": "subscriptions/listen",
            "params": {
                "notifications": { "toolsListChanged": true },
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
            }
        }),
        &mut backend,
        &mut ctx,
        "2026-12-19T00:00:00Z",
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        sub_ack.get("method").and_then(Value::as_str),
        Some("notifications/subscriptions/acknowledged")
    );
    assert_eq!(
        sub_ack
            .pointer("/params/_meta/io.modelcontextprotocol~1subscriptionId")
            .and_then(Value::as_str),
        Some("sub-1")
    );
}

fn collect_bare_object_paths(val: &Value, path: &str, out: &mut Vec<String>) {
    if let Some(obj) = val.as_object() {
        let is_bare_obj = obj.get("type").and_then(Value::as_str) == Some("object")
            && !obj.contains_key("properties")
            && !obj.contains_key("additionalProperties")
            && !obj.contains_key("$ref");
        if is_bare_obj {
            out.push(path.to_owned());
        }
        for (k, v) in obj {
            collect_bare_object_paths(v, &format!("{path}/{k}"), out);
        }
    } else if let Some(arr) = val.as_array() {
        for (i, v) in arr.iter().enumerate() {
            collect_bare_object_paths(v, &format!("{path}[{i}]"), out);
        }
    }
}

#[test]
fn tool_schemas_have_zero_bare_objects_zero_missing_descriptions_and_compact_budget() {
    let full = project_mcp_tools(McpToolProjection::Stdio {
        is_core_profile: false,
        expose_mutations: true,
        expose_extensions: true,
        default_dry_run: true,
        summary_only_plans: false,
        inspect_targets: &["capabilities", "telemetry_discovery", "daemons"],
    });
    let stdio_ro = project_mcp_tools(McpToolProjection::Stdio {
        is_core_profile: false,
        expose_mutations: false,
        expose_extensions: true,
        default_dry_run: true,
        summary_only_plans: true,
        inspect_targets: &["capabilities", "telemetry_discovery", "daemons"],
    });
    let stdio_core_ro = project_mcp_tools(McpToolProjection::Stdio {
        is_core_profile: true,
        expose_mutations: false,
        expose_extensions: false,
        default_dry_run: true,
        summary_only_plans: true,
        inspect_targets: &["capabilities"],
    });
    let openbus_ro = project_mcp_tools(McpToolProjection::OpenBusReadOnly);
    let compact_full = filter_mcp_tools(full.clone(), None, true).unwrap_or(Value::Null);

    for (label, tools) in [
        ("full", &full),
        ("stdio_ro", &stdio_ro),
        ("stdio_core_ro", &stdio_core_ro),
        ("openbus_ro", &openbus_ro),
        ("compact_full", &compact_full),
    ] {
        let serialized = serde_json::to_string(tools).unwrap_or_default();
        let bytes = serialized.len();
        let est_tokens = bytes / 4;
        println!("TOOLS_LIST_{label}: {bytes} bytes (~{est_tokens} tokens)");

        if label == "compact_full" {
            assert!(
                bytes < 4_096,
                "compact tools/list should stay < 4096 B, got {bytes}"
            );
            continue;
        }

        let arr = tools.as_array().map_or(&[][..], Vec::as_slice);
        assert!(!arr.is_empty());
        for tool in arr {
            let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
            let mut bare = Vec::new();
            collect_bare_object_paths(
                tool.get("inputSchema").unwrap_or(&Value::Null),
                name,
                &mut bare,
            );
            assert!(
                bare.is_empty(),
                "{label}:{name} contains bare object schemas: {bare:?}"
            );

            if let Some(props) = tool
                .pointer("/inputSchema/properties")
                .and_then(Value::as_object)
            {
                for (pkey, pval) in props {
                    let desc = pval
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let wc = desc.split_whitespace().count();
                    assert!(
                        (4..=10).contains(&wc),
                        "{label}:{name}.{pkey} description `{desc}` word count {wc} not in 4..=10"
                    );
                }
            }
            assert!(
                tool.pointer("/_meta/actionSubgroups").is_none(),
                "{name} should not duplicate actionSubgroups in _meta"
            );
        }
    }

    let rem_ro_props = stdio_ro
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_remediate"))
        })
        .and_then(|t| t.pointer("/inputSchema/properties"))
        .and_then(Value::as_object)
        .map_or(usize::MAX, serde_json::Map::len);
    assert!(
        rem_ro_props <= 14,
        "read-only maint_remediate should only expose plan args, got {rem_ro_props}"
    );

    let cp_ro_props = openbus_ro
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_control_plane"))
        })
        .and_then(|t| t.pointer("/inputSchema/properties"))
        .and_then(Value::as_object)
        .map_or(usize::MAX, serde_json::Map::len);
    assert!(
        cp_ro_props <= 6,
        "openbus read-only maint_control_plane should only expose config.domains/get args, got {cp_ro_props}"
    );

    let obs_has_stdio_http = openbus_ro
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_observe"))
        })
        .and_then(|t| t.pointer("/_meta/transports"))
        .and_then(Value::as_array)
        .is_some_and(|tr| tr.contains(&json!("stdio")) && tr.contains(&json!("http")));
    assert!(obs_has_stdio_http);

    let stdio_ro_bytes = serde_json::to_string(&stdio_ro).map_or(usize::MAX, |s| s.len());
    let openbus_ro_bytes = serde_json::to_string(&openbus_ro).map_or(usize::MAX, |s| s.len());
    assert!(
        stdio_ro_bytes < 20_439,
        "expected stdio_ro tools/list < 20439 B baseline, got {stdio_ro_bytes}"
    );
    assert!(
        openbus_ro_bytes < 20_439,
        "expected openbus_ro tools/list < 20439 B baseline, got {openbus_ro_bytes}"
    );
}

#[test]
fn tool_call_content_text_is_concise_one_line_summary_without_json_duplication() {
    let ok_res = format_mcp_tool_call_ok(
        json!({"ok": true, "action": "plan", "target": "clean", "stepCount": 4, "rows": [1,2,3]}),
        None,
        "2026-12-19T00:00:00Z",
    );
    let ok_txt = ok_res
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!ok_txt.is_empty());
    assert!(!ok_txt.contains('\n'));
    assert!(!ok_txt.starts_with('{'));
    assert!(ok_txt.len() <= 120, "summary exceeded 120 B: {ok_txt}");
    assert_eq!(
        ok_res
            .pointer("/structuredContent/stepCount")
            .and_then(Value::as_u64),
        Some(4)
    );

    let err_res = format_mcp_tool_call_err(maint_core::error::MaintErrorEnvelope {
        ok: false,
        exit_code: 30,
        error_code: "E_INVALID_ARGS".to_owned(),
        message: "invalid target path\nsecond line sk-1234567890abcdefghijklmnop".to_owned(),
        retryable: false,
        hint: "fix args".to_owned(),
        trace_id: Some("tr1".to_owned()),
        op_id: Some("op1".to_owned()),
    });
    let err_txt = err_res
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!err_txt.is_empty());
    assert!(!err_txt.contains('\n'));
    assert!(!err_txt.contains("1234567890abcdefghijklmnop"));
    assert!(err_txt.len() <= 120);
    assert_eq!(
        err_res.pointer("/isError").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn all_8_draft_2020_12_config_schemas_and_gov_presets_include_schema() {
    assert_eq!(CONFIG_SCHEMA_TARGETS.len(), 8);
    let mut unique = BTreeSet::new();
    for t in CONFIG_SCHEMA_TARGETS {
        assert!(unique.insert(t));
        let schema = config_target_json_schema(t).unwrap_or(Value::Null);
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "target {t} missing draft 2020-12 dialect"
        );
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "target {t} root must set additionalProperties: false"
        );
        assert!(
            schema
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|p| !p.is_empty()),
            "target {t} properties empty"
        );
    }
    let all = all_config_target_schemas();
    assert_eq!(all.get("ok").and_then(Value::as_bool), Some(true));

    let presets_payload = build_governance_presets_payload();
    assert!(
        presets_payload
            .get("profileSchema")
            .is_some_and(Value::is_object)
    );
}

#[test]
fn limited_string_writer_buffers_bytes_and_validates_utf8_once() {
    let mut w = LimitedStringWriter::new(5);
    assert!(w.push_str_bounded("ab"));
    assert!(!w.push_str_bounded("😀"));
    assert!(w.is_overflowed());
    assert_eq!(w.as_str(), "ab");
    assert_eq!(w.into_string(), "ab");

    let mut raw = LimitedStringWriter::new(6);
    assert!(raw.write_all(&[0xF0, 0x9F]).is_ok());
    assert!(raw.write_all(&[0x98, 0x80]).is_ok());
    assert_eq!(raw.into_string(), "😀");
}

#[test]
fn owned_pages_preserve_nested_values_and_string_storage() {
    let large = "采样".repeat(2048);
    let page = json!([null, {"payload":large,"bytes":u64::MAX}, false]);
    let original = page[1]["payload"].as_str().map(str::as_ptr);
    assert!(original.is_some());
    let (_, next) = maint_protocol::paginate_mcp_array(page.clone(), None, 1).unwrap_or_default();
    assert!(next.is_some());
    let (items, more) =
        maint_protocol::paginate_mcp_array(page, next.as_deref(), 1).unwrap_or_default();
    assert!(more.is_some());
    let response = maint_core::json_val::rpc_ok(json!("id-中文"), items);
    assert_eq!(
        response["result"][0]["payload"].as_str().map(str::as_ptr),
        original
    );
    assert_eq!(
        response,
        json!({"jsonrpc":"2.0","id":"id-中文","result":[{"payload":large,"bytes":u64::MAX}]})
    );
    for id in [Value::Null, json!(0), json!(u64::MAX)] {
        assert_eq!(
            maint_core::json_val::rpc_ok(id.clone(), Value::Null),
            json!({"jsonrpc":"2.0","id":id,"result":null})
        );
    }
}
