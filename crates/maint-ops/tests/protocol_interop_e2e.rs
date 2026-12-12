use maint_analytics::audit::{run_audit_with_sink, AuditOpts, AuditScope};
use maint_analytics::autogc::{run_auto_gc_with_sink, AutoGcOpts};
use maint_analytics::dedup::{run_dedup_with_sink, DedupOpts};
use maint_analytics::telemetry_digest::build_telemetry_asyncapi_3_0_with;
use maint_analytics::telemetry_digest::push_bus::{
    build_open_bus_discovery_payload, dispatch_open_bus_mcp_in_dirs,
};
use maint_core::capabilities::{build_capability_registry, init_maint_home, ProbeSnapshot};
use maint_core::config::TelemetryDigestCfg;
use maint_core::{
    current_trace_context, format_ndjson_frame_redacted, project_mcp_tools, ExecutionContext,
    ExposurePolicy, ExposureTier, MaintError, McpBackendEngine, McpToolProjection, Policy,
    StreamFrameKind, VecStreamSink, MCP_TOOL_CATALOG, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_ROUTES,
};
use maint_ops::mcp::{handle_jsonrpc_value_with_ctx, McpControlBackend};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    handle_jsonrpc_value_with_ctx(req, main_dir, out_dir, None, None, &mut exec_ctx)
}

#[test]
fn protocol_ssot_parity() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let cfg = TelemetryDigestCfg::default();
    let disc = build_open_bus_discovery_payload(
        &home,
        &out_dir,
        &cfg,
        Some("127.0.0.1:43118"),
        Some(r"\\.\pipe\maint-telemetry-v1"),
    );

    let ssot_routes: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();
    assert!(ssot_routes.contains("/mcp"));
    assert!(ssot_routes.contains("/v1/telemetry/stream"));
    assert!(ssot_routes.contains("/v1/telemetry/discovery"));
    assert!(ssot_routes.contains("/v1/network/compiled"));
    assert!(ssot_routes.contains("/v1/extensions/topology"));
    assert!(ssot_routes.contains("/v1/config/domains"));
    assert!(ssot_routes.contains("/v1/streams/logs"));

    if let Some(arr) = disc.pointer("/http/routes").and_then(Value::as_array) {
        let disc_routes: BTreeSet<&str> = arr.iter().filter_map(Value::as_str).collect();
        assert_eq!(disc_routes, ssot_routes);
    }

    let asyncapi =
        build_telemetry_asyncapi_3_0_with("127.0.0.1:43118", r"\\.\pipe\maint-telemetry-v1");
    for r in &ssot_routes {
        assert!(asyncapi.contains(r), "AsyncAPI missing SSOT route `{r}`");
    }
    for ev in OPEN_BUS_CLOUD_EVENT_TYPES {
        assert!(asyncapi.contains(ev), "AsyncAPI missing CloudEvent `{ev}`");
    }

    let ob_tools = project_mcp_tools(McpToolProjection::OpenBusReadOnly);
    let arr = ob_tools.as_array();
    assert!(arr.is_some());
    for tool in arr.into_iter().flatten() {
        assert_eq!(
            tool.pointer("/_meta/tier").and_then(Value::as_str),
            Some("T0_RO")
        );
    }
    assert_eq!(MCP_TOOL_CATALOG.len(), 6);
}

#[test]
fn mcp_stdio_vs_http_parity() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let cfg = TelemetryDigestCfg {
        enabled: true,
        ..Default::default()
    };

    // 1. tools/list parity check (Open Bus has strict T0 subset of Stdio tools)
    let stdio_list = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        &home,
        &out_dir,
    );
    let (_, http_list, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        Arc::new(AtomicBool::new(false)),
    );
    assert!(stdio_list.is_some());
    assert!(http_list.pointer("/result/tools").is_some());

    // 2. Template resource URI query reads succeed cleanly on both Stdio and Open Bus HTTP
    let res_req = json!({
        "jsonrpc":"2.0",
        "id":2,
        "method":"resources/read",
        "params":{"uri":"maint://reports/logs?hours=24"}
    });
    let stdio_res = handle_jsonrpc_value(&res_req, &home, &out_dir);
    let (_, http_res, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &res_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert!(stdio_res
        .as_ref()
        .and_then(|v| v.pointer("/result/contents/0/text"))
        .is_some());
    assert!(http_res.pointer("/result/contents/0/text").is_some());

    // 3. T0 tool parity (`maint_control_plane(action="config.domains")`)
    let call_req = json!({
        "jsonrpc":"2.0",
        "id":3,
        "method":"tools/call",
        "params":{
            "name":"maint_control_plane",
            "arguments":{"action":"config.domains"}
        }
    });
    let stdio_call = handle_jsonrpc_value(&call_req, &home, &out_dir);
    let (_, http_call, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &call_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(
        stdio_call
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok")),
        Some(&json!(true))
    );
    assert_eq!(
        http_call.pointer("/result/structuredContent/ok"),
        Some(&json!(true))
    );

    // 4. Open Bus HTTP `/mcp` blocks T1/disabled mutations with -32601
    let blocked_req = json!({
        "jsonrpc":"2.0",
        "id":4,
        "method":"tools/call",
        "params":{
            "name":"maint_remediate",
            "arguments":{"action":"plan"}
        }
    });
    let (_, http_blocked, _) = dispatch_open_bus_mcp_in_dirs(
        home,
        out_dir,
        &cfg,
        &blocked_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(http_blocked.pointer("/error/code"), Some(&json!(-32601)));
}

#[test]
fn stream_cancel_trace_e2e() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let cancel = Arc::new(AtomicBool::new(true));
    let mut sink = VecStreamSink::new("op-cancel-e2e").with_cancel_flag(Arc::clone(&cancel));
    let mut exec_ctx = ExecutionContext::enter(
        Some("tr-cancel-e2e"),
        Some("op-cancel-e2e"),
        Some(Arc::clone(&cancel)),
        ExposurePolicy {
            tier: ExposureTier::T2Elevated,
            ..Default::default()
        },
        Some(&mut sink),
    );
    assert_eq!(
        current_trace_context().trace_id.as_deref(),
        Some("tr-cancel-e2e")
    );

    let audit_err = run_audit_with_sink(
        &AuditOpts {
            main_dir: &home,
            out_dir_override: Some(&out_dir),
            scope: AuditScope::Quick,
            no_wsl: true,
            quiet: true,
            agent_summary: true,
            include_context: false,
            all_zones: false,
        },
        exec_ctx.sink_mut(),
    );
    assert!(matches!(audit_err, Err(MaintError::Cancelled { .. })));

    let mut ag_opts = AutoGcOpts::new(&home);
    ag_opts.out_dir_override = Some(&out_dir);
    let ag_err = run_auto_gc_with_sink(&ag_opts, exec_ctx.sink_mut());
    assert!(matches!(ag_err, Err(MaintError::Cancelled { .. })));

    let dedup_err = run_dedup_with_sink(
        &Policy::default(),
        &DedupOpts {
            root: home.clone(),
            dry_run: true,
            ..Default::default()
        },
        exec_ctx.sink_mut(),
    );
    assert!(matches!(dedup_err, Err(MaintError::Cancelled { .. })));

    let mut backend = McpControlBackend::new(&home, &out_dir, None, None);
    let mcp_res = backend.call_tool_with_ctx(
        &mut exec_ctx,
        "maint_observe",
        &json!({ "action": "audit", "scope": "Quick" }),
    );
    match mcp_res {
        Err(maint_core::McpToolCallErr::Envelope(env)) => {
            assert_eq!(env.error_code, "E_CANCELLED");
            assert_eq!(env.exit_code, 130);
            assert!(env.retryable);
        }
        other => {
            assert!(
                other.is_err(),
                "expected Cancelled envelope, got unexpected result"
            );
        }
    }

    let leaked_line = format_ndjson_frame_redacted(
        StreamFrameKind::Item,
        1,
        "op-1",
        &json!({ "msg": "Bearer secret-token-xyz leaked" }),
        true,
    );
    assert!(leaked_line.is_ok());
    if let Ok(line) = leaked_line {
        assert!(!line.contains("secret-token-xyz"));
    }
}
