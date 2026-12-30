//! Cross-platform parity between read-only discovery, OpenAPI, AsyncAPI and agent tools.
use maint_bus::build_open_bus_discovery_payload;
use maint_core::config::TelemetryDigestCfg;
use maint_observe::telemetry_digest::build_telemetry_asyncapi_3_1_with;
use maint_protocol::{
    MCP_TOOL_CATALOG, McpToolProjection, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_ROUTES,
    project_mcp_tools,
};
use serde_json::Value;
use std::collections::BTreeSet;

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

    let wire = maint_observe::telemetry_digest::build_open_bus_discovery_json(
        &home,
        &out_dir,
        &cfg,
        Some("127.0.0.1:43118"),
        Some(r"\\.\pipe\maint-telemetry-v1"),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&wire).ok().as_ref(),
        Some(&disc)
    );
    assert_eq!(
        disc["streamContracts"]["ndjson"]["schema"],
        maint_core::STREAM_SCHEMA_V1
    );
    assert_eq!(disc["streamContracts"]["telemetry"]["route"], "streamSse");
    assert_eq!(disc["streamContracts"]["mcp"]["method"], "POST");
    assert_eq!(disc["ipcControlRps"], cfg.push.rate_limit_rps);
    let resource = &disc["streamContracts"]["mcp"]["pushResource"];
    assert_eq!(resource["cursor"], "afterSeq");
    assert_eq!(
        resource["maxLimit"],
        maint_core::open_bus::STREAM_PAGE_MAX_ITEMS
    );
    assert_eq!(
        resource["defaultLimit"],
        maint_core::open_bus::TELEMETRY_PAGE_SIZE
    );
    assert_eq!(disc["streamContracts"]["telemetry"]["filterMatch"], "exact");
    let ipc = &disc["streamContracts"]["ipc"];
    assert_eq!(
        ipc["maxControlBytes"],
        maint_core::open_bus::ipc::MAX_CONTROL_BYTES
    );
    assert_eq!(ipc["replayCursor"], "lastSeq");
    assert_eq!(ipc["requestCursor"], "since");
    assert_eq!(
        ipc["overrunEvent"],
        disc["streamContracts"]["telemetry"]["overrunEvent"]
    );
    let ssot_routes: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();
    assert!(ssot_routes.contains("/mcp"));
    assert!(ssot_routes.contains("/v1/telemetry/stream"));
    assert!(ssot_routes.contains("/v1/telemetry/discovery"));
    assert!(ssot_routes.contains("/v1/network/compiled"));
    assert!(ssot_routes.contains("/v1/network/traffic"));
    assert!(ssot_routes.contains(maint_core::open_bus::NETWORK_SAMPLE_PATH));
    assert!(
        disc.pointer("/routes/networkTrafficSample")
            .and_then(Value::as_str)
            .is_some_and(|url| url.ends_with(maint_core::open_bus::NETWORK_SAMPLE_PATH))
    );
    assert!(
        disc.pointer("/routes/networkTraffic")
            .and_then(Value::as_str)
            .is_some_and(|url| url.ends_with("/v1/network/traffic"))
    );
    assert!(ssot_routes.contains("/v1/extensions/topology"));
    assert!(ssot_routes.contains("/v1/config/domains"));
    assert!(ssot_routes.contains("/v1/streams/logs"));

    let disc_routes_opt = disc.pointer("/routes").and_then(Value::as_object);
    assert!(
        disc_routes_opt.is_some(),
        "discovery payload must expose /routes object"
    );
    if let Some(disc_routes) = disc_routes_opt {
        for spec in &OPEN_BUS_ROUTES {
            assert!(
                disc_routes.contains_key(spec.key),
                "discovery /routes missing SSOT key `{}`",
                spec.key
            );
        }
    }
    let disc_res_opt = disc.pointer("/mcpResources").and_then(Value::as_array);
    assert!(
        disc_res_opt.is_some(),
        "discovery payload must expose /mcpResources array"
    );
    if let Some(disc_res) = disc_res_opt {
        let disc_uris: BTreeSet<&str> = disc_res.iter().filter_map(Value::as_str).collect();
        let canonical_val = maint_protocol::canonical_open_bus_resources(true, true);
        let canonical_uris: BTreeSet<&str> = canonical_val
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.get("uri").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            disc_uris, canonical_uris,
            "OPEN_BUS_DISCOVERY_MCP_RESOURCES must match canonical_open_bus_resources(true, true) 1:1"
        );
    }

    let openapi = maint_bus::build_open_bus_openapi_json("http://127.0.0.1:43118");
    let document: Value = serde_json::from_str(&openapi).unwrap_or_default();
    let stream = &document["paths"]["/v1/telemetry/stream"]["get"];
    assert!(stream["parameters"].as_array().is_some_and(|a| {
        a.iter()
            .any(|p| p["in"] == "header" && p["name"] == "Last-Event-ID")
    }));
    for code in ["400", "503"] {
        assert!(stream["responses"][code].is_object());
    }
    assert_eq!(
        document["paths"].as_object().map(|paths| paths.len()),
        Some(ssot_routes.len())
    );
    for spec in &OPEN_BUS_ROUTES {
        let path = &document["paths"][spec.path];
        assert_eq!(path.as_object().map(|ops| ops.len()), Some(1));
        assert!(
            path[spec.method.to_ascii_lowercase()].is_object(),
            "{}",
            spec.path
        );
    }
    assert!(disc.pointer("/routes/reportsDigest").is_some());
    assert!(disc.pointer("/routes/mcpStream").is_none());
    let asyncapi =
        build_telemetry_asyncapi_3_1_with("127.0.0.1:43118", r"\\.\pipe\maint-telemetry-v1");
    assert!(asyncapi.contains("/v1/telemetry/stream"));
    assert!(asyncapi.contains("since: { type: integer, minimum: 0 }"));
    assert!(asyncapi.contains("sendLocalIpcControl:"));
    assert!(!asyncapi.contains("afterSeq:"));
    assert!(asyncapi.contains("channels:\n  telemetryPushSse:\n    address: /v1/telemetry/stream"));
    assert!(asyncapi.contains("operations:\n  receiveTelemetrySse:\n    action: receive"));
    assert!(!asyncapi.contains("/mcp/notifications"));
    assert!(!asyncapi.contains("/v1/telemetry/health"));
    for ev in OPEN_BUS_CLOUD_EVENT_TYPES {
        assert!(asyncapi.contains(ev), "AsyncAPI missing CloudEvent `{ev}`");
    }

    let ob_tools = project_mcp_tools(McpToolProjection::OpenBusReadOnly);
    let arr = ob_tools.as_array();
    assert!(arr.is_some());
    for tool in arr.into_iter().flatten() {
        assert_eq!(
            tool.pointer("/_meta/tier").and_then(Value::as_str),
            Some("read_only")
        );
    }
    assert_eq!(MCP_TOOL_CATALOG.len(), 6);
}
