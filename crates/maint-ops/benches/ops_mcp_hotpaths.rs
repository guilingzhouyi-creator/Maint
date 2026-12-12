#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_core::ExecutionContext;
use maint_ops::config_doctor::config_doctor;
use maint_ops::mcp::{handle_jsonrpc_value_with_ctx, McpExposureProfile};
use serde_json::{json, Value};
use std::path::Path;

fn handle_jsonrpc_value_with_profile(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> Option<Value> {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    handle_jsonrpc_value_with_ctx(
        req,
        main_dir,
        out_dir,
        profile_override,
        None,
        &mut exec_ctx,
    )
}

fn main() {
    let mut runner = BenchRunner::new("maint-ops");
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let main_dir = td.path().join("home");
    let out_dir = td.path().join("out");
    let cfg_dir = main_dir.join("config");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(out_dir.join("reports"));
    let _ = std::fs::create_dir_all(out_dir.join("logs"));
    let _ = std::fs::create_dir_all(out_dir.join("state"));
    let _ = std::fs::write(cfg_dir.join("policy.json"), "{}\n");
    let _ = std::fs::write(cfg_dir.join("network.json"), "{}\n");
    let _ = std::fs::write(cfg_dir.join("logging-policy.json"), "{}\n");

    let req_tools_list = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    runner.run_batched("ops_mcp_tools_list_projection", 5, 25, 10, || {
        handle_jsonrpc_value_with_profile(
            &req_tools_list,
            &main_dir,
            &out_dir,
            Some(McpExposureProfile::Full),
        )
        .and_then(|v| {
            v.pointer("/result/tools")
                .and_then(Value::as_array)
                .map(Vec::len)
        })
        .unwrap_or(0)
    });

    let req_catalog = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": "maint://protocol/catalog" }
    });
    runner.run("ops_mcp_resource_catalog_read", 3, 20, || {
        handle_jsonrpc_value_with_profile(
            &req_catalog,
            &main_dir,
            &out_dir,
            Some(McpExposureProfile::Full),
        )
        .and_then(|v| {
            v.pointer("/result/contents/0/text")
                .and_then(Value::as_str)
                .map(str::len)
        })
        .unwrap_or(0)
    });

    let req_observe_caps = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "maint_observe",
            "arguments": {
                "action": "inspect",
                "target": "capabilities"
            }
        }
    });
    runner.run("ops_mcp_observe_inspect_caps", 2, 10, || {
        handle_jsonrpc_value_with_profile(
            &req_observe_caps,
            &main_dir,
            &out_dir,
            Some(McpExposureProfile::Full),
        )
        .and_then(|v| {
            v.pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .map(str::len)
        })
        .unwrap_or(0)
    });

    let req_cfg_domains = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "maint_control_plane",
            "arguments": {
                "action": "config.domains"
            }
        }
    });
    runner.run("ops_mcp_control_plane_config_domains", 3, 20, || {
        handle_jsonrpc_value_with_profile(
            &req_cfg_domains,
            &main_dir,
            &out_dir,
            Some(McpExposureProfile::Full),
        )
        .and_then(|v| {
            v.pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .map(str::len)
        })
        .unwrap_or(0)
    });

    runner.run("ops_config_doctor_sandbox", 3, 20, || {
        config_doctor(&main_dir, &out_dir, false, false)
            .map(|v| {
                v.get("issues")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            })
            .unwrap_or(0)
    });
}
