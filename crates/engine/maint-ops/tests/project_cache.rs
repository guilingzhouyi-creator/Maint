use maint_core::ExecutionContext;
use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
use serde_json::{Value, json};
use std::path::Path;

fn rpc(dir: &Path, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28"});
    handle_jsonrpc_value_with_ctx(
        &json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
        dir,
        dir,
        Some(McpExposureProfile::Standard),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}
fn call(dir: &Path, mut args: Value) -> Value {
    args["action"] = json!("inspect");
    args["target"] = json!("project_caches");
    rpc(
        dir,
        "tools/call",
        json!({"name":"maint_observe","arguments":args}),
    )
}
#[test]
fn portable_cache_probe_is_discoverable_and_bounded() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(tmp) = temp else { return };
    let root = tmp.path().join("work");
    let cfg = tmp.path().join("config");
    assert!(std::fs::create_dir_all(root.join("output")).is_ok());
    assert!(std::fs::create_dir_all(&cfg).is_ok());
    assert!(std::fs::write(root.join("project.info"), "").is_ok());
    assert!(std::fs::write(root.join("output/cache.info"), "").is_ok());
    assert!(std::fs::write(root.join("output/product"), "bytes").is_ok());
    let policy = json!({"code_roots":[root],"project_cache_probe":{"rules":[{"id":"compiler","markers":["project.info"],"artifact_dir":"output","evidence_files":["cache.info"],"idle_days":7}]}});
    assert!(std::fs::write(cfg.join("policy.json"), policy.to_string()).is_ok());
    let result = call(tmp.path(), json!({"rootIndex":0,"limit":1}));
    let report = &result["result"]["structuredContent"];
    assert_eq!(report["skipped"]["recent"], 1, "{result}");
    assert_eq!(report["readOnly"], true);
    assert!(
        !result
            .to_string()
            .contains(&tmp.path().display().to_string())
    );
    let tools = rpc(tmp.path(), "tools/list", json!({}));
    assert!(
        tools["result"]["tools"]
            .to_string()
            .contains("project_caches")
    );
    for invalid in [
        json!({"path":"/"}),
        json!({"rootIndex":-1}),
        json!({"limit":0}),
        json!({"rootIndex":1}),
        json!({"approve":true}),
    ] {
        let err = call(tmp.path(), invalid);
        assert_eq!(err["error"]["code"], -32602, "{err}");
    }
    assert!(root.join("output/product").exists());
}
