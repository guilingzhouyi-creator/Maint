use maint_core::{ExecutionContext, OutPaths};
use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
use serde_json::{Value, json};
use std::path::Path;
fn rpc(dir: &Path, core: bool, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28"});
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    handle_jsonrpc_value_with_ctx(
        &req,
        dir,
        dir,
        Some(if core {
            McpExposureProfile::Core
        } else {
            McpExposureProfile::Standard
        }),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}
fn selection() -> Value {
    json!({"name":"maint_observe","arguments":{"action":"collect","probes":["digest","memory","logs_health","uptime"]}})
}
#[test]
fn scoped_discovery_respects_profile_and_no_nested_mutations() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(d) = temp else { return };
    let home = d.path();
    let filter = json!({"cluster":"observe","action":"collect","compact":true});
    let schema = rpc(home, false, "tools/list", filter.clone());
    let tool = &schema["result"]["tools"][0];
    assert_eq!(tool["_meta"]["minProfile"], "standard");
    assert_eq!(tool["execution"]["taskSupport"], "optional");
    assert_eq!(
        tool["inputSchema"]["additionalProperties"], false,
        "{schema}"
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["probes"]["uniqueItems"],
        true
    );
    assert!(tool.get("outputSchema").is_none());
    let names = maint_core::probes::Probe::ALL.map(maint_core::probes::Probe::name);
    assert_eq!(
        tool["inputSchema"]["properties"]["probes"]["items"]["enum"],
        json!(names)
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["probes"]["maxItems"],
        names.len()
    );
    let full = rpc(
        home,
        false,
        "tools/list",
        json!({"cluster":"observe","action":"collect"}),
    );
    let items =
        &full["result"]["tools"][0]["outputSchema"]["properties"]["results"]["items"]["oneOf"];
    for (i, name) in names.iter().enumerate() {
        assert_eq!(items[i]["properties"]["probe"]["const"], *name);
    }
    assert_eq!(
        items[names.len()]["properties"]["probe"]["enum"],
        json!(names)
    );
    assert!(rpc(home, true, "tools/list", filter).get("error").is_some());
    assert_eq!(
        rpc(home, true, "tools/call", selection())["error"]["code"],
        -32601
    );
    for args in [
        json!({"probes":["memory"]}),
        json!({"action":"collect","probes":[]}),
        json!({"action":"collect","probes":["memory","memory"]}),
        json!({"action":"collect","probes":["memory","maint_remediate"]}),
        json!({"action":"collect","probes":["memory"],"approve":true}),
        json!({"action":"collect","probes":[{"action":"patch"}]}),
    ] {
        for task in [false, true] {
            let mut params = json!({"name":"maint_observe","arguments":args});
            if task {
                params["task"] = json!({"ttl":30000});
            }
            let res = rpc(home, false, "tools/call", params);
            assert_eq!(res["error"]["code"], -32602, "{res}");
        }
    }
}
#[test]
fn async_collection_returns_ordered_partial_results_and_sanitized_cache() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(d) = temp else { return };
    let home = d.path();
    let paths = OutPaths::new(home);
    assert!(std::fs::create_dir_all(paths.reports_dir()).is_ok());
    let digest = paths.telemetry_digest_latest_json();
    assert!(std::fs::write(&digest,r#"{"schemaVersion":"1.0","generatedAtUtc":"2026-12-01T00:00:00Z","kpis":{"aiRequests":12,"auditHealthyPct":97.5},"other":"must-not-leak"}"#).is_ok());
    let mut req = selection();
    req["task"] = json!({"ttl":30000});
    let created = rpc(home, false, "tools/call", req);
    let id = &created["result"]["task"]["taskId"];
    assert!(id.is_string(), "{created}");
    let mut out = Value::Null;
    for _ in 0..100 {
        out = rpc(home, false, "tasks/result", json!({"taskId":id}));
        if out["error"]["code"] != -32002 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = &out["result"]["structuredContent"];
    assert_eq!(result["ok"], false, "{out}");
    assert_eq!(result["results"][0]["data"]["aiRequests"], 12);
    assert_eq!(result["results"][1]["probe"], "memory");
    assert_eq!(result["results"][2]["status"], "missing");
    assert_eq!(result["results"][3]["probe"], "uptime");
    assert!(!out.to_string().contains("must-not-leak"));
    assert!(std::fs::write(digest, "bad").is_ok());
    let reply = rpc(home, false, "tools/call", selection());
    assert_eq!(
        reply["result"]["structuredContent"]["results"][0]["status"],
        "invalid"
    );
    assert!(!reply.to_string().contains("audit-latest"));
}

#[test]
fn task_and_sync_collection_respect_disabled_telemetry() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(temp) = dir else { return };
    let home = temp.path();
    assert!(std::fs::create_dir_all(home.join("config")).is_ok());
    assert!(
        std::fs::write(
            home.join("config/logging-policy.json"),
            r#"{"telemetryDigest":{"enabled":false}}"#
        )
        .is_ok()
    );
    let mut args = selection();
    args["arguments"]["probes"] = json!(["digest", "logs_health"]);
    let response = rpc(home, false, "tools/call", args.clone());
    assert_eq!(
        response["result"]["structuredContent"]["results"][0]["status"], "disabled",
        "{response}"
    );
    args["task"] = json!({"ttl":30000});
    let started = rpc(home, false, "tools/call", args);
    let id = &started["result"]["task"]["taskId"];
    assert!(id.is_string(), "{started}");
    let mut response = Value::Null;
    for _ in 0..100 {
        response = rpc(home, false, "tasks/result", json!({"taskId":id}));
        if response["error"]["code"] != -32002 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        response["result"]["structuredContent"]["results"][1]["status"], "disabled",
        "{response}"
    );
}
