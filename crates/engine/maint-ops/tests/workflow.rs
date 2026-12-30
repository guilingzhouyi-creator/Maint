use maint_core::ExecutionContext;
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
fn call(dir: &Path, steps: Value, task: bool) -> Value {
    let mut params =
        json!({"name":"maint_observe","arguments":{"action":"workflow","steps":steps}});
    if task {
        params["task"] = json!({"ttl":30000});
    }
    rpc(dir, false, "tools/call", params)
}
fn wait(dir: &Path, id: &Value) -> Value {
    for _ in 0..250 {
        let r = rpc(dir, false, "tasks/result", json!({"taskId":id}));
        if r["error"]["code"] != -32002 {
            return r;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Value::Null
}
#[test]
fn preflight_rejects_cycles_duplicates_unknown_operations_and_budget_abuse() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else {
        return;
    };
    let dir = tmp.path();
    for steps in [
        json!([]),
        json!([{"op":"collect","probes":["memory"],"after":"collect"}]),
        json!([{"op":"capabilities","after":"collect"},{"op":"collect","probes":["memory"]}]),
        json!([{"op":"capabilities"},{"op":"capabilities"}]),
        json!([{"op":"config.generations","approve":true}]),
        json!([{"op":"config.patch"}]),
        json!([{"op":"collect","probes":["memory","memory"]}]),
        json!([{"op":"collect","probes":["memory"],"samples":9,"intervalMs":100}]),
        json!([{"op":"collect","probes":["uptime"],"samples":2,"intervalMs":1}]),
        json!([{"op":"collect","probes":["uptime"],"intervalMs":100}]),
    ] {
        for task in [false, true] {
            let r = call(dir, steps.clone(), task);
            assert_eq!(r["error"]["code"], -32602, "{r}");
        }
    }
    let r = call(
        dir,
        json!([{"op":"collect","probes":["uptime"],"samples":2,"intervalMs":50}]),
        false,
    );
    assert_eq!(r["error"]["code"], -32602);
    let r = rpc(
        dir,
        true,
        "tools/call",
        json!({"name":"maint_observe","arguments":{"action":"workflow","steps":[{"op":"capabilities"}]}}),
    );
    assert_eq!(r["error"]["code"], -32601);
    assert_eq!(
        rpc(dir, false, "tasks/list", json!({}))["result"]["tasks"],
        json!([])
    );
}
#[test]
fn partial_failure_skips_only_dependent_step() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else {
        return;
    };
    let dir = tmp.path();
    let r = call(
        dir,
        json!([{"op":"collect","probes":["digest"]},{"op":"config.generations","after":"collect"},{"op":"capabilities"}]),
        false,
    );
    let x = &r["result"]["structuredContent"];
    assert_eq!(x["schemaVersion"], "maint.workflow.v1", "{r}");
    assert_eq!(x["ok"], false);
    let rows = &x["results"];
    assert_eq!(rows[0]["status"], "partial");
    assert_eq!(rows[1]["status"], "skipped");
    assert_eq!(rows[2]["data"]["probeSchema"], "maint.probe.v1");
    assert!(rows[1].get("data").is_none());
    assert!(!r.to_string().contains("audit-latest"));
}
#[test]
fn workflow_replay_is_bounded_and_scoped() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else {
        return;
    };
    let dir = tmp.path();
    let r = call(
        dir,
        json!([{"op":"collect","probes":["uptime"],"samples":8,"intervalMs":50}]),
        true,
    );
    let id = &r["result"]["task"]["taskId"];
    assert!(id.is_string(), "{r}");
    let params = json!({"taskId":id,"afterSeq":0,"limit":2});
    for (path, core) in [(dir.join("other"), false), (dir.to_path_buf(), true)] {
        for method in ["tasks/get", "tasks/cancel", "tasks/result", "tasks/update"] {
            assert_eq!(
                rpc(&path, core, method, params.clone())["error"]["code"],
                -32602,
                "{method}"
            );
        }
    }
    let result = wait(dir, id);
    assert_eq!(
        result["result"]["structuredContent"]["results"][0]["data"]
            .as_array()
            .map(Vec::len),
        Some(8),
        "{result}"
    );
    let read = |after: u64, limit: u64| {
        rpc(
            dir,
            false,
            "tasks/get",
            json!({"taskId":id,"afterSeq":after,"limit":limit}),
        )
    };
    let first = read(0, 2);
    let page = &first["result"]["_meta"]["maint.stream.v1"];
    assert_eq!(page["gap"], true, "{first}");
    assert_eq!(page["nextSeq"], 6);
    assert_eq!(page["frames"][0]["seq"], 5);
    assert_eq!(page["frames"][1]["opId"], *id);
    let tail = read(6, 4);
    let page = &tail["result"]["_meta"]["maint.stream.v1"];
    assert_eq!(page["gap"], false);
    assert_eq!(page["hasMore"], false);
    assert_eq!(page["frames"][3]["frame"], "summary");
    assert_eq!(read(11, 1)["error"]["code"], -32602);
    assert_eq!(read(0, 7)["error"]["code"], -32602);
}
#[test]
fn workflow_cancellation_stops_sampling() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else {
        return;
    };
    let dir = tmp.path();
    let r = call(
        dir,
        json!([{"op":"collect","probes":["uptime"],"samples":8,"intervalMs":1000}]),
        true,
    );
    let args = json!({"taskId":r["result"]["task"]["taskId"]});
    let cancelled = rpc(dir, false, "tasks/cancel", args.clone());
    assert_eq!(
        cancelled["result"]["status"], "cancelled",
        "{r} {cancelled}"
    );
    assert_eq!(
        rpc(dir, false, "tasks/result", args)["error"]["code"],
        -32003
    );
}
#[test]
fn sampling_preview_revision_conflict_and_rollback() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else {
        return;
    };
    let dir = tmp.path();
    let cfg = dir.join("config");
    assert!(std::fs::create_dir_all(&cfg).is_ok());
    let out = dir.join("out");
    assert!(
        std::fs::write(
            cfg.join("policy.json"),
            json!({"output_dir":out,"mcp":{"expose_mutation_tools":true}}).to_string(),
        )
        .is_ok()
    );
    assert!(
        std::fs::write(
            cfg.join("logging-policy.json"),
            r#"{"telemetryDigest":{"refresh_interval_sec":300}}"#,
        )
        .is_ok()
    );
    let path = cfg.join("logging-policy.local.json");
    let sampling = |mut args: Value| {
        args["action"] = json!("config.sampling");
        rpc(
            dir,
            false,
            "tools/call",
            json!({"name":"maint_control_plane","arguments":args}),
        )
    };
    let read = sampling(json!({}));
    let current = &read["result"]["structuredContent"];
    assert_eq!(current["refreshSeconds"], 300, "{read}");
    let mut edit = json!({"expectedRevision":current["revision"],"refreshSeconds":120});
    let preview = sampling(edit.clone());
    assert_eq!(
        preview["result"]["structuredContent"]["persisted"], false,
        "{preview}"
    );
    assert!(!path.exists());
    edit["dryRun"] = json!(false);
    assert_eq!(sampling(edit.clone())["error"]["code"], -32602);
    edit["approve"] = json!(true);
    let committed = sampling(edit.clone());
    let record = &committed["result"]["structuredContent"];
    assert_eq!(record["persisted"], true, "{committed}");
    assert!(std::fs::read_to_string(&path).is_ok_and(|s| s.contains("120")));
    assert_eq!(sampling(edit.clone())["error"]["code"], -32009);
    edit["expectedRevision"] = record["revision"].clone();
    edit["refreshSeconds"] = record["previous"].clone();
    let restored = sampling(edit);
    assert_eq!(
        restored["result"]["structuredContent"]["refreshSeconds"], 300,
        "{restored}"
    );
    assert_eq!(
        sampling(json!({}))["result"]["structuredContent"]["refreshSeconds"],
        300
    );
}
