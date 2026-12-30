#![cfg(windows)]

use maint_core::capabilities::{ProbeSnapshot, build_capability_registry, init_maint_home};
use maint_core::{ExecutionContext, OutPaths, Policy, sync::write_atomic_utf8};
use maint_ops::mcp::{
    McpExposureProfile, McpRequestSession, collect_updated_resource_notifications,
    compute_exposure_context, handle_jsonrpc_value_with_ctx,
    process_mcp_request_with_subscriptions_and_ctx, tool_defs,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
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

fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    handle_jsonrpc_value_with_profile(req, main_dir, out_dir, None)
}

fn process_mcp_request_with_subscriptions(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    subscribed_uris: &mut BTreeSet<String>,
    last_push_seq: &mut u64,
) -> (Option<Value>, Vec<Value>) {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    let mut sess = McpRequestSession {
        main_dir,
        out_dir,
        profile_override,
        cli_schema_fn: None,
        subscribed_uris,
        last_push_seq: Some(last_push_seq),
    };
    process_mcp_request_with_subscriptions_and_ctx(req, &mut sess, &mut exec_ctx)
}

#[test]
fn mcp_v2_dynamic_tools_resources_prompts_and_zone_registration_work() {
    let td = tempfile::tempdir().ok();
    assert!(td.is_some());
    let Some(dir) = td else { return };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let discover_r = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}),
        &home,
        &out_dir,
    );
    assert!(
        discover_r
            .as_ref()
            .and_then(|v| v.pointer("/result/capabilities/resources"))
            .is_some()
    );

    let list_std = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        &home,
        &out_dir,
    );
    let tools_std = list_std
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array);
    assert_eq!(tools_std.map_or(0, Vec::len), 5);
    assert!(tools_std.is_some_and(|arr| {
        arr.iter()
            .any(|t| t.get("name").and_then(Value::as_str) == Some("maint_control_plane"))
    }));
    assert!(tools_std.is_some_and(|arr| {
        arr.iter()
            .all(|t| t.pointer("/annotations/readOnlyHint").is_some())
    }));

    // MCP maint_control_plane supports net.list_presets and custom/normalized local_ports persistence.
    let net_presets = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": "maint_control_plane", "arguments": { "action": "net.list_presets" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        net_presets
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/presets"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        4
    );
    let probe = json!({
        "enabled": true,
        "proxy": "127.0.0.1:8329",
        "targets": [{"id": "media", "url": "https://media.example.org/check"}]
    });
    let overlay_path = home.join("config").join("network.local.json");
    assert!(
        std::fs::write(
            &overlay_path,
            json!({"profile": {"https_probe": probe}}).to_string()
        )
        .is_ok()
    );
    let net_apply = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": {
                    "action": "net.apply_preset",
                    "preset": "local_ports",
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        net_apply
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(home.join("config").join("network.local.json").is_file());
    let overlay = maint_core::sync::read_json_no_bom::<Value>(&overlay_path).ok();
    assert_eq!(
        overlay
            .as_ref()
            .and_then(|v| v.pointer("/profile/https_probe")),
        Some(&probe)
    );
    let effective = maint_core::config::NetworkConfig::load_from_main_dir(&home).ok();
    assert!(effective.is_some_and(|net| net.profile.https_probe.enabled));

    // Core profile exposes 4 cluster tools (maint_observe, maint_telemetry, maint_remediate, maint_storage_policy).
    let list_core = handle_jsonrpc_value_with_profile(
        &json!({"jsonrpc":"2.0","id":21,"method":"tools/list"}),
        &home,
        &out_dir,
        Some(McpExposureProfile::Core),
    );
    assert_eq!(
        list_core
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        4
    );

    // Resources & Prompts work offline.
    let res_r = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"maint://config/zones"}}),
        &home,
        &out_dir,
    );
    assert!(
        res_r
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("os_temp"))
    );

    let prompt_r = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"maint_routine_checkup","arguments":{"scope":"Full"}}}),
        &home,
        &out_dir,
    );
    assert!(
        prompt_r
            .as_ref()
            .and_then(|v| v.pointer("/result/messages/0/content/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("Full"))
    );

    // Observe cluster inspects capabilities seamlessly in Standard profile.
    let call_r = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "maint_observe", "arguments": { "action": "inspect", "target": "capabilities" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        call_r
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Register custom zone safely into policy.local.json when dryRun=false + approve=true.
    let z_reg = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "register_zone",
                    "dryRun": false,
                    "approve": true,
                    "zone": { "id": "custom_sdk", "label": "Custom SDK", "ttlHours": 12.0 }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        z_reg
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let wsl_res = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "set_wsl_policy",
                    "dryRun": false,
                    "approve": true,
                    "wslPolicy": { "includeInClean": true, "keepVscVersions": 3 }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        wsl_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        wsl_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/wslClean/keepVscVersions"))
            .and_then(Value::as_u64),
        Some(3)
    );

    let ag_get = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "maint_storage_policy", "arguments": { "action": "get_reclaim_policy" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        ag_get
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/watermarkMode"))
            .and_then(Value::as_str),
        Some("gb")
    );

    let ag_bad = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "set_reclaim_policy",
                    "dryRun": false,
                    "approve": true,
                    "reclaimPolicy": { "watermarkYellowGb": 20.0, "watermarkRedGb": 30.0 }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        ag_bad
            .as_ref()
            .and_then(|v| v.pointer("/result/isError"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let ag_set = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "set_reclaim_policy",
                    "dryRun": false,
                    "approve": true,
                    "reclaimPolicy": { "watermark_mode": "pct", "watermark_yellow_pct": 28.0, "watermark_red_pct": 12.0 }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        ag_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        ag_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/watermarkMode"))
            .and_then(Value::as_str),
        Some("pct")
    );
    assert!(
        ag_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/hotReloadSignaled/user"))
            .and_then(Value::as_bool)
            .is_some()
    );

    // Probe arbitrary directory via maint_observe(inspect, probe_candidate) & register via maint_storage_policy.
    let sample_cache = dir.path().join("custom_sdk_cache");
    assert!(std::fs::create_dir_all(&sample_cache).is_ok());
    assert!(std::fs::write(sample_cache.join("blob.bin"), vec![0xABu8; 8192]).is_ok());
    let probe_r = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "maint_observe",
                "arguments": {
                    "action": "inspect",
                    "target": "probe_candidate",
                    "mode": "storage_reclaim",
                    "reclaimRule": {
                        "id": "ag_custom_sdk",
                        "zoneId": "caches_blindspot",
                        "category": "CustomAutoGc",
                        "title": "Custom SDK Cache",
                        "origin": { "kind": "absolute", "path": sample_cache.display().to_string() },
                        "matcher": { "kind": "dir_size" },
                        "actionTier": "elevated_system",
                        "actionKind": "RemoveDir",
                        "safeAuto": false
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        probe_r
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/evaluation/matchedPhysicalBytes"))
            .and_then(Value::as_u64),
        Some(8192)
    );
    let ag_reg = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "register_reclaim_path",
                    "dryRun": false,
                    "approve": true,
                    "reclaimRule": {
                        "id": "ag_custom_sdk",
                        "zoneId": "caches_blindspot",
                        "category": "CustomAutoGc",
                        "title": "Custom SDK Cache",
                        "origin": { "kind": "absolute", "path": sample_cache.display().to_string() },
                        "matcher": { "kind": "dir_size" },
                        "actionTier": "elevated_system",
                        "actionKind": "RemoveDir",
                        "safeAuto": false
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        ag_reg
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    let prot_refused = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "register_reclaim_path",
                    "dryRun": false,
                    "approve": true,
                    "reclaimRule": {
                        "id": "bad_sys_root",
                        "origin": { "kind": "absolute", "path": "C:\\" },
                        "actionKind": "RemoveDir",
                        "safeAuto": true
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        prot_refused
            .as_ref()
            .and_then(|v| v.pointer("/result/isError"))
            .and_then(Value::as_bool),
        Some(true)
    );
    let disc_r = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "maint_observe",
                "arguments": { "action": "inspect", "target": "storage_reclaim", "limit": 5 }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        disc_r
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Structured tool-level MaintErrorEnvelope on protected apply / missing path.
    let err_r = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "maint_remediate", "arguments": { "action": "apply_plan", "planPath": "Z:\\missing\\plan.json" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        err_r
            .as_ref()
            .and_then(|v| v.pointer("/result/isError"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let unknown_r = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "does_not_exist" }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        unknown_r
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32601)
    );

    // Dynamic maint_extensions: reject shell wrappers, persist safe adapter & measure, then expose dynamically.
    let bad_measure = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "upsert_custom_measure",
                    "dryRun": false,
                    "approve": true,
                    "measure": {
                        "id": "bad_cmd",
                        "phase": "probe",
                        "executable": "cmd.exe",
                        "args": ["/c", "dir"],
                        "timeoutSec": 10,
                        "enabled": true
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        bad_measure
            .as_ref()
            .and_then(|v| v.pointer("/result/isError"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let reg_ad = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "upsert_adapter",
                    "dryRun": false,
                    "approve": true,
                    "adapter": {
                        "id": "custom-cli",
                        "kind": "light",
                        "store_paths": ["~/.custom-cli"],
                        "enabled": true
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        reg_ad
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Once extensions are configured, Standard profile dynamically exposes maint_extensions (5 -> 6 tools).
    let list_dyn = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":32,"method":"tools/list"}),
        &home,
        &out_dir,
    );
    let tools_dyn = list_dyn
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array);
    assert_eq!(tools_dyn.map_or(0, Vec::len), 6);
    assert!(tools_dyn.is_some_and(|arr| {
        arr.iter()
            .any(|t| t.get("name").and_then(Value::as_str) == Some("maint_extensions"))
    }));

    // Explicit dispatch gates: Core rejects Standard/Full-only tools, read-only policy blocks mutations,
    // and maint_remediate(distill, mode="clean") refuses mutation without dryRun=false + approve=true.
    let core_net = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": { "name": "maint_control_plane", "arguments": { "action": "net.get" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Core),
    );
    assert_eq!(
        core_net
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32601)
    );
    let bad_zone = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": { "action": "autogc", "onlyZones": ["Z99_BOGUS"] }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        bad_zone
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );
    let null_id_ping = handle_jsonrpc_value(
        &json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
        &home,
        &out_dir,
    );
    assert!(null_id_ping.is_some());

    // Session governance component policy persisted cleanly via maint_extensions
    let sg_res = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "set_component_policy",
                    "component": "session_governance",
                    "dryRun": false,
                    "approve": true,
                    "config": {
                        "enabled": true,
                        "adapter_discovery_mode": "auto_present_readonly",
                        "autogc_distill_mode": "distill",
                        "parse_cache_max_entries": 4096,
                        "archive_vault": {
                            "enabled": true,
                            "min_cold_days": 30,
                            "zstd_level": 9
                        }
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        sg_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Seal a sample file via maint_maintain(action="distill", mode="seal"), inspect archives & IR, and restore
    let seal_src = dir.path().join("cold-chat.jsonl");
    let seal_bytes = br#"{"role":"user","text":"Check session catalog search"}
{"role":"agent","text":"FTS5 unicode61 index and FastCDC archive ready."}
"#;
    assert!(std::fs::write(&seal_src, seal_bytes).is_ok());

    let dry_seal = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": {
                    "action": "distill",
                    "mode": "seal",
                    "agent": "codex",
                    "sessionId": "mcp-sess-1",
                    "sources": [seal_src.display().to_string()]
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        dry_seal
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/dryRun"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(seal_src.is_file());

    let real_seal = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": {
                    "action": "distill",
                    "mode": "seal",
                    "dryRun": false,
                    "approve": true,
                    "agent": "codex",
                    "sessionId": "mcp-sess-1",
                    "sources": [seal_src.display().to_string()]
                }
            }
        }),
        &home,
        &out_dir,
    );
    let archive_id = real_seal
        .as_ref()
        .and_then(|v| v.pointer("/result/structuredContent/archiveId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(!archive_id.is_empty());
    assert!(!seal_src.exists());

    let rep_arch = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 53,
            "method": "tools/call",
            "params": {
                "name": "maint_telemetry",
                "arguments": { "kind": "sessions", "section": "archives", "limit": 10 }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        rep_arch
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/count"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let restore_res = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 54,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": {
                    "action": "distill",
                    "mode": "restore",
                    "dryRun": false,
                    "approve": true,
                    "archiveId": archive_id
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        restore_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/verifiedSha256"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        std::fs::read(&seal_src).ok().as_deref(),
        Some(seal_bytes.as_slice())
    );

    // Compact Agent-first logs report filters domain & clusters dynamic IPs cleanly.
    let logs_dir = out_dir.join("logs");
    let _ = std::fs::create_dir_all(&logs_dir);
    let now_s = maint_core::now_iso_utc();
    let seed_jsonl = format!(
        "{{\"ts\":\"{now_s}\",\"level\":\"WARN\",\"component\":\"maintd-user\",\"event\":\"tz_flap_circuit_open\",\"opId\":\"usr-1\",\"pid\":100,\"elevated\":false,\"message\":\"[TZ_FLAP_CIRCUIT_OPEN] exit ip=198.51.100.1 target=America/New_York cooldown_remaining_sec=120\"}}\n\
         {{\"ts\":\"{now_s}\",\"level\":\"WARN\",\"component\":\"maintd-user\",\"event\":\"tz_flap_circuit_open\",\"opId\":\"usr-2\",\"pid\":100,\"elevated\":false,\"message\":\"[TZ_FLAP_CIRCUIT_OPEN] exit ip=203.0.113.2 target=Europe/London cooldown_remaining_sec=90\"}}\n"
    );
    let _ = std::fs::write(logs_dir.join("maintenance.jsonl"), seed_jsonl);
    let log_rep = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 55,
            "method": "tools/call",
            "params": {
                "name": "maint_telemetry",
                "arguments": { "kind": "logs", "section": "agent", "domain": "NET" }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        log_rep
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/uniqueClustersCount"))
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        log_rep
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/clusters/0/count"))
            .and_then(Value::as_u64),
        Some(2)
    );
    assert!(
        log_rep
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/externalAnomalies"))
            .is_none()
    );

    // MCP host disk presets, governance customization, custom marker upsert/probe, and NTFS dedup flow cleanly.
    let preset_res = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 56,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": { "action": "apply_disk_preset", "preset": "silent_hygiene", "dryRun": false, "approve": true }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        preset_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/preset"))
            .and_then(Value::as_str),
        Some("silent_hygiene")
    );

    let gov_set = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 57,
            "method": "tools/call",
            "params": {
                "name": "maint_storage_policy",
                "arguments": {
                    "action": "set_governance_policy",
                    "dryRun": false,
                    "approve": true,
                    "governancePolicy": {
                        "hardwareGuard": { "max_scan_threads": 2 }
                    }
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        gov_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/hardwareGuard/max_scan_threads"))
            .and_then(Value::as_u64),
        Some(2)
    );

    let dedup_dir = dir.path().join("dedup_probe");
    let _ = std::fs::create_dir_all(&dedup_dir);
    let _ = std::fs::write(dedup_dir.join("a.bin"), vec![0x77u8; 70 * 1024]);
    let _ = std::fs::write(dedup_dir.join("b.bin"), vec![0x77u8; 70 * 1024]);
    let dedup_res = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 58,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": {
                    "action": "dedup",
                    "path": dedup_dir.display().to_string(),
                    "minKb": 64,
                    "mode": if maint_ops::services::is_refs_volume_path(&dedup_dir) { "refs_clone" } else { "ntfs_immutable_hardlink" },
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        dedup_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/duplicateGroups"))
            .and_then(Value::as_u64),
        Some(1)
    );

    // Universal config control plane + telemetry_digest extension + resources/subscribe + digest reports/SVG.
    let cfg_inv = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 59,
            "method": "tools/call",
            "params": { "name": "maint_control_plane", "arguments": { "action": "config.inventory" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        cfg_inv
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/targets"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        8
    );

    let cfg_doms = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 591,
            "method": "tools/call",
            "params": { "name": "maint_control_plane", "arguments": { "action": "config.domains" } }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        cfg_doms
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/domains"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        8
    );

    let mut subs = BTreeSet::new();
    let mut last_seq = 0_u64;
    let (sub_res, _) = process_mcp_request_with_subscriptions(
        &json!({
            "jsonrpc": "2.0",
            "id": 60,
            "method": "resources/subscribe",
            "params": { "uri": "maint://config/target/logging_policy" }
        }),
        &home,
        &out_dir,
        None,
        &mut subs,
        &mut last_seq,
    );
    assert!(sub_res.as_ref().and_then(|v| v.get("result")).is_some());

    let (cfg_patch, notifs) = process_mcp_request_with_subscriptions(
        &json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": {
                    "action": "config.patch",
                    "domain": "observability_logs",
                    "pointer": "/telemetryDigest/default_window",
                    "value": "rolling_14d",
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
        None,
        &mut subs,
        &mut last_seq,
    );
    assert_eq!(
        cfg_patch
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(notifs.iter().any(|n| {
        n.get("method").and_then(Value::as_str) == Some("notifications/resources/updated")
            && n.pointer("/params/uri").and_then(Value::as_str)
                == Some("maint://config/target/logging_policy")
    }));

    #[cfg(feature = "telemetry-digest")]
    {
        let rep_om = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 62,
                "method": "tools/call",
                "params": {
                    "name": "maint_telemetry",
                    "arguments": { "kind": "digest", "section": "openmetrics", "window": "rolling_7d", "refresh": true }
                }
            }),
            &home,
            &out_dir,
        );
        assert!(
            rep_om
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/openmetrics"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("# EOF"))
        );

        let rep_otlp = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 63,
                "method": "tools/call",
                "params": {
                    "name": "maint_telemetry",
                    "arguments": { "kind": "digest", "section": "otlp", "window": "rolling_7d" }
                }
            }),
            &home,
            &out_dir,
        );
        assert!(
            rep_otlp
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/otlp/resourceMetrics/0"))
                .is_some()
        );

        let res_schema = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 64,
                "method": "resources/read",
                "params": { "uri": "maint://telemetry/schema" }
            }),
            &home,
            &out_dir,
        );
        assert!(
            res_schema
                .as_ref()
                .and_then(|v| v.pointer("/result/contents/0/text"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("2020-12"))
        );

        let res_asyncapi = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 65,
                "method": "resources/read",
                "params": { "uri": "maint://telemetry/asyncapi" }
            }),
            &home,
            &out_dir,
        );
        assert!(
            res_asyncapi
                .as_ref()
                .and_then(|v| v.pointer("/result/contents/0/text"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("asyncapi: '3.1.0'"))
        );
    }
}

#[test]
fn mcp_extensions_readonly_probe_and_resource_notifications_work() {
    let mut sub = BTreeSet::new();
    let mut seq = 0u64;
    let bad_req = json!({
        "jsonrpc": "1.0",
        "id": 90,
        "method": "resources/subscribe",
        "params": { "uri": "maint://reports/autogc-latest" }
    });
    let td = tempfile::tempdir().ok();
    assert!(td.is_some());
    let Some(dir) = td else { return };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let _ = std::fs::create_dir_all(home.join("config"));
    let _ = std::fs::create_dir_all(&out_dir);
    let _ = process_mcp_request_with_subscriptions(
        &bad_req,
        &home,
        &out_dir,
        Some(McpExposureProfile::Standard),
        &mut sub,
        &mut seq,
    );
    assert!(!sub.contains("maint://reports/autogc-latest"));

    sub.insert("maint://reports/autogc-latest".to_owned());
    let req_mut = json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "tools/call",
        "params": { "name": "maint_remediate", "arguments": { "action": "autogc", "dryRun": false } }
    });
    let resp_mut = json!({
        "jsonrpc": "2.0",
        "id": 91,
        "result": { "structuredContent": { "ok": true, "dryRun": false } }
    });
    let notifs = collect_updated_resource_notifications(
        &req_mut,
        Some(&resp_mut),
        &home,
        &out_dir,
        &sub,
        Some(&mut seq),
    );
    assert!(notifs.iter().any(|n| {
        n.pointer("/params/uri").and_then(Value::as_str) == Some("maint://reports/autogc-latest")
    }));

    let mut pol = Policy::default();
    pol.mcp.expose_mutation_tools = false;
    pol.mcp.extensions_exposure = "full_only".to_owned();
    let _ = write_atomic_utf8(
        &home.join("config").join("policy.json"),
        &maint_core::to_pretty_json(&pol).unwrap_or_default(),
    );
    let _ = maint_core::pool::global_policy_pool().force_reload(&home);
    let tools = tool_defs(&compute_exposure_context(
        &home,
        Some(McpExposureProfile::Full),
    ));
    let ext_enum = tools
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_extensions"))
        })
        .and_then(|t| t.pointer("/inputSchema/properties/action/enum"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(ext_enum.iter().any(|v| v.as_str() == Some("show")));

    let probe_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": { "name": "maint_extensions", "arguments": { "action": "probe_custom_markers" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert!(probe_res.as_ref().and_then(|v| v.get("result")).is_some());
}

#[test]
fn mcp_v2025_protocol_negotiation_validation_and_parity_work() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    // Stateless MCP 2026-07-28: server/discover replaces initialize, and unsupported legacy stateful methods return -32601.
    let discover_latest = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        discover_latest
            .as_ref()
            .and_then(|v| v.pointer("/result/supportedVersions/0"))
            .and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert_eq!(
        discover_latest
            .as_ref()
            .and_then(|v| v.pointer("/result/resultType"))
            .and_then(Value::as_str),
        Some("complete")
    );
    assert!(
        discover_latest
            .as_ref()
            .and_then(|v| v.pointer("/result/capabilities"))
            .is_some()
    );
    assert!(
        discover_latest
            .as_ref()
            .and_then(|v| v.pointer("/result/_meta/io.modelcontextprotocol~1serverInfo/name"))
            .and_then(Value::as_str)
            .is_some()
    );

    let init_rejected = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        init_rejected
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32601)
    );
    let set_level_rejected = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":3,"method":"logging/setLevel","params":{"level":"warning"}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        set_level_rejected
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32601)
    );

    // resources/templates/list and parameterized template read
    let tmpl = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}),
        &home,
        &out_dir,
    );
    assert!(
        tmpl.as_ref()
            .and_then(|v| v.pointer("/result/resourceTemplates"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    );

    let logs_tmpl = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"maint://reports/logs?hours=24"}}),
        &home,
        &out_dir,
    );
    assert!(
        logs_tmpl
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some()
    );

    // resources/subscribe rejects unknown URI with -32602
    let bad_sub = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"maint://nonexistent/foo"}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        bad_sub
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    // Typed -32602 validation rejects wrong parameter types
    let bad_type = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"maint_observe","arguments":{"action":"audit","noWsl":"yes"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        bad_type
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    let bad_prompt = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"maint_routine_checkup","arguments":{"scope":"Bogus"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        bad_prompt
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    // maint_telemetry(section="all") always contains ok=true matching outputSchema
    let rep_all = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"maint_telemetry","arguments":{"kind":"logs","section":"all"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        rep_all
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Core profile includes maint_remediate with symmetric plan / rollback_plan actions
    let core_tools = handle_jsonrpc_value_with_profile(
        &json!({"jsonrpc":"2.0","id":11,"method":"tools/list"}),
        &home,
        &out_dir,
        Some(McpExposureProfile::Core),
    );
    assert!(
        core_tools
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_remediate"))
                    .and_then(|t| t.pointer("/inputSchema/properties/action/enum"))
                    .and_then(Value::as_array)
                    .is_some_and(|e| e.iter().any(|v| v.as_str() == Some("rollback_plan")))
                    && arr
                        .iter()
                        .all(|t| t.get("title").and_then(Value::as_str).is_some())
            })
    );

    // CLI-parity tools: maint_control_plane(daemon.reload), maint_observe(inspect, token_ledger)
    let reload_dry = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"maint_control_plane","arguments":{"action":"daemon.reload"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        reload_dry
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/dryRun"))
            .and_then(Value::as_bool),
        Some(true)
    );
    let ledger_res = handle_jsonrpc_value_with_profile(
        &json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"maint_observe","arguments":{"action":"inspect","target":"token_ledger"}}}),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        ledger_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Disable mutations and telemetry_digest: schemas narrow and telemetry resources disappear cleanly
    let mut pol = Policy::load_from_main_dir(&home).unwrap_or_default();
    pol.mcp.expose_mutation_tools = false;
    assert!(
        write_atomic_utf8(
            &home.join("config").join("policy.json"),
            &maint_core::to_pretty_json(&pol).unwrap_or_default()
        )
        .is_ok()
    );
    let mut lp = maint_core::config::LoggingPolicy::load_or_default(&home);
    lp.telemetry_digest.enabled = false;
    assert!(
        write_atomic_utf8(
            &home.join("config").join("logging-policy.json"),
            &maint_core::to_pretty_json(&lp).unwrap_or_default()
        )
        .is_ok()
    );
    let _ = std::fs::remove_file(home.join("config").join("logging-policy.local.json"));
    let _ = maint_core::config_plane::global_config_plane_pool().force_reload(&home);

    let ro_tools = handle_jsonrpc_value_with_profile(
        &json!({"jsonrpc":"2.0","id":14,"method":"tools/list"}),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let cfg_tool = ro_tools
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some("maint_control_plane"))
        });
    assert_eq!(
        cfg_tool
            .and_then(|t| t.pointer("/annotations/readOnlyHint"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        cfg_tool
            .and_then(|t| t.pointer("/inputSchema/properties/action/enum"))
            .and_then(Value::as_array)
            .is_some_and(|e| !e.iter().any(|v| v.as_str() == Some("config.patch")))
    );

    let res_list = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":15,"method":"resources/list"}),
        &home,
        &out_dir,
    );
    assert!(
        res_list
            .as_ref()
            .and_then(|v| v.pointer("/result/resources"))
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.iter().any(|r| {
                r.get("uri")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.starts_with("maint://telemetry/"))
            }))
    );

    let digest_disabled = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"maint_telemetry","arguments":{"kind":"digest"}}}),
        &home,
        &out_dir,
    );
    assert_eq!(
        digest_disabled
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn mcp_session_lifecycle_customization_and_opt_in_roundtrip() {
    let dir = tempfile::TempDir::new().ok();
    let Some(dir) = dir else {
        return;
    };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let _ = std::fs::create_dir_all(home.join("config"));
    let _ = std::fs::create_dir_all(&out_dir);

    let mut base = Policy::default();
    base.mcp.expose_mutation_tools = true;
    base.mcp.default_dry_run = true;
    base.protected_prefixes = Vec::new();
    let mock_ag = dir.path().join("mock_antigravity");
    let mock_cx = dir.path().join("mock_codex");
    let _ = std::fs::create_dir_all(&mock_ag);
    let _ = std::fs::create_dir_all(&mock_cx);
    base.agent_adapters = vec![
        maint_core::config::AgentAdapterSpec {
            id: "antigravity".to_owned(),
            label: "Antigravity".to_owned(),
            enabled: true,
            store_paths: vec![mock_ag.display().to_string()],
            ..Default::default()
        },
        maint_core::config::AgentAdapterSpec {
            id: "codex".to_owned(),
            label: "Codex".to_owned(),
            enabled: true,
            store_paths: vec![mock_cx.display().to_string()],
            ..Default::default()
        },
    ];
    let _ = write_atomic_utf8(
        &home.join("config").join("policy.json"),
        &maint_core::to_pretty_json(&base).unwrap_or_default(),
    );
    let _ = maint_core::pool::global_policy_pool().force_reload(&home);

    // 1. Default opt-in state is disabled_readonly; auto lifecycle skips cleanly.
    let status_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": { "name": "maint_extensions", "arguments": { "action": "get_session_lifecycle" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        status_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/detectedPreset"))
            .and_then(Value::as_str),
        Some("disabled_readonly")
    );
    assert_eq!(
        status_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/autoLifecycle/enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let skipped_tick = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "maint_remediate",
                "arguments": {
                    "action": "distill",
                    "lifecycleAuto": true,
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        skipped_tick
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/skipped"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        skipped_tick
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/status"))
            .and_then(Value::as_str),
        Some("SKIPPED_DISABLED")
    );

    // 2. list_session_presets returns all 4 presets.
    let presets_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": { "name": "maint_extensions", "arguments": { "action": "list_session_presets" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        presets_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/presets"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(4)
    );

    // 3. apply_session_preset("balanced_hygiene") + partial set_session_lifecycle preserves sibling fields.
    let apply_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "apply_session_preset",
                    "preset": "balanced_hygiene",
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        apply_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        apply_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/detectedPreset"))
            .and_then(Value::as_str),
        Some("balanced_hygiene")
    );

    let patch_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "set_session_lifecycle",
                    "dryRun": false,
                    "approve": true,
                    "sessionPolicy": {
                        "interval_hours": 6.0,
                        "target_agents": ["antigravity", "codex"]
                    }
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        patch_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/sessionGovernance/auto_lifecycle/auto_l2_quarantine_clean"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        patch_res
            .as_ref()
            .and_then(|v| v.pointer(
                "/result/structuredContent/sessionGovernance/auto_lifecycle/interval_hours"
            ))
            .and_then(Value::as_f64),
        Some(6.0)
    );

    // 4. upsert_adapter_rule preserves sibling discovered adapters and overlays rules cleanly; remove_adapter_rule cleans up.
    let upsert_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 106,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "upsert_adapter_rule",
                    "adapterId": "antigravity",
                    "ruleId": "ag_temp_rule",
                    "dryRun": false,
                    "approve": true,
                    "ruleOverride": { "min_age_days": 14, "safe_auto": true },
                    "extraRule": {
                        "id": "ag_temp_rule",
                        "title": "Test Temp Session Artifact",
                        "scope": "brain_session",
                        "rel_globs": ["*.tmp"],
                        "min_age_days": 14,
                        "min_bytes": 1024,
                        "action_kind": "QuarantineClean",
                        "safe_auto": true
                    }
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        upsert_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        upsert_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/effectiveAdapters"))
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.len() > 1)
    );

    let remove_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 107,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "remove_adapter_rule",
                    "adapterId": "antigravity",
                    "ruleId": "ag_temp_rule",
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        remove_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // 5. T0 preview_session_lifecycle + resource maint://analytics/session-lifecycle both succeed.
    let preview_res = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 108,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "preview_session_lifecycle",
                    "agents": ["antigravity"],
                    "includeL1Compact": true
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        preview_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/dryRun"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        preview_res
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let res_read = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 109,
            "method": "resources/read",
            "params": { "uri": "maint://analytics/session-lifecycle" }
        }),
        &home,
        &out_dir,
    );
    assert!(
        res_read
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("\"balanced_hygiene\""))
    );

    // 6. SubAgent GC customization (get_subagent_gc, set_subagent_gc, preview_subagent_gc)
    let sg_get = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 110,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": { "action": "get_subagent_gc" }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        sg_get
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/subagentGc/enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let sg_set = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 111,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "set_subagent_gc",
                    "dryRun": false,
                    "approve": true,
                    "subagentGcPolicy": {
                        "enabled": true,
                        "mode": "quarantine_after_distill",
                        "preserve_high_signal_above": 80,
                        "compact_analytics_dbs": true
                    }
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        sg_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let sg_prev = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 112,
            "method": "tools/call",
            "params": {
                "name": "maint_extensions",
                "arguments": {
                    "action": "preview_subagent_gc",
                    "subagentGcMode": "trim_artifacts",
                    "agents": ["codex"]
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        sg_prev
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/subagentGcMode"))
            .and_then(Value::as_str),
        Some("trim_artifacts")
    );
}

#[test]
fn mcp_v2_ui_resources_templates_and_discovery_work() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let res_list = handle_jsonrpc_value(
        &json!({ "jsonrpc": "2.0", "id": 201, "method": "resources/list" }),
        &home,
        &out_dir,
    );
    let uris: Vec<&str> = res_list
        .as_ref()
        .and_then(|v| v.pointer("/result/resources"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("uri").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    for required in [
        "maint://runtime/daemons",
        "maint://reports/memory-file-cache",
        "maint://reports/storage-reclaim",
        "maint://reports/audit-history",
    ] {
        assert!(uris.contains(&required), "missing resource {required}");
    }
    #[cfg(feature = "telemetry-digest")]
    assert!(uris.contains(&"maint://telemetry/endpoints"));

    let tmpl_list = handle_jsonrpc_value(
        &json!({ "jsonrpc": "2.0", "id": 202, "method": "resources/templates/list" }),
        &home,
        &out_dir,
    );
    let tmpl_uris: Vec<&str> = tmpl_list
        .as_ref()
        .and_then(|v| v.pointer("/result/resourceTemplates"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("uriTemplate").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert!(tmpl_uris.contains(&"maint://reports/memory-file-cache{?hours}"));
    #[cfg(feature = "telemetry-digest")]
    assert!(tmpl_uris.contains(&"maint://telemetry/series{?window,bucket,domain}"));

    for uri in [
        "maint://runtime/daemons",
        "maint://reports/audit-history",
        "maint://reports/memory-file-cache?hours=24",
        "maint://reports/storage-reclaim",
    ] {
        let r = handle_jsonrpc_value(
            &json!({ "jsonrpc": "2.0", "id": 203, "method": "resources/read", "params": { "uri": uri } }),
            &home,
            &out_dir,
        );
        assert!(
            r.as_ref()
                .and_then(|v| v.pointer("/result/contents/0/text"))
                .and_then(Value::as_str)
                .is_some(),
            "failed to read resource {uri}: {r:?}"
        );
    }

    #[cfg(feature = "telemetry-digest")]
    {
        let token_path = OutPaths::new(&out_dir).telemetry_push_token_file();
        if let Some(parent) = token_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = write_atomic_utf8(&token_path, "secret-token-must-not-leak\n");
        let ep_res = handle_jsonrpc_value(
            &json!({ "jsonrpc": "2.0", "id": 204, "method": "resources/read", "params": { "uri": "maint://telemetry/endpoints" } }),
            &home,
            &out_dir,
        );
        let ep_txt = ep_res
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(ep_txt.contains("\"auth\"") && ep_txt.contains("\"routes\""));
        assert!(!ep_txt.contains("secret-token-must-not-leak"));

        let series_res = handle_jsonrpc_value(
            &json!({ "jsonrpc": "2.0", "id": 205, "method": "resources/read", "params": { "uri": "maint://telemetry/series?domain=storage_reclaim" } }),
            &home,
            &out_dir,
        );
        let series_json: Value = series_res
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let series = series_json
            .get("series")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(!series.is_empty());
        assert!(
            series
                .iter()
                .all(|c| c.get("domain").and_then(Value::as_str) == Some("storage_reclaim"))
        );
    }

    let cap = maint_ops::agent_ops::build_capabilities_payload(&home, &out_dir);
    assert!(cap.get("openBus").is_some());

    let list_mut = handle_jsonrpc_value_with_profile(
        &json!({ "jsonrpc": "2.0", "id": 301, "method": "tools/list" }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let tool_names: Vec<&str> = list_mut
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert!(!tool_names.contains(&"maint_tasks_status"));
    assert!(tool_names.contains(&"maint_observe"));
    assert!(tool_names.contains(&"maint_control_plane"));

    let dry_reg = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": {
                    "action": "tasks.register",
                    "dryRun": true,
                    "task": {
                        "id": "unit_probe",
                        "task_path": "\\Maint-UnitProbe",
                        "description": "Probe",
                        "target_binary": "cmd.exe",
                        "arguments": "/c exit 0",
                        "trigger_kind": "interval",
                        "repetition_interval_iso": "PT15M"
                    }
                }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        dry_reg
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/dryRun"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        dry_reg
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/tasks/0/id"))
            .and_then(Value::as_str),
        Some("unit_probe")
    );

    let log_dir = OutPaths::new(&out_dir).logs_dir();
    let _ = std::fs::create_dir_all(&log_dir);
    let log_ts = maint_core::UtcTimestamp::now().to_iso_z();
    let _ = std::fs::write(
        log_dir.join("maintenance.jsonl"),
        format!(
            "{{\"ts\":\"{log_ts}\",\"level\":\"ERROR\",\"sev\":17,\"component\":\"maintd-sys\",\"event\":\"bridge_err\",\"opId\":\"op-l1\",\"traceId\":\"tr-mcp-1\",\"domain\":\"NET\",\"sigId\":\"NET-12345678\",\"suppressedCount\":2,\"message\":\"err\"}}\n"
        ),
    );
    let lh = handle_jsonrpc_value(
        &json!({ "jsonrpc": "2.0", "id": 310, "method": "resources/read", "params": { "uri": "maint://logs/health" } }),
        &home,
        &out_dir,
    );
    assert!(
        lh.as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("\"logHealth\""))
    );

    let l_trace = handle_jsonrpc_value(
        &json!({ "jsonrpc": "2.0", "id": 311, "method": "resources/read", "params": { "uri": "maint://reports/logs?traceId=tr-mcp-1" } }),
        &home,
        &out_dir,
    );
    assert!(
        l_trace
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("ERROR_ACTIVE") && s.contains("opTrace"))
    );

    let l_health_tool = handle_jsonrpc_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 312,
            "method": "tools/call",
            "params": {
                "name": "maint_telemetry",
                "arguments": { "kind": "logs", "section": "health" }
            }
        }),
        &home,
        &out_dir,
    );
    assert_eq!(
        l_health_tool
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        l_health_tool
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/logHealth"))
            .is_some()
    );
}

#[test]
fn mcp_all_tools_declare_output_schema_resource_links_and_kind_section_errors() {
    let Ok(dir) = tempfile::TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let _ = std::fs::create_dir_all(home.join("config"));
    let _ = std::fs::create_dir_all(&out_dir);
    let mut pol = Policy::default();
    pol.mcp.expose_mutation_tools = true;
    assert!(
        write_atomic_utf8(
            &home.join("config").join("policy.json"),
            &maint_core::to_pretty_json(&pol).unwrap_or_default()
        )
        .is_ok()
    );
    let mut lp = maint_core::config::LoggingPolicy::default();
    lp.telemetry_digest.enabled = true;
    assert!(
        write_atomic_utf8(
            &home.join("config").join("logging-policy.json"),
            &maint_core::to_pretty_json(&lp).unwrap_or_default()
        )
        .is_ok()
    );

    let discover = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        discover
            .as_ref()
            .and_then(|v| v
                .pointer("/result/_meta/io.modelcontextprotocol~1serverInfo/_meta/binaryStale"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let list = handle_jsonrpc_value_with_profile(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let tools = list
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), 6);
    for t in &tools {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("?");
        assert!(
            t.get("outputSchema").is_some(),
            "{name} missing outputSchema"
        );
        assert!(t.get("annotations").is_some(), "{name} missing annotations");
    }

    // Cross-kind invalid section returns -32602 with valid sections hint
    let bad = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "maint_telemetry",
                "arguments": { "kind": "sessions", "section": "kpis" }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        bad.as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );
    assert!(
        bad.as_ref()
            .and_then(|v| v.pointer("/error/message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("valid sections:"))
    );

    // digest(insights) returns ResourceLink alongside text
    let dig = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "maint_telemetry",
                "arguments": { "kind": "digest", "section": "insights" }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let content = dig
        .as_ref()
        .and_then(|v| v.pointer("/result/content"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(content.iter().any(
        |c| c.get("type").and_then(Value::as_str) == Some("resource_link")
            && c.get("uri").and_then(Value::as_str) == Some("maint://telemetry/snapshot")
    ));
}

#[test]
fn mcp_cluster_ssot_parity_and_bounded_stdio_line() {
    let Ok(dir) = tempfile::TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let out_dir = dir.path().join("out");
    let _ = std::fs::create_dir_all(home.join("config"));
    let _ = std::fs::create_dir_all(&out_dir);
    let mut pol = Policy::default();
    pol.mcp.expose_mutation_tools = true;
    assert!(
        write_atomic_utf8(
            &home.join("config").join("policy.json"),
            &maint_core::to_pretty_json(&pol).unwrap_or_default()
        )
        .is_ok()
    );

    let list = handle_jsonrpc_value_with_profile(
        &json!({ "jsonrpc": "2.0", "id": 100, "method": "tools/list" }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let tools = list
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), maint_protocol::MCP_TOOL_CATALOG.len());
    for t in &tools {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
        let expected_cluster = maint_protocol::mcp_tool_cluster(name).map(|c| c.as_str());
        assert_eq!(
            t.pointer("/_meta/cluster").and_then(Value::as_str),
            expected_cluster,
            "cluster mismatch for {name}"
        );
        assert_eq!(
            t.get("outputSchema").cloned(),
            Some(maint_protocol::canonical_tool_output_schema(name)),
            "outputSchema mismatch for {name}"
        );
    }

    let catalog = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "resources/read",
            "params": { "uri": "maint://protocol/catalog" }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    let cat_txt = catalog
        .as_ref()
        .and_then(|v| v.pointer("/result/contents/0/text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let cat_val: Value = serde_json::from_str(cat_txt).unwrap_or(Value::Null);
    assert_eq!(
        cat_val
            .get("clusters")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(6)
    );

    let bad_zone = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": { "name": "maint_storage_policy", "arguments": { "action": "unregister_rule" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        bad_zone
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    // Stripped legacy probe_candidate / net.tz_probe on non-Observe clusters reject cleanly with -32602
    let bad_storage_probe = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 112,
            "method": "tools/call",
            "params": { "name": "maint_storage_policy", "arguments": { "action": "probe_candidate", "path": home.display().to_string() } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        bad_storage_probe
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );
    let bad_net_probe = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 113,
            "method": "tools/call",
            "params": { "name": "maint_control_plane", "arguments": { "action": "net.tz_probe" } }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Full),
    );
    assert_eq!(
        bad_net_probe
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    // v1.14.2 progressive disclosure (`cluster` + `compact`) & orthogonal `Observe` routes on `maint_observe`
    let obs_compact = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/list",
            "params": { "cluster": "observe", "compact": true }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Standard),
    );
    let obs_tools = obs_compact
        .as_ref()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    assert_eq!(obs_tools.len(), 1);
    assert!(obs_tools.iter().all(|t| {
        t.get("inputSchema") == Some(&json!({ "type": "object" }))
            && t.pointer("/_meta/compactSchema").and_then(Value::as_bool) == Some(true)
            && t.get("outputSchema").is_none()
    }));

    let probe_obs = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "maint_observe",
                "arguments": { "action": "inspect", "target": "probe_candidate", "path": home.display().to_string() }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Standard),
    );
    assert_eq!(
        probe_obs
            .as_ref()
            .and_then(|v| v.pointer("/result/isError"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let autogc_obs = handle_jsonrpc_value_with_profile(
        &json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "maint_observe",
                "arguments": { "action": "inspect", "target": "storage_reclaim", "limit": 3 }
            }
        }),
        &home,
        &out_dir,
        Some(McpExposureProfile::Standard),
    );
    assert_eq!(
        autogc_obs
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );
}
