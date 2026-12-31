//! Wave 0 contract tests: MCP `$defs` roundtrip parity, 8-target config SSOT parity,
//! and `OPERATION_REGISTRY` target alignment across Stdio MCP and Open Bus.

use maint_core::ExecutionContext;
use maint_observe::facade::{ConfigReadView, ConfigTargetKind, read_config_slice_payload};
use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
use maint_protocol::operation_ir::lookup_operation_by_name;
use serde_json::{Value, json};
use std::path::Path;

fn call_mcp(dir: &Path, name: &str, arguments: Value) -> Value {
    handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
                "name": name,
                "arguments": arguments
            }
        }),
        dir,
        dir,
        Some(McpExposureProfile::Full),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}

fn require_ok(label: &str, resp: &Value) -> Result<(), String> {
    if resp["result"]["isError"] != Value::Bool(false) {
        return Err(format!("{label} failed: {resp}"));
    }
    Ok(())
}

#[test]
fn open_bus_and_ops_share_all_eight_config_targets() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let out = home.join("out");
    std::fs::create_dir_all(home.join("config"))?;
    std::fs::create_dir_all(&out)?;

    if ConfigTargetKind::ALL.len() != 8 {
        return Err(format!(
            "expected 8 config targets, got {}",
            ConfigTargetKind::ALL.len()
        )
        .into());
    }
    for target in ConfigTargetKind::ALL {
        let slice = read_config_slice_payload(
            home,
            &out,
            Some(target.id()),
            None,
            None,
            ConfigReadView::Effective,
        )?;
        if slice["ok"] != Value::Bool(true)
            || slice["target"] != Value::String(target.id().to_owned())
        {
            return Err(format!("failed slice for {}: {slice}", target.id()).into());
        }
    }
    Ok(())
}

#[test]
fn mcp_storage_policy_defs_roundtrip_dry_run_against_handlers()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    std::fs::create_dir_all(home.join("config"))?;
    std::fs::write(
        home.join("config/policy.json"),
        serde_json::to_string(&maint_core::Policy::default())?,
    )?;

    // 1. StorageGovPolicy canonical camelCase keys
    let gov = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "set_governance_policy",
            "dryRun": true,
            "governancePolicy": {
                "codeRoots": [],
                "protectedPrefixes": ["/etc"]
            }
        }),
    );
    require_ok("set_governance_policy", &gov)?;

    // 2. ReclaimPolicy canonical snake_case keys
    let rec = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "set_reclaim_policy",
            "dryRun": true,
            "reclaimPolicy": {
                "auto_safe_tier1": false,
                "watermark_mode": "gb"
            }
        }),
    );
    require_ok("set_reclaim_policy", &rec)?;

    // 3. WslPolicy canonical keys
    let wsl = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "set_wsl_policy",
            "dryRun": true,
            "wslPolicy": {
                "includeInClean": false,
                "includeInAutogc": false,
                "keepVscVersions": 2,
                "keepNvmVersions": 2
            }
        }),
    );
    require_ok("set_wsl_policy", &wsl)?;

    // 4. RecognitionZone canonical keys
    let zone = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "register_zone",
            "dryRun": true,
            "zone": {
                "id": "custom_contract_zone",
                "label": "Contract Zone",
                "ttlHours": 12.0,
                "enabled": true
            }
        }),
    );
    require_ok("register_zone", &zone)?;

    // 5. RecognitionRule canonical keys
    let rule = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "register_rule",
            "dryRun": true,
            "rule": {
                "id": "custom_contract_rule",
                "zoneId": "caches_blindspot",
                "name": "Contract Rule",
                "matcher": { "kind": "dir_size" },
                "enabled": true
            }
        }),
    );
    require_ok("register_rule", &rule)?;

    // 6. ReclaimRule canonical keys
    let rrule = call_mcp(
        home,
        "maint_storage_policy",
        json!({
            "action": "register_reclaim_path",
            "dryRun": true,
            "reclaimRule": {
                "id": "custom_reclaim_rule",
                "zoneId": "caches_blindspot",
                "category": "CustomAutoGc",
                "title": "Contract Reclaim",
                "matcher": { "kind": "dir_size" },
                "enabled": true
            }
        }),
    );
    require_ok("register_reclaim_path", &rrule)?;

    // 7. Stdio inspect logs_health and telemetry_discovery parity with OPERATION_REGISTRY
    let lh = call_mcp(
        home,
        "maint_observe",
        json!({ "action": "inspect", "target": "logs_health" }),
    );
    require_ok("logs_health", &lh)?;

    let td = call_mcp(
        home,
        "maint_observe",
        json!({ "action": "inspect", "target": "telemetry_discovery" }),
    );
    require_ok("telemetry_discovery", &td)?;

    if lookup_operation_by_name("observe.net_verify").and_then(|d| d.mcp_target) != Some("net") {
        return Err("observe.net_verify target mismatch".into());
    }
    if lookup_operation_by_name("control.zones.probe").and_then(|d| d.mcp_target)
        != Some("probe_candidate")
    {
        return Err("control.zones.probe target mismatch".into());
    }
    if lookup_operation_by_name("control.governance.repair_ledger").is_none() {
        return Err("control.governance.repair_ledger missing".into());
    }
    Ok(())
}
