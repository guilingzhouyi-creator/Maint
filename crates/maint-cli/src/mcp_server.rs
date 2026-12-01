use crate::agent_ops::{build_capabilities_payload, build_daemon_status_payload};
use crate::dispatch_admin::resolve_setup_dir;
use crate::ops_tasks::run_tasks_status;
use crate::ops_verify::{run_verify_prod, VerifyProdOpts};
use crate::plan_engine::{
    apply_plan_file, build_plan_from_scan, rollback_plan_file, CliPlanTarget,
};
use maint_analytics::audit::{run_audit, AuditOpts, AuditScope};
use maint_analytics::context_telemetry::invoke_context_audit;
use maint_analytics::gc::build_maint_gc_trend_report;
use maint_analytics::logs::{get_maint_log_analytics, LogFilterOpts};
use maint_analytics::memcache::build_maint_mem_cache_report;
use maint_core::config::Policy;
use maint_core::sync::write_atomic_utf8;
use maint_win32::doh::verify_ports_contract;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_defs() -> Value {
    json!([
        {
            "name": "maint_capabilities",
            "description": "Probe host hardware, volumes, WSL distros, GPU/NVML, proxy stack, and rule catalogs (T0 read-only).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "maint_audit",
            "description": "Run structured hardware/OS/network/security/agent audit and return verdict + triage.nextActions (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["Quick", "Full", "Security", "Network", "Context"] },
                    "noWsl": { "type": "boolean" },
                    "includeContext": { "type": "boolean" }
                }
            }
        },
        {
            "name": "maint_plan",
            "description": "Build a fingerprinted, 30m-TTL remediation plan JSON file from dry-run scans (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": ["clean", "autogc", "dedup", "all"] },
                    "categories": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "maint_apply_plan",
            "description": "Apply a validated plan via quarantine or LZX compression (T1 safe, requires approve=true to mutate).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "planPath": { "type": "string" },
                    "approve": { "type": "boolean" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["planPath"]
            }
        },
        {
            "name": "maint_rollback_plan",
            "description": "Restore items from a plan's rollback manifest (T1 safe).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "planPath": { "type": "string" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["planPath"]
            }
        },
        {
            "name": "maint_daemon_status",
            "description": "Inspect High/Medium resident daemon state snapshots and mutex liveness (T0 read-only).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "maint_reports",
            "description": "Generate structured analytics report (logs | memcache | gc).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["logs", "memcache", "gc"] },
                    "hours": { "type": "integer" }
                },
                "required": ["kind"]
            }
        },
        {
            "name": "maint_dedup",
            "description": "Read-only 3-stage duplicate file finder (Size -> 4KB Edge -> Full SHA-256) respecting protected paths (T0 dry-run).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "minKb": { "type": "integer" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "maint_changelog_preview",
            "description": "Inspect Conventional Commits since previous tag, recommended SemVer bump, and rendered CHANGELOG preview (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since": { "type": "string" },
                    "to": { "type": "string" }
                }
            }
        },
        {
            "name": "maint_context",
            "description": "Collect multi-assistant context health, transcript/ledger metrics, and handoff telemetry (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "forceRefresh": { "type": "boolean" }
                }
            }
        },
        {
            "name": "maint_net_verify",
            "description": "Validate port-band allocation, WinNAT excluded ranges, PortProxy, and DoH DNS configuration (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "setupDir": { "type": "string" }
                }
            }
        },
        {
            "name": "maint_tasks_status",
            "description": "Inspect windowless Scheduled Task catalog including Elevated/Limited visibility and editability (T0 read-only).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "maint_verify_prod",
            "description": "Verify production home PE32+ zero-debug headers, VersionInfo, manifest/CHANGELOG parity, and daemon health (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expectDaemons": { "type": "boolean" },
                    "expectNetworkProxy": { "type": "boolean" }
                }
            }
        },
        {
            "name": "maint_releases",
            "description": "Inspect deployed rollout history ledger (`deployments.jsonl`) or read a specific version's objective change & optimization dossier (T0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "show"] },
                    "version": { "type": "string" }
                }
            }
        }
    ])
}

fn dispatch_tool_call(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, (i64, String)> {
    match name {
        "maint_capabilities" => Ok(build_capabilities_payload(main_dir, out_dir)),
        "maint_daemon_status" => Ok(build_daemon_status_payload(main_dir, out_dir)),
        "maint_audit" => {
            let scope = match args.get("scope").and_then(Value::as_str).unwrap_or("Quick") {
                "Full" => AuditScope::Full,
                "Security" => AuditScope::Security,
                "Network" => AuditScope::Network,
                "Context" => AuditScope::Context,
                _ => AuditScope::Quick,
            };
            let no_wsl = args.get("noWsl").and_then(Value::as_bool).unwrap_or(true);
            let include_context = args
                .get("includeContext")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let res = run_audit(&AuditOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                scope,
                no_wsl,
                quiet: true,
                agent_summary: true,
                include_context,
                all_zones: false,
            })
            .map_err(|e| (-32000, e.to_string()))?;
            serde_json::from_str::<Value>(&res.agent_summary_json)
                .map_err(|e| (-32000, e.to_string()))
        }
        "maint_plan" => {
            let tgt = match args
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("clean")
            {
                "autogc" => CliPlanTarget::Autogc,
                "dedup" => CliPlanTarget::Dedup,
                "all" => CliPlanTarget::All,
                _ => CliPlanTarget::Clean,
            };
            let cats: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let plan = build_plan_from_scan(main_dir, out_dir, tgt, &cats, 7)
                .map_err(|e| (-32000, e.to_string()))?;
            let saved = out_dir.join("plans").join(format!("{}.json", plan.plan_id));
            let text = serde_json::to_string_pretty(&plan).map_err(|e| (-32000, e.to_string()))?;
            write_atomic_utf8(&saved, &format!("{text}\n")).map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({ "ok": true, "planPath": saved.display().to_string(), "plan": plan }))
        }
        "maint_apply_plan" => {
            let plan_path = args
                .get("planPath")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing planPath".to_owned()))?;
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
            apply_plan_file(Path::new(plan_path), out_dir, dry_run, approve)
                .map_err(|e| (-32000, e.to_string()))
        }
        "maint_rollback_plan" => {
            let plan_path = args
                .get("planPath")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing planPath".to_owned()))?;
            let dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
            rollback_plan_file(Path::new(plan_path), out_dir, dry_run)
                .map_err(|e| (-32000, e.to_string()))
        }
        "maint_reports" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing kind".to_owned()))?;
            let hours = args.get("hours").and_then(Value::as_i64).unwrap_or(24);
            match kind {
                "logs" => {
                    let an = get_maint_log_analytics(
                        Some(out_dir),
                        main_dir,
                        &LogFilterOpts {
                            hours,
                            ..Default::default()
                        },
                    )
                    .map_err(|e| (-32000, e.to_string()))?;
                    serde_json::to_value(an).map_err(|e| (-32000, e.to_string()))
                }
                "memcache" => {
                    let built = build_maint_mem_cache_report(out_dir, main_dir, hours, None)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "ok": true, "summary": built.analytics.summary }))
                }
                "gc" => {
                    let built = build_maint_gc_trend_report(out_dir, main_dir, false)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "ok": true, "summary": built.analytics.summary }))
                }
                _ => Err((-32602, format!("unknown report kind `{kind}`"))),
            }
        }
        "maint_dedup" => {
            let raw_path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing path".to_owned()))?;
            let min_kb = args.get("minKb").and_then(Value::as_u64).unwrap_or(64);
            let pol = maint_core::config::Policy::load_from_main_dir(main_dir).unwrap_or_default();
            let rep = maint_analytics::dedup::run_dedup(
                &pol,
                &maint_analytics::dedup::DedupOpts {
                    root: Path::new(raw_path).to_path_buf(),
                    min_kb,
                    refs_clone: false,
                    dry_run: true,
                },
            )
            .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| (-32000, e.to_string()))
        }
        "maint_changelog_preview" => {
            let root = crate::ops_changelog::resolve_changelog_repo_root()
                .map_err(|e| (-32000, e.to_string()))?;
            let since = args.get("since").and_then(Value::as_str);
            let to = args.get("to").and_then(Value::as_str).unwrap_or("HEAD");
            let rep = crate::ops_changelog::run_changelog_preview(&root, since, to)
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| (-32000, e.to_string()))
        }
        "maint_context" => {
            let force_refresh = args
                .get("forceRefresh")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pol = Policy::load_from_main_dir(main_dir).map_err(|e| (-32000, e.to_string()))?;
            let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
            let built = invoke_context_audit(&home, out_dir, main_dir, &pol, force_refresh, "mcp")
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::from_str::<Value>(&built.agent_summary_json)
                .map_err(|e| (-32000, e.to_string()))
        }
        "maint_net_verify" => {
            let pol = Policy::load_from_main_dir(main_dir).ok();
            let cli_dir = args
                .get("setupDir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let sdir = resolve_setup_dir(cli_dir, pol.as_ref());
            let rep = verify_ports_contract(&sdir).map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| (-32000, e.to_string()))
        }
        "maint_tasks_status" => {
            let pol = Policy::load_from_main_dir(main_dir).unwrap_or_default();
            let rep =
                run_tasks_status(main_dir, &pol, true).map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| (-32000, e.to_string()))
        }
        "maint_verify_prod" => {
            let expect_daemons = args
                .get("expectDaemons")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let expect_network_proxy = args
                .get("expectNetworkProxy")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rep = run_verify_prod(&VerifyProdOpts {
                main_dir: main_dir.to_path_buf(),
                out_dir_override: Some(out_dir.to_path_buf()),
                expect_daemons,
                expect_network_proxy,
                allow_legacy_shims: false,
            })
            .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| (-32000, e.to_string()))
        }
        "maint_releases" => {
            let act = args.get("action").and_then(Value::as_str).unwrap_or("list");
            match act {
                "show" => {
                    let ver = args.get("version").and_then(Value::as_str);
                    crate::ops_deploy::run_releases_show(main_dir, ver)
                        .map_err(|e| (-32000, e.to_string()))
                }
                _ => crate::ops_deploy::run_releases_list(main_dir, out_dir)
                    .map_err(|e| (-32000, e.to_string())),
            }
        }
        _ => Err((-32601, format!("unknown tool `{name}`"))),
    }
}

/// Handle a single decoded JSON-RPC 2.0 request/notification value. Returns `None` for notifications.
pub(crate) fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id_opt = req.get("id").cloned();
    let is_notif = id_opt.is_none() || id_opt.as_ref().is_some_and(Value::is_null);

    if is_notif && method.starts_with("notifications/") {
        return None;
    }
    let id = id_opt.unwrap_or(Value::Null);

    let resp = match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "pc-maintenance-rs",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_defs() })),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.name"));
            };
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool_call(name, args, main_dir, out_dir) {
                Ok(payload) => {
                    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": payload,
                            "isError": false,
                        }),
                    )
                }
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "" => rpc_err(id, -32600, "missing JSON-RPC method"),
        _ => rpc_err(id, -32601, &format!("method not found: {method}")),
    };
    Some(resp)
}

/// Cold-start synchronous stdio JSON-RPC 2.0 MCP loop exiting cleanly on EOF.
pub(crate) fn run_mcp_serve(main_dir: &Path, out_dir: &Path) -> anyhow::Result<i32> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let ln = line?;
        let trimmed = ln.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_jsonrpc_value(&req, main_dir, out_dir),
            Err(e) => Some(rpc_err(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(val) = resp {
            writeln!(out, "{}", serde_json::to_string(&val)?)?;
            out.flush()?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::capabilities::{build_capability_registry, init_maint_home, ProbeSnapshot};

    #[test]
    fn mcp_jsonrpc_initialize_list_and_capabilities_work_without_daemon() {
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

        let init_r = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            &home,
            &out_dir,
        );
        assert_eq!(
            init_r
                .as_ref()
                .and_then(|v| v.pointer("/result/serverInfo/name"))
                .and_then(Value::as_str),
            Some("pc-maintenance-rs")
        );

        let notif = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &home,
            &out_dir,
        );
        assert!(notif.is_none());

        let list_r = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &home,
            &out_dir,
        );
        let tools_len = list_r
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(tools_len, 14);

        let call_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "maint_capabilities", "arguments": {} }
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

        let unknown_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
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
    }
}
