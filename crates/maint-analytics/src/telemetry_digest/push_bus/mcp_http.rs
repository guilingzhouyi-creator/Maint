//! MCP 2025-11-25 Streamable HTTP (`POST /mcp`) handler for the Open Telemetry Bus.
//! Kept strictly T0 read-only and compatible with minimal daemon builds (`default-features = false`, zero SQLite).

use super::super::wire_standards::{
    build_otlp_logs_json, build_otlp_metrics_json, build_telemetry_asyncapi_3_0,
    build_telemetry_json_schema_2020_12, render_openmetrics_1_0,
};
use super::super::{build_telemetry_digest_report, DigestWindowQuery};
use super::http_router::build_open_bus_discovery_payload;
use maint_core::config::TelemetryDigestCfg;
use maint_core::sync::read_json_no_bom;
use maint_core::{
    bound_mcp_response_payload, build_mcp_protocol_catalog_payload, canonical_tool_output_schema,
    mcp_catalog_entry, mcp_ro_annotations as ro_annotations, now_iso_utc, redact_error_envelope,
    redact_text_cow, rpc_err, rpc_ok, validate_reports_kind_section, MaintErrorEnvelope, OutPaths,
    MAX_MCP_RESPONSE_BYTES, SUPPORTED_MCP_VERSIONS,
};
use serde_json::{json, Value};
use std::path::Path;

pub(super) struct McpHttpOutcome {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub session_id: String,
    pub is_notification: bool,
}

fn open_bus_tool_meta(name: &str) -> Value {
    if let Some(entry) = mcp_catalog_entry(name) {
        json!({
            "cluster": entry.cluster.as_str(),
            "tier": entry.tier,
            "minProfile": entry.min_profile,
            "transports": ["stdio", "http"],
        })
    } else {
        json!({ "transports": ["http"] })
    }
}

fn open_bus_tools_list() -> Value {
    json!([
        {
            "name": "maint_reports",
            "title": "Query Maint Headless Telemetry & Reports (Open Bus)",
            "description": "T0 read-only query across `digest`, `gc`, `memcache`, `logs`, and cached `sessions` reports, including OpenMetrics 1.0, OTLP JSON, and JSON Schema 2020-12.",
            "annotations": ro_annotations(),
            "_meta": open_bus_tool_meta("maint_reports"),
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["digest", "gc", "memcache", "logs", "sessions"] },
                    "section": { "type": "string", "default": "summary" },
                    "window": { "type": "string", "default": "rolling_7d" },
                    "hours": { "type": "integer", "default": 24 },
                    "limit": { "type": "integer", "default": 20 },
                    "domain": { "type": "string" },
                    "level": { "type": "string" },
                    "component": { "type": "string" },
                    "compact": { "type": "boolean", "default": true }
                }
            },
            "outputSchema": canonical_tool_output_schema("maint_reports")
        },
        {
            "name": "maint_inspect",
            "title": "Inspect Live Host Runtime & Token Analytics (Open Bus)",
            "description": "T0 read-only inspection of Open Bus discovery, Dual-IL daemon live state, host capabilities, logs health, and cached AI token ledger.",
            "annotations": ro_annotations(),
            "_meta": open_bus_tool_meta("maint_inspect"),
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": {
                        "type": "string",
                        "enum": ["telemetry_discovery", "daemons", "capabilities", "logs_health", "token_ledger"]
                    }
                }
            },
            "outputSchema": canonical_tool_output_schema("maint_inspect")
        },
        {
            "name": "maint_audit",
            "title": "Read or Execute Quick Host Audit (Open Bus)",
            "description": "Read latest cached audit verdict (`cachedOnly=true`, T0 read-only).",
            "annotations": ro_annotations(),
            "_meta": open_bus_tool_meta("maint_audit"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cachedOnly": { "type": "boolean", "default": true }
                }
            },
            "outputSchema": canonical_tool_output_schema("maint_audit")
        },
        {
            "name": "maint_config",
            "title": "Inspect Config Domains & Effective Slices (Open Bus T0)",
            "description": "T0 read-only inspection of Maint's consolidated config domains, physical ownership, IL boundary, and redacted effective settings (`domains` or `get`).",
            "annotations": ro_annotations(),
            "_meta": open_bus_tool_meta("maint_config"),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["domains", "get"] },
                    "domain": { "type": "string" },
                    "pointer": { "type": "string" }
                }
            },
            "outputSchema": canonical_tool_output_schema("maint_config")
        }
    ])
}

fn open_bus_resources_list() -> Value {
    json!([
        { "uri": "maint://protocol/catalog", "name": "protocol_catalog", "mimeType": "application/json" },
        { "uri": "maint://telemetry/discovery", "name": "telemetry_discovery", "mimeType": "application/json" },
        { "uri": "maint://telemetry/snapshot", "name": "telemetry_snapshot", "mimeType": "application/json" },
        { "uri": "maint://telemetry/openmetrics", "name": "telemetry_openmetrics", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" },
        { "uri": "maint://telemetry/otlp-metrics", "name": "telemetry_otlp", "mimeType": "application/json" },
        { "uri": "maint://telemetry/otlp-logs", "name": "telemetry_otlp_logs", "mimeType": "application/json" },
        { "uri": "maint://telemetry/schema", "name": "telemetry_schema", "mimeType": "application/schema+json" },
        { "uri": "maint://telemetry/asyncapi", "name": "telemetry_asyncapi", "mimeType": "application/yaml" },
        { "uri": "maint://runtime/daemons", "name": "runtime_daemons", "mimeType": "application/json" },
        { "uri": "maint://config/capabilities", "name": "capabilities", "mimeType": "application/json" },
        { "uri": "maint://config/domains", "name": "config_domains", "mimeType": "application/json" },
        { "uri": "maint://logs/health", "name": "logs_health", "mimeType": "application/json" },
        { "uri": "maint://reports/audit-latest", "name": "audit_latest", "mimeType": "application/json" }
    ])
}

fn open_bus_resource_templates_list() -> Value {
    json!([
        {
            "uriTemplate": "maint://telemetry/snapshot{?window,bucket,hours}",
            "name": "telemetry_snapshot_window",
            "mimeType": "application/json"
        },
        {
            "uriTemplate": "maint://reports/logs{?hours,level,component}",
            "name": "reports_logs_filtered",
            "mimeType": "application/json"
        }
    ])
}

fn open_bus_prompts_list() -> Value {
    json!([
        {
            "name": "telemetry_health_brief",
            "description": "Read-only T0 telemetry digest and log health assessment over Open Bus.",
            "arguments": [
                { "name": "window", "description": "Window preset (rolling_24h, rolling_7d)", "required": false }
            ]
        },
        {
            "name": "audit_triage_readonly",
            "description": "Inspect latest cached audit verdict, runtime daemons, and warning clusters.",
            "arguments": []
        }
    ])
}

fn open_bus_get_prompt(name: &str, args: &Value) -> Result<Value, (i64, String)> {
    match name {
        "telemetry_health_brief" => {
            let win = args
                .get("window")
                .and_then(Value::as_str)
                .unwrap_or("rolling_7d");
            Ok(json!({
                "description": "T0 telemetry brief prompt over Open Bus HTTP MCP",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Query maint_reports(kind='digest', section='summary', window='{win}') and maint_inspect(target='logs_health'), then summarize anomalies without proposing unapproved mutations.")
                    }
                }]
            }))
        }
        "audit_triage_readonly" => Ok(json!({
            "description": "T0 cached audit triage prompt over Open Bus HTTP MCP",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "Call maint_audit(cachedOnly=true), maint_inspect(target='daemons'), and maint_reports(kind='logs', section='summary'), then report concrete constraint status and log clusters."
                }
            }]
        })),
        other => Err((-32602, format!("unknown prompt `{other}`"))),
    }
}

fn call_tool(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
) -> Result<(Value, Option<&'static str>), (i64, String)> {
    match name {
        "maint_inspect" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing target".to_owned()))?;
            let payload = match target {
                "telemetry_discovery" => {
                    build_open_bus_discovery_payload(main_dir, out_dir, cfg, live_ep, live_pipe)
                }
                "daemons" => maint_win32::build_daemon_status_payload(main_dir, out_dir),
                "capabilities" => json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "capabilities": crate::discovery::probe_capabilities(Some(main_dir), Some(out_dir))
                }),
                "logs_health" => json!({
                    "ok": true,
                    "logHealth": crate::logs::build_log_health_snapshot(Some(out_dir), main_dir)
                }),
                "token_ledger" => {
                    let p = OutPaths::new(out_dir).token_analytics_latest();
                    match read_json_no_bom::<Value>(&p) {
                        Ok(rep) => json!({
                            "ok": true,
                            "dataSource": "cached_token_analytics",
                            "path": p.display().to_string(),
                            "report": rep
                        }),
                        Err(_) => {
                            return Err((
                                -32004,
                                format!("token analytics cache missing: {}", p.display()),
                            ));
                        }
                    }
                }
                other => {
                    return Err((
                        -32602,
                        format!("unsupported Open Bus inspect target `{other}`"),
                    ))
                }
            };
            Ok((payload, None))
        }
        "maint_reports" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing kind".to_owned()))?;
            let section = args
                .get("section")
                .and_then(Value::as_str)
                .unwrap_or("summary");
            if let Err(msg) = validate_reports_kind_section(kind, section) {
                return Err((-32602, msg));
            }
            match kind {
                "digest" => {
                    let q = DigestWindowQuery {
                        preset: args
                            .get("window")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        hours: args.get("hours").and_then(Value::as_i64),
                        ..Default::default()
                    };
                    let built = build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                        .map_err(|e| (-32000, e.to_string()))?;
                    let d = built.digest;
                    let v = match section {
                        "kpis" => json!({ "ok": true, "window": d.window, "kpis": d.kpis }),
                        "curves" => json!({ "ok": true, "window": d.window, "curves": d.curves }),
                        "domains" => {
                            json!({ "ok": true, "window": d.window, "domains": d.domains })
                        }
                        "insights" => json!({ "ok": true, "insights": d.insights }),
                        "openmetrics" => {
                            json!({ "ok": true, "openmetrics": render_openmetrics_1_0(&d) })
                        }
                        "otlp" => json!({ "ok": true, "otlp": build_otlp_metrics_json(&d) }),
                        "schema" => {
                            json!({ "ok": true, "schema": build_telemetry_json_schema_2020_12() })
                        }
                        "all" => serde_json::to_value(d).unwrap_or_else(|_| json!({ "ok": true })),
                        _ => json!({
                            "ok": true,
                            "generatedAtUtc": d.generated_at_utc,
                            "window": d.window,
                            "kpis": d.kpis,
                            "insights": d.insights
                        }),
                    };
                    Ok((v, Some("maint://telemetry/snapshot")))
                }
                "gc" => {
                    let built = crate::gc::build_maint_gc_trend_report(out_dir, main_dir, false)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok((
                        json!({ "ok": true, "summary": built.analytics.summary }),
                        Some("maint://reports/gc-trend"),
                    ))
                }
                "memcache" => {
                    let hours = args.get("hours").and_then(Value::as_i64).unwrap_or(24);
                    let built = crate::memcache::build_maint_mem_cache_report(
                        out_dir, main_dir, hours, None,
                    )
                    .map_err(|e| (-32000, e.to_string()))?;
                    Ok((
                        json!({ "ok": true, "hours": hours, "summary": built.analytics.summary }),
                        Some("maint://reports/memcache"),
                    ))
                }
                "logs" => {
                    if section == "health" {
                        let health =
                            crate::logs::build_log_health_snapshot(Some(out_dir), main_dir);
                        return Ok((
                            json!({ "ok": true, "logHealth": health }),
                            Some("maint://logs/health"),
                        ));
                    }
                    let hours = args.get("hours").and_then(Value::as_i64).unwrap_or(24);
                    let opts = crate::logs::LogFilterOpts {
                        hours,
                        levels: args
                            .get("level")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .into_iter()
                            .collect(),
                        components: args
                            .get("component")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .into_iter()
                            .collect(),
                        domains: args
                            .get("domain")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    };
                    let an = crate::logs::get_maint_log_analytics(Some(out_dir), main_dir, &opts)
                        .map_err(|e| (-32000, e.to_string()))?;
                    let compact = args.get("compact").and_then(Value::as_bool).unwrap_or(true);
                    let mut v = if compact {
                        crate::logs::format_logs_agent_summary_value(&an, "")
                    } else {
                        serde_json::to_value(&an).unwrap_or_else(|_| json!({}))
                    };
                    if let Some(m) = v.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
                        let cfg_gens = maint_core::global_config_plane_pool()
                            .snapshot_for(main_dir)
                            .ok()
                            .map(|s| s.generations);
                        m.insert("configGenerations".to_owned(), json!(cfg_gens));
                    }
                    Ok((v, Some("maint://logs/health")))
                }
                "sessions" => {
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v = read_json_no_bom::<Value>(&p).map_err(|e| {
                        (-32004, format!("cached sessions report unavailable: {e}"))
                    })?;
                    Ok((
                        json!({
                            "ok": true,
                            "dataSource": "cached_json",
                            "totals": v.get("totals").cloned().unwrap_or(Value::Null),
                            "agents": v.get("agents").cloned().unwrap_or(Value::Null)
                        }),
                        None,
                    ))
                }
                other => Err((-32602, format!("unsupported kind `{other}`"))),
            }
        }
        "maint_audit" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let v = read_json_no_bom::<Value>(&p)
                .map_err(|e| (-32004, format!("cached audit-latest unavailable: {e}")))?;
            Ok((v, Some("maint://reports/audit-latest")))
        }
        "maint_config" => {
            let act = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("domains");
            match act {
                "domains" => {
                    let domains = maint_core::build_domain_inventory(main_dir, Some(out_dir));
                    let gens = maint_core::global_config_plane_pool()
                        .snapshot_for(main_dir)
                        .ok()
                        .map(|s| s.generations);
                    Ok((
                        json!({
                            "ok": true,
                            "generations": gens,
                            "domains": domains,
                        }),
                        Some("maint://config/domains"),
                    ))
                }
                "get" => {
                    let dom_raw = args
                        .get("domain")
                        .and_then(Value::as_str)
                        .unwrap_or("observability_logs");
                    let dom = maint_core::ConfigDomainId::parse(dom_raw)
                        .map_err(|e| (-32602, e.to_string()))?;
                    let spec = maint_core::domain_spec(dom);
                    let hp = maint_core::HomePaths::new(main_dir);
                    let mut raw_val = match dom {
                        maint_core::ConfigDomainId::Network => {
                            maint_core::config::load_json_with_local_overlay(&hp.network())
                                .unwrap_or_else(|_| json!({}))
                        }
                        maint_core::ConfigDomainId::ObservabilityLogs => {
                            maint_core::config::load_json_with_local_overlay(&hp.logging_policy())
                                .unwrap_or_else(|_| json!({}))
                        }
                        maint_core::ConfigDomainId::GovernanceSsot => {
                            read_json_no_bom::<Value>(&hp.catalog_overrides_local())
                                .unwrap_or_else(|_| json!({}))
                        }
                        maint_core::ConfigDomainId::UserExtensions => {
                            read_json_no_bom::<Value>(&OutPaths::new(out_dir).third_party_extensions())
                                .unwrap_or_else(|_| json!({}))
                        }
                        _ => maint_core::config::load_json_with_local_overlay(&hp.policy())
                            .unwrap_or_else(|_| json!({})),
                    };
                    maint_core::redact_json_value(&mut raw_val);
                    let ptr = args.get("pointer").and_then(Value::as_str).unwrap_or("");
                    let slice = if ptr.trim().is_empty() {
                        raw_val
                    } else {
                        maint_core::read_json_pointer_value(&raw_val, ptr)
                            .cloned()
                            .ok_or_else(|| (-32602, format!("JSON pointer `{ptr}` not found")))?
                    };
                    Ok((
                        json!({
                            "ok": true,
                            "domain": spec,
                            "pointer": if ptr.trim().is_empty() { "/" } else { ptr.trim() },
                            "value": slice,
                        }),
                        Some("maint://config/domains"),
                    ))
                }
                other => Err((
                    -32602,
                    format!("Open Bus `maint_config` only allows T0 read-only `domains` or `get` (got `{other}`)"),
                )),
            }
        }
        other => Err((-32601, format!("tool `{other}` not exposed on T0 Open Bus"))),
    }
}

fn read_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
) -> Result<(&'static str, String), (i64, String)> {
    match uri {
        "maint://protocol/catalog" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_mcp_protocol_catalog_payload("open_bus_t0", false))
                .unwrap_or_default(),
        )),
        "maint://telemetry/discovery" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_open_bus_discovery_payload(
                main_dir, out_dir, cfg, live_ep, live_pipe,
            ))
            .unwrap_or_default(),
        )),
        "maint://telemetry/snapshot" => {
            let built = build_telemetry_digest_report(
                out_dir,
                main_dir,
                &DigestWindowQuery::default(),
                None,
                false,
            )
            .map_err(|e| (-32000, e.to_string()))?;
            Ok((
                "application/json",
                maint_core::to_pretty_json(&built.digest).unwrap_or_default(),
            ))
        }
        "maint://telemetry/openmetrics" => {
            let built = build_telemetry_digest_report(
                out_dir,
                main_dir,
                &DigestWindowQuery::default(),
                None,
                false,
            )
            .map_err(|e| (-32000, e.to_string()))?;
            Ok((
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                render_openmetrics_1_0(&built.digest),
            ))
        }
        "maint://telemetry/otlp-metrics" => {
            let built = build_telemetry_digest_report(
                out_dir,
                main_dir,
                &DigestWindowQuery::default(),
                None,
                false,
            )
            .map_err(|e| (-32000, e.to_string()))?;
            Ok((
                "application/json",
                maint_core::to_pretty_json(&build_otlp_metrics_json(&built.digest))
                    .unwrap_or_default(),
            ))
        }
        "maint://telemetry/schema" => Ok((
            "application/schema+json",
            maint_core::to_pretty_json(&build_telemetry_json_schema_2020_12()).unwrap_or_default(),
        )),
        "maint://telemetry/asyncapi" => Ok(("application/yaml", build_telemetry_asyncapi_3_0())),
        "maint://runtime/daemons" => Ok((
            "application/json",
            maint_core::to_pretty_json(&maint_win32::build_daemon_status_payload(
                main_dir, out_dir,
            ))
            .unwrap_or_default(),
        )),
        "maint://config/capabilities" => Ok((
            "application/json",
            maint_core::to_pretty_json(&crate::discovery::probe_capabilities(
                Some(main_dir),
                Some(out_dir),
            ))
            .unwrap_or_default(),
        )),
        "maint://config/domains" => Ok((
            "application/json",
            maint_core::to_pretty_json(&json!({
                "ok": true,
                "domains": maint_core::build_domain_inventory(main_dir, Some(out_dir)),
            }))
            .unwrap_or_default(),
        )),
        "maint://logs/health" => Ok((
            "application/json",
            maint_core::to_pretty_json(&crate::logs::build_log_health_snapshot(
                Some(out_dir),
                main_dir,
            ))
            .unwrap_or_default(),
        )),
        "maint://reports/audit-latest" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let raw = std::fs::read_to_string(&p)
                .map_err(|e| (-32004, format!("failed reading {}: {e}", p.display())))?;
            Ok(("application/json", raw))
        }
        "maint://telemetry/otlp-logs" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_otlp_logs_json(out_dir, main_dir, 24, 100))
                .unwrap_or_default(),
        )),
        _ => Err((-32002, format!("resource not found: {uri}"))),
    }
}

pub(super) fn handle_mcp_http_post(
    body_bytes: &[u8],
    session_hdr: Option<&str>,
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
) -> McpHttpOutcome {
    let session_id = session_hdr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| maint_core::new_op_id("mcp"), ToOwned::to_owned);

    let Ok(req) = serde_json::from_slice::<Value>(body_bytes) else {
        let body = serde_json::to_vec(&rpc_err(Value::Null, -32700, "invalid JSON-RPC payload"))
            .unwrap_or_default();
        return McpHttpOutcome {
            status: "400 Bad Request",
            body,
            session_id,
            is_notification: false,
        };
    };

    let Some(id) = req.get("id").cloned() else {
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            session_id,
            is_notification: true,
        };
    };
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let resp = match method {
        "ping" => rpc_ok(id, json!({})),
        "initialize" => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let negotiated = SUPPORTED_MCP_VERSIONS
                .iter()
                .copied()
                .find(|&v| v == requested)
                .unwrap_or(SUPPORTED_MCP_VERSIONS[0]);
            rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false },
                        "logging": {}
                    },
                    "serverInfo": {
                        "name": "Maint-OpenBus",
                        "title": "Maint Open Telemetry Bus (Streamable HTTP MCP)",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Loopback T0 read-only MCP endpoint over Open Telemetry Bus."
                }),
            )
        }
        "logging/setLevel" => {
            let level = req
                .pointer("/params/level")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(
                level,
                "debug"
                    | "info"
                    | "notice"
                    | "warning"
                    | "error"
                    | "critical"
                    | "alert"
                    | "emergency"
            ) {
                rpc_ok(id, json!({}))
            } else {
                rpc_err(id, -32602, &format!("unsupported logging level `{level}`"))
            }
        }
        "tools/list" => rpc_ok(id, json!({ "tools": open_bus_tools_list() })),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(tname) = params.get("name").and_then(Value::as_str) else {
                return McpHttpOutcome {
                    status: "200 OK",
                    body: serde_json::to_vec(&rpc_err(id, -32602, "missing params.name"))
                        .unwrap_or_default(),
                    session_id,
                    is_notification: false,
                };
            };
            let targs = params.get("arguments").unwrap_or(&Value::Null);
            match call_tool(tname, targs, main_dir, out_dir, cfg, live_ep, live_pipe) {
                Ok((raw_payload, link_uri)) => {
                    let (payload, _trunc) =
                        bound_mcp_response_payload(raw_payload, MAX_MCP_RESPONSE_BYTES, link_uri);
                    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
                    let mut content = vec![json!({ "type": "text", "text": text })];
                    if let Some(uri) = link_uri {
                        content.push(json!({
                            "type": "resource_link",
                            "uri": uri,
                            "name": tname,
                            "mimeType": "application/json",
                            "annotations": {
                                "audience": ["assistant"],
                                "priority": 0.7,
                                "lastModified": now_iso_utc()
                            }
                        }));
                    }
                    rpc_ok(
                        id,
                        json!({
                            "content": content,
                            "structuredContent": payload,
                            "isError": false
                        }),
                    )
                }
                Err((code, msg)) => {
                    let env = redact_error_envelope(MaintErrorEnvelope {
                        ok: false,
                        exit_code: if code == -32602 { 30 } else { 1 },
                        error_code: match code {
                            -32602 => "E_INVALID_PARAMS".to_owned(),
                            -32004 => "E_NOT_FOUND".to_owned(),
                            -32601 => "E_NOT_EXPOSED".to_owned(),
                            _ => "E_OPEN_BUS_MCP".to_owned(),
                        },
                        message: msg,
                        retryable: false,
                        hint: "Open Bus `/mcp` enforces T0 read-only access. Check args or use `maint mcp-serve` for T1 ops.".to_owned(),
                    });
                    let err_text = serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": err_text }],
                            "structuredContent": env,
                            "isError": true
                        }),
                    )
                }
            }
        }
        "resources/list" => rpc_ok(id, json!({ "resources": open_bus_resources_list() })),
        "resources/templates/list" => rpc_ok(
            id,
            json!({ "resourceTemplates": open_bus_resource_templates_list() }),
        ),
        "prompts/list" => rpc_ok(id, json!({ "prompts": open_bus_prompts_list() })),
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(pname) = params.get("name").and_then(Value::as_str) else {
                return McpHttpOutcome {
                    status: "200 OK",
                    body: serde_json::to_vec(&rpc_err(id, -32602, "missing params.name"))
                        .unwrap_or_default(),
                    session_id,
                    is_notification: false,
                };
            };
            let pargs = params.get("arguments").unwrap_or(&Value::Null);
            match open_bus_get_prompt(pname, pargs) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => rpc_err(id, code, redact_text_cow(&msg).as_ref()),
            }
        }
        "resources/read" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                let body = serde_json::to_vec(&rpc_err(id, -32602, "missing params.uri"))
                    .unwrap_or_default();
                return McpHttpOutcome {
                    status: "200 OK",
                    body,
                    session_id,
                    is_notification: false,
                };
            };
            match read_resource(uri, main_dir, out_dir, cfg, live_ep, live_pipe) {
                Ok((mime, text)) => rpc_ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": mime,
                            "text": text
                        }]
                    }),
                ),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        other => rpc_err(id, -32601, &format!("method not found: {other}")),
    };

    McpHttpOutcome {
        status: "200 OK",
        body: serde_json::to_vec(&resp).unwrap_or_default(),
        session_id,
        is_notification: false,
    }
}
