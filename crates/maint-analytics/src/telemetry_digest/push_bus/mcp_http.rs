//! MCP 2025-11-25 Streamable HTTP (`POST /mcp`) handler for the Open Telemetry Bus.
//! Kept strictly T0 read-only and compatible with minimal daemon builds (`default-features = false`, zero SQLite).

use super::super::wire_standards::{
    build_otlp_logs_json, build_otlp_metrics_json, build_telemetry_asyncapi_3_0,
    render_openmetrics_1_0, TELEMETRY_JSON_SCHEMA_2020_12_STR,
};
use super::super::{DigestWindowQuery, MaintTelemetryDigestV1};
use super::http_router::{build_open_bus_discovery_payload, get_or_build_cached_digest};
use super::PushRuntimeState;
use crate::facade::{
    build_capabilities_payload, build_config_domains_payload, query_telemetry_report,
    read_bounded_json_text, read_cached_token_analytics, read_config_slice_payload,
    CachedJsonSessionProvider, CapabilitiesInput, ConfigReadView, TelemetryQueryReq,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::{
    build_mcp_protocol_catalog_payload, canonical_open_bus_resource_templates,
    canonical_open_bus_resources, current_trace_context, dispatch_mcp_jsonrpc_with_ctx,
    now_iso_utc, parse_maint_resource_uri, project_mcp_tools, redact_text_cow, rpc_err,
    ExecutionContext, ExposurePolicy, ExposureTier, McpBackendEngine, McpToolCallErr,
    McpToolCallResult, McpToolProjection, OutPaths, StreamFrameKind, StreamSink,
};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use std::io::Write;
use std::net::TcpStream;

const MAX_BOUNDED_MCP_RESOURCE_BYTES: usize = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;

pub(super) struct McpHttpOutcome {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub session_id: String,
    pub is_notification: bool,
    pub streamed_sse: bool,
    pub progress_events: Vec<String>,
}

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    write!(stream, "{:x}\r\n", data.len())?;
    stream.write_all(data)?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

struct ChunkedSseStreamSink<'a> {
    op_id: String,
    seq: u64,
    cancel: Arc<AtomicBool>,
    progress_token: Option<Value>,
    sse_writer: Option<(&'a mut TcpStream, String)>,
    headers_written: bool,
    io_failed: bool,
    collected_events: Vec<String>,
}

impl<'a> ChunkedSseStreamSink<'a> {
    fn ensure_headers(&mut self) -> std::io::Result<()> {
        let Some((ref mut stream, ref hdr)) = self.sse_writer else {
            return Ok(());
        };
        if !self.headers_written {
            stream.write_all(hdr.as_bytes())?;
            stream.flush()?;
            self.headers_written = true;
        }
        Ok(())
    }

    fn write_sse_frame(&mut self, event_name: &str, data_json: &str) {
        if self.io_failed {
            return;
        }
        if self.ensure_headers().is_err() {
            self.io_failed = true;
            self.cancel
                .store(true, std::sync::atomic::Ordering::Release);
            return;
        }
        let Some((ref mut stream, _)) = self.sse_writer else {
            return;
        };
        let frame = format!("event: {event_name}\ndata: {data_json}\n\n");
        if write_http_chunk(stream, frame.as_bytes()).is_err() {
            self.io_failed = true;
            self.cancel
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    fn finish_with_response(&mut self, resp_json: &str) -> bool {
        if self.sse_writer.is_none() || self.io_failed {
            return false;
        }
        self.write_sse_frame("message", resp_json);
        if self.io_failed {
            return true;
        }
        if let Some((ref mut stream, _)) = self.sse_writer {
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        }
        true
    }
}

impl StreamSink for ChunkedSseStreamSink<'_> {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(
        &mut self,
        kind: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        if kind == StreamFrameKind::Progress
            && (self.sse_writer.is_some() || self.progress_token.is_some())
        {
            let mut clean = payload.clone();
            maint_core::redact_json_value(&mut clean);
            let mut params = json!({
                "progress": clean.get("progress").cloned().unwrap_or(json!(0)),
                "total": clean.get("total").cloned().unwrap_or(json!(1)),
                "message": clean.get("message").cloned().unwrap_or(json!("")),
            });
            if let Some(ref tok) = self.progress_token {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("progressToken".to_owned(), tok.clone());
                }
            }
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": params,
            });
            if let Ok(line) = serde_json::to_string(&notif) {
                if self.sse_writer.is_some() {
                    self.write_sse_frame("progress", &line);
                } else {
                    self.collected_events.push(line);
                }
            }
        }
        Ok(())
    }

    fn should_cancel(&self) -> bool {
        self.io_failed || self.cancel.load(std::sync::atomic::Ordering::Acquire)
    }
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
                        "text": format!("Query maint_telemetry(kind='digest', section='summary', window='{win}') and maint_observe(action='inspect', target='logs_health'), then summarize anomalies without proposing unapproved mutations.")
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
                    "text": "Call maint_observe(action='audit', cachedOnly=true), maint_observe(action='inspect', target='daemons'), and maint_telemetry(kind='logs', section='summary'), then report concrete constraint status and log clusters."
                }
            }]
        })),
        other => Err((-32602, format!("unknown prompt `{other}`"))),
    }
}

fn call_tool(
    name: &str,
    args: &Value,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
    ctx: &mut ExecutionContext<'_>,
) -> McpToolCallResult {
    let main_dir = &shared.main_dir;
    let out_dir = &shared.out_dir;
    if ctx.is_cancelled() {
        return Err(McpToolCallErr::Envelope(
            maint_core::MaintError::Cancelled {
                op_id: ctx.op_id.clone(),
                reason: "cancelled before Open Bus tool dispatch".to_owned(),
            }
            .to_envelope(),
        ));
    }

    match name {
        "maint_observe" => {
            let act = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_else(|| {
                    if args.get("target").and_then(Value::as_str).is_some() {
                        "inspect"
                    } else {
                        "audit"
                    }
                });
            if act == "audit" {
                if args.get("cachedOnly").and_then(Value::as_bool) == Some(false) {
                    return Err(McpToolCallErr::Protocol(
                        -32602,
                        "Open Bus `maint_observe(audit)` is strictly T0 cached read-only (`cachedOnly=false` forbidden)".to_owned(),
                    ));
                }
                let p = OutPaths::new(out_dir).audit_latest_json();
                let raw = read_bounded_json_text(&p, MAX_BOUNDED_MCP_RESOURCE_BYTES)
                    .map_err(|e| McpToolCallErr::Envelope(e.to_envelope()))?;
                let v: Value = serde_json::from_str(&raw).map_err(|e| {
                    McpToolCallErr::Envelope(maint_core::MaintError::Json(e).to_envelope())
                })?;
                return Ok((
                    v,
                    Some((
                        "maint://reports/audit-latest",
                        "maint://reports/audit-latest",
                    )),
                ));
            }
            if act != "inspect" {
                return Err(McpToolCallErr::Protocol(
                    -32602,
                    format!("unsupported maint_observe action `{act}`"),
                ));
            }
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| McpToolCallErr::Protocol(-32602, "missing target".to_owned()))?;
            let payload = match target {
                "telemetry_discovery" => {
                    build_open_bus_discovery_payload(main_dir, out_dir, cfg, live_ep, live_pipe)
                }
                "daemons" => maint_win32::build_daemon_status_payload(main_dir, out_dir),
                "capabilities" => build_capabilities_payload(&CapabilitiesInput {
                    main_dir,
                    out_dir,
                    home_source: "open_bus",
                    initialized: true,
                    include_open_bus: false,
                    include_mcp_snippet: false,
                }),
                "logs_health" => json!({
                    "ok": true,
                    "logHealth": crate::logs::build_log_health_snapshot(Some(out_dir), main_dir)
                }),
                "token_ledger" => {
                    let p = OutPaths::new(out_dir).token_analytics_latest();
                    match read_cached_token_analytics(out_dir) {
                        Some(rep) => json!({
                            "ok": true,
                            "dataSource": "cached_token_analytics",
                            "path": p.display().to_string(),
                            "report": rep
                        }),
                        None => {
                            return Err(McpToolCallErr::Envelope(
                                maint_core::MaintError::InvalidConfig(format!(
                                    "token analytics cache missing: {}",
                                    p.display()
                                ))
                                .to_envelope(),
                            ));
                        }
                    }
                }
                other => {
                    return Err(McpToolCallErr::Protocol(
                        -32602,
                        format!("unsupported Open Bus inspect target `{other}`"),
                    ))
                }
            };
            Ok((payload, None))
        }
        "maint_telemetry" => {
            if args.get("refresh").and_then(Value::as_bool) == Some(true)
                || args.get("push").and_then(Value::as_bool) == Some(true)
            {
                return Err(McpToolCallErr::Protocol(
                    -32602,
                    "Open Bus `maint_telemetry` is strictly T0 read-only (`refresh`/`push` forbidden)".to_owned(),
                ));
            }
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| McpToolCallErr::Protocol(-32602, "missing kind".to_owned()))?;
            let section = args
                .get("section")
                .and_then(Value::as_str)
                .unwrap_or("summary");
            if kind == "digest" && !cfg.enabled {
                return Err(McpToolCallErr::Envelope(
                    maint_core::MaintError::InvalidConfig("telemetry_digest_disabled".to_owned())
                        .to_envelope(),
                ));
            }
            let _ = ctx.emit_progress(0, 1, &format!("querying telemetry {kind}:{section}"));
            let req = TelemetryQueryReq {
                kind,
                section,
                window: args.get("window").and_then(Value::as_str),
                bucket: args.get("bucket").and_then(Value::as_str),
                days: args.get("days").and_then(Value::as_f64),
                from_utc: args.get("fromUtc").and_then(Value::as_str),
                to_utc: args.get("toUtc").and_then(Value::as_str),
                tz_offset_minutes: args
                    .get("tzOffsetMinutes")
                    .and_then(Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok()),
                domain: args.get("domain").and_then(Value::as_str),
                level: args.get("level").and_then(Value::as_str),
                component: args.get("component").and_then(Value::as_str),
                op_id: args.get("opId").and_then(Value::as_str),
                trace_id: args.get("traceId").and_then(Value::as_str),
                scope: args.get("scope").and_then(Value::as_str),
                query: args.get("query").and_then(Value::as_str),
                agent: args.get("agent").and_then(Value::as_str),
                hours: args.get("hours").and_then(Value::as_i64).unwrap_or(24),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize,
                compact: args.get("compact").and_then(Value::as_bool).unwrap_or(true),
                include_external: args
                    .get("includeExternal")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                include_live: args
                    .get("includeLive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                sync_history: false,
                refresh: false,
            };
            let cache_fn = |wq: &DigestWindowQuery| {
                let qkey = format!(
                    "mcp|{}|{:?}|{:?}",
                    wq.preset.as_deref().unwrap_or(""),
                    wq.hours,
                    wq.bucket
                );
                get_or_build_cached_digest(shared, wq, &qkey)
            };
            let ledger = CachedJsonSessionProvider;
            let (payload, uri_opt) =
                query_telemetry_report(main_dir, out_dir, &req, Some(&cache_fn), &ledger).map_err(
                    |e| match e {
                        maint_core::MaintError::InvalidConfig(msg) => {
                            McpToolCallErr::Protocol(-32602, msg)
                        }
                        other => McpToolCallErr::Envelope(other.to_envelope()),
                    },
                )?;
            let _ = ctx.emit_progress(1, 1, &format!("completed telemetry {kind}:{section}"));
            Ok((payload, uri_opt.map(|u| (u, u))))
        }
        "maint_control_plane" => {
            let act = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("config.domains");
            match act {
                "config.domains" => Ok((
                    build_config_domains_payload(main_dir, out_dir),
                    Some(("maint://config/domains", "maint://config/domains")),
                )),
                "config.get" => {
                    let dom = args.get("domain").and_then(Value::as_str);
                    let target = args.get("target").and_then(Value::as_str);
                    let ptr = args.get("pointer").and_then(Value::as_str);
                    let view = ConfigReadView::parse(args.get("view").and_then(Value::as_str))
                        .map_err(|e| McpToolCallErr::Protocol(-32602, e.to_string()))?;
                    let payload = read_config_slice_payload(
                        main_dir,
                        out_dir,
                        target,
                        dom.or(Some("observability_logs")),
                        ptr,
                        view,
                    )
                    .map_err(|e| McpToolCallErr::Protocol(-32602, e.to_string()))?;
                    Ok((
                        payload,
                        Some(("maint://config/domains", "maint://config/domains")),
                    ))
                }
                other => Err(McpToolCallErr::Protocol(
                    -32602,
                    format!("Open Bus `maint_control_plane` only allows T0 read-only `config.domains` or `config.get` (got `{other}`)"),
                )),
            }
        }
        other => Err(McpToolCallErr::Protocol(
            -32601,
            format!("tool `{other}` not exposed on T0 Open Bus"),
        )),
    }
}

fn read_digest_cached_or_err(
    shared: &PushRuntimeState,
    q: &DigestWindowQuery,
    query_key: &str,
) -> Result<Arc<MaintTelemetryDigestV1>, (i64, String)> {
    get_or_build_cached_digest(shared, q, query_key)
        .map_err(|e| (-32000, redact_text_cow(&e.to_string()).into_owned()))
}

fn read_resource(
    uri: &str,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
) -> Result<(&'static str, String), (i64, String)> {
    let parsed = parse_maint_resource_uri(uri);
    let main_dir = &shared.main_dir;
    let out_dir = &shared.out_dir;

    match parsed.base {
        "maint://protocol/catalog" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_mcp_protocol_catalog_payload("open_bus_t0", false))
                .unwrap_or_default(),
        )),
        "maint://telemetry/discovery" | "maint://telemetry/endpoints" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            Ok((
                "application/json",
                maint_core::to_pretty_json(&build_open_bus_discovery_payload(
                    main_dir, out_dir, cfg, live_ep, live_pipe,
                ))
                .unwrap_or_default(),
            ))
        }
        "maint://telemetry/snapshot" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            let q = DigestWindowQuery {
                preset: parsed.query.get("window").cloned(),
                bucket: parsed.query.get("bucket").cloned(),
                hours: parsed
                    .query
                    .get("hours")
                    .and_then(|s| s.trim().parse::<i64>().ok()),
                ..Default::default()
            };
            let d = read_digest_cached_or_err(shared, &q, uri)?;
            Ok((
                "application/json",
                maint_core::to_pretty_json(d.as_ref()).unwrap_or_default(),
            ))
        }
        "maint://telemetry/series" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            let q = DigestWindowQuery {
                preset: parsed.query.get("window").cloned(),
                bucket: parsed.query.get("bucket").cloned(),
                ..Default::default()
            };
            let d = read_digest_cached_or_err(shared, &q, uri)?;
            let dom = parsed.query.get("domain").map(String::as_str);
            let series = crate::telemetry_digest::filter_curves_by_domain(&d.curves, dom);
            Ok((
                "application/json",
                maint_core::to_pretty_json(&json!({
                    "ok": true,
                    "schemaVersion": d.schema_version,
                    "window": d.window,
                    "series": series,
                }))
                .unwrap_or_default(),
            ))
        }
        "maint://telemetry/openmetrics" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            let d = read_digest_cached_or_err(shared, &DigestWindowQuery::default(), uri)?;
            Ok((
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                render_openmetrics_1_0(&d),
            ))
        }
        "maint://telemetry/otlp-metrics" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            let d = read_digest_cached_or_err(shared, &DigestWindowQuery::default(), uri)?;
            Ok((
                "application/json",
                maint_core::to_pretty_json(&build_otlp_metrics_json(&d)).unwrap_or_default(),
            ))
        }
        "maint://telemetry/schema" => {
            if !cfg.enabled || !cfg.schema_discovery_enabled {
                return Err((-32004, "schema_discovery_disabled".to_owned()));
            }
            Ok((
                "application/schema+json",
                TELEMETRY_JSON_SCHEMA_2020_12_STR.to_owned(),
            ))
        }
        "maint://telemetry/asyncapi" => {
            if !cfg.enabled || !cfg.schema_discovery_enabled {
                return Err((-32004, "schema_discovery_disabled".to_owned()));
            }
            Ok(("application/yaml", build_telemetry_asyncapi_3_0()))
        }
        "maint://runtime/daemons" => Ok((
            "application/json",
            maint_core::to_pretty_json(&maint_win32::build_daemon_status_payload(
                main_dir, out_dir,
            ))
            .unwrap_or_default(),
        )),
        "maint://config/capabilities" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_capabilities_payload(&CapabilitiesInput {
                main_dir,
                out_dir,
                home_source: "open_bus",
                initialized: true,
                include_open_bus: false,
                include_mcp_snippet: false,
            }))
            .unwrap_or_default(),
        )),
        "maint://config/domains" => Ok((
            "application/json",
            maint_core::to_pretty_json(&build_config_domains_payload(main_dir, out_dir))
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
        "maint://reports/logs" => {
            let hours = parsed
                .query
                .get("hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24);
            let req = TelemetryQueryReq {
                kind: "logs",
                section: "summary",
                domain: parsed.query.get("domain").map(String::as_str),
                level: parsed.query.get("level").map(String::as_str),
                component: parsed.query.get("component").map(String::as_str),
                op_id: parsed.query.get("opId").map(String::as_str),
                trace_id: parsed.query.get("traceId").map(String::as_str),
                hours,
                limit: 50,
                compact: true,
                ..Default::default()
            };
            let ledger = CachedJsonSessionProvider;
            let (payload, _) = query_telemetry_report(main_dir, out_dir, &req, None, &ledger)
                .map_err(|e| (-32000, redact_text_cow(&e.to_string()).into_owned()))?;
            Ok((
                "application/json",
                maint_core::to_pretty_json(&payload).unwrap_or_default(),
            ))
        }
        "maint://reports/audit-latest" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let raw = read_bounded_json_text(&p, MAX_BOUNDED_MCP_RESOURCE_BYTES)
                .map_err(|e| (-32004, redact_text_cow(&e.to_string()).into_owned()))?;
            Ok(("application/json", raw))
        }
        "maint://telemetry/otlp-logs" => {
            if !cfg.enabled {
                return Err((-32004, "telemetry_digest_disabled".to_owned()));
            }
            Ok((
                "application/json",
                maint_core::to_pretty_json(&build_otlp_logs_json(out_dir, main_dir, 24, 100))
                    .unwrap_or_default(),
            ))
        }
        _ => Err((-32002, format!("resource not found: {uri}"))),
    }
}

struct OpenBusMcpBackend<'a> {
    shared: &'a PushRuntimeState,
    cfg: &'a TelemetryDigestCfg,
    live_ep: Option<&'a str>,
    live_pipe: Option<&'a str>,
}

impl McpBackendEngine for OpenBusMcpBackend<'_> {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value {
        json!({
            "protocolVersion": negotiated_version,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false },
                "logging": {}
            },
            "serverInfo": {
                "name": maint_core::config::catalog::OPEN_BUS_SERVER_NAME,
                "title": "Maint Open Telemetry Bus (Streamable HTTP MCP)",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Loopback T0 read-only MCP endpoint over Open Telemetry Bus."
        })
    }

    fn list_tools(&mut self) -> Value {
        project_mcp_tools(McpToolProjection::OpenBusReadOnly)
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        call_tool(
            name,
            args,
            self.shared,
            self.cfg,
            self.live_ep,
            self.live_pipe,
            ctx,
        )
    }

    fn list_resources(&mut self) -> Value {
        canonical_open_bus_resources(self.cfg.enabled, self.cfg.schema_discovery_enabled)
    }

    fn list_resource_templates(&mut self) -> Value {
        canonical_open_bus_resource_templates(self.cfg.enabled)
    }

    fn read_resource(&mut self, uri: &str) -> Result<(String, String), (i64, String)> {
        read_resource(uri, self.shared, self.cfg, self.live_ep, self.live_pipe)
            .map(|(mime, text)| (mime.to_owned(), text))
    }

    fn list_prompts(&mut self) -> Value {
        open_bus_prompts_list()
    }

    fn get_prompt(&mut self, name: &str, args: &Value) -> Result<Value, (i64, String)> {
        open_bus_get_prompt(name, args)
    }
}

pub(super) struct McpHttpPostCtx<'a> {
    pub session_id: String,
    pub shared: &'a PushRuntimeState,
    pub cfg: &'a TelemetryDigestCfg,
    pub live_ep: Option<&'a str>,
    pub live_pipe: Option<&'a str>,
    pub cancel_flag: Arc<AtomicBool>,
    pub sse_writer: Option<(&'a mut TcpStream, String)>,
}

pub(super) fn handle_mcp_http_post(
    body_bytes: &[u8],
    post_ctx: McpHttpPostCtx<'_>,
) -> McpHttpOutcome {
    let McpHttpPostCtx {
        session_id,
        shared,
        cfg,
        live_ep,
        live_pipe,
        cancel_flag,
        sse_writer,
    } = post_ctx;
    let Ok(req) = serde_json::from_slice::<Value>(body_bytes) else {
        let body = serde_json::to_string(&rpc_err(Value::Null, -32700, "invalid JSON-RPC payload"))
            .unwrap_or_default()
            .into_bytes();
        return McpHttpOutcome {
            status: "400 Bad Request",
            body,
            session_id,
            is_notification: false,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let req_trace = req
        .pointer("/params/_meta/traceId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| current_trace_context().trace_id);
    let progress_token = req.pointer("/params/_meta/progressToken").cloned();
    let mut progress_sink = ChunkedSseStreamSink {
        op_id: session_id.clone(),
        seq: 0,
        cancel: Arc::clone(&cancel_flag),
        progress_token,
        sse_writer,
        headers_written: false,
        io_failed: false,
        collected_events: Vec::new(),
    };
    let policy = ExposurePolicy {
        tier: ExposureTier::T0ReadOnly,
        dry_run: true,
        approve: false,
        telemetry_enabled: cfg.enabled,
        schema_discovery_enabled: cfg.schema_discovery_enabled,
    };
    let mut ctx = ExecutionContext::enter(
        req_trace.as_deref(),
        Some(&session_id),
        Some(cancel_flag),
        policy,
        Some(&mut progress_sink),
    );
    let mut backend = OpenBusMcpBackend {
        shared,
        cfg,
        live_ep,
        live_pipe,
    };
    let resp_opt = dispatch_mcp_jsonrpc_with_ctx(&req, &mut backend, &mut ctx, &now_iso_utc());
    drop(ctx);

    let Some(resp) = resp_opt else {
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            session_id,
            is_notification: true,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let resp_str = serde_json::to_string(&resp).unwrap_or_default();
    let streamed_sse = progress_sink.finish_with_response(&resp_str);
    McpHttpOutcome {
        status: "200 OK",
        body: if streamed_sse {
            Vec::new()
        } else {
            resp_str.into_bytes()
        },
        session_id,
        is_notification: false,
        streamed_sse,
        progress_events: progress_sink.collected_events,
    }
}
