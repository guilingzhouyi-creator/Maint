//! Strictly read-only MCP tool dispatcher for Open Telemetry Bus `/mcp`.

use maint_core::config::TelemetryDigestCfg;
use maint_core::{ExecutionContext, OutPaths};
use maint_observe::facade::{
    CachedJsonSessionProvider, CapabilitiesInput, ConfigReadView, TelemetryQueryReq,
    build_capabilities_payload, build_config_domains_payload, query_telemetry_report,
    read_bounded_json_text, read_cached_token_analytics, read_config_slice_payload,
};
use maint_observe::telemetry_digest::{DigestWindowQuery, build_open_bus_discovery_payload};
use maint_protocol::{McpToolCallErr, McpToolCallResult};
use serde_json::{Value, json};

use crate::PushRuntimeState;
use crate::routes_telemetry::get_or_build_cached_digest;

const MAX_BOUNDED_MCP_RESOURCE_BYTES: usize = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;

pub(super) fn call_tool(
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
        return Err(McpToolCallErr::envelope(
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
            if act == "capabilities" && args.as_object().is_some_and(|o| o.len() == 1) {
                let value = maint_observe::facade::collect::capabilities(
                    "standard",
                    "read_only",
                    false,
                    cfg.enabled && ctx.exposure.telemetry_enabled,
                    false,
                )
                .map_err(|err| McpToolCallErr::envelope(err.to_envelope()))?;
                return Ok((value, None));
            }
            if args.get("steps").is_some() || act == "workflow" || act == "capabilities" {
                return Err(McpToolCallErr::Protocol(
                    -32602,
                    "invalid read-only action".into(),
                ));
            }
            if act == "collect" || args.get("probes").is_some() {
                let ids = maint_protocol::mcp_contract::collect_probes(args)
                    .map_err(|msg| McpToolCallErr::Protocol(-32602, msg))?;
                let payload = maint_observe::facade::collect::collect(
                    &ids,
                    main_dir,
                    out_dir,
                    ctx,
                    cfg.enabled,
                )
                .map_err(|err| McpToolCallErr::envelope(err.to_envelope()))?;
                return Ok((payload, None));
            }
            if act == "audit" {
                if args.get("cachedOnly").and_then(Value::as_bool) == Some(false) {
                    return Err(McpToolCallErr::Protocol(
                        -32602,
                        "Open Bus `maint_observe(audit)` is strictly read-only (`cachedOnly=false` forbidden)".to_owned(),
                    ));
                }
                let p = OutPaths::new(out_dir).audit_latest_json();
                let raw = read_bounded_json_text(&p, MAX_BOUNDED_MCP_RESOURCE_BYTES)
                    .map_err(|e| McpToolCallErr::envelope(e.to_envelope()))?;
                let v: Value = maint_core::from_json_bytes(raw.as_bytes()).map_err(|e| {
                    McpToolCallErr::envelope(maint_core::MaintError::Json(e).to_envelope())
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
                "daemons" => maint_core::platform_ports()
                    .daemon_control
                    .build_daemon_status_payload(main_dir, out_dir),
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
                    "logHealth": maint_observe::logs::build_log_health_snapshot(Some(out_dir), main_dir)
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
                            return Err(McpToolCallErr::envelope(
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
                    ));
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
                    "Open Bus `maint_telemetry` is strictly read-only (`refresh`/`push` forbidden)"
                        .to_owned(),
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
                return Err(McpToolCallErr::envelope(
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
                        other => McpToolCallErr::envelope(other.to_envelope()),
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
                    format!(
                        "Open Bus `maint_control_plane` only allows read-only `config.domains` or `config.get` (got `{other}`)"
                    ),
                )),
            }
        }
        other => Err(McpToolCallErr::Protocol(
            -32601,
            format!("tool `{other}` not exposed on read-only Open Bus"),
        )),
    }
}
