//! Open Telemetry Bus GET routes for metrics, snapshots, runtime diagnostics, and reports.

use crate::http_io::{
    parse_digest_window_query, parse_query_bool, parse_query_param, parse_sse_type_filters,
    write_http_err_json, write_http_response, write_json_response,
};
use crate::outbound_push::push_telemetry_snapshot;
use crate::routes_streams::{handle_audit_history_stream, handle_logs_stream};
use crate::routes_telemetry_types::{AuditHistoryRowsReply, LogHealthReply, TelemetrySeriesReply};
use crate::sse::serve_sse_stream;
use crate::{CachedOpenBusDigest, PushRuntimeState};
use maint_core::OutPaths;
use maint_core::config::TelemetryDigestCfg;
use maint_core::store::RollingStore;
use maint_observe::facade::{
    CachedJsonSessionProvider, CapabilitiesInput, TelemetryQueryReq, build_capabilities_payload,
    build_config_domains_payload, build_extensions_topology_payload,
    build_network_compiled_payload, query_telemetry_report, read_bounded_json_text,
};
use maint_observe::telemetry_digest::{
    DigestWindowQuery, MaintTelemetryDigestV1, build_otlp_metrics_json,
    build_telemetry_digest_report, filter_curves_by_domain, render_openmetrics_1_0_with_push_stats,
    wire_standards,
};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_BOUNDED_MCP_RESOURCE_BYTES: usize = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;

pub(crate) fn get_or_build_cached_digest(
    shared: &PushRuntimeState,
    q: &DigestWindowQuery,
    query_key: &str,
) -> maint_core::error::Result<Arc<MaintTelemetryDigestV1>> {
    let seq = shared.latest_seq.load(Ordering::Relaxed);
    if let Ok(guard) = shared.snapshot_cache.lock()
        && let Some(ref c) = *guard
        && c.seq == seq
        && c.query_key == query_key
        && c.built_at.elapsed() < Duration::from_secs(2)
    {
        return Ok(Arc::clone(&c.digest));
    }
    let built = build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, q, None, false)?;
    let arc = Arc::new(built.digest);
    if let Ok(mut guard) = shared.snapshot_cache.lock() {
        *guard = Some(CachedOpenBusDigest {
            seq,
            query_key: query_key.to_owned(),
            built_at: Instant::now(),
            digest: Arc::clone(&arc),
        });
    }
    Ok(arc)
}

fn handle_report_query(
    stream: &mut TcpStream,
    shared: &PushRuntimeState,
    kind: &str,
    section: &str,
    target: &str,
    cors_origin: Option<&str>,
) {
    let hours = parse_query_param(target, "hours")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(24)
        .clamp(1, 24 * 30);
    let compact = parse_query_bool(target, "compact").unwrap_or(true);
    let include_live = parse_query_bool(target, "includeLive").unwrap_or(false);
    let include_external = parse_query_bool(target, "includeExternal").unwrap_or(false);
    let domain = parse_query_param(target, "domain");
    let level = parse_query_param(target, "level");
    let component = parse_query_param(target, "component");
    let op_id = parse_query_param(target, "opId");
    let trace_id = parse_query_param(target, "traceId");
    let scope = parse_query_param(target, "scope");
    let req = TelemetryQueryReq {
        kind,
        section,
        domain: domain.as_deref(),
        level: level.as_deref(),
        component: component.as_deref(),
        op_id: op_id.as_deref(),
        trace_id: trace_id.as_deref(),
        scope: scope.as_deref(),
        hours,
        limit: 50,
        compact,
        include_external,
        include_live,
        ..Default::default()
    };
    let ledger = CachedJsonSessionProvider;
    match query_telemetry_report(&shared.main_dir, &shared.out_dir, &req, None, &ledger) {
        Ok((payload, _)) => write_json_response(stream, "200 OK", &payload, cors_origin),
        Err(e) => write_http_err_json(
            stream,
            "500 Internal Server Error",
            e.error_code(),
            &e.to_string(),
            cors_origin,
        ),
    }
}

pub(crate) fn handle_telemetry_and_report_route(
    mut stream: TcpStream,
    req: &crate::http_io::ParsedHttpRequest,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    cfg_snap: &TelemetryDigestCfg,
    cors_origin: Option<&str>,
) {
    let path = req.path.as_str();
    let target = req.target.as_str();
    let accept_header = req.accept_header.as_deref();
    match path {
        "/metrics" => {
            if !cfg_snap.openmetrics_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_FEATURE_DISABLED",
                    "openmetrics_disabled",
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => {
                    let push_stats = push_telemetry_snapshot();
                    let mut body = render_openmetrics_1_0_with_push_stats(&digest, &push_stats);
                    let extra = format!(
                        "# TYPE maint_openbus_http_requests_total counter\nmaint_openbus_http_requests_total {}\n# TYPE maint_openbus_http_rejected_total counter\nmaint_openbus_http_rejected_total {}\n# TYPE maint_openbus_active_sse_clients gauge\nmaint_openbus_active_sse_clients {}\n",
                        shared.http_requests_total.load(Ordering::Relaxed),
                        shared.http_rejected_total.load(Ordering::Relaxed),
                        shared.active_sse_clients.load(Ordering::Relaxed),
                    );
                    if let Some(stripped) = body.strip_suffix("# EOF\n") {
                        body.truncate(stripped.len());
                    }
                    body.push_str(&extra);
                    shared.traffic.append_metrics(&mut body);
                    for (metric, counter) in [
                        ("ipc_rate_limited", &shared.ipc_rate_limited),
                        ("ipc_write_failures", &shared.ipc_write_failures),
                        ("sse_invalid_cursors", &shared.sse_invalid_cursors),
                    ] {
                        use std::fmt::Write as _;
                        let _ = writeln!(
                            body,
                            "# TYPE maint_openbus_{metric} counter\nmaint_openbus_{metric}_total {}",
                            counter.load(Ordering::Relaxed)
                        );
                    }
                    body.push_str("# EOF\n");
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        body.as_bytes(),
                        cors_origin,
                    );
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/otlp/metrics" => {
            if !cfg_snap.otlp_http_json_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_FEATURE_DISABLED",
                    "otlp_disabled",
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &build_otlp_metrics_json(&digest),
                    cors_origin,
                ),
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/telemetry/snapshot" | "/v1/telemetry/series" => {
            let q = parse_digest_window_query(target);
            let domain_filter = parse_query_param(target, "domain");
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => {
                    if path == "/v1/telemetry/series" {
                        let filtered =
                            filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &TelemetrySeriesReply {
                                ok: true,
                                schema_version: &digest.schema_version,
                                generated_at_utc: &digest.generated_at_utc,
                                domain_filter: domain_filter.as_deref(),
                                window: &digest.window,
                                kpis: &digest.kpis,
                                series: filtered,
                            },
                            cors_origin,
                        );
                    } else {
                        write_json_response(&mut stream, "200 OK", digest.as_ref(), cors_origin);
                    }
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/config/domains" => {
            let payload = build_config_domains_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/daemons" => {
            let payload = maint_core::platform_ports()
                .daemon_control
                .build_daemon_status_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/extensions/topology" => {
            let payload = build_extensions_topology_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        maint_core::open_bus::NETWORK_TRAFFIC_PATH | maint_core::open_bus::NETWORK_SAMPLE_PATH => {
            crate::routes_traffic::handle_network_traffic(
                &mut stream,
                &shared,
                &cfg_snap.push,
                path == maint_core::open_bus::NETWORK_SAMPLE_PATH,
                cors_origin,
            );
        }
        "/v1/network/compiled" => {
            let payload = build_network_compiled_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/capabilities" => {
            let payload = build_capabilities_payload(&CapabilitiesInput {
                main_dir: &shared.main_dir,
                out_dir: &shared.out_dir,
                home_source: "open_bus",
                initialized: true,
                include_open_bus: false,
                include_mcp_snippet: false,
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/reports/audit-latest" => {
            let audit_p = OutPaths::new(&shared.out_dir).audit_latest_json();
            match read_bounded_json_text(&audit_p, MAX_BOUNDED_MCP_RESOURCE_BYTES) {
                Ok(raw) => {
                    let trimmed = raw.trim();
                    if !(trimmed.starts_with('{') && trimmed.ends_with('}'))
                        && !(trimmed.starts_with('[') && trimmed.ends_with(']'))
                    {
                        write_http_err_json(
                            &mut stream,
                            "500 Internal Server Error",
                            "E_INVALID_JSON",
                            "audit_latest_malformed_json",
                            cors_origin,
                        );
                        return;
                    }
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        raw.as_bytes(),
                        cors_origin,
                    );
                }
                Err(_) => write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_NOT_FOUND",
                    "audit_latest_not_found",
                    cors_origin,
                ),
            }
        }
        "/v1/reports/memory-file-cache" => {
            handle_report_query(
                &mut stream,
                &shared,
                "memory_file_cache",
                "all",
                target,
                cors_origin,
            );
        }
        "/v1/reports/storage-reclaim" => {
            handle_report_query(
                &mut stream,
                &shared,
                "storage_reclaim",
                "all",
                target,
                cors_origin,
            );
        }
        "/v1/reports/digest" => {
            handle_report_query(
                &mut stream,
                &shared,
                "digest",
                "summary",
                target,
                cors_origin,
            );
        }
        "/v1/reports/audit-history" => {
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 500);
            let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0)
                    .read_tail(limit)
            } else {
                Vec::new()
            };
            write_json_response(
                &mut stream,
                "200 OK",
                &AuditHistoryRowsReply {
                    ok: true,
                    count: rows.len(),
                    limit,
                    rows: &rows,
                },
                cors_origin,
            );
        }
        "/v1/reports/logs" => {
            handle_report_query(&mut stream, &shared, "logs", "summary", target, cors_origin);
        }
        "/v1/logs/health" => {
            let health = maint_observe::logs::build_log_health_snapshot(
                Some(&shared.out_dir),
                &shared.main_dir,
            );
            write_json_response(
                &mut stream,
                "200 OK",
                &LogHealthReply {
                    ok: true,
                    schema_version: "1.0",
                    log_health: health,
                },
                cors_origin,
            );
        }
        "/v1/otlp/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 500);
            let payload = wire_standards::build_otlp_logs_json(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                limit,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/otlp/traces" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 256);
            let payload = wire_standards::build_otlp_traces_json(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                limit,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/streams/logs" => {
            handle_logs_stream(&mut stream, &shared, target, accept_header, cors_origin)
        }
        "/v1/streams/audit-history" => {
            handle_audit_history_stream(&mut stream, &shared, target, accept_header, cors_origin)
        }
        "/v1/telemetry/stream" => {
            let type_filters = parse_sse_type_filters(target);
            let include_snapshot = parse_query_bool(target, "includeSnapshot").unwrap_or(true);
            serve_sse_stream(
                stream,
                shared,
                stop,
                req.last_event_id,
                cors_origin,
                &type_filters,
                include_snapshot,
            );
        }
        _ => write_http_err_json(
            &mut stream,
            "404 Not Found",
            "E_NOT_FOUND",
            "not_found",
            cors_origin,
        ),
    }
}
