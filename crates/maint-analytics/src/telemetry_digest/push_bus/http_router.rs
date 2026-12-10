use super::ct_eq_bytes;
use super::sse::serve_sse_stream;
use super::PushRuntimeState;
use crate::telemetry_digest::{
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with, build_telemetry_digest_report,
    build_telemetry_json_schema_2020_12, read_latest_push_seq, render_openmetrics_1_0,
    wire_standards, DigestWindowQuery, QuantitativeCurve,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::store::RollingStore;
use maint_core::sync::read_json_no_bom;
use maint_core::{HomePaths, OutPaths};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_HTTP_HDR_BYTES: usize = 16 * 1024;

fn parse_query_param(target: &str, key: &str) -> Option<String> {
    let (_, qs) = target.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(maint_core::percent_decode(v));
            }
        }
    }
    None
}

fn parse_query_bool(target: &str, key: &str) -> Option<bool> {
    parse_query_param(target, key).map(|v| {
        let low = v.trim().to_ascii_lowercase();
        !matches!(low.as_str(), "" | "0" | "false" | "no" | "off")
    })
}

fn parse_sse_type_filters(target: &str) -> Vec<String> {
    let Some(raw) = parse_query_param(target, "types") else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// Filter [`QuantitativeCurve`] items by domain identifier (`disk_gc`, `memory_cache`, `audit_health`, `ai_sessions`).
#[must_use]
pub fn filter_curves_by_domain(
    curves: &[QuantitativeCurve],
    domain: Option<&str>,
) -> Vec<QuantitativeCurve> {
    let Some(dom) = domain.map(str::trim).filter(|s| !s.is_empty()) else {
        return curves.to_vec();
    };
    curves
        .iter()
        .filter(|c| c.domain.eq_ignore_ascii_case(dom))
        .cloned()
        .collect()
}

const OPEN_BUS_DISCOVERY_TEMPLATE: &str = r#"{
  "ok": true,
  "schemaVersion": "1.0",
  "protocols": [
    "cloudevents/1.0",
    "openmetrics/1.0",
    "otlp-http-json/1.0",
    "json-schema/2020-12",
    "asyncapi/3.0",
    "mcp/2025-11-25"
  ],
  "mcpResources": [
    "maint://runtime/daemons",
    "maint://config/capabilities",
    "maint://config/domains",
    "maint://config/catalog",
    "maint://extensions/topology",
    "maint://reports/audit-latest",
    "maint://reports/autogc-latest",
    "maint://reports/memcache",
    "maint://reports/gc-trend",
    "maint://reports/audit-history",
    "maint://reports/logs",
    "maint://logs/health",
    "maint://telemetry/endpoints",
    "maint://telemetry/snapshot",
    "maint://telemetry/series",
    "maint://telemetry/openmetrics",
    "maint://telemetry/otlp-metrics",
    "maint://telemetry/push-stream",
    "maint://telemetry/schema",
    "maint://telemetry/asyncapi"
  ],
  "cloudEventTypes": [
    "dev.maint.telemetry.connected.v1",
    "dev.maint.telemetry.digest.ready.v1",
    "dev.maint.telemetry.audit.completed.v1",
    "dev.maint.telemetry.gc.completed.v1",
    "dev.maint.telemetry.config.reloaded.v1",
    "dev.maint.telemetry.log.alert.v1"
  ],
  "enableHint": "maint config patch --target logging_policy --pointer /telemetryDigest/push/sse_enabled --json-value true --approve"
}"#;

const OPEN_BUS_ROUTES: [(&str, &str); 22] = [
    ("health", "/v1/telemetry/health"),
    ("discovery", "/v1/telemetry/discovery"),
    ("mcp", "/mcp"),
    (
        "snapshot",
        "/v1/telemetry/snapshot{?window,bucket,days,hours}",
    ),
    ("series", "/v1/telemetry/series{?window,bucket,domain}"),
    (
        "streamSse",
        "/v1/telemetry/stream{?lastEventId,types,includeSnapshot}",
    ),
    ("schema", "/v1/telemetry/schema"),
    ("asyncapi", "/v1/telemetry/asyncapi"),
    ("openmetrics", "/metrics"),
    ("otlpMetrics", "/v1/otlp/metrics"),
    ("runtimeDaemons", "/v1/runtime/daemons"),
    ("runtimeCapabilities", "/v1/runtime/capabilities"),
    ("configDomains", "/v1/config/domains"),
    ("reportsAuditLatest", "/v1/reports/audit-latest"),
    ("reportsMemcache", "/v1/reports/memcache{?hours}"),
    ("reportsGcTrend", "/v1/reports/gc-trend"),
    ("reportsAuditHistory", "/v1/reports/audit-history{?limit}"),
    (
        "reportsLogs",
        "/v1/reports/logs{?hours,domain,level,component,opId,traceId,compact}",
    ),
    ("logsHealth", "/v1/logs/health"),
    ("otlpLogs", "/v1/otlp/logs{?hours,limit}"),
    ("extensionsTopology", "/v1/extensions/topology"),
    ("networkCompiled", "/v1/network/compiled"),
];

/// Build the canonical headless Open Bus discovery payload (`OpenBusDiscoveryV1`) without exposing raw Bearer secrets.
#[must_use]
pub fn build_open_bus_discovery_payload(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> Value {
    let outp = OutPaths::new(out_dir);
    let configured_ep = format!(
        "http://{}:{}",
        cfg.push.resolved_bind_addr(),
        cfg.push.sse_port
    );
    let seq = read_latest_push_seq(out_dir);
    let token_p = outp.telemetry_push_token_file();
    let base_url = live_endpoint.unwrap_or(&configured_ep);

    let mut routes = serde_json::Map::with_capacity(OPEN_BUS_ROUTES.len());
    for (key, suffix) in OPEN_BUS_ROUTES {
        let mut full = String::with_capacity(base_url.len() + suffix.len());
        full.push_str(base_url);
        full.push_str(suffix);
        routes.insert(key.to_owned(), Value::String(full));
    }

    let mut root: serde_json::Map<String, Value> =
        serde_json::from_str(OPEN_BUS_DISCOVERY_TEMPLATE).unwrap_or_default();
    root.insert(
        "maintHome".to_owned(),
        Value::String(main_dir.display().to_string()),
    );
    root.insert(
        "outDir".to_owned(),
        Value::String(out_dir.display().to_string()),
    );
    root.insert("enabled".to_owned(), Value::Bool(cfg.enabled));
    root.insert(
        "sseEnabled".to_owned(),
        Value::Bool(cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled),
    );
    root.insert(
        "namedPipeEnabled".to_owned(),
        Value::Bool(cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled),
    );
    root.insert(
        "endpoint".to_owned(),
        live_endpoint.map_or(Value::Null, |s| Value::String(s.to_owned())),
    );
    root.insert(
        "configuredEndpoint".to_owned(),
        Value::String(configured_ep),
    );
    root.insert(
        "pipeName".to_owned(),
        live_pipe.map_or(Value::Null, |s| Value::String(s.to_owned())),
    );
    root.insert(
        "configuredPipeName".to_owned(),
        Value::String(cfg.push.resolved_pipe_name().to_owned()),
    );
    root.insert("latestSeq".to_owned(), Value::from(seq));
    root.insert(
        "auth".to_owned(),
        json!({
            "bearerRequired": cfg.push.sse_require_bearer,
            "tokenFile": token_p.display().to_string(),
            "tokenFileExists": token_p.is_file(),
            "loopbackCorsOnly": true,
            "methods": ["GET", "POST", "DELETE", "OPTIONS"]
        }),
    );
    root.insert("routes".to_owned(), Value::Object(routes));
    Value::Object(root)
}

#[must_use]
pub fn parse_digest_window_query(target: &str) -> DigestWindowQuery {
    DigestWindowQuery {
        preset: parse_query_param(target, "window"),
        days: parse_query_param(target, "days").and_then(|s| s.parse::<f64>().ok()),
        hours: parse_query_param(target, "hours").and_then(|s| s.parse::<i64>().ok()),
        from_utc: parse_query_param(target, "fromUtc"),
        to_utc: parse_query_param(target, "toUtc"),
        bucket: parse_query_param(target, "bucket"),
        tz_offset_minutes: parse_query_param(target, "tzOffsetMinutes")
            .and_then(|s| s.parse::<i32>().ok()),
        week_start_day: parse_query_param(target, "weekStartDay"),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>, bool)> {
    let mut acc = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_HDR_BYTES.saturating_sub(acc.len()));
                acc.extend_from_slice(&chunk[..take]);
                if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
                if let Some(pos) = acc.windows(2).position(|w| w == b"\n\n") {
                    header_end = Some(pos + 2);
                    break;
                }
                if acc.len() >= MAX_HTTP_HDR_BYTES {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    if acc.is_empty() {
        return None;
    }
    let split_at = header_end.unwrap_or(acc.len());
    let head_txt = String::from_utf8_lossy(&acc[..split_at]).into_owned();
    let mut content_len: usize = 0;
    for ln in head_txt.lines().skip(1) {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    const MAX_MCP_BODY_BYTES: usize = 256 * 1024;
    if content_len > MAX_MCP_BODY_BYTES {
        return Some((head_txt, Vec::new(), true));
    }
    let mut body = Vec::with_capacity(content_len);
    if split_at < acc.len() {
        let take = (acc.len() - split_at).min(content_len);
        body.extend_from_slice(&acc[split_at..split_at + take]);
    }
    while body.len() < content_len {
        let want = (content_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    Some((head_txt, body, false))
}

fn is_loopback_origin(origin: &str) -> bool {
    let low = origin.trim().to_ascii_lowercase();
    low.starts_with("http://127.0.0.1")
        || low.starts_with("http://localhost")
        || low.starts_with("http://[::1]")
}

pub(super) fn handle_http_conn(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
) {
    struct HttpConnGuard(Arc<PushRuntimeState>);
    impl Drop for HttpConnGuard {
        fn drop(&mut self) {
            self.0.active_http_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _conn_guard = HttpConnGuard(Arc::clone(&shared));
    // Windows Winsock accepted sockets inherit listener non-blocking mode; restore blocking before setting timeouts to avoid a 100% CPU WouldBlock spin.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Some((req_txt, req_body, payload_too_large)) = read_http_request(&mut stream) else {
        return;
    };
    let mut lines = req_txt.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let mut auth_header: Option<String> = None;
    let mut last_event_id: Option<u64> = None;
    let mut origin_header: Option<String> = None;
    let mut mcp_session_header: Option<String> = None;
    for ln in lines {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("last-event-id") {
                last_event_id = v.trim().parse::<u64>().ok();
            } else if k.eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("mcp-session-id") {
                mcp_session_header = Some(v.trim().to_owned());
            }
        }
    }
    if let Some(ref org) = origin_header {
        if !org.is_empty() && !is_loopback_origin(org) {
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json; charset=utf-8",
                br#"{"ok":false,"error":"forbidden_origin"}"#,
                None,
            );
            return;
        }
    }
    let cors_origin = origin_header.as_deref().filter(|o| is_loopback_origin(o));

    if method == "OPTIONS" {
        write_http_response(
            &mut stream,
            "204 No Content",
            "text/plain",
            b"",
            cors_origin,
        );
        return;
    }
    let path = target.split('?').next().unwrap_or("/");
    if payload_too_large {
        write_http_response(
            &mut stream,
            "413 Payload Too Large",
            "application/json; charset=utf-8",
            br#"{"ok":false,"error":"payload_too_large"}"#,
            cors_origin,
        );
        return;
    }
    let method_allowed = match path {
        "/mcp" => matches!(method, "POST" | "DELETE"),
        _ => method == "GET",
    };
    if !method_allowed {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            br#"{"ok":false,"error":"method_not_allowed"}"#,
            cors_origin,
        );
        return;
    }
    if last_event_id.is_none() {
        last_event_id =
            parse_query_param(target, "lastEventId").and_then(|s| s.trim().parse::<u64>().ok());
    }

    let cfg_snap = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();
    if cfg_snap.push.sse_require_bearer {
        let expected = format!("Bearer {}", shared.bearer_token);
        let authorized = auth_header
            .as_deref()
            .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), expected.as_bytes()));
        if !authorized {
            write_http_response(
                &mut stream,
                "401 Unauthorized",
                "application/json",
                br#"{"ok":false,"error":"unauthorized"}"#,
                cors_origin,
            );
            return;
        }
    }

    if !cfg_snap.enabled && path != "/v1/telemetry/health" && path != "/mcp" {
        write_http_response(
            &mut stream,
            "503 Service Unavailable",
            "application/json; charset=utf-8",
            br#"{"ok":false,"error":"telemetry_digest_disabled"}"#,
            cors_origin,
        );
        return;
    }

    if path == "/mcp" {
        if method == "DELETE" {
            write_http_response(
                &mut stream,
                "204 No Content",
                "text/plain",
                b"",
                cors_origin,
            );
            return;
        }
        let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
        let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
        let out = super::mcp_http::handle_mcp_http_post(
            &req_body,
            mcp_session_header.as_deref(),
            &shared.main_dir,
            &shared.out_dir,
            &cfg_snap,
            ep.as_deref(),
            pipe.as_deref(),
        );
        let mut hdr = format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nMcp-Session-Id: {}\r\nMcp-Protocol-Version: 2025-11-25\r\nConnection: close\r\n",
            out.status,
            out.body.len(),
            out.session_id
        );
        if let Some(org) = cors_origin {
            hdr.push_str(&format!(
                "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID\r\nVary: Origin\r\n"
            ));
        }
        hdr.push_str("\r\n");
        let _ = stream.write_all(hdr.as_bytes());
        if !out.is_notification && !out.body.is_empty() {
            let _ = stream.write_all(&out.body);
        }
        let _ = stream.flush();
        return;
    }

    match path {
        "/v1/telemetry/health" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let outp = OutPaths::new(&shared.out_dir);
            let payload = json!({
                "ok": true,
                "enabled": cfg_snap.enabled,
                "schema": "maint.telemetry.open_bus.v1",
                "protocols": [
                    "cloudevents/1.0",
                    "openmetrics/1.0",
                    "otlp-http-json/1.0",
                    "json-schema/2020-12",
                    "asyncapi/3.0"
                ],
                "seq": shared.latest_seq.load(Ordering::Relaxed),
                "endpoint": ep,
                "pipeName": pipe,
                "sseRequireBearer": cfg_snap.push.sse_require_bearer,
                "tokenFile": outp.telemetry_push_token_file().display().to_string(),
                "discoveryPath": "/v1/telemetry/discovery",
                "runtimeStatusPath": "/v1/runtime/daemons",
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/telemetry/discovery" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let payload = build_open_bus_discovery_payload(
                &shared.main_dir,
                &shared.out_dir,
                &cfg_snap,
                ep.as_deref(),
                pipe.as_deref(),
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/metrics" => {
            if !cfg_snap.openmetrics_enabled {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"openmetrics_disabled"}"#,
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, &q, None, false)
            {
                Ok(built) => {
                    let body = render_openmetrics_1_0(&built.digest).into_bytes();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => write_json_response(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/otlp/metrics" => {
            if !cfg_snap.otlp_http_json_enabled {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"otlp_disabled"}"#,
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, &q, None, false)
            {
                Ok(built) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &build_otlp_metrics_json(&built.digest),
                    cors_origin,
                ),
                Err(e) => write_json_response(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/telemetry/schema" => {
            if !cfg_snap.schema_discovery_enabled {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"schema_discovery_disabled"}"#,
                    cors_origin,
                );
                return;
            }
            let body =
                serde_json::to_vec(&build_telemetry_json_schema_2020_12()).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/schema+json; charset=utf-8",
                &body,
                cors_origin,
            );
        }
        "/v1/telemetry/asyncapi" => {
            if !cfg_snap.schema_discovery_enabled {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"schema_discovery_disabled"}"#,
                    cors_origin,
                );
                return;
            }
            let live_ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let fallback_ep = format!(
                "{}:{}",
                cfg_snap.push.resolved_bind_addr(),
                cfg_snap.push.sse_port
            );
            let live_pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let pipe = live_pipe
                .as_deref()
                .unwrap_or_else(|| cfg_snap.push.resolved_pipe_name());
            let body =
                build_telemetry_asyncapi_3_0_with(live_ep.as_deref().unwrap_or(&fallback_ep), pipe)
                    .into_bytes();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/yaml; charset=utf-8",
                &body,
                cors_origin,
            );
        }
        "/v1/telemetry/snapshot" | "/v1/telemetry/series" => {
            let q = parse_digest_window_query(target);
            let domain_filter = parse_query_param(target, "domain");
            match build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, &q, None, false)
            {
                Ok(built) => {
                    if path == "/v1/telemetry/series" {
                        let filtered =
                            filter_curves_by_domain(&built.digest.curves, domain_filter.as_deref());
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "schemaVersion": built.digest.schema_version,
                                "generatedAtUtc": built.digest.generated_at_utc,
                                "domainFilter": domain_filter,
                                "window": built.digest.window,
                                "kpis": built.digest.kpis,
                                "series": filtered,
                            }),
                            cors_origin,
                        );
                    } else {
                        write_json_response(&mut stream, "200 OK", &built.digest, cors_origin);
                    }
                }
                Err(e) => write_json_response(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/config/domains" => {
            let domains =
                maint_core::build_domain_inventory(&shared.main_dir, Some(&shared.out_dir));
            let plane_meta = maint_core::global_config_plane_pool()
                .snapshot_for(&shared.main_dir)
                .ok();
            let daemons =
                maint_win32::build_daemon_status_payload(&shared.main_dir, &shared.out_dir);
            let payload = json!({
                "ok": true,
                "schemaVersion": "1.0",
                "maintHome": shared.main_dir.display().to_string(),
                "outDir": shared.out_dir.display().to_string(),
                "generations": plane_meta.as_ref().map(|s| s.generations),
                "loadedFromLkg": plane_meta.as_ref().is_some_and(|s| s.loaded_from_lkg),
                "lastError": plane_meta.as_ref().and_then(|s| s.last_error.clone()),
                "domainsCount": domains.len(),
                "domains": domains,
                "daemons": {
                    "sysConfigGeneration": daemons.pointer("/sysDaemon/snapshot/configGeneration").cloned().unwrap_or(Value::Null),
                    "userConfigGeneration": daemons.pointer("/userDaemon/snapshot/configGeneration").cloned().unwrap_or(Value::Null),
                    "sysHotReloadLkg": daemons.pointer("/sysDaemon/snapshot/hotReloadLkg").cloned().unwrap_or(Value::Null),
                    "userHotReloadLkg": daemons.pointer("/userDaemon/snapshot/hotReloadLkg").cloned().unwrap_or(Value::Null),
                }
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/daemons" => {
            let payload =
                maint_win32::build_daemon_status_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/extensions/topology" => {
            let snap_opt = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(&shared.main_dir)
                .ok();
            let mut eff_pol = snap_opt
                .as_ref()
                .map(|s| (*s.policy).clone())
                .unwrap_or_default();
            let admin_stacks = snap_opt
                .as_ref()
                .map(|s| s.network.stacks.clone())
                .unwrap_or_default();
            let ext_doc = maint_core::third_party::load_third_party_extensions(&shared.out_dir);
            let _ =
                maint_core::third_party::merge_user_extensions_into_policy(&mut eff_pol, &ext_doc);
            let (merged_stacks, merge_warnings) =
                maint_core::merge_network_stacks(&admin_stacks, &ext_doc.network_stacks);
            let dag =
                maint_core::third_party::build_extension_topology(&eff_pol, &merged_stacks).ok();
            let user_st: Value =
                read_json_no_bom(&OutPaths::new(&shared.out_dir).daemon_user_state())
                    .unwrap_or(Value::Null);
            let payload = json!({
                "ok": true,
                "dag": dag,
                "mergeWarnings": merge_warnings,
                "liveCompanions": user_st.get("companions").cloned().unwrap_or_else(|| json!([])),
                "liveTasks": user_st.get("monitoredTasks").cloned().unwrap_or_else(|| json!([])),
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/network/compiled" => {
            let snap_opt = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(&shared.main_dir)
                .ok();
            let net_cfg = snap_opt
                .as_ref()
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let ext_doc = maint_core::third_party::load_third_party_extensions(&shared.out_dir);
            let (merged_stacks, merge_warnings) =
                maint_core::merge_network_stacks(&net_cfg.stacks, &ext_doc.network_stacks);
            let upstream_port = net_cfg.resolve_proxy_ports().0;
            let resolved_envs =
                maint_core::resolve_all_companion_network_envs(upstream_port, &merged_stacks);
            let ring_dir = OutPaths::new(&shared.out_dir).network_lkg_ring_dir();
            let lkg_history = maint_core::LkgCompileRing::list_entries(&ring_dir);
            let latest_snapshot = maint_core::LkgCompileRing::load_generation(&ring_dir, None)
                .ok()
                .map(|s| {
                    json!({
                        "generation": s.generation,
                        "compiledAtUtc": s.compiled_at_utc,
                        "profileSha256": s.profile_sha256,
                        "sourceSha256": s.source_sha256,
                        "conflicts": s.conflicts,
                        "provenance": s.provenance,
                        "mergedStackIds": s.merged_stack_ids,
                    })
                });
            let payload = json!({
                "ok": true,
                "upstreamPort": upstream_port,
                "stackCount": merged_stacks.stacks.len(),
                "mergeWarnings": merge_warnings,
                "resolvedEnvs": resolved_envs,
                "lkgHistory": lkg_history,
                "latestSnapshot": latest_snapshot,
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/capabilities" => {
            let cap =
                crate::discovery::probe_capabilities(Some(&shared.main_dir), Some(&shared.out_dir));
            let hp = HomePaths::new(&shared.main_dir);
            let payload = json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "maintHome": shared.main_dir.display().to_string(),
                "outDir": shared.out_dir.display().to_string(),
                "capabilities": cap,
                "configsPresent": {
                    "policy": hp.policy().is_file(),
                    "policyLocal": hp.policy_local().is_file(),
                    "network": hp.network().is_file(),
                    "networkLocal": hp.network_local().is_file(),
                    "loggingPolicy": hp.logging_policy().is_file(),
                    "loggingPolicyLocal": hp.logging_policy_local().is_file(),
                    "catalogOverridesLocal": hp.catalog_overrides_local().is_file(),
                    "thirdPartyExtensions": OutPaths::new(&shared.out_dir).third_party_extensions().is_file(),
                }
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/reports/audit-latest" => {
            let audit_p = OutPaths::new(&shared.out_dir).audit_latest_json();
            match read_json_no_bom::<Value>(&audit_p) {
                Ok(v) => write_json_response(&mut stream, "200 OK", &v, cors_origin),
                Err(_) => {
                    write_http_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json; charset=utf-8",
                        br#"{"ok":false,"error":"audit_latest_not_found"}"#,
                        cors_origin,
                    );
                }
            }
        }
        "/v1/reports/memcache" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let include_live = parse_query_param(target, "includeLive")
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
            let live_val = if include_live {
                crate::memcache::sample_live_memcache_value(&shared.main_dir, "open_bus_live").ok()
            } else {
                None
            };
            match crate::memcache::build_maint_mem_cache_report(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                live_val.as_ref(),
            ) {
                Ok(built) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "ok": true,
                        "hours": hours,
                        "analytics": built.analytics,
                    }),
                    cors_origin,
                ),
                Err(e) => write_json_response(
                    &mut stream,
                    "500 Internal Server Error",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/reports/gc-trend" => {
            match crate::gc::build_maint_gc_trend_report(&shared.out_dir, &shared.main_dir, false) {
                Ok(built) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "ok": true,
                        "analytics": built.analytics,
                    }),
                    cors_origin,
                ),
                Err(e) => write_json_response(
                    &mut stream,
                    "500 Internal Server Error",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/reports/audit-history" => {
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 500);
            let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                RollingStore::<Value>::new(&hist_p, 0).read_tail(limit)
            } else {
                Vec::new()
            };
            write_json_response(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": true,
                    "count": rows.len(),
                    "limit": limit,
                    "rows": rows,
                }),
                cors_origin,
            );
        }
        "/v1/reports/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let compact = parse_query_bool(target, "compact").unwrap_or(true);
            let op_id = parse_query_param(target, "opId").unwrap_or_default();
            let trace_id = parse_query_param(target, "traceId").unwrap_or_default();
            let opts = crate::logs::LogFilterOpts {
                hours,
                levels: parse_query_param(target, "level").into_iter().collect(),
                components: parse_query_param(target, "component").into_iter().collect(),
                domains: parse_query_param(target, "domain").into_iter().collect(),
                op_id: op_id.clone(),
                trace_id,
                include_external: parse_query_bool(target, "includeExternal").unwrap_or(false),
                source_scope: parse_query_param(target, "scope"),
            };
            match crate::logs::get_maint_log_analytics(
                Some(&shared.out_dir),
                &shared.main_dir,
                &opts,
            ) {
                Ok(an) => {
                    let cfg_gens = maint_core::global_config_plane_pool()
                        .snapshot_for(&shared.main_dir)
                        .ok()
                        .map(|s| s.generations);
                    let payload = if compact {
                        let mut v = crate::logs::format_logs_agent_summary_value(&an, &op_id);
                        if let Some(m) = v.as_object_mut() {
                            m.insert("ok".to_owned(), json!(true));
                            m.insert("configGenerations".to_owned(), json!(cfg_gens));
                        }
                        v
                    } else {
                        json!({
                            "ok": true,
                            "configGenerations": cfg_gens,
                            "analytics": an,
                        })
                    };
                    write_json_response(&mut stream, "200 OK", &payload, cors_origin);
                }
                Err(e) => write_json_response(
                    &mut stream,
                    "500 Internal Server Error",
                    &json!({ "ok": false, "error": e.to_string() }),
                    cors_origin,
                ),
            }
        }
        "/v1/logs/health" => {
            let health =
                crate::logs::build_log_health_snapshot(Some(&shared.out_dir), &shared.main_dir);
            write_json_response(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": true,
                    "schemaVersion": "1.0",
                    "logHealth": health,
                }),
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
        "/v1/telemetry/stream" => {
            let type_filters = parse_sse_type_filters(target);
            let include_snapshot = parse_query_bool(target, "includeSnapshot").unwrap_or(true);
            serve_sse_stream(
                stream,
                shared,
                stop,
                last_event_id,
                cors_origin,
                &type_filters,
                include_snapshot,
            );
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"ok":false,"error":"not_found"}"#,
                cors_origin,
            );
        }
    }
}
fn write_json_response<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    cors_origin: Option<&str>,
) {
    let body = serde_json::to_vec(payload).unwrap_or_default();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        cors_origin,
    );
}

pub(super) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    cors_origin: Option<&str>,
) {
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(org) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}
