use super::ct_eq_bytes;
use super::sse::serve_sse_stream;
use super::{CachedOpenBusDigest, PushRuntimeState};
use crate::telemetry_digest::{
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with, build_telemetry_digest_report,
    read_latest_push_seq, render_openmetrics_1_0, wire_standards, DigestWindowQuery,
    MaintTelemetryDigestV1, QuantitativeCurve,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::store::RollingStore;
use maint_core::sync::read_json_no_bom;
use maint_core::{
    new_op_id, now_iso_utc, redact_text_cow, HomePaths, NdjsonFrameV1, OutPaths, StreamFrameKind,
    STREAM_SCHEMA_V1,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

const OPEN_BUS_DISCOVERY_STATIC_PREFIX: &str = r#"{"ok":true,"schemaVersion":"1.0","protocols":["cloudevents/1.0","openmetrics/1.0","otlp-http-json/1.0","json-schema/2020-12","asyncapi/3.0","mcp/2025-11-25"],"mcpResources":["maint://runtime/daemons","maint://config/capabilities","maint://config/domains","maint://config/catalog","maint://extensions/topology","maint://reports/audit-latest","maint://reports/autogc-latest","maint://reports/memcache","maint://reports/gc-trend","maint://reports/audit-history","maint://reports/logs","maint://logs/health","maint://telemetry/endpoints","maint://telemetry/snapshot","maint://telemetry/series","maint://telemetry/openmetrics","maint://telemetry/otlp-metrics","maint://telemetry/push-stream","maint://telemetry/schema","maint://telemetry/asyncapi"],"cloudEventTypes":["dev.maint.telemetry.connected.v1","dev.maint.telemetry.digest.ready.v1","dev.maint.telemetry.audit.completed.v1","dev.maint.telemetry.gc.completed.v1","dev.maint.telemetry.config.reloaded.v1","dev.maint.telemetry.log.alert.v1"],"enableHint":"maint config patch --target logging_policy --pointer /telemetryDigest/push/sse_enabled --json-value true --approve","#;

const OPEN_BUS_ROUTES: [(&str, &str); 25] = [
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
    ("openapi", "/v1/telemetry/openapi.json"),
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
    (
        "streamsLogs",
        "/v1/streams/logs{?hours,level,domain,component,limit,cursor}",
    ),
    (
        "streamsAuditHistory",
        "/v1/streams/audit-history{?afterSeq,limit}",
    ),
    ("logsHealth", "/v1/logs/health"),
    ("otlpLogs", "/v1/otlp/logs{?hours,limit}"),
    ("extensionsTopology", "/v1/extensions/topology"),
    ("networkCompiled", "/v1/network/compiled"),
];

fn push_json_str(out: &mut String, s: &str) {
    if let Ok(q) = serde_json::to_string(s) {
        out.push_str(&q);
    } else {
        out.push_str("\"\"");
    }
}

fn push_json_opt_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

/// Build the canonical Open Bus discovery JSON directly without allocating intermediate `serde_json::Map`s.
#[must_use]
pub(super) fn build_open_bus_discovery_json(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> String {
    use std::fmt::Write as _;

    let outp = OutPaths::new(out_dir);
    let configured_ep = format!(
        "http://{}:{}",
        cfg.push.resolved_bind_addr(),
        cfg.push.sse_port
    );
    let seq = read_latest_push_seq(out_dir);
    let token_p = outp.telemetry_push_token_file();
    let base_url = live_endpoint.unwrap_or(&configured_ep);
    let sse_on = cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled;
    let pipe_on = cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled;

    let mut out = String::with_capacity(2800);
    out.push_str(OPEN_BUS_DISCOVERY_STATIC_PREFIX);
    out.push_str("\"maintHome\":");
    push_json_str(&mut out, &main_dir.display().to_string());
    out.push_str(",\"outDir\":");
    push_json_str(&mut out, &out_dir.display().to_string());
    let _ = write!(
        out,
        ",\"enabled\":{},\"sseEnabled\":{},\"namedPipeEnabled\":{},\"endpoint\":",
        cfg.enabled, sse_on, pipe_on
    );
    push_json_opt_str(&mut out, live_endpoint);
    out.push_str(",\"configuredEndpoint\":");
    push_json_str(&mut out, &configured_ep);
    out.push_str(",\"pipeName\":");
    push_json_opt_str(&mut out, live_pipe);
    out.push_str(",\"configuredPipeName\":");
    push_json_str(&mut out, cfg.push.resolved_pipe_name());
    let _ = write!(
        out,
        ",\"latestSeq\":{seq},\"auth\":{{\"bearerRequired\":{},\"tokenFile\":",
        cfg.push.sse_require_bearer
    );
    push_json_str(&mut out, &token_p.display().to_string());
    let _ = write!(
        out,
        ",\"tokenFileExists\":{},\"loopbackCorsOnly\":true,\"methods\":[\"GET\",\"POST\",\"DELETE\",\"OPTIONS\"]}},\"routes\":{{",
        token_p.is_file()
    );
    for (idx, &(key, suffix)) in OPEN_BUS_ROUTES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, key);
        out.push(':');
        let mut full = String::with_capacity(base_url.len() + suffix.len());
        full.push_str(base_url);
        full.push_str(suffix);
        push_json_str(&mut out, &full);
    }
    out.push_str("}}");
    out
}

/// Build the canonical headless Open Bus discovery payload (`OpenBusDiscoveryV1`) without exposing raw Bearer secrets.
#[must_use]
pub fn build_open_bus_discovery_payload(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> Value {
    let raw = build_open_bus_discovery_json(main_dir, out_dir, cfg, live_endpoint, live_pipe);
    serde_json::from_str(&raw).unwrap_or(Value::Null)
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
    let mut acc = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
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
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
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

fn is_loopback_host_header(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    if low == "127.0.0.1"
        || low.starts_with("127.0.0.1:")
        || low == "localhost"
        || low.starts_with("localhost:")
        || low == "[::1]"
        || low.starts_with("[::1]:")
    {
        return true;
    }
    false
}

fn write_http_err_json(
    stream: &mut TcpStream,
    status: &str,
    error_code: &str,
    message: &str,
    cors_origin: Option<&str>,
) {
    let clean = redact_text_cow(message);
    let payload = json!({
        "ok": false,
        "errorCode": error_code,
        "error": clean.as_ref(),
        "message": clean.as_ref(),
        "retryable": false,
    });
    write_json_response(stream, status, &payload, cors_origin);
}

fn get_or_build_cached_digest(
    shared: &PushRuntimeState,
    q: &DigestWindowQuery,
    query_key: &str,
) -> maint_core::error::Result<Arc<MaintTelemetryDigestV1>> {
    let seq = shared.latest_seq.load(Ordering::Relaxed);
    if let Ok(guard) = shared.snapshot_cache.lock() {
        if let Some(ref c) = *guard {
            if c.seq == seq
                && c.query_key == query_key
                && c.built_at.elapsed() < Duration::from_secs(2)
            {
                return Ok(Arc::clone(&c.digest));
            }
        }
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

fn build_open_bus_openapi_3_1_json(base_ep: &str) -> String {
    use std::fmt::Write as _;

    let server_url = serde_json::to_string(base_ep).unwrap_or_else(|_| "\"\"".to_owned());
    let mut out = String::with_capacity(3072);
    let _ = write!(
        out,
        r#"{{"openapi":"3.1.0","info":{{"title":"Maint Open Telemetry Bus","version":"{}","description":"Headless loopback HTTP/1.1 + SSE + Streamable MCP observability and streaming API."}},"servers":[{{"url":{server_url}}}],"paths":{{"#,
        env!("CARGO_PKG_VERSION")
    );
    let mut first = true;
    for &(name, raw_tmpl) in &OPEN_BUS_ROUTES {
        let p = raw_tmpl.split('{').next().unwrap_or(raw_tmpl);
        if !first {
            out.push(',');
        }
        first = false;
        let path_json = serde_json::to_string(p).unwrap_or_else(|_| "\"\"".to_owned());
        if p == "/mcp" {
            let _ = write!(
                out,
                r#"{path_json}:{{"post":{{"operationId":"mcpPost","summary":"MCP 2025-11-25 Streamable HTTP JSON-RPC endpoint (T0 read-only)","responses":{{"200":{{"description":"JSON-RPC response or SSE stream"}}}}}},"delete":{{"operationId":"mcpSessionDelete","summary":"Terminate active Mcp-Session-Id","responses":{{"204":{{"description":"Session terminated"}}}}}}}}"#
            );
        } else {
            let _ = write!(
                out,
                r#"{path_json}:{{"get":{{"operationId":"{name}","summary":"Open Bus GET `{name}` endpoint","responses":{{"200":{{"description":"OK"}}}}}}}}"#
            );
        }
    }
    out.push_str("}}");
    out
}

fn write_chunked_ndjson_head(stream: &mut TcpStream, cors_origin: Option<&str>) -> bool {
    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: close\r\n",
    );
    if let Some(org) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).is_ok()
}

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let prefix = format!("{:x}\r\n", data.len());
    stream.write_all(prefix.as_bytes()).is_ok()
        && stream.write_all(data).is_ok()
        && stream.write_all(b"\r\n").is_ok()
}

fn write_ndjson_frame_chunk<T: serde::Serialize>(
    stream: &mut TcpStream,
    op_id: &str,
    seq: &mut u64,
    kind: StreamFrameKind,
    payload: &T,
) -> bool {
    *seq = seq.saturating_add(1);
    let ts = now_iso_utc();
    let frame = NdjsonFrameV1 {
        schema: STREAM_SCHEMA_V1,
        frame: kind,
        seq: *seq,
        ts: &ts,
        op_id,
        payload,
    };
    let Ok(mut line) = serde_json::to_string(&frame) else {
        return false;
    };
    line.push('\n');
    write_http_chunk(stream, line.as_bytes())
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

    shared.http_requests_total.fetch_add(1, Ordering::Relaxed);
    let mut auth_header: Option<String> = None;
    let mut last_event_id: Option<u64> = None;
    let mut origin_header: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut accept_header: Option<String> = None;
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
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("accept") {
                accept_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("mcp-session-id") {
                mcp_session_header = Some(v.trim().to_owned());
            }
        }
    }
    if let Some(ref host) = host_header {
        if !host.is_empty() && !is_loopback_host_header(host) {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "403 Forbidden",
                "E_FORBIDDEN_HOST",
                "forbidden_host_dns_rebinding",
                None,
            );
            return;
        }
    }
    if let Some(ref org) = origin_header {
        if !org.is_empty() && !is_loopback_origin(org) {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "403 Forbidden",
                "E_FORBIDDEN_ORIGIN",
                "forbidden_origin",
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
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "413 Payload Too Large",
            "E_PAYLOAD_TOO_LARGE",
            "payload_too_large",
            cors_origin,
        );
        return;
    }
    let method_allowed = match path {
        "/mcp" => matches!(method, "POST" | "DELETE"),
        _ => method == "GET",
    };
    if !method_allowed {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "405 Method Not Allowed",
            "E_METHOD_NOT_ALLOWED",
            "method_not_allowed",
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
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "401 Unauthorized",
                "E_UNAUTHORIZED",
                "unauthorized",
                cors_origin,
            );
            return;
        }
    }

    if !cfg_snap.enabled && path != "/v1/telemetry/health" && path != "/mcp" {
        write_http_err_json(
            &mut stream,
            "503 Service Unavailable",
            "E_SERVICE_DISABLED",
            "telemetry_digest_disabled",
            cors_origin,
        );
        return;
    }

    if path == "/mcp" {
        if method == "DELETE" {
            if let Some(ref sid) = mcp_session_header {
                if let Ok(mut map) = shared.mcp_sessions.lock() {
                    map.remove(sid);
                }
            }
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
        if let Ok(mut map) = shared.mcp_sessions.lock() {
            let now = Instant::now();
            if map.len() >= 64 {
                map.retain(|_, t| now.duration_since(*t) < Duration::from_secs(1800));
                if map.len() >= 64 {
                    if let Some(oldest_k) =
                        map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone())
                    {
                        map.remove(&oldest_k);
                    }
                }
            }
            map.insert(out.session_id.clone(), now);
        }
        let wants_sse = accept_header
            .as_deref()
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
        if wants_sse && !out.is_notification && out.status == "200 OK" {
            let mut sse_body = String::from("event: message\ndata: ");
            sse_body.push_str(&String::from_utf8_lossy(&out.body));
            sse_body.push_str("\n\n");
            let mut hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nMcp-Session-Id: {}\r\nMcp-Protocol-Version: 2025-11-25\r\nConnection: close\r\n",
                sse_body.len(),
                out.session_id
            );
            if let Some(org) = cors_origin {
                hdr.push_str(&format!(
                    "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID\r\nVary: Origin\r\n"
                ));
            }
            hdr.push_str("\r\n");
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(sse_body.as_bytes());
            let _ = stream.flush();
            return;
        }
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
                "openapiPath": "/v1/telemetry/openapi.json",
                "runtimeStatusPath": "/v1/runtime/daemons",
                "metrics": {
                    "httpRequestsTotal": shared.http_requests_total.load(Ordering::Relaxed),
                    "httpRejectedTotal": shared.http_rejected_total.load(Ordering::Relaxed),
                    "activeSseClients": shared.active_sse_clients.load(Ordering::Relaxed),
                    "activeHttpConns": shared.active_http_conns.load(Ordering::Relaxed),
                }
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/telemetry/discovery" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let body = build_open_bus_discovery_json(
                &shared.main_dir,
                &shared.out_dir,
                &cfg_snap,
                ep.as_deref(),
                pipe.as_deref(),
            );
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                cors_origin,
            );
        }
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
                    let mut body = render_openmetrics_1_0(&digest);
                    let extra = format!(
                        "# TYPE maint_openbus_http_requests_total counter\nmaint_openbus_http_requests_total {}\n# TYPE maint_openbus_http_rejected_total counter\nmaint_openbus_http_rejected_total {}\n# TYPE maint_openbus_active_sse_clients gauge\nmaint_openbus_active_sse_clients {}\n",
                        shared.http_requests_total.load(Ordering::Relaxed),
                        shared.http_rejected_total.load(Ordering::Relaxed),
                        shared.active_sse_clients.load(Ordering::Relaxed),
                    );
                    body.push_str(&extra);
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
        "/v1/telemetry/openapi.json" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let fallback_ep = format!(
                "http://{}:{}",
                cfg_snap.push.resolved_bind_addr(),
                cfg_snap.push.sse_port
            );
            let spec = build_open_bus_openapi_3_1_json(ep.as_deref().unwrap_or(&fallback_ep));
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                spec.as_bytes(),
                cors_origin,
            );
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
            write_http_response(
                &mut stream,
                "200 OK",
                "application/schema+json; charset=utf-8",
                super::super::wire_standards::TELEMETRY_JSON_SCHEMA_2020_12_STR.as_bytes(),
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
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => {
                    if path == "/v1/telemetry/series" {
                        let filtered =
                            filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "schemaVersion": digest.schema_version,
                                "generatedAtUtc": digest.generated_at_utc,
                                "domainFilter": domain_filter,
                                "window": digest.window,
                                "kpis": digest.kpis,
                                "series": filtered,
                            }),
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
        "/v1/streams/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let cursor_idx = parse_query_param(target, "cursor")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let wants_json = accept_header.as_deref().is_some_and(|a| {
                let l = a.to_ascii_lowercase();
                l.contains("application/json") && !l.contains("ndjson")
            }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
            let opts = crate::logs::LogFilterOpts {
                hours,
                levels: parse_query_param(target, "level").into_iter().collect(),
                components: parse_query_param(target, "component").into_iter().collect(),
                domains: parse_query_param(target, "domain").into_iter().collect(),
                include_external: parse_query_bool(target, "includeExternal").unwrap_or(false),
                source_scope: parse_query_param(target, "scope"),
                ..Default::default()
            };
            match crate::logs::get_maint_log_analytics(
                Some(&shared.out_dir),
                &shared.main_dir,
                &opts,
            ) {
                Ok(an) => {
                    let total = an.recent_warn_errors.len();
                    let start = cursor_idx.min(total);
                    let end = start.saturating_add(limit).min(total);
                    let slice = &an.recent_warn_errors[start..end];
                    let next_cursor = (end < total).then(|| end.to_string());
                    if wants_json {
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "verdict": an.triage_verdict,
                                "count": slice.len(),
                                "total": total,
                                "limit": limit,
                                "hasMore": next_cursor.is_some(),
                                "nextCursor": next_cursor,
                                "items": slice,
                            }),
                            cors_origin,
                        );
                    } else if write_chunked_ndjson_head(&mut stream, cors_origin) {
                        let op_id = new_op_id("buslog");
                        let mut seq = 0u64;
                        let _ = write_ndjson_frame_chunk(
                            &mut stream,
                            &op_id,
                            &mut seq,
                            StreamFrameKind::Meta,
                            &json!({
                                "route": "/v1/streams/logs",
                                "verdict": an.triage_verdict,
                                "total": total,
                                "cursor": start,
                                "limit": limit,
                            }),
                        );
                        for item in slice {
                            if !write_ndjson_frame_chunk(
                                &mut stream,
                                &op_id,
                                &mut seq,
                                StreamFrameKind::Item,
                                item,
                            ) {
                                return;
                            }
                        }
                        let _ = write_ndjson_frame_chunk(
                            &mut stream,
                            &op_id,
                            &mut seq,
                            StreamFrameKind::Summary,
                            &json!({
                                "ok": true,
                                "emitted": slice.len(),
                                "hasMore": next_cursor.is_some(),
                                "nextCursor": next_cursor,
                            }),
                        );
                        let _ = stream.write_all(b"0\r\n\r\n");
                        let _ = stream.flush();
                    }
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "500 Internal Server Error",
                    "E_LOGS_STREAM",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/streams/audit-history" => {
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let after_seq = parse_query_param(target, "afterSeq")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let wants_json = accept_header.as_deref().is_some_and(|a| {
                let l = a.to_ascii_lowercase();
                l.contains("application/json") && !l.contains("ndjson")
            }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
            let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
            let all_rows = if hist_p.is_file() {
                RollingStore::<Value>::new(&hist_p, 0).read_tail(500)
            } else {
                Vec::new()
            };
            let total = all_rows.len();
            let start = after_seq.min(total);
            let end = start.saturating_add(limit).min(total);
            let slice = &all_rows[start..end];
            let next_cursor = (end < total).then(|| end.to_string());
            if wants_json {
                write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "ok": true,
                        "count": slice.len(),
                        "total": total,
                        "limit": limit,
                        "hasMore": next_cursor.is_some(),
                        "nextCursor": next_cursor,
                        "items": slice,
                    }),
                    cors_origin,
                );
            } else if write_chunked_ndjson_head(&mut stream, cors_origin) {
                let op_id = new_op_id("bushist");
                let mut seq = 0u64;
                let _ = write_ndjson_frame_chunk(
                    &mut stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Meta,
                    &json!({ "route": "/v1/streams/audit-history", "total": total, "afterSeq": start }),
                );
                for item in slice {
                    if !write_ndjson_frame_chunk(
                        &mut stream,
                        &op_id,
                        &mut seq,
                        StreamFrameKind::Item,
                        item,
                    ) {
                        return;
                    }
                }
                let _ = write_ndjson_frame_chunk(
                    &mut stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Summary,
                    &json!({
                        "ok": true,
                        "emitted": slice.len(),
                        "hasMore": next_cursor.is_some(),
                        "nextCursor": next_cursor,
                    }),
                );
                let _ = stream.write_all(b"0\r\n\r\n");
                let _ = stream.flush();
            }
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
    let body = serde_json::to_string(payload).unwrap_or_default();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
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
