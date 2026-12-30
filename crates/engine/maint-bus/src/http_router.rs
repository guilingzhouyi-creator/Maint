//! Top-level HTTP/1.1 connection dispatcher: security guards, auth, well-known discovery, MCP, and telemetry routes.

use crate::PushRuntimeState;
use crate::cors::{is_allowed_host_header, is_allowed_origin};
use crate::http_io::{
    read_parsed_http_request, write_http_err_json, write_http_err_json_with_headers,
    write_http_response,
};
use crate::routes_discovery::{
    try_handle_discovery_route, try_handle_liveness_readiness, try_handle_well_known,
};
use crate::routes_mcp::{McpRouteCtx, handle_mcp_route};
use crate::routes_telemetry::handle_telemetry_and_report_route;
use maint_core::{TraceScope, ct_eq_bytes, new_op_id};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(crate) fn handle_http_conn(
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
    // Accepted sockets may inherit listener non-blocking mode; restore blocking before setting timeouts.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let Some(req) = read_parsed_http_request(&mut stream) else {
        return;
    };

    if stop.load(Ordering::Acquire) {
        return;
    }
    shared.http_requests_total.fetch_add(1, Ordering::Relaxed);
    let http_op_id = req.op_header.clone().unwrap_or_else(|| new_op_id("http"));
    let http_trace_id = req
        .trace_header
        .clone()
        .unwrap_or_else(|| http_op_id.clone());
    let _trace_guard = TraceScope::enter(&http_trace_id, Some(&http_op_id));
    let cfg_snap = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();

    if let Some(ref host) = req.host_header
        && !host.is_empty()
        && !is_allowed_host_header(host, &cfg_snap.push)
    {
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
    if let Some(ref org) = req.origin_header
        && !org.is_empty()
        && !is_allowed_origin(org, &cfg_snap.push)
    {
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
    let cors_origin = req
        .origin_header
        .as_deref()
        .filter(|o| is_allowed_origin(o, &cfg_snap.push));

    if req.method == "OPTIONS" {
        write_http_response(
            &mut stream,
            "204 No Content",
            maint_protocol::strings::MIME_TEXT_PLAIN,
            b"",
            cors_origin,
        );
        return;
    }
    if req.payload_too_large {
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
    if req.malformed_body {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "400 Bad Request",
            "E_INVALID_REQUEST",
            "malformed_chunked_body",
            cors_origin,
        );
        return;
    }

    let (method, allow) = match req.path.as_str() {
        "/mcp" => ("POST", "POST, OPTIONS"),
        _ => ("GET", "GET, OPTIONS"),
    };
    if req.method != method {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json_with_headers(
            &mut stream,
            "405 Method Not Allowed",
            "E_METHOD_NOT_ALLOWED",
            "method_not_allowed",
            cors_origin,
            &[("Allow", allow)],
        );
        return;
    }

    // Unauthenticated liveness/readiness probes and well-known discovery endpoints.
    if try_handle_liveness_readiness(&mut stream, &req.path, &shared, &cfg_snap, cors_origin)
        || try_handle_well_known(&mut stream, &req.path, &shared, &cfg_snap, cors_origin)
    {
        return;
    }

    if cfg_snap.push.sse_require_bearer {
        let expected = format!("Bearer {}", shared.bearer_token);
        let authorized = req
            .auth_header
            .as_deref()
            .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), expected.as_bytes()));
        if !authorized {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            let www_auth = if let Some(ref aud) = cfg_snap.push.require_audience {
                format!("Bearer realm=\"maint-mcp\", resource=\"{}\"", aud.trim())
            } else {
                "Bearer realm=\"maint-mcp\"".to_owned()
            };
            write_http_err_json_with_headers(
                &mut stream,
                "401 Unauthorized",
                "E_UNAUTHORIZED",
                "unauthorized",
                cors_origin,
                &[("WWW-Authenticate", &www_auth)],
            );
            return;
        }
    }
    if let Some(ref expected_aud) = cfg_snap.push.require_audience {
        let expected_trimmed = expected_aud.trim();
        let aud_ok = req
            .audience_header
            .as_deref()
            .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), expected_trimmed.as_bytes()));
        if !aud_ok {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "403 Forbidden",
                "E_INVALID_AUDIENCE",
                "invalid_or_missing_audience",
                cors_origin,
            );
            return;
        }
    }

    if !cfg_snap.enabled && req.path != "/v1/telemetry/health" {
        write_http_err_json(
            &mut stream,
            "503 Service Unavailable",
            "E_SERVICE_DISABLED",
            "telemetry_digest_disabled",
            cors_origin,
        );
        return;
    }

    if req.path == "/mcp" {
        handle_mcp_route(
            stream,
            &req,
            McpRouteCtx {
                shared,
                stop,
                cfg_snap: &cfg_snap,
                cors_origin,
                http_trace_id: &http_trace_id,
                http_op_id: &http_op_id,
            },
        );
        return;
    }

    if try_handle_discovery_route(
        &mut stream,
        &req.path,
        req.if_none_match_header.as_deref(),
        &shared,
        &cfg_snap,
        cors_origin,
    ) {
        return;
    }

    handle_telemetry_and_report_route(stream, &req, shared, stop, &cfg_snap, cors_origin);
}
