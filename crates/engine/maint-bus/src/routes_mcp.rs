//! Stateless MCP `2026-07-28` HTTP routes (`GET /mcp` SSE notifications & `POST /mcp` JSON-RPC / SSE).

use crate::cors::push_cors_headers;
use crate::http_io::{ParsedHttpRequest, write_http_err_json, write_http_err_json_with_headers};
use crate::mcp_http::{McpHttpPostCtx, handle_mcp_http_post};
use crate::sse::serve_mcp_sse_stream;
use crate::{IDEMPOTENCY_CACHE_CAP, IDEMPOTENCY_TTL_SECS, IdempotencyEntry, PushRuntimeState};
use maint_core::config::TelemetryDigestCfg;
use maint_protocol::SUPPORTED_MCP_VERSIONS;
use maint_protocol::mcp_contract::stateless::validate_mcp_protocol_version;
use maint_protocol::strings::MCP_HEADER_PROTOCOL_VERSION;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(crate) struct McpRouteCtx<'a> {
    pub shared: Arc<PushRuntimeState>,
    pub stop: Arc<AtomicBool>,
    pub cfg_snap: &'a TelemetryDigestCfg,
    pub cors_origin: Option<&'a str>,
    pub http_trace_id: &'a str,
    pub http_op_id: &'a str,
}

pub(crate) fn handle_mcp_route(
    mut stream: TcpStream,
    req: &ParsedHttpRequest,
    ctx: McpRouteCtx<'_>,
) {
    let McpRouteCtx {
        shared,
        stop,
        cfg_snap,
        cors_origin,
        http_trace_id,
        http_op_id,
    } = ctx;

    if req.method == "GET" {
        if let Some(ref proto_v) = req.mcp_proto_ver_header
            && !proto_v.trim().is_empty()
            && let Err((_, msg)) = validate_mcp_protocol_version(proto_v)
        {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "400 Bad Request",
                "E_MCP_UNSUPPORTED_VERSION",
                &msg,
                cors_origin,
            );
            return;
        }
        let wants_sse = req
            .accept_header
            .as_deref()
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
        if !wants_sse {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "406 Not Acceptable",
                "E_ACCEPT_SSE_REQUIRED",
                "get_mcp_requires_accept_text_event_stream",
                cors_origin,
            );
            return;
        }
        serve_mcp_sse_stream(
            stream,
            shared,
            stop,
            req.last_event_id,
            SUPPORTED_MCP_VERSIONS[0],
            cors_origin,
        );
        return;
    }

    let allowed_rate = shared.rate_limiter.lock().map_or(true, |mut rl| {
        rl.try_consume(cfg_snap.push.rate_limit_rps, Instant::now())
    });
    if !allowed_rate {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json_with_headers(
            &mut stream,
            "429 Too Many Requests",
            "E_RATE_LIMITED",
            "mcp_rate_limit_exceeded",
            cors_origin,
            &[("Retry-After", "1")],
        );
        return;
    }

    let max_mcp = cfg_snap.push.max_concurrent_mcp_requests.clamp(1, 64);
    if !crate::try_acquire_slot(&shared.active_mcp_requests, max_mcp) {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json_with_headers(
            &mut stream,
            "503 Service Unavailable",
            "E_OVERLOADED",
            "mcp_concurrency_limit_reached",
            cors_origin,
            &[("Retry-After", "1")],
        );
        return;
    }
    struct McpSlotGuard(Arc<PushRuntimeState>);
    impl Drop for McpSlotGuard {
        fn drop(&mut self) {
            self.0.active_mcp_requests.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _mcp_slot_guard = McpSlotGuard(Arc::clone(&shared));

    let idem_hash_opt = if let Some(ref key) = req.idempotency_key_header {
        if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "400 Bad Request",
                "E_INVALID_IDEMPOTENCY_KEY",
                "idempotency_key_invalid",
                cors_origin,
            );
            return;
        }
        let req_hash = maint_core::sha256_hex_bytes(&req.body);
        let hit = shared.idempotency_cache.lock().ok().and_then(|mut g| {
            let now = Instant::now();
            let ttl = Duration::from_secs(IDEMPOTENCY_TTL_SECS);
            let (order, map) = &mut *g;
            map.retain(|_, v| now.saturating_duration_since(v.created_at) < ttl);
            order.retain(|k| map.contains_key(k));
            map.get(key).cloned()
        });
        if let Some(cached) = hit {
            if cached.req_hash != req_hash {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json(
                    &mut stream,
                    "422 Unprocessable Entity",
                    "E_IDEMPOTENCY_CONFLICT",
                    "idempotency_key_reused_with_different_payload",
                    cors_origin,
                );
                return;
            }
            let mut hdr = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{}: {}\r\nX-Idempotent-Replay: true\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
                cached.status,
                cached.body.len(),
                MCP_HEADER_PROTOCOL_VERSION,
                SUPPORTED_MCP_VERSIONS[0],
            );
            push_cors_headers(&mut hdr, cors_origin);
            hdr.push_str("\r\n");
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&cached.body);
            let _ = stream.flush();
            return;
        }
        Some((key.clone(), req_hash))
    } else {
        None
    };

    let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
    let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
    let accept_low = req
        .accept_header
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let wants_sse = accept_low.contains(maint_protocol::strings::MIME_TEXT_EVENT_STREAM);
    let force_sse =
        wants_sse && !accept_low.contains(maint_protocol::strings::MIME_APPLICATION_JSON);
    let req_op_id = maint_core::new_op_id("mcp");
    let negotiated_ver = SUPPORTED_MCP_VERSIONS[0];
    let sse_writer = if wants_sse {
        let mut hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n{MCP_HEADER_PROTOCOL_VERSION}: {negotiated_ver}\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
            maint_protocol::strings::MIME_TEXT_EVENT_STREAM_UTF8,
        );
        push_cors_headers(&mut hdr, cors_origin);
        hdr.push_str("\r\n");
        Some((&mut stream, hdr))
    } else {
        None
    };

    let out = handle_mcp_http_post(
        &req.body,
        McpHttpPostCtx {
            op_id: req_op_id,
            protocol_version_header: req.mcp_proto_ver_header.as_deref(),
            mcp_method_header: req.mcp_method_header.as_deref(),
            mcp_name_header: req.mcp_name_header.as_deref(),
            shared: &shared,
            cfg: cfg_snap,
            live_ep: ep.as_deref(),
            live_pipe: pipe.as_deref(),
            cancel_flag: Arc::clone(&stop),
            sse_writer,
            force_sse,
        },
    );
    if out.streamed_sse {
        return;
    }
    if let Some((ref idem_key, ref req_hash)) = idem_hash_opt
        && !out.is_notification
        && out.status == "200 OK"
        && let Ok(mut g) = shared.idempotency_cache.lock()
    {
        while g.0.len() >= IDEMPOTENCY_CACHE_CAP {
            if let Some(old_k) = g.0.pop_front() {
                g.1.remove(&old_k);
            }
        }
        if !g.1.contains_key(idem_key) {
            g.0.push_back(idem_key.clone());
        }
        g.1.insert(
            idem_key.clone(),
            IdempotencyEntry {
                req_hash: req_hash.clone(),
                status: out.status,
                body: out.body.clone(),
                created_at: Instant::now(),
            },
        );
    }

    let mut hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{}: {}\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
        out.status,
        out.body.len(),
        MCP_HEADER_PROTOCOL_VERSION,
        out.negotiated_version,
    );
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !out.is_notification && !out.body.is_empty() {
        let _ = stream.write_all(&out.body);
    }
    let _ = stream.flush();
}
