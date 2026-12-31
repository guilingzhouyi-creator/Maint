//! Stateless MCP `2026-07-28` HTTP route (`POST /mcp` JSON-RPC / SSE).

use crate::PushRuntimeState;
use crate::cors::push_cors_headers;
use crate::http_io::{ParsedHttpRequest, write_http_err_json, write_http_err_json_with_headers};
use crate::mcp_http::{McpHttpPostCtx, handle_mcp_http_post};
use maint_core::config::TelemetryDigestCfg;
use maint_governance_core::{IdempotencyLookupRef, KernelConsumedReceipt, scoped_idempotency_key};
use maint_protocol::SUPPORTED_MCP_VERSIONS;
use maint_protocol::strings::MCP_HEADER_PROTOCOL_VERSION;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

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

    struct InFlightIdemGuard {
        shared: Arc<PushRuntimeState>,
        scoped_key: String,
    }
    impl Drop for InFlightIdemGuard {
        fn drop(&mut self) {
            if let Ok(mut g) = self.shared.idempotency_cache.lock() {
                g.in_flight.remove(&self.scoped_key);
            }
        }
    }

    let mut replay = None;
    let mut _in_flight_guard: Option<InFlightIdemGuard> = None;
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
        let principal_scope = req
            .audience_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("mcp-http");
        let action_scope = req
            .mcp_name_header
            .as_deref()
            .or(req.mcp_method_header.as_deref())
            .unwrap_or("mcp.http");
        let scoped_key =
            scoped_idempotency_key(principal_scope, principal_scope, action_scope, key);
        let req_hash = maint_core::sha256_hex_bytes(&req.body);
        enum IdemCheck {
            Miss,
            InFlight,
            Conflict,
            Replay(Vec<u8>),
        }
        let status = shared
            .idempotency_cache
            .lock()
            .map(|mut g| {
                let now = Instant::now();
                let _ = g.prune_expired(now);
                if g.in_flight.contains(&scoped_key) {
                    return IdemCheck::InFlight;
                }
                match g.ledger.lookup_ref(&scoped_key, &req_hash) {
                    IdempotencyLookupRef::Conflict { .. } => IdemCheck::Conflict,
                    IdempotencyLookupRef::Replay(_) => {
                        if let Some((body, _)) = g.bodies.get(&scoped_key) {
                            IdemCheck::Replay(body.clone())
                        } else {
                            g.in_flight.insert(scoped_key.clone());
                            IdemCheck::Miss
                        }
                    }
                    IdempotencyLookupRef::Fresh => {
                        g.in_flight.insert(scoped_key.clone());
                        IdemCheck::Miss
                    }
                }
            })
            .unwrap_or(IdemCheck::Miss);
        match status {
            IdemCheck::InFlight => {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json_with_headers(
                    &mut stream,
                    "409 Conflict",
                    "E_IDEMPOTENCY_IN_FLIGHT",
                    "idempotency_key_request_in_flight",
                    cors_origin,
                    &[("Retry-After", "1")],
                );
                return;
            }
            IdemCheck::Conflict => {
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
            IdemCheck::Replay(body) => {
                replay = Some(body);
            }
            IdemCheck::Miss => {
                _in_flight_guard = Some(InFlightIdemGuard {
                    shared: Arc::clone(&shared),
                    scoped_key: scoped_key.clone(),
                });
            }
        }
        Some((principal_scope.to_owned(), scoped_key, req_hash))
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

    let cache_hit = replay.is_some();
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
            replay,
            sse_writer,
            force_sse,
        },
    );
    if out.streamed_sse {
        return;
    }
    if let Some((ref principal_scope, ref scoped_key, ref req_hash)) = idem_hash_opt
        && !cache_hit
        && !out.is_notification
        && out.status == "200 OK"
        && let Ok(mut g) = shared.idempotency_cache.lock()
    {
        let now_secs = maint_core::platform_ports().clock.now_utc().timestamp();
        let receipt = KernelConsumedReceipt {
            decision_id: http_op_id.to_owned(),
            op_id: http_op_id.to_owned(),
            action_name: req
                .mcp_name_header
                .clone()
                .unwrap_or_else(|| "mcp.http".to_owned()),
            principal_id: principal_scope.clone(),
            consumed_epoch_secs: now_secs,
        };
        let _ = g.ledger.record_for_session(
            principal_scope,
            scoped_key.clone(),
            req_hash.clone(),
            receipt,
        );
        g.bodies
            .insert(scoped_key.clone(), (out.body.clone(), Instant::now()));
        if g.bodies.len() > g.ledger.len().saturating_add(32) {
            let now = Instant::now();
            let _ = g.prune_expired(now);
        }
    }

    let mut hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{}: {}\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
        out.status,
        out.body.len(),
        MCP_HEADER_PROTOCOL_VERSION,
        out.negotiated_version,
    );
    if cache_hit && out.status == "200 OK" {
        hdr.push_str("X-Idempotent-Replay: true\r\n");
    }
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !out.is_notification && !out.body.is_empty() {
        let _ = stream.write_all(&out.body);
    }
    let _ = stream.flush();
}
