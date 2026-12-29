//! In-process MCP HTTP dispatch helper and token-bucket rate limiter for `maint-bus`.

use crate::mcp_http::{McpHttpPostCtx, extract_rpc_target_name, handle_mcp_http_post};
use crate::{McpOpsBridge, PushRuntimeState};
use maint_core::FastHashMap;
use maint_core::config::TelemetryDigestCfg;
use maint_protocol::SUPPORTED_MCP_VERSIONS;
use maint_protocol::strings::{MCP_HEADER_METHOD, MCP_HEADER_NAME, MCP_HEADER_PROTOCOL_VERSION};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::Instant;

pub(crate) struct TokenBucketLimiter {
    tokens_milli: u64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    pub(crate) fn new(rps: u32) -> Self {
        let burst_milli = (u64::from(rps.max(1))).saturating_mul(2_000);
        Self {
            tokens_milli: burst_milli,
            last_refill: Instant::now(),
        }
    }

    pub(crate) fn try_consume(&mut self, rps: u32, now: Instant) -> bool {
        let rate = u64::from(rps.max(1));
        let burst_milli = rate.saturating_mul(2_000);
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last_refill).as_millis())
            .unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            let refill = elapsed_ms.saturating_mul(rate);
            self.tokens_milli = self.tokens_milli.saturating_add(refill).min(burst_milli);
            self.last_refill = now;
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

/// Execute a single Open Bus HTTP `POST /mcp` JSON-RPC request in-process without binding sockets.
pub fn dispatch_open_bus_mcp_in_dirs(
    main_dir: std::path::PathBuf,
    out_dir: std::path::PathBuf,
    cfg: &TelemetryDigestCfg,
    req: &serde_json::Value,
    cancel_flag: Arc<AtomicBool>,
) -> (&'static str, serde_json::Value, Vec<String>) {
    dispatch_open_bus_mcp_with_bridge(main_dir, out_dir, cfg, req, cancel_flag, None)
}

/// Execute a single HTTP `POST /mcp` JSON-RPC request in-process with an optional [`McpOpsBridge`].
pub fn dispatch_open_bus_mcp_with_bridge(
    main_dir: std::path::PathBuf,
    out_dir: std::path::PathBuf,
    cfg: &TelemetryDigestCfg,
    req: &serde_json::Value,
    cancel_flag: Arc<AtomicBool>,
    ops_bridge: Option<Arc<dyn McpOpsBridge>>,
) -> (&'static str, serde_json::Value, Vec<String>) {
    let shared = PushRuntimeState {
        main_dir,
        out_dir,
        cfg: RwLock::new(cfg.clone()),
        bearer_token: String::new(),
        live_endpoint: RwLock::new(None),
        live_pipe: RwLock::new(None),
        latest_seq: AtomicU64::new(0),
        active_sse_clients: AtomicUsize::new(0),
        active_http_conns: AtomicUsize::new(0),
        active_mcp_requests: AtomicUsize::new(0),
        http_requests_total: AtomicU64::new(0),
        http_rejected_total: AtomicU64::new(0),
        digest_refresh_in_flight: AtomicBool::new(false),
        last_digest_refresh: Mutex::new(None),
        last_digest_stat_sig: Mutex::new(None),
        push_wake: (Mutex::new(0), Condvar::new()),
        snapshot_cache: Mutex::new(None),
        openapi_cache: OnceLock::new(),
        ops_bridge,
        idempotency_cache: Mutex::new((VecDeque::new(), FastHashMap::default())),
        rate_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
        traffic: crate::traffic::TrafficMonitor::default(),
        traffic_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
    };
    let bytes = match serde_json::to_vec(req) {
        Ok(b) => b,
        Err(e) => {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": serde_json::Value::Null,
                    "error": { "code": -32700, "message": e.to_string() }
                }),
                Vec::new(),
            );
        }
    };
    let rpc_method = req
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let rpc_name = extract_rpc_target_name(req, rpc_method);
    let outcome = handle_mcp_http_post(
        &bytes,
        McpHttpPostCtx {
            op_id: maint_core::new_op_id("mcp"),
            protocol_version_header: Some(SUPPORTED_MCP_VERSIONS[0]),
            mcp_method_header: (!rpc_method.is_empty()).then_some(rpc_method),
            mcp_name_header: rpc_name,
            shared: &shared,
            cfg,
            live_ep: None,
            live_pipe: None,
            cancel_flag,
            sse_writer: None,
            force_sse: false,
            replay: None,
        },
    );
    let _ = (
        MCP_HEADER_PROTOCOL_VERSION,
        MCP_HEADER_METHOD,
        MCP_HEADER_NAME,
    );
    let parsed = maint_core::from_json_bytes(&outcome.body).unwrap_or(serde_json::Value::Null);
    (outcome.status, parsed, outcome.progress_events)
}
