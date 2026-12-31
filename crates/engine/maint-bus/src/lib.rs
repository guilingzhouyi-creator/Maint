//! Loopback HTTP/1.1 + WHATWG SSE + IPC telemetry push bus runtime.

#![forbid(unsafe_code)]

use maint_core::config::TelemetryDigestCfg;
use maint_core::sync::write_atomic_utf8;
use maint_core::{FastHashMap, OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::MaintTelemetryDigestV1;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

mod cors;
mod http_io;
mod http_router;
mod mcp_dispatch;
mod mcp_http;
mod openapi;
mod openapi_schema;
mod outbound_dlq;
pub mod outbound_push;
mod pipe_control;
mod routes_discovery;
mod routes_mcp;
mod routes_streams;
mod routes_telemetry;
mod routes_telemetry_types;
mod routes_traffic;
mod runtime_worker;
mod sse;
mod traffic;

pub use http_io::parse_digest_window_query;
pub use maint_observe::telemetry_digest::{
    build_open_bus_discovery_payload, filter_curves_by_domain,
};
mod rate_limit;
pub use mcp_dispatch::{dispatch_open_bus_mcp_in_dirs, dispatch_open_bus_mcp_with_bridge};
pub use openapi::build_open_bus_openapi_json;
pub use outbound_push::{
    PushDispatchOutcome, emit_lifecycle_cloud_event, emit_telemetry_push_event,
    push_telemetry_snapshot, serialize_outbound_cloud_event, serialize_outbound_json,
    serialize_outbound_otlp_metrics,
};
pub(crate) use pipe_control::read_stream_file_sig;
pub use pipe_control::{PipeClientSession, handle_pipe_inbound_command};
pub(crate) use rate_limit::TokenBucketLimiter;

/// Request payload forwarded from `maint-bus` HTTP `/mcp` into an external `maint-ops` MCP handler.
pub struct McpBridgeCall<'a> {
    pub req: &'a serde_json::Value,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub trace_id: Option<&'a str>,
    pub op_id: &'a str,
    pub cancel: Arc<AtomicBool>,
}

/// Reply returned by [`McpOpsBridge::handle_mcp_request`].
pub struct McpBridgeReply {
    pub response: Option<serde_json::Value>,
    pub negotiated_version: &'static str,
}

/// Decoupled bridge allowing `maint-ops` / `maint-cli` to serve the full MCP toolset over
/// `maint-bus` Streamable HTTP `/mcp` without introducing upward dependencies in `maint-bus`.
pub trait McpOpsBridge: Send + Sync {
    fn handle_mcp_request(
        &self,
        call: McpBridgeCall<'_>,
        sink: Option<&mut dyn maint_core::StreamSink>,
    ) -> McpBridgeReply;
}

pub(crate) const IDEMPOTENCY_TTL_SECS: u64 = 300;
pub(crate) const MAX_HTTP_CONNS: usize = 32;

pub(crate) struct IdempotencyStore {
    pub ledger: maint_governance_core::IdempotencyLedger,
    pub bodies: FastHashMap<String, (Vec<u8>, Instant)>,
    pub in_flight: std::collections::HashSet<String>,
}

impl IdempotencyStore {
    pub(crate) fn new(max_entries: usize, max_per_session: usize) -> Self {
        Self {
            ledger: maint_governance_core::IdempotencyLedger::with_quotas(
                max_entries,
                max_per_session,
            ),
            bodies: FastHashMap::default(),
            in_flight: std::collections::HashSet::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.bodies.len();
        self.bodies.retain(|_, (_, created_at)| {
            now.saturating_duration_since(*created_at).as_secs() < IDEMPOTENCY_TTL_SECS
        });
        before.saturating_sub(self.bodies.len())
    }
}

pub(crate) fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
    false
}

pub(crate) struct CachedOpenBusDigest {
    pub seq: u64,
    pub query_key: String,
    pub built_at: Instant,
    pub digest: Arc<MaintTelemetryDigestV1>,
}

pub struct PushRuntimeState {
    pub main_dir: PathBuf,
    pub out_dir: PathBuf,
    pub cfg: RwLock<TelemetryDigestCfg>,
    pub bearer_token: String,
    pub live_endpoint: RwLock<Option<String>>,
    pub live_pipe: RwLock<Option<String>>,
    pub latest_seq: AtomicU64,
    pub(crate) ipc_rate_limited: AtomicU64,
    pub(crate) ipc_write_failures: AtomicU64,
    pub(crate) sse_invalid_cursors: AtomicU64,
    pub active_sse_clients: AtomicUsize,
    pub active_http_conns: AtomicUsize,
    pub active_mcp_requests: AtomicUsize,
    pub http_requests_total: AtomicU64,
    pub http_rejected_total: AtomicU64,
    pub digest_refresh_in_flight: AtomicBool,
    pub last_digest_refresh: Mutex<Option<Instant>>,
    pub last_digest_stat_sig: Mutex<Option<u128>>,
    pub push_wake: (Mutex<u64>, Condvar),
    pub(crate) snapshot_cache: Mutex<Option<CachedOpenBusDigest>>,
    pub(crate) openapi_cache: OnceLock<Arc<str>>,
    pub(crate) ops_bridge: Option<Arc<dyn McpOpsBridge>>,
    pub(crate) idempotency_cache: Mutex<IdempotencyStore>,
    pub(crate) rate_limiter: Mutex<TokenBucketLimiter>,
    pub(crate) traffic: traffic::TrafficMonitor,
    pub(crate) traffic_limiter: Mutex<TokenBucketLimiter>,
}

fn generate_boot_bearer_token() -> String {
    let mut entropy = [0u8; 32];
    if maint_core::platform_ports()
        .entropy
        .fill_csprng_bytes(&mut entropy)
    {
        return entropy.iter().map(|b| format!("{b:02x}")).collect();
    }
    let seed = format!(
        "{}|{}|{}",
        std::process::id(),
        now_iso_utc(),
        std::thread::current().name().unwrap_or("maintd")
    );
    maint_core::sha256_hex_bytes(seed.as_bytes())
}

fn ensure_token_persisted_if_needed(out_dir: &Path, cfg: &TelemetryDigestCfg, token: &str) {
    if cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled {
        let token_p = OutPaths::new(out_dir).telemetry_push_token_file();
        let _ = write_atomic_utf8(&token_p, &format!("{token}\n"));
        let _ = maint_core::platform_ports()
            .host_paths
            .restrict_secret_permissions(&token_p);
    }
}

pub struct PushBusRuntime {
    pub(crate) shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    last_cfg: TelemetryDigestCfg,
}

impl PushBusRuntime {
    #[must_use]
    pub fn start(main_dir: PathBuf, out_dir: PathBuf, cfg: TelemetryDigestCfg) -> Self {
        Self::start_with_bridge_and_token(main_dir, out_dir, cfg, None, None)
    }

    #[must_use]
    pub fn start_with_bridge_and_token(
        main_dir: PathBuf,
        out_dir: PathBuf,
        cfg: TelemetryDigestCfg,
        ops_bridge: Option<Arc<dyn McpOpsBridge>>,
        custom_token: Option<String>,
    ) -> Self {
        let token = custom_token
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(generate_boot_bearer_token);
        ensure_token_persisted_if_needed(&out_dir, &cfg, &token);

        let initial_seq = if cfg.enabled {
            outbound_push::seed_push_seq_from_disk(&out_dir).load(Ordering::Acquire)
        } else {
            outbound_push::init_push_seq_counter(&out_dir);
            0
        };
        let gov_rt = maint_core::pool::global_policy_pool()
            .snapshot_for(&main_dir)
            .map(|s| s.policy.governance_runtime.clone())
            .unwrap_or_default();
        let idem_max = gov_rt.resolved_idempotency_max_entries();
        let idem_per_session = gov_rt.resolved_idempotency_max_per_session();
        let shared = Arc::new(PushRuntimeState {
            main_dir,
            out_dir,
            cfg: RwLock::new(cfg.clone()),
            bearer_token: token,
            live_endpoint: RwLock::new(None),
            live_pipe: RwLock::new(None),
            latest_seq: AtomicU64::new(initial_seq),
            ipc_rate_limited: AtomicU64::new(0),
            ipc_write_failures: AtomicU64::new(0),
            sse_invalid_cursors: AtomicU64::new(0),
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
            idempotency_cache: Mutex::new(IdempotencyStore::new(idem_max, idem_per_session)),
            rate_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
            traffic: crate::traffic::TrafficMonitor::default(),
            traffic_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
        });
        let stop = Arc::new(AtomicBool::new(false));
        outbound_push::register_push_runtime_state(&shared);

        let mut rt = Self {
            shared,
            stop,
            worker: None,
            last_cfg: cfg.clone(),
        };
        if cfg.enabled && cfg.push.enabled && (cfg.push.sse_enabled || cfg.push.named_pipe_enabled)
        {
            rt.spawn_worker();
        }
        rt
    }

    pub fn reconcile(&mut self, cfg: &TelemetryDigestCfg) {
        if cfg == &self.last_cfg {
            return;
        }
        // This policy is read per request. Leave the listener, SSE subscribers
        // and rate budget intact when no other push settings changed.
        if self.last_cfg.push.traffic != cfg.push.traffic {
            let mut candidate = self.last_cfg.clone();
            candidate.push.traffic = cfg.push.traffic;
            if &candidate == cfg {
                if let Ok(mut current) = self.shared.cfg.write() {
                    self.shared.traffic.invalidate();
                    current.push.traffic = cfg.push.traffic;
                    self.last_cfg = candidate;
                }
                return;
            }
        }
        self.last_cfg = cfg.clone();
        self.stop_worker();
        if let Ok(mut w) = self.shared.cfg.write() {
            self.shared.traffic.invalidate();
            *w = cfg.clone();
        }
        ensure_token_persisted_if_needed(&self.shared.out_dir, cfg, &self.shared.bearer_token);
        if cfg.enabled && cfg.push.enabled && (cfg.push.sse_enabled || cfg.push.named_pipe_enabled)
        {
            // Detached connections must never rejoin a subsequent policy generation.
            self.stop = Arc::new(AtomicBool::new(false));
            self.spawn_worker();
        }
    }

    #[must_use]
    pub fn snapshot_meta(&self) -> (bool, u64, Option<String>, Option<String>) {
        let enabled = self.shared.cfg.read().is_ok_and(|c| c.enabled);
        let seq = self.shared.latest_seq.load(Ordering::Relaxed);
        let ep = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone());
        let pipe = self.shared.live_pipe.read().ok().and_then(|g| g.clone());
        (enabled, seq, ep, pipe)
    }

    /// Return the cached OpenAPI 3.2 JSON string (`OnceLock<Arc<str>>`) for this runtime.
    #[must_use]
    pub fn cached_openapi_json(&self) -> Arc<str> {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        let base = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| {
                format!(
                    "http://{}:{}",
                    cfg.push.resolved_bind_addr(),
                    cfg.push.sse_port
                )
            });
        openapi::cached_openapi_json(&self.shared, &base)
    }

    /// Prune expired HTTP idempotency entries and cached digest snapshots during idle daemon ticks.
    pub fn shrink_idle_caches(&self) -> usize {
        let now = Instant::now();
        let mut evicted = 0usize;
        if let Ok(mut guard) = self.shared.snapshot_cache.lock()
            && guard
                .as_ref()
                .is_some_and(|snap| now.duration_since(snap.built_at).as_secs() >= 60)
        {
            *guard = None;
            evicted += 1;
        }
        if let Ok(mut g) = self.shared.idempotency_cache.lock() {
            evicted = evicted.saturating_add(g.prune_expired(now));
            if g.bodies.is_empty() && g.bodies.capacity() > 32 {
                g.bodies.shrink_to(16);
            }
        }
        evicted
    }

    fn spawn_worker(&mut self) {
        let shared = Arc::clone(&self.shared);
        let stop = Arc::clone(&self.stop);
        if let Ok(jh) = std::thread::Builder::new()
            .name("maint-push-bus".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || runtime_worker::run_push_bus_loop(shared, stop))
        {
            self.worker = Some(jh);
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut wake_gen) = self.shared.push_wake.0.lock() {
            *wake_gen = wake_gen.wrapping_add(1);
            self.shared.push_wake.1.notify_all();
        }
        if let Some(ep) = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone())
            && let Some(addr_str) = ep.strip_prefix("http://")
            && let Ok(sa) = addr_str.parse::<std::net::SocketAddr>()
        {
            let _ = TcpStream::connect_timeout(&sa, Duration::from_millis(80));
        }
        if let Some(jh) = self.worker.take() {
            let _ = jh.join();
        }
        if let Ok(mut ep) = self.shared.live_endpoint.write() {
            *ep = None;
        }
        if let Ok(mut pp) = self.shared.live_pipe.write() {
            *pp = None;
        }
    }
}

impl Drop for PushBusRuntime {
    fn drop(&mut self) {
        self.stop_worker();
    }
}
