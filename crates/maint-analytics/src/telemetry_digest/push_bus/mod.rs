//! Loopback HTTP/1.1 + WHATWG SSE + Windows Named Pipe telemetry push bus runtime.

use super::{
    build_telemetry_digest_report, emit_lifecycle_cloud_event, emit_telemetry_push_event,
    read_latest_push_seq, read_push_stream_since, DigestWindowQuery, MaintTelemetryDigestV1,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::sync::write_atomic_utf8;
use maint_core::{now_iso_utc, FastHashMap, OutPaths};
use maint_win32::{fill_csprng_bytes, TelemetryPipeListener};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

mod http_router;
mod mcp_http;
mod sse;

use http_router::handle_http_conn;
pub use http_router::{
    build_open_bus_discovery_payload, filter_curves_by_domain, parse_digest_window_query,
};

/// Execute a single Open Bus HTTP `POST /mcp` JSON-RPC request in-process without binding sockets.
pub fn dispatch_open_bus_mcp_in_dirs(
    main_dir: PathBuf,
    out_dir: PathBuf,
    cfg: &TelemetryDigestCfg,
    req: &serde_json::Value,
    cancel_flag: Arc<AtomicBool>,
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
        http_requests_total: AtomicU64::new(0),
        http_rejected_total: AtomicU64::new(0),
        digest_refresh_in_flight: AtomicBool::new(false),
        push_wake: (Mutex::new(0), Condvar::new()),
        snapshot_cache: Mutex::new(None),
        mcp_sessions: Mutex::new(FastHashMap::default()),
    };
    let bytes = serde_json::to_vec(req).unwrap_or_default();
    let outcome = mcp_http::handle_mcp_http_post(
        &bytes,
        mcp_http::McpHttpPostCtx {
            session_id: maint_core::new_op_id("mcp"),
            shared: &shared,
            cfg,
            live_ep: None,
            live_pipe: None,
            cancel_flag,
            sse_writer: None,
        },
    );
    let parsed = serde_json::from_slice(&outcome.body).unwrap_or(serde_json::Value::Null);
    (outcome.status, parsed, outcome.progress_events)
}

const MAX_HTTP_CONNS: usize = 32;

struct PipeClientSession {
    filter_types: Vec<String>,
    last_seq: u64,
}

fn pipe_error_frame(code: &str, msg: &str) -> String {
    let clean = maint_core::redact_text_cow(msg);
    serde_json::json!({
        "schema": "maint.pipe.ctrl.v1",
        "op": "error",
        "ok": false,
        "errorCode": code,
        "message": clean.as_ref(),
        "ts": now_iso_utc(),
    })
    .to_string()
}

fn handle_pipe_inbound_command(
    raw_line: &str,
    sess: &mut PipeClientSession,
    shared_dirs: Option<(&Path, &Path)>,
    latest_seq: u64,
) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_line) else {
        return vec![pipe_error_frame(
            "E_INVALID_JSON",
            "invalid pipe control JSON",
        )];
    };
    let Some(op) = val.get("op").and_then(serde_json::Value::as_str) else {
        return vec![pipe_error_frame(
            "E_MISSING_OP",
            "missing `op` in pipe control frame",
        )];
    };
    let trace_id = val
        .get("traceId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| maint_core::new_op_id("pipe"));
    let _scope = maint_core::TraceScope::enter(&trace_id, None);
    match op {
        "ping" => vec![serde_json::json!({
            "schema": "maint.pipe.ctrl.v1",
            "op": "pong",
            "ok": true,
            "traceId": trace_id,
            "latestSeq": latest_seq,
            "ts": now_iso_utc(),
        })
        .to_string()],
        "subscribe" => {
            sess.filter_types.clear();
            if let Some(arr) = val.get("types").and_then(serde_json::Value::as_array) {
                for t in arr.iter().take(32) {
                    if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        sess.filter_types.push(s.to_owned());
                    }
                }
            }
            if let Some(since) = val.get("since").and_then(serde_json::Value::as_u64) {
                sess.last_seq = since.min(latest_seq);
            }
            vec![serde_json::json!({
                "schema": "maint.pipe.ctrl.v1",
                "op": "subscribed",
                "ok": true,
                "traceId": trace_id,
                "types": &sess.filter_types,
                "since": sess.last_seq,
                "latestSeq": latest_seq,
                "ts": now_iso_utc(),
            })
            .to_string()]
        }
        "replay" => {
            let Some((_, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "replay dirs unavailable")];
            };
            let since = val
                .get("since")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(sess.last_seq);
            let limit = val
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 256) as usize;
            let events = read_push_stream_since(out_dir, since, limit);
            let mut out = Vec::with_capacity(events.len() + 1);
            for ev in events {
                if sess.filter_types.is_empty()
                    || sess.filter_types.iter().any(|t| t == &ev.event_type)
                {
                    if let Ok(line) = serde_json::to_string(&ev) {
                        out.push(line);
                    }
                }
                sess.last_seq = sess.last_seq.max(ev.maintseq);
            }
            out.push(
                serde_json::json!({
                    "schema": "maint.pipe.ctrl.v1",
                    "op": "replayed",
                    "ok": true,
                    "traceId": trace_id,
                    "lastSeq": sess.last_seq,
                    "latestSeq": latest_seq,
                    "ts": now_iso_utc(),
                })
                .to_string(),
            );
            out
        }
        "query" => {
            let Some((main_dir, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "query dirs unavailable")];
            };
            let target = val
                .get("target")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result_val = match target {
                "daemons" => maint_win32::build_daemon_status_payload(main_dir, out_dir),
                "capabilities" => {
                    crate::facade::build_capabilities_payload(&crate::facade::CapabilitiesInput {
                        main_dir,
                        out_dir,
                        home_source: "named_pipe",
                        initialized: true,
                        include_open_bus: false,
                        include_mcp_snippet: false,
                    })
                }
                "config.domains" => crate::facade::build_config_domains_payload(main_dir, out_dir),
                "config.get" => {
                    let dom = val.get("domain").and_then(serde_json::Value::as_str);
                    let cfg_target = val.get("configTarget").and_then(serde_json::Value::as_str);
                    let ptr = val.get("pointer").and_then(serde_json::Value::as_str);
                    match crate::facade::read_config_slice_payload(
                        main_dir,
                        out_dir,
                        cfg_target,
                        dom.or(Some("observability_logs")),
                        ptr,
                        crate::facade::ConfigReadView::Effective,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                "telemetry" => {
                    let kind = val
                        .get("kind")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("digest");
                    let section = val
                        .get("section")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("summary");
                    let req = crate::facade::TelemetryQueryReq {
                        kind,
                        section,
                        hours: val
                            .get("hours")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(24),
                        limit: val
                            .get("limit")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(20) as usize,
                        compact: true,
                        ..Default::default()
                    };
                    let ledger = crate::facade::CachedJsonSessionProvider;
                    match crate::facade::query_telemetry_report(
                        main_dir, out_dir, &req, None, &ledger,
                    ) {
                        Ok((v, _)) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                other => {
                    return vec![pipe_error_frame(
                        "E_UNKNOWN_QUERY_TARGET",
                        &format!("unsupported pipe T0 query target `{other}`"),
                    )];
                }
            };
            vec![serde_json::json!({
                "schema": "maint.pipe.ctrl.v1",
                "op": "queryResult",
                "ok": true,
                "target": target,
                "traceId": trace_id,
                "result": result_val,
                "ts": now_iso_utc(),
            })
            .to_string()]
        }
        other => vec![pipe_error_frame(
            "E_UNKNOWN_PIPE_OP",
            &format!("unknown pipe control op `{other}`"),
        )],
    }
}

pub(super) fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
    false
}

pub(super) struct CachedOpenBusDigest {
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
    pub active_sse_clients: AtomicUsize,
    pub active_http_conns: AtomicUsize,
    pub http_requests_total: AtomicU64,
    pub http_rejected_total: AtomicU64,
    pub digest_refresh_in_flight: AtomicBool,
    pub push_wake: (Mutex<u64>, Condvar),
    pub(super) snapshot_cache: Mutex<Option<CachedOpenBusDigest>>,
    pub(super) mcp_sessions: Mutex<FastHashMap<String, Instant>>,
}

pub(super) fn read_stream_file_sig(out_dir: &Path) -> Option<(u64, u128)> {
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let meta = std::fs::metadata(&stream_p).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

fn generate_boot_bearer_token() -> String {
    let mut entropy = [0u8; 32];
    if fill_csprng_bytes(&mut entropy) {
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

pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn ensure_token_persisted_if_needed(out_dir: &Path, cfg: &TelemetryDigestCfg, token: &str) {
    if cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled {
        let token_p = OutPaths::new(out_dir).telemetry_push_token_file();
        let _ = write_atomic_utf8(&token_p, &format!("{token}\n"));
    }
}

pub struct PushBusRuntime {
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    last_cfg: TelemetryDigestCfg,
}

impl PushBusRuntime {
    #[must_use]
    pub fn start(main_dir: PathBuf, out_dir: PathBuf, cfg: TelemetryDigestCfg) -> Self {
        let token = generate_boot_bearer_token();
        ensure_token_persisted_if_needed(&out_dir, &cfg, &token);

        let initial_seq = if cfg.enabled {
            read_latest_push_seq(&out_dir)
        } else {
            0
        };
        let shared = Arc::new(PushRuntimeState {
            main_dir,
            out_dir,
            cfg: RwLock::new(cfg.clone()),
            bearer_token: token,
            live_endpoint: RwLock::new(None),
            live_pipe: RwLock::new(None),
            latest_seq: AtomicU64::new(initial_seq),
            active_sse_clients: AtomicUsize::new(0),
            active_http_conns: AtomicUsize::new(0),
            http_requests_total: AtomicU64::new(0),
            http_rejected_total: AtomicU64::new(0),
            digest_refresh_in_flight: AtomicBool::new(false),
            push_wake: (Mutex::new(0), Condvar::new()),
            snapshot_cache: Mutex::new(None),
            mcp_sessions: Mutex::new(FastHashMap::default()),
        });
        let stop = Arc::new(AtomicBool::new(false));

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
        self.last_cfg = cfg.clone();
        self.stop_worker();
        if let Ok(mut w) = self.shared.cfg.write() {
            *w = cfg.clone();
        }
        ensure_token_persisted_if_needed(&self.shared.out_dir, cfg, &self.shared.bearer_token);
        if cfg.enabled && cfg.push.enabled && (cfg.push.sse_enabled || cfg.push.named_pipe_enabled)
        {
            self.stop.store(false, Ordering::Release);
            self.spawn_worker();
        }
    }

    pub fn maybe_refresh_digest(&self, force: bool, reason: &str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        Self::refresh_digest_shared(&self.shared, &cfg, force, reason);
    }

    /// Non-blocking digest refresh for daemon main loops: checks freshness in O(1) stat, then spawns at most one worker thread.
    pub fn maybe_refresh_digest_async(&self, reason: &'static str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if !cfg.enabled || Self::is_digest_fresh(&self.shared, &cfg) {
            if cfg.enabled {
                self.shared.latest_seq.store(
                    read_latest_push_seq(&self.shared.out_dir),
                    Ordering::Relaxed,
                );
            }
            return;
        }
        if self
            .shared
            .digest_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(&self.shared);
        if std::thread::Builder::new()
            .name("maint-digest-bg".to_owned())
            .spawn(move || {
                Self::refresh_digest_shared(&shared, &cfg, true, reason);
                shared
                    .digest_refresh_in_flight
                    .store(false, Ordering::Release);
            })
            .is_err()
        {
            self.shared
                .digest_refresh_in_flight
                .store(false, Ordering::Release);
        }
    }

    fn is_digest_fresh(shared: &PushRuntimeState, cfg: &TelemetryDigestCfg) -> bool {
        let json_p = OutPaths::new(&shared.out_dir).telemetry_digest_latest_json();
        json_p
            .metadata()
            .and_then(|m| m.modified())
            .and_then(|t| t.elapsed().map_err(std::io::Error::other))
            .is_ok_and(|age| age.as_secs() < cfg.refresh_interval_sec.max(60))
    }

    fn refresh_digest_shared(
        shared: &PushRuntimeState,
        cfg: &TelemetryDigestCfg,
        force: bool,
        reason: &str,
    ) {
        if !cfg.enabled {
            return;
        }
        if !force && Self::is_digest_fresh(shared, cfg) {
            shared
                .latest_seq
                .store(read_latest_push_seq(&shared.out_dir), Ordering::Relaxed);
            return;
        }
        if let Ok(built) = build_telemetry_digest_report(
            &shared.out_dir,
            &shared.main_dir,
            &DigestWindowQuery::default(),
            None,
            true,
        ) {
            if let Ok(outcome) = emit_telemetry_push_event(
                &shared.out_dir,
                &shared.main_dir,
                reason,
                &built.digest,
                cfg,
            ) {
                if outcome.emitted {
                    shared.latest_seq.store(outcome.seq, Ordering::Relaxed);
                    if let Ok(mut gen) = shared.push_wake.0.lock() {
                        *gen = gen.wrapping_add(1);
                        shared.push_wake.1.notify_all();
                    }
                }
            }
        }
    }

    pub fn emit_lifecycle_event(&self, event_type: &str, subject: &str, highlights: Vec<String>) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if let Ok(outcome) = emit_lifecycle_cloud_event(
            &self.shared.out_dir,
            &self.shared.main_dir,
            event_type,
            subject,
            highlights,
            &cfg,
        ) {
            if outcome.emitted {
                self.shared.latest_seq.store(outcome.seq, Ordering::Relaxed);
                if let Ok(mut gen) = self.shared.push_wake.0.lock() {
                    *gen = gen.wrapping_add(1);
                    self.shared.push_wake.1.notify_all();
                }
            }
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

    fn spawn_worker(&mut self) {
        let shared = Arc::clone(&self.shared);
        let stop = Arc::clone(&self.stop);
        if let Ok(jh) = std::thread::Builder::new()
            .name("maint-push-bus".to_owned())
            .spawn(move || run_push_bus_loop(shared, stop))
        {
            self.worker = Some(jh);
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut gen) = self.shared.push_wake.0.lock() {
            *gen = gen.wrapping_add(1);
            self.shared.push_wake.1.notify_all();
        }
        if let Some(ep) = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone())
        {
            if let Some(addr_str) = ep.strip_prefix("http://") {
                if let Ok(sa) = addr_str.parse::<std::net::SocketAddr>() {
                    let _ = TcpStream::connect_timeout(&sa, Duration::from_millis(80));
                }
            }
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

fn run_push_bus_loop(shared: Arc<PushRuntimeState>, stop: Arc<AtomicBool>) {
    let cfg = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();
    let mut accept_thread: Option<std::thread::JoinHandle<()>> = None;
    if cfg.push.sse_enabled {
        let bind_addr = format!("{}:{}", cfg.push.resolved_bind_addr(), cfg.push.sse_port);
        match TcpListener::bind(&bind_addr) {
            Ok(l) => {
                if let Ok(addr) = l.local_addr() {
                    if let Ok(mut ep) = shared.live_endpoint.write() {
                        *ep = Some(format!("http://{}", addr));
                    }
                }
                let sh_acc = Arc::clone(&shared);
                let st_acc = Arc::clone(&stop);
                accept_thread = std::thread::Builder::new()
                    .name("maint-sse-accept".to_owned())
                    .spawn(move || {
                        while !st_acc.load(Ordering::Acquire) {
                            match l.accept() {
                                Ok((stream, _)) => {
                                    if st_acc.load(Ordering::Acquire) {
                                        drop(stream);
                                        break;
                                    }
                                    if !try_acquire_slot(&sh_acc.active_http_conns, MAX_HTTP_CONNS)
                                    {
                                        drop(stream);
                                        continue;
                                    }
                                    let sh = Arc::clone(&sh_acc);
                                    let st = Arc::clone(&st_acc);
                                    if std::thread::Builder::new()
                                        .name("maint-sse-conn".to_owned())
                                        .spawn(move || handle_http_conn(stream, sh, st))
                                        .is_err()
                                    {
                                        sh_acc.active_http_conns.fetch_sub(1, Ordering::AcqRel);
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();
            }
            Err(e) => {
                let msg = format!("SSE TcpListener bind {bind_addr} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
            }
        }
    }

    let mut pipe_srv = if cfg.push.named_pipe_enabled {
        let pn = cfg.push.resolved_pipe_name();
        match TelemetryPipeListener::bind(pn) {
            Ok(srv) => {
                if let Ok(mut p) = shared.live_pipe.write() {
                    *p = Some(pn.to_owned());
                }
                Some(srv)
            }
            Err(e) => {
                let msg = format!("TelemetryPipeListener bind {pn} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
                None
            }
        }
    } else {
        None
    };

    let initial_seq = read_latest_push_seq(&shared.out_dir);
    let mut last_stream_sig = read_stream_file_sig(&shared.out_dir);
    let mut pipe_sessions: FastHashMap<u64, PipeClientSession> = FastHashMap::default();
    while !stop.load(Ordering::Acquire) {
        if let Some(ref mut ps) = pipe_srv {
            let latest = shared.latest_seq.load(Ordering::Relaxed).max(initial_seq);
            for cid in ps.poll_accept_all() {
                pipe_sessions.insert(
                    cid,
                    PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    },
                );
            }
            for (cid, cmd_line) in ps.poll_inbound_client_lines() {
                let sess = pipe_sessions
                    .entry(cid)
                    .or_insert_with(|| PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    });
                let replies = handle_pipe_inbound_command(
                    &cmd_line,
                    sess,
                    Some((&shared.main_dir, &shared.out_dir)),
                    latest,
                );
                for rep in replies {
                    let _ = ps.try_push_to_client(cid, &rep);
                }
            }
            let live_ids = ps.client_ids();
            pipe_sessions.retain(|cid, _| live_ids.contains(cid));
        }
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        if cur_sig != last_stream_sig {
            last_stream_sig = cur_sig;
            let cur_seq = read_latest_push_seq(&shared.out_dir);
            shared.latest_seq.store(cur_seq, Ordering::Relaxed);
            if let Some(ref mut ps) = pipe_srv {
                let _ = ps.poll_accept_all();
                let cids = ps.client_ids();
                for cid in cids {
                    let Some(sess) = pipe_sessions.get_mut(&cid) else {
                        continue;
                    };
                    if cur_seq > sess.last_seq {
                        let missed = read_push_stream_since(&shared.out_dir, sess.last_seq, 64);
                        if let Some(first_ev) = missed.first() {
                            if first_ev.maintseq > sess.last_seq + 1 {
                                let overrun_line = serde_json::json!({
                                    "specversion": "1.0",
                                    "type": "dev.maint.telemetry.overrun.v1",
                                    "expectedNextSeq": sess.last_seq + 1,
                                    "actualSeq": first_ev.maintseq,
                                    "ts": now_iso_utc(),
                                })
                                .to_string();
                                let _ = ps.try_push_to_client(cid, &overrun_line);
                            }
                        }
                        for ev in missed {
                            if sess.filter_types.is_empty()
                                || sess.filter_types.iter().any(|t| t == &ev.event_type)
                            {
                                if let Ok(line) = serde_json::to_string(&ev) {
                                    let _ = ps.try_push_to_client(cid, &line);
                                }
                            }
                            sess.last_seq = sess.last_seq.max(ev.maintseq);
                        }
                    }
                }
            }
            if let Ok(mut gen) = shared.push_wake.0.lock() {
                *gen = gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        } else if let Some(ref mut ps) = pipe_srv {
            for cid in ps.poll_accept_all() {
                let latest = shared.latest_seq.load(Ordering::Relaxed);
                pipe_sessions.insert(
                    cid,
                    PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    },
                );
            }
        }
        let has_sse = shared.active_sse_clients.load(Ordering::Relaxed) > 0;
        let has_pipe_client = pipe_srv
            .as_ref()
            .is_some_and(TelemetryPipeListener::is_client_connected);
        let wait_dur = if has_pipe_client {
            Duration::from_millis(500)
        } else if has_sse {
            Duration::from_millis(1500)
        } else if pipe_srv.is_some() {
            Duration::from_millis(2000)
        } else {
            Duration::from_secs(5)
        };
        if let Ok(guard) = shared.push_wake.0.lock() {
            let _ = shared.push_wake.1.wait_timeout(guard, wait_dur);
        } else {
            std::thread::sleep(wait_dur);
        }
    }
    if let Some(ah) = accept_thread {
        let _ = ah.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_digest::types::{TelemetryCloudEventDataV1, TelemetryCloudEventV1};
    use std::io::{Read, Write};

    #[test]
    fn parse_digest_window_query_extracts_bucket_tz_and_week_start() {
        let q = parse_digest_window_query(
            "/v1/telemetry/snapshot?window=rolling_14d&bucket=day&tzOffsetMinutes=540&weekStartDay=Mon",
        );
        assert_eq!(q.preset.as_deref(), Some("rolling_14d"));
        assert_eq!(q.bucket.as_deref(), Some("day"));
        assert_eq!(q.tz_offset_minutes, Some(540));
        assert_eq!(q.week_start_day.as_deref(), Some("Mon"));
    }

    #[test]
    fn sse_stream_drains_backlog_beyond_64_events_and_skips_token_when_disabled() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        // Disabled config must not write token file.
        let disabled_cfg = TelemetryDigestCfg {
            enabled: false,
            ..Default::default()
        };
        let _disabled_rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            disabled_cfg,
        );
        assert!(!OutPaths::new(out_dir.path())
            .telemetry_push_token_file()
            .exists());

        // Seed 75 events in push-stream.jsonl and verify SSE drains seq 1..=75 in one pass.
        let stream_p = OutPaths::new(out_dir.path()).telemetry_push_stream_jsonl();
        if let Some(par) = stream_p.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let mut lines = String::new();
        for seq in 1..=75u64 {
            let ev = TelemetryCloudEventV1 {
                specversion: "1.0".to_owned(),
                id: format!("ce-{seq:03}"),
                source: "urn:maint:host-kernel".to_owned(),
                event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
                subject: "rolling_7d".to_owned(),
                time: "2026-12-06T00:00:00Z".to_owned(),
                datacontenttype: "application/json".to_owned(),
                dataschema: "/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1".to_owned(),
                maintseq: seq,
                data: TelemetryCloudEventDataV1 {
                    window_kind: "rolling_7d".to_owned(),
                    window_label: "7d".to_owned(),
                    kpis: Default::default(),
                    series_ids: Vec::new(),
                    delta_highlights: Vec::new(),
                },
            };
            if let Ok(js) = serde_json::to_string(&ev) {
                lines.push_str(&js);
                lines.push('\n');
            }
        }
        assert!(std::fs::write(&stream_p, lines).is_ok());

        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            assert!(ep_opt.is_some());
            return;
        };
        let host_port = ep.trim_start_matches("http://");
        if let Ok(mut s) = TcpStream::connect(host_port) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(
                b"GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            );
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 75\n") {
                    break;
                }
            }
            assert!(acc.contains("id: 1\n"));
            assert!(acc.contains("id: 65\n"));
            assert!(acc.contains("id: 75\n"));
        }
    }

    #[test]
    fn sse_http_endpoint_enforces_bearer_auth_and_streams_events() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = true;
        assert!(std::fs::write(
            cfg_dir.join("logging-policy.json"),
            maint_core::to_pretty_json(&obs).unwrap_or_default()
        )
        .is_ok());

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.maybe_refresh_digest(true, "unit_test");

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            assert!(ep_opt.is_some());
            return;
        };
        let host_port = ep.trim_start_matches("http://");

        // 1. Unauthorized request must fail with 401
        if let Ok(mut s1) = TcpStream::connect(host_port) {
            let _ = s1.write_all(b"GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut r1 = [0u8; 256];
            let n = s1.read(&mut r1).unwrap_or(0);
            assert!(String::from_utf8_lossy(&r1[..n]).contains("401 Unauthorized"));
        }

        // 2. Authorized request must succeed on digest, metrics, OTLP, and SSE stream
        let tok_path = OutPaths::new(out_dir.path()).telemetry_push_token_file();
        let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
        let tok = tok.trim();
        if let Ok(mut s2) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/telemetry/snapshot?window=rolling_7d HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s2.write_all(req.as_bytes());
            let mut r2 = String::new();
            let _ = s2.read_to_string(&mut r2);
            assert!(r2.contains("200 OK"));
            assert!(r2.contains("disk_reclaimed_gb"));
        }

        if let Ok(mut s3) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s3.write_all(req.as_bytes());
            let mut r3 = String::new();
            let _ = s3.read_to_string(&mut r3);
            assert!(r3.contains("application/openmetrics-text"));
            assert!(r3.contains("# EOF"));
        }

        if let Ok(mut s4) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/otlp/metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s4.write_all(req.as_bytes());
            let mut r4 = String::new();
            let _ = s4.read_to_string(&mut r4);
            assert!(r4.contains("resourceMetrics"));
        }

        if let Ok(mut s5) = TcpStream::connect(host_port) {
            let _ = s5.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s5.write_all(req.as_bytes());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s5.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 1\n") {
                    break;
                }
            }
            assert!(acc.contains("text/event-stream"));
            assert!(acc.contains("id: 1\n"));
        }
    }

    #[test]
    fn http_bus_exposes_discovery_runtime_and_reports_routes_and_sse_filters() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(std::fs::create_dir_all(&rep_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;
        assert!(std::fs::write(
            cfg_dir.join("logging-policy.json"),
            maint_core::to_pretty_json(&obs).unwrap_or_default()
        )
        .is_ok());
        assert!(std::fs::write(
            OutPaths::new(out_dir.path()).history_metrics(),
            "{\"ts\":\"2026-12-07T00:00:00Z\",\"verdict\":\"HEALTHY\",\"conPass\":22,\"conTot\":22}\n"
        )
        .is_ok());
        assert!(std::fs::write(
            OutPaths::new(out_dir.path()).audit_latest_json(),
            "{\"ok\":true,\"verdict\":\"HEALTHY\",\"exitCode\":0}\n"
        )
        .is_ok());

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.emit_lifecycle_event(
            "dev.maint.telemetry.audit.completed.v1",
            "Quick",
            vec!["verdict=HEALTHY".to_owned()],
        );
        rt.maybe_refresh_digest(true, "dev.maint.telemetry.digest.ready.v1");

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let Some(ep) = ep_opt else { return };
        let host_port = ep.trim_start_matches("http://");

        for (route, needle) in [
            ("/v1/telemetry/discovery", "cloudEventTypes"),
            ("/v1/runtime/daemons", "sysDaemon"),
            ("/v1/runtime/capabilities", "configsPresent"),
            ("/v1/reports/audit-latest", "HEALTHY"),
            ("/v1/reports/memcache?hours=12", "analytics"),
            ("/v1/reports/gc-trend", "analytics"),
            ("/v1/reports/audit-history?limit=5", "HEALTHY"),
            ("/v1/reports/logs?hours=24", "verdict"),
            ("/v1/logs/health", "logHealth"),
            ("/v1/otlp/logs?hours=24&limit=10", "resourceLogs"),
            ("/v1/telemetry/series?domain=disk_gc", "disk_gc"),
            ("/v1/telemetry/asyncapi", "/v1/runtime/daemons"),
            ("/v1/telemetry/openapi.json", "\"openapi\":\"3.1.0\""),
            ("/v1/streams/logs?hours=24&limit=10", "maint.stream.v1"),
        ] {
            if let Ok(mut sock) = TcpStream::connect(host_port) {
                let req = format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                let _ = sock.write_all(req.as_bytes());
                let mut resp = String::new();
                let _ = sock.read_to_string(&mut resp);
                assert!(resp.contains("200 OK"), "route {route} failed: {resp}");
                assert!(resp.contains(needle), "route {route} missing {needle}");
            }
        }

        // Verify DNS-rebinding Host header guard rejects non-loopback Host
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let req = "GET /v1/telemetry/health HTTP/1.1\r\nHost: evil.attacker.local\r\n\r\n";
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("403 Forbidden"),
                "expected 403 for non-loopback Host: {resp}"
            );
        }

        // Verify POST /mcp prompts/list + Streamable HTTP Accept: text/event-stream
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("text/event-stream"),
                "expected SSE MCP stream: {resp}"
            );
            assert!(
                resp.contains("Transfer-Encoding: chunked"),
                "expected chunked SSE framing: {resp}"
            );
            assert!(
                resp.contains("event: message\n"),
                "expected SSE message event: {resp}"
            );
            assert!(
                resp.contains("telemetry_health_brief"),
                "missing Open Bus prompt: {resp}"
            );
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"_meta":{"progressToken":"p1"},"name":"maint_telemetry","arguments":{"kind":"logs","section":"health"}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("Transfer-Encoding: chunked"));
            assert!(resp.contains("event: progress\n"));
            assert!(resp.contains("event: message\n"));
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"maint_observe","arguments":{"action":"audit","cachedOnly":false}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("-32602"),
                "expected cachedOnly=false rejection: {resp}"
            );
        }

        // Verify MCP 2025-11-25 Streamable HTTP `/mcp` + non-loopback Origin 403 enforcement
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("200 OK"), "POST /mcp failed: {resp}");
            assert!(
                resp.contains("Maint-OpenBus"),
                "POST /mcp missing serverInfo: {resp}"
            );
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"maint_telemetry","arguments":{"kind":"sessions","section":"kpis"}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("403 Forbidden"),
                "expected 403 for foreign origin: {resp}"
            );
        }

        if let Ok(mut sse) = TcpStream::connect(host_port) {
            let _ = sse.set_read_timeout(Some(Duration::from_secs(2)));
            let req = "GET /v1/telemetry/stream?lastEventId=0&types=audit&includeSnapshot=true HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            let _ = sse.write_all(req.as_bytes());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = sse.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("dev.maint.telemetry.audit.completed.v1") {
                    break;
                }
            }
            assert!(acc.contains("dev.maint.telemetry.connected.v1"));
            assert!(acc.contains("dev.maint.telemetry.audit.completed.v1"));
            assert!(!acc.contains("dev.maint.telemetry.digest.ready.v1"));
        }
    }

    #[test]
    fn pipe_inbound_command_updates_filter_and_answers_ping() {
        let mut sess = PipeClientSession {
            filter_types: Vec::new(),
            last_seq: 0,
        };
        let pong = handle_pipe_inbound_command(r#"{"op":"ping"}"#, &mut sess, None, 42);
        assert_eq!(pong.len(), 1);
        assert!(pong[0].contains(r#""op":"pong""#));
        assert!(pong[0].contains(r#""latestSeq":42"#));

        let sub = handle_pipe_inbound_command(
            r#"{"op":"subscribe","types":["dev.maint.telemetry.audit.completed.v1"]}"#,
            &mut sess,
            None,
            42,
        );
        assert_eq!(
            sess.filter_types,
            vec!["dev.maint.telemetry.audit.completed.v1"]
        );
        assert_eq!(sub.len(), 1);
        assert!(sub[0].contains(r#""op":"subscribed""#));

        let bad = handle_pipe_inbound_command("not json", &mut sess, None, 42);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].contains(r#""op":"error""#));
        assert!(bad[0].contains("E_INVALID_JSON"));
    }
}
