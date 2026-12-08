//! Loopback HTTP/1.1 + WHATWG SSE + Windows Named Pipe telemetry push bus runtime.

use super::{
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with, build_telemetry_digest_report,
    build_telemetry_json_schema_2020_12, emit_lifecycle_cloud_event, emit_telemetry_push_event,
    read_latest_push_seq, read_push_stream_since, render_openmetrics_1_0, DigestWindowQuery,
    MaintTelemetryDigestV1, QuantitativeCurve,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::store::RollingStore;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{now_iso_utc, HomePaths, OutPaths};
use maint_win32::{fill_csprng_bytes, TelemetryPipeListener};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_SSE_CLIENTS: usize = 8;
const MAX_HTTP_CONNS: usize = 32;
const MAX_HTTP_HDR_BYTES: usize = 16 * 1024;
const SSE_BATCH_LIMIT: usize = 64;

fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
    false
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
    pub push_wake: (Mutex<u64>, Condvar),
}

fn read_stream_file_sig(out_dir: &Path) -> Option<(u64, u128)> {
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

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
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
            push_wake: (Mutex::new(0), Condvar::new()),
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
        if !cfg.enabled {
            return;
        }
        if !force {
            let json_p = OutPaths::new(&self.shared.out_dir).telemetry_digest_latest_json();
            let fresh = json_p
                .metadata()
                .and_then(|m| m.modified())
                .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                .is_ok_and(|age| age.as_secs() < cfg.refresh_interval_sec.max(60));
            if fresh {
                self.shared.latest_seq.store(
                    read_latest_push_seq(&self.shared.out_dir),
                    Ordering::Relaxed,
                );
                return;
            }
        }
        if let Ok(built) = build_telemetry_digest_report(
            &self.shared.out_dir,
            &self.shared.main_dir,
            &DigestWindowQuery::default(),
            None,
            true,
        ) {
            if let Ok(outcome) = emit_telemetry_push_event(
                &self.shared.out_dir,
                &self.shared.main_dir,
                reason,
                &built.digest,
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
                eprintln!("[telemetry_push] SSE TcpListener bind {bind_addr} failed: {e}");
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
                eprintln!("[telemetry_push] TelemetryPipeListener bind {pn} failed: {e}");
                None
            }
        }
    } else {
        None
    };

    let mut pipe_last_seq = read_latest_push_seq(&shared.out_dir);
    let mut last_stream_sig = read_stream_file_sig(&shared.out_dir);
    while !stop.load(Ordering::Acquire) {
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        if cur_sig != last_stream_sig {
            last_stream_sig = cur_sig;
            let cur_seq = read_latest_push_seq(&shared.out_dir);
            shared.latest_seq.store(cur_seq, Ordering::Relaxed);
            if let Some(ref mut ps) = pipe_srv {
                let _ = ps.poll_connected();
                if cur_seq > pipe_last_seq {
                    let missed = read_push_stream_since(&shared.out_dir, pipe_last_seq, 64);
                    for ev in missed {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            let _ = ps.try_push_line(&line);
                        }
                        pipe_last_seq = pipe_last_seq.max(ev.maintseq);
                    }
                }
            }
            if let Ok(mut gen) = shared.push_wake.0.lock() {
                *gen = gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        } else if let Some(ref mut ps) = pipe_srv {
            let _ = ps.poll_connected();
        }
        let wait_dur = Duration::from_millis(if pipe_srv.is_some() { 250 } else { 1500 });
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
    parse_query_param(target, "types")
        .map(|raw| {
            raw.split(',')
                .filter_map(|s| {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_ascii_lowercase())
                })
                .collect()
        })
        .unwrap_or_default()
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
    let configured_pipe = cfg.push.resolved_pipe_name().to_owned();
    let seq = read_latest_push_seq(out_dir);
    let token_p = outp.telemetry_push_token_file();
    let base_url = live_endpoint.unwrap_or(&configured_ep);
    json!({
        "ok": true,
        "schemaVersion": "1.0",
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "enabled": cfg.enabled,
        "sseEnabled": cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled,
        "namedPipeEnabled": cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled,
        "endpoint": live_endpoint,
        "configuredEndpoint": configured_ep,
        "pipeName": live_pipe,
        "configuredPipeName": configured_pipe,
        "latestSeq": seq,
        "protocols": [
            "cloudevents/1.0",
            "openmetrics/1.0",
            "otlp-http-json/1.0",
            "json-schema/2020-12",
            "asyncapi/3.0",
            "mcp/2025-11-25"
        ],
        "auth": {
            "bearerRequired": cfg.push.sse_require_bearer,
            "tokenFile": token_p.display().to_string(),
            "tokenFileExists": token_p.is_file(),
            "loopbackCorsOnly": true,
            "methods": ["GET", "OPTIONS"]
        },
        "routes": {
            "health": format!("{base_url}/v1/telemetry/health"),
            "discovery": format!("{base_url}/v1/telemetry/discovery"),
            "snapshot": format!("{base_url}/v1/telemetry/snapshot{{?window,bucket,days,hours}}"),
            "series": format!("{base_url}/v1/telemetry/series{{?window,bucket,domain}}"),
            "streamSse": format!("{base_url}/v1/telemetry/stream{{?lastEventId,types,includeSnapshot}}"),
            "schema": format!("{base_url}/v1/telemetry/schema"),
            "asyncapi": format!("{base_url}/v1/telemetry/asyncapi"),
            "openmetrics": format!("{base_url}/metrics"),
            "otlpMetrics": format!("{base_url}/v1/otlp/metrics"),
            "runtimeDaemons": format!("{base_url}/v1/runtime/daemons"),
            "runtimeCapabilities": format!("{base_url}/v1/runtime/capabilities"),
            "reportsAuditLatest": format!("{base_url}/v1/reports/audit-latest"),
            "reportsMemcache": format!("{base_url}/v1/reports/memcache{{?hours}}"),
            "reportsGcTrend": format!("{base_url}/v1/reports/gc-trend"),
            "reportsAuditHistory": format!("{base_url}/v1/reports/audit-history{{?limit}}"),
            "reportsLogs": format!("{base_url}/v1/reports/logs{{?hours,domain,level,component,opId,traceId,compact}}"),
            "logsHealth": format!("{base_url}/v1/logs/health"),
            "otlpLogs": format!("{base_url}/v1/otlp/logs{{?hours,limit}}")
        },
        "mcpResources": [
            "maint://runtime/daemons",
            "maint://config/capabilities",
            "maint://config/catalog",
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
        "enableHint": "maint config patch --target policy --pointer /telemetry_digest/push/sse_enabled --json-value true --approve"
    })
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

fn read_http_request_head(stream: &mut TcpStream) -> Option<String> {
    let mut acc = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_HDR_BYTES.saturating_sub(acc.len()));
                acc.extend_from_slice(&chunk[..take]);
                if acc.windows(4).any(|w| w == b"\r\n\r\n")
                    || acc.windows(2).any(|w| w == b"\n\n")
                    || acc.len() >= MAX_HTTP_HDR_BYTES
                {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    (!acc.is_empty()).then(|| String::from_utf8_lossy(&acc).into_owned())
}

fn is_loopback_origin(origin: &str) -> bool {
    let low = origin.trim().to_ascii_lowercase();
    low.starts_with("http://127.0.0.1")
        || low.starts_with("http://localhost")
        || low.starts_with("http://[::1]")
}

fn handle_http_conn(mut stream: TcpStream, shared: Arc<PushRuntimeState>, stop: Arc<AtomicBool>) {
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
    let Some(req_txt) = read_http_request_head(&mut stream) else {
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
            }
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
    if method != "GET" {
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

    let path = target.split('?').next().unwrap_or("/");
    if !cfg_snap.enabled && path != "/v1/telemetry/health" {
        write_http_response(
            &mut stream,
            "503 Service Unavailable",
            "application/json; charset=utf-8",
            br#"{"ok":false,"error":"telemetry_digest_disabled"}"#,
            cors_origin,
        );
        return;
    }

    match path {
        "/v1/telemetry/health" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let outp = OutPaths::new(&shared.out_dir);
            let body = serde_json::to_vec(&json!({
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
            }))
            .unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                cors_origin,
            );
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
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                cors_origin,
            );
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
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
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
                Ok(built) => {
                    let body = serde_json::to_vec(&build_otlp_metrics_json(&built.digest))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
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
                    let body = if path == "/v1/telemetry/series" {
                        let filtered =
                            filter_curves_by_domain(&built.digest.curves, domain_filter.as_deref());
                        serde_json::to_vec(&json!({
                            "ok": true,
                            "schemaVersion": built.digest.schema_version,
                            "generatedAtUtc": built.digest.generated_at_utc,
                            "domainFilter": domain_filter,
                            "window": built.digest.window,
                            "kpis": built.digest.kpis,
                            "series": filtered,
                        }))
                        .unwrap_or_default()
                    } else {
                        serde_json::to_vec(&built.digest).unwrap_or_default()
                    };
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
            }
        }
        "/v1/runtime/daemons" => {
            let payload =
                maint_win32::build_daemon_status_payload(&shared.main_dir, &shared.out_dir);
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                cors_origin,
            );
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
                    "loggingPolicy": hp.logging_policy().is_file(),
                    "ports": hp.ports_config().is_file(),
                    "agentCatalog": hp.agent_catalog().is_file(),
                    "governanceMatrix": hp.governance_matrix().is_file(),
                    "elevationRegistry": hp.elevation_registry().is_file(),
                }
            });
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                cors_origin,
            );
        }
        "/v1/reports/audit-latest" => {
            let audit_p = OutPaths::new(&shared.out_dir).audit_latest_json();
            match read_json_no_bom::<Value>(&audit_p) {
                Ok(v) => {
                    let body = serde_json::to_vec(&v).unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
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
                Ok(built) => {
                    let body = serde_json::to_vec(&json!({
                        "ok": true,
                        "hours": hours,
                        "analytics": built.analytics,
                    }))
                    .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
            }
        }
        "/v1/reports/gc-trend" => {
            match crate::gc::build_maint_gc_trend_report(&shared.out_dir, &shared.main_dir, false) {
                Ok(built) => {
                    let body = serde_json::to_vec(&json!({
                        "ok": true,
                        "analytics": built.analytics,
                    }))
                    .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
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
            let body = serde_json::to_vec(&json!({
                "ok": true,
                "count": rows.len(),
                "limit": limit,
                "rows": rows,
            }))
            .unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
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
            };
            match crate::logs::get_maint_log_analytics(
                Some(&shared.out_dir),
                &shared.main_dir,
                &opts,
            ) {
                Ok(an) => {
                    let payload = if compact {
                        let mut v = crate::logs::format_logs_agent_summary_value(&an, &op_id);
                        if let Some(m) = v.as_object_mut() {
                            m.insert("ok".to_owned(), json!(true));
                        }
                        v
                    } else {
                        json!({
                            "ok": true,
                            "analytics": an,
                        })
                    };
                    let body = serde_json::to_vec(&payload).unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        &body,
                        cors_origin,
                    );
                }
            }
        }
        "/v1/logs/health" => {
            let health =
                crate::logs::build_log_health_snapshot(Some(&shared.out_dir), &shared.main_dir);
            let body = serde_json::to_vec(&json!({
                "ok": true,
                "schemaVersion": "1.0",
                "logHealth": health,
            }))
            .unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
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
            let payload = super::wire_standards::build_otlp_logs_json(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                limit,
            );
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                cors_origin,
            );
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

fn sse_type_matches(filters: &[String], ev_type: &str) -> bool {
    if filters.is_empty() {
        return true;
    }
    let low = ev_type.to_ascii_lowercase();
    filters
        .iter()
        .any(|f| low == *f || low.contains(f.as_str()))
}

fn serve_sse_stream(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    last_event_id: Option<u64>,
    cors_origin: Option<&str>,
    type_filters: &[String],
    include_snapshot: bool,
) {
    struct ClientGuard(Arc<PushRuntimeState>);
    impl Drop for ClientGuard {
        fn drop(&mut self) {
            self.0.active_sse_clients.fetch_sub(1, Ordering::AcqRel);
        }
    }
    if !try_acquire_slot(&shared.active_sse_clients, MAX_SSE_CLIENTS) {
        write_http_response(
            &mut stream,
            "503 Service Unavailable",
            "application/json",
            br#"{"ok":false,"error":"too_many_sse_clients"}"#,
            cors_origin,
        );
        return;
    }
    let _guard = ClientGuard(Arc::clone(&shared));

    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
    );
    if let Some(org) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\nretry: 3000\n\n");
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }
    if include_snapshot {
        let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
        let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
        let cached_kpis = read_json_no_bom::<MaintTelemetryDigestV1>(
            &OutPaths::new(&shared.out_dir).telemetry_digest_latest_json(),
        )
        .ok()
        .map(|d| d.kpis);
        let handshake = serde_json::to_string(&json!({
            "specversion": "1.0",
            "type": "dev.maint.telemetry.connected.v1",
            "time": now_iso_utc(),
            "seq": shared.latest_seq.load(Ordering::Relaxed),
            "endpoint": ep,
            "pipeName": pipe,
            "typeFilters": type_filters,
            "latestKpis": cached_kpis,
        }))
        .unwrap_or_default();
        let frame = format!("event: dev.maint.telemetry.connected.v1\ndata: {handshake}\n\n");
        if stream.write_all(frame.as_bytes()).is_err() {
            return;
        }
    }
    let _ = stream.flush();

    let mut cursor = last_event_id.unwrap_or(0);
    let mut last_hb = Instant::now();
    let mut last_stream_sig: Option<(u64, u128)> = None;
    let mut first_pass = true;
    let mut seen_wake_gen = shared.push_wake.0.lock().map(|g| *g).unwrap_or(0);
    while !stop.load(Ordering::Acquire) {
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        let cur_gen = shared
            .push_wake
            .0
            .lock()
            .map(|g| *g)
            .unwrap_or(seen_wake_gen);
        if first_pass || cur_sig != last_stream_sig || cur_gen != seen_wake_gen {
            first_pass = false;
            last_stream_sig = cur_sig;
            seen_wake_gen = cur_gen;
            // Drain all backlogged batches (>64 events) cleanly instead of stalling until the next write.
            loop {
                let frames = read_push_stream_since(&shared.out_dir, cursor, SSE_BATCH_LIMIT);
                let count = frames.len();
                let prev_cursor = cursor;
                for ev in frames {
                    cursor = cursor.max(ev.maintseq);
                    if !sse_type_matches(type_filters, &ev.event_type) {
                        continue;
                    }
                    let data = serde_json::to_string(&ev).unwrap_or_default();
                    let frame = format!(
                        "id: {}\nevent: {}\ndata: {}\n\n",
                        ev.maintseq, ev.event_type, data
                    );
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        return;
                    }
                    last_hb = Instant::now();
                }
                if count < SSE_BATCH_LIMIT || cursor == prev_cursor || stop.load(Ordering::Acquire)
                {
                    break;
                }
            }
        }
        if last_hb.elapsed() >= Duration::from_secs(15) {
            if stream.write_all(b": heartbeat\n\n").is_err() || stream.flush().is_err() {
                return;
            }
            last_hb = Instant::now();
        }
        if let Ok(guard) = shared.push_wake.0.lock() {
            if *guard == seen_wake_gen && !stop.load(Ordering::Acquire) {
                let _ = shared
                    .push_wake
                    .1
                    .wait_timeout(guard, Duration::from_millis(500));
            }
        } else {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

fn write_http_response(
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
            "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Last-Event-ID\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_digest::types::{TelemetryCloudEventDataV1, TelemetryCloudEventV1};
    use maint_core::TempSandboxDir;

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
        let Ok(main_dir) = TempSandboxDir::create("sse_backlog_main") else {
            return;
        };
        let Ok(out_dir) = TempSandboxDir::create("sse_backlog_out") else {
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

        let mut pol = maint_core::config::Policy::default();
        pol.telemetry_digest.enabled = true;
        pol.telemetry_digest.push.enabled = true;
        pol.telemetry_digest.push.sse_enabled = true;
        pol.telemetry_digest.push.sse_port = 0;
        pol.telemetry_digest.push.sse_require_bearer = false;

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            pol.telemetry_digest,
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
        let Ok(main_dir) = TempSandboxDir::create("sse_main") else {
            return;
        };
        let Ok(out_dir) = TempSandboxDir::create("sse_out") else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let mut pol = maint_core::config::Policy::default();
        pol.telemetry_digest.enabled = true;
        pol.telemetry_digest.push.enabled = true;
        pol.telemetry_digest.push.sse_enabled = true;
        pol.telemetry_digest.push.sse_port = 0;
        pol.telemetry_digest.push.sse_require_bearer = true;
        assert!(std::fs::write(
            cfg_dir.join("policy.json"),
            serde_json::to_string_pretty(&pol).unwrap_or_default()
        )
        .is_ok());

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            pol.telemetry_digest.clone(),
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
        let Ok(main_dir) = TempSandboxDir::create("bus_ext_main") else {
            return;
        };
        let Ok(out_dir) = TempSandboxDir::create("bus_ext_out") else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(std::fs::create_dir_all(&rep_dir).is_ok());
        let mut pol = maint_core::config::Policy::default();
        pol.telemetry_digest.enabled = true;
        pol.telemetry_digest.push.enabled = true;
        pol.telemetry_digest.push.sse_enabled = true;
        pol.telemetry_digest.push.sse_port = 0;
        pol.telemetry_digest.push.sse_require_bearer = false;
        assert!(std::fs::write(
            cfg_dir.join("policy.json"),
            serde_json::to_string_pretty(&pol).unwrap_or_default()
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
            pol.telemetry_digest.clone(),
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
}
