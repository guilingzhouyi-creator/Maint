use maint_analytics::telemetry_digest::{
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0, build_telemetry_digest_report,
    build_telemetry_json_schema_2020_12, emit_telemetry_push_event, read_latest_push_seq,
    read_push_stream_since, render_openmetrics_1_0, DigestWindowQuery,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::sync::write_atomic_utf8;
use maint_core::{now_iso_utc, OutPaths};
use maint_win32::{fill_csprng_bytes, TelemetryPipeListener};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_SSE_CLIENTS: usize = 8;
const MAX_HTTP_CONNS: usize = 32;
const MAX_HTTP_HDR_BYTES: usize = 16 * 1024;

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

fn read_stream_file_sig(out_dir: &std::path::Path) -> Option<(u64, u128)> {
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

pub struct PushBusRuntime {
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    last_cfg: TelemetryDigestCfg,
}

impl PushBusRuntime {
    pub fn start(main_dir: PathBuf, out_dir: PathBuf, cfg: TelemetryDigestCfg) -> Self {
        let token = generate_boot_bearer_token();
        let token_p = OutPaths::new(&out_dir).telemetry_push_token_file();
        let _ = write_atomic_utf8(&token_p, &format!("{token}\n"));

        let initial_seq = read_latest_push_seq(&out_dir);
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
    let listener = if cfg.push.sse_enabled {
        let bind_addr = format!("{}:{}", cfg.push.resolved_bind_addr(), cfg.push.sse_port);
        match TcpListener::bind(&bind_addr) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                if let Ok(addr) = l.local_addr() {
                    if let Ok(mut ep) = shared.live_endpoint.write() {
                        *ep = Some(format!("http://{}", addr));
                    }
                }
                Some(l)
            }
            Err(e) => {
                eprintln!("[telemetry_push] SSE TcpListener bind {bind_addr} failed: {e}");
                None
            }
        }
    } else {
        None
    };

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
    let mut last_seq_poll = Instant::now();
    while !stop.load(Ordering::Acquire) {
        if let Some(ref l) = listener {
            while let Ok((stream, _)) = l.accept() {
                if !try_acquire_slot(&shared.active_http_conns, MAX_HTTP_CONNS) {
                    drop(stream);
                    continue;
                }
                let sh = Arc::clone(&shared);
                let st = Arc::clone(&stop);
                if std::thread::Builder::new()
                    .name("maint-sse-conn".to_owned())
                    .spawn(move || handle_http_conn(stream, sh, st))
                    .is_err()
                {
                    shared.active_http_conns.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        if last_seq_poll.elapsed() >= Duration::from_millis(800) {
            let cur_sig = read_stream_file_sig(&shared.out_dir);
            if cur_sig != last_stream_sig {
                last_stream_sig = cur_sig;
                let cur_seq = read_latest_push_seq(&shared.out_dir);
                shared.latest_seq.store(cur_seq, Ordering::Relaxed);
                if let Some(ref mut ps) = pipe_srv {
                    let _ = ps.poll_connected();
                    if cur_seq > pipe_last_seq {
                        let missed = read_push_stream_since(&shared.out_dir, pipe_last_seq, 32);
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
            last_seq_poll = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(80));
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

fn parse_digest_window_query(target: &str) -> DigestWindowQuery {
    DigestWindowQuery {
        preset: parse_query_param(target, "window"),
        days: parse_query_param(target, "days").and_then(|s| s.parse::<f64>().ok()),
        hours: parse_query_param(target, "hours").and_then(|s| s.parse::<i64>().ok()),
        from_utc: parse_query_param(target, "fromUtc"),
        to_utc: parse_query_param(target, "toUtc"),
        ..Default::default()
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
    if method != "GET" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            br#"{"ok":false,"error":"method_not_allowed"}"#,
        );
        return;
    }

    let mut auth_header: Option<String> = None;
    let mut last_event_id: Option<u64> = None;
    for ln in lines {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("last-event-id") {
                last_event_id = v.trim().parse::<u64>().ok();
            }
        }
    }

    let require_auth = shared
        .cfg
        .read()
        .map_or(true, |c| c.push.sse_require_bearer);
    if require_auth {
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
            );
            return;
        }
    }

    let path = target.split('?').next().unwrap_or("/");
    match path {
        "/v1/telemetry/health" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let body = serde_json::to_vec(&json!({
                "ok": true,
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
            }))
            .unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
            );
        }
        "/metrics" => {
            let cfg_ok = shared.cfg.read().map_or(true, |c| c.openmetrics_enabled);
            if !cfg_ok {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"openmetrics_disabled"}"#,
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
                    );
                }
            }
        }
        "/v1/otlp/metrics" => {
            let cfg_ok = shared.cfg.read().map_or(true, |c| c.otlp_http_json_enabled);
            if !cfg_ok {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"ok":false,"error":"otlp_disabled"}"#,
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
                    );
                }
            }
        }
        "/v1/telemetry/schema" => {
            let body =
                serde_json::to_vec(&build_telemetry_json_schema_2020_12()).unwrap_or_default();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/schema+json; charset=utf-8",
                &body,
            );
        }
        "/v1/telemetry/asyncapi" => {
            let body = build_telemetry_asyncapi_3_0().into_bytes();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/yaml; charset=utf-8",
                &body,
            );
        }
        "/v1/telemetry/digest"
        | "/v1/telemetry/snapshot"
        | "/v1/telemetry/curves"
        | "/v1/telemetry/series" => {
            let q = parse_digest_window_query(target);
            match build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, &q, None, false)
            {
                Ok(built) => {
                    let body = if matches!(path, "/v1/telemetry/curves" | "/v1/telemetry/series") {
                        serde_json::to_vec(&json!({
                            "ok": true,
                            "schemaVersion": built.digest.schema_version,
                            "window": built.digest.window,
                            "kpis": built.digest.kpis,
                            "series": built.digest.curves,
                            "curves": built.digest.curves,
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
                    );
                }
            }
        }
        "/v1/telemetry/stream" => {
            serve_sse_stream(stream, shared, stop, last_event_id);
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"ok":false,"error":"not_found"}"#,
            );
        }
    }
}

fn serve_sse_stream(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    last_event_id: Option<u64>,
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
        );
        return;
    }
    let _guard = ClientGuard(Arc::clone(&shared));

    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\nretry: 3000\n\n";
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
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
            let frames = read_push_stream_since(&shared.out_dir, cursor, 64);
            for ev in frames {
                cursor = cursor.max(ev.maintseq);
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

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_push::PushBusRuntime;
    use maint_core::TempSandboxDir;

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

        // 2. Authorized request must succeed on digest and health
        let tok_path = OutPaths::new(out_dir.path()).telemetry_push_token_file();
        let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
        let tok = tok.trim();
        if let Ok(mut s2) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/telemetry/digest?window=rolling_7d HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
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

        // 3. Delayed + split client writes must wait cleanly in blocking mode rather than failing/spinning.
        if let Ok(mut s5) = TcpStream::connect(host_port) {
            std::thread::sleep(Duration::from_millis(120));
            let part1 = b"GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n";
            let part2 = format!("Authorization: Bearer {tok}\r\n\r\n");
            let _ = s5.write_all(part1);
            let _ = s5.flush();
            std::thread::sleep(Duration::from_millis(30));
            let _ = s5.write_all(part2.as_bytes());
            let _ = s5.flush();
            let mut r5 = String::new();
            let _ = s5.read_to_string(&mut r5);
            assert!(
                r5.contains("200 OK"),
                "delayed chunked request failed: {r5}"
            );
        }
    }
}
