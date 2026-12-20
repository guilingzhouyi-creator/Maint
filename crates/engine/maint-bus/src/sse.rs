use crate::cors::push_cors_headers;
use crate::http_io::write_http_err_json;
use crate::{PushRuntimeState, read_stream_file_sig, try_acquire_slot};
use maint_core::sync::read_json_no_bom;
use maint_core::{OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::{MaintTelemetryDigestV1, read_push_stream_since};
use maint_protocol::strings::MCP_HEADER_PROTOCOL_VERSION;
use serde::Serialize;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SseConnectedEvent<'a, K: Serialize> {
    specversion: &'static str,
    #[serde(rename = "type")]
    event_type: &'static str,
    time: String,
    seq: u64,
    endpoint: Option<String>,
    pipe_name: Option<String>,
    type_filters: &'a [String],
    latest_kpis: Option<K>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SseOverrunEvent {
    specversion: &'static str,
    #[serde(rename = "type")]
    event_type: &'static str,
    time: String,
    expected_seq: u64,
    observed_seq: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpLogNotifData<'a> {
    event_type: &'a str,
    seq: u64,
    time: &'a str,
}

#[derive(Serialize)]
struct McpLogNotifParams<'a> {
    level: &'static str,
    logger: &'static str,
    data: McpLogNotifData<'a>,
}

#[derive(Serialize)]
struct McpJsonRpcNotif<P: Serialize> {
    jsonrpc: &'static str,
    method: &'static str,
    params: P,
}

#[derive(Serialize)]
struct McpResourceUpdatedParams<'a> {
    uri: &'a str,
}

const MAX_SSE_CLIENTS: usize = 8;
const SSE_BATCH_LIMIT: usize = 64;

fn sse_type_matches(filters: &[String], ev_type: &str) -> bool {
    if filters.is_empty() {
        return true;
    }
    let low = ev_type.to_ascii_lowercase();
    filters
        .iter()
        .any(|f| low == *f || low.contains(f.as_str()))
}

pub(super) fn serve_sse_stream(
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
        write_http_err_json(
            &mut stream,
            "503 Service Unavailable",
            "E_TOO_MANY_SSE_CLIENTS",
            "too_many_sse_clients",
            cors_origin,
        );
        return;
    }
    let _guard = ClientGuard(Arc::clone(&shared));

    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
    );
    push_cors_headers(&mut hdr, cors_origin);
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
        let handshake = serde_json::to_string(&SseConnectedEvent {
            specversion: "1.0",
            event_type: "dev.maint.telemetry.connected.v1",
            time: now_iso_utc(),
            seq: shared.latest_seq.load(Ordering::Relaxed),
            endpoint: ep,
            pipe_name: pipe,
            type_filters,
            latest_kpis: cached_kpis,
        })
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
                if let Some(first) = frames.first()
                    && prev_cursor > 0
                    && first.maintseq > prev_cursor.saturating_add(1)
                {
                    let overrun = serde_json::to_string(&SseOverrunEvent {
                        specversion: "1.0",
                        event_type: "dev.maint.telemetry.overrun.v1",
                        time: now_iso_utc(),
                        expected_seq: prev_cursor.saturating_add(1),
                        observed_seq: first.maintseq,
                    })
                    .unwrap_or_default();
                    let overrun_frame =
                        format!("event: dev.maint.telemetry.overrun.v1\ndata: {overrun}\n\n");
                    if stream.write_all(overrun_frame.as_bytes()).is_err()
                        || stream.flush().is_err()
                    {
                        return;
                    }
                }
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
        let hb_wait = Duration::from_secs(15)
            .saturating_sub(last_hb.elapsed())
            .clamp(Duration::from_millis(500), Duration::from_secs(15));
        if let Ok(guard) = shared.push_wake.0.lock() {
            if *guard == seen_wake_gen && !stop.load(Ordering::Acquire) {
                let _ = shared.push_wake.1.wait_timeout(guard, hb_wait);
            }
        } else {
            std::thread::sleep(hb_wait);
        }
    }
}

/// Serve stateless MCP Streamable HTTP `GET /mcp` SSE stream emitting JSON-RPC 2.0 `event: message` frames.
pub(super) fn serve_mcp_sse_stream(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    last_event_id: Option<u64>,
    negotiated_version: &str,
    cors_origin: Option<&str>,
) {
    struct ClientGuard(Arc<PushRuntimeState>);
    impl Drop for ClientGuard {
        fn drop(&mut self) {
            self.0.active_sse_clients.fetch_sub(1, Ordering::AcqRel);
        }
    }
    if !try_acquire_slot(&shared.active_sse_clients, MAX_SSE_CLIENTS) {
        write_http_err_json(
            &mut stream,
            "503 Service Unavailable",
            "E_TOO_MANY_SSE_CLIENTS",
            "too_many_sse_clients",
            cors_origin,
        );
        return;
    }
    let _guard = ClientGuard(Arc::clone(&shared));

    let mut hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n{MCP_HEADER_PROTOCOL_VERSION}: {negotiated_version}\r\n"
    );
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\nretry: 3000\n\n");
    if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    if let Some(after_id) = last_event_id {
        let replay: Vec<(u64, String)> = shared
            .mcp_sse_replay
            .lock()
            .map(|q| q.iter().filter(|(id, _)| *id > after_id).cloned().collect())
            .unwrap_or_default();
        for (id, payload) in replay {
            let frame = format!("id: {id}\nevent: message\ndata: {payload}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                return;
            }
        }
    }

    let mut cursor = shared.latest_seq.load(Ordering::Acquire);
    let mut last_hb = Instant::now();
    let mut last_stream_sig = read_stream_file_sig(&shared.out_dir);
    let mut seen_wake_gen = shared.push_wake.0.lock().map(|g| *g).unwrap_or(0);
    while !stop.load(Ordering::Acquire) {
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        let cur_gen = shared
            .push_wake
            .0
            .lock()
            .map(|g| *g)
            .unwrap_or(seen_wake_gen);
        if cur_gen != seen_wake_gen || cur_sig != last_stream_sig {
            seen_wake_gen = cur_gen;
            last_stream_sig = cur_sig;
            let frames = read_push_stream_since(&shared.out_dir, cursor, SSE_BATCH_LIMIT);
            let mut emitted_any = false;
            for ev in frames {
                cursor = cursor.max(ev.maintseq);
                emitted_any = true;
                let rpc_notif = McpJsonRpcNotif {
                    jsonrpc: "2.0",
                    method: "notifications/message",
                    params: McpLogNotifParams {
                        level: "info",
                        logger: "maint.open_bus",
                        data: McpLogNotifData {
                            event_type: &ev.event_type,
                            seq: ev.maintseq,
                            time: &ev.time,
                        },
                    },
                };
                let seq = shared.mcp_sse_seq.fetch_add(1, Ordering::AcqRel) + 1;
                if let Ok(line) = serde_json::to_string(&rpc_notif) {
                    if let Ok(mut q) = shared.mcp_sse_replay.lock() {
                        if q.len() >= 64 {
                            q.pop_front();
                        }
                        q.push_back((seq, line.clone()));
                    }
                    let frame = format!("id: {seq}\nevent: message\ndata: {line}\n\n");
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        return;
                    }
                    last_hb = Instant::now();
                }
            }
            if emitted_any {
                let res_notif = McpJsonRpcNotif {
                    jsonrpc: "2.0",
                    method: "notifications/resources/updated",
                    params: McpResourceUpdatedParams {
                        uri: maint_protocol::strings::URI_TELEMETRY_PUSH_STREAM,
                    },
                };
                let seq = shared.mcp_sse_seq.fetch_add(1, Ordering::AcqRel) + 1;
                if let Ok(line) = serde_json::to_string(&res_notif) {
                    if let Ok(mut q) = shared.mcp_sse_replay.lock() {
                        if q.len() >= 64 {
                            q.pop_front();
                        }
                        q.push_back((seq, line.clone()));
                    }
                    let frame = format!("id: {seq}\nevent: message\ndata: {line}\n\n");
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        return;
                    }
                    last_hb = Instant::now();
                }
            }
        }
        if last_hb.elapsed() >= Duration::from_secs(15) {
            if stream.write_all(b": heartbeat\n\n").is_err() || stream.flush().is_err() {
                return;
            }
            last_hb = Instant::now();
        }
        let hb_wait = Duration::from_secs(15)
            .saturating_sub(last_hb.elapsed())
            .clamp(Duration::from_millis(500), Duration::from_secs(15));
        if let Ok(guard) = shared.push_wake.0.lock() {
            if *guard == seen_wake_gen && !stop.load(Ordering::Acquire) {
                let _ = shared.push_wake.1.wait_timeout(guard, hb_wait);
            }
        } else {
            std::thread::sleep(hb_wait);
        }
    }
}
