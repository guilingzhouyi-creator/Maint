use crate::cors::push_cors_headers;
use crate::http_io::write_http_err_json;
use crate::{PushRuntimeState, read_stream_file_sig, try_acquire_slot};
use maint_core::open_bus::{CLOUD_EVENT_CONNECTED, CLOUD_EVENT_OVERRUN, TelemetryOverrunEvent};
use maint_core::sync::read_json_no_bom;
use maint_core::{OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::{MaintTelemetryDigestV1, read_push_stream_since};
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

const MAX_SSE_CLIENTS: usize = 8;
use maint_core::open_bus::TELEMETRY_PAGE_SIZE as SSE_BATCH_LIMIT;

fn sse_type_matches(filters: &[String], ev_type: &str) -> bool {
    if filters.is_empty() {
        return true;
    }
    let lower;
    let low = if ev_type.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = ev_type.to_ascii_lowercase();
        lower.as_str()
    } else {
        ev_type
    };
    filters.iter().any(|f| low.contains(f.as_str()))
}

pub(super) fn serve_sse_stream(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    last_event_id: Result<Option<u64>, ()>,
    cors_origin: Option<&str>,
    type_filters: &[String],
    include_snapshot: bool,
) {
    let Ok(cursor) = last_event_id else {
        shared.sse_invalid_cursors.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "400 Bad Request",
            "E_INVALID_CURSOR",
            "expected one unsigned decimal event cursor",
            cors_origin,
        );
        return;
    };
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
    if stop.load(Ordering::Acquire) || stream.write_all(hdr.as_bytes()).is_err() {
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
            event_type: CLOUD_EVENT_CONNECTED,
            time: now_iso_utc(),
            seq: shared.latest_seq.load(Ordering::Relaxed),
            endpoint: ep,
            pipe_name: pipe,
            type_filters,
            latest_kpis: cached_kpis,
        })
        .unwrap_or_default();
        let frame = format!("event: {CLOUD_EVENT_CONNECTED}\ndata: {handshake}\n\n");
        if stop.load(Ordering::Acquire) || stream.write_all(frame.as_bytes()).is_err() {
            return;
        }
    }
    let _ = stream.flush();

    let mut cursor = cursor.unwrap_or(0);
    let mut last_hb = Instant::now();
    let mut last_stream_sig: Option<(u64, u128)> = None;
    let mut first_pass = true;
    let mut seen_wake_gen = shared.push_wake.0.lock().map(|g| *g).unwrap_or(0);
    let mut frame_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut ts_buf = [0u8; 20];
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
            // Drain all backlogged batches (>64 events) cleanly and flush once per batch.
            loop {
                let frames = read_push_stream_since(&shared.out_dir, cursor, SSE_BATCH_LIMIT);
                let count = frames.len();
                let prev_cursor = cursor;
                frame_buf.clear();
                for ev in frames {
                    if ev.maintseq <= cursor {
                        continue;
                    }
                    // Inspect the unfiltered stream so excluded types never look like lost events.
                    if cursor > 0 && ev.maintseq > cursor.saturating_add(1) {
                        let ts = maint_core::now_iso_utc_stack(&mut ts_buf);
                        let ev_gap =
                            TelemetryOverrunEvent::new(ts, cursor.saturating_add(1), ev.maintseq);
                        let _ = write!(frame_buf, "event: {CLOUD_EVENT_OVERRUN}\ndata: ");
                        if serde_json::to_writer(&mut frame_buf, &ev_gap).is_err() {
                            return;
                        }
                        frame_buf.extend_from_slice(b"\n\n");
                    }
                    cursor = ev.maintseq;
                    if ev.event_type.contains(['\r', '\n', '\0'])
                        || !sse_type_matches(type_filters, &ev.event_type)
                    {
                        continue;
                    }
                    let _ = write!(
                        frame_buf,
                        "id: {}\nevent: {}\ndata: ",
                        ev.maintseq, ev.event_type
                    );
                    if serde_json::to_writer(&mut frame_buf, &ev).is_err() {
                        return;
                    }
                    frame_buf.extend_from_slice(b"\n\n");
                }
                if stop.load(Ordering::Acquire) {
                    return;
                }
                if !frame_buf.is_empty() {
                    if stream.write_all(&frame_buf).is_err() || stream.flush().is_err() {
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
