use super::http_router::write_http_response;
use super::{read_stream_file_sig, try_acquire_slot, PushRuntimeState};
use crate::telemetry_digest::{read_push_stream_since, MaintTelemetryDigestV1};
use maint_core::sync::read_json_no_bom;
use maint_core::{now_iso_utc, OutPaths};
use serde_json::json;
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
                if let Some(first) = frames.first() {
                    if prev_cursor > 0 && first.maintseq > prev_cursor.saturating_add(1) {
                        let overrun = serde_json::to_string(&json!({
                            "specversion": "1.0",
                            "type": "dev.maint.telemetry.overrun.v1",
                            "time": now_iso_utc(),
                            "expectedSeq": prev_cursor.saturating_add(1),
                            "observedSeq": first.maintseq,
                        }))
                        .unwrap_or_default();
                        let overrun_frame =
                            format!("event: dev.maint.telemetry.overrun.v1\ndata: {overrun}\n\n");
                        if stream.write_all(overrun_frame.as_bytes()).is_err()
                            || stream.flush().is_err()
                        {
                            return;
                        }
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
