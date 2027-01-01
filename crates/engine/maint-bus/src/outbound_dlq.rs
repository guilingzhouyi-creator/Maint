//! Dead-letter queue, bounded HTTP retry transport, and self-telemetry counters for outbound push.

use maint_core::OutPaths;
use maint_core::now_iso_utc;
use maint_core::store::RollingStore;
use maint_observe::telemetry_digest::PushTelemetryStats;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static PUSH_DELIVERED_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_DLQ_WRITTEN_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_LAST_LATENCY_US: AtomicU64 = AtomicU64::new(0);

/// Snapshot of process-local outbound webhook/OTLP delivery counters.
#[must_use]
pub fn push_telemetry_snapshot() -> PushTelemetryStats {
    PushTelemetryStats {
        delivered_total: PUSH_DELIVERED_TOTAL.load(Ordering::Relaxed),
        dropped_total: PUSH_DROPPED_TOTAL.load(Ordering::Relaxed),
        dlq_written_total: PUSH_DLQ_WRITTEN_TOTAL.load(Ordering::Relaxed),
        last_latency_us: PUSH_LAST_LATENCY_US.load(Ordering::Relaxed),
    }
}

pub(crate) fn record_push_delivered() {
    PUSH_DELIVERED_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_push_dropped() {
    PUSH_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PushDlqRecord {
    ts: String,
    sink: String,
    endpoint: String,
    event_type: String,
    seq: u64,
    reason: String,
}

pub(crate) fn record_push_outcome(
    out_dir: &Path,
    sink: &str,
    endpoint: &str,
    event_type: &str,
    seq: u64,
    result: &std::result::Result<u32, String>,
) -> bool {
    let latency_us = PUSH_LAST_LATENCY_US.load(Ordering::Relaxed);
    let (ok, status, error) = match result {
        Ok(st) => {
            record_push_delivered();
            (true, u16::try_from(*st).ok(), None)
        }
        Err(reason) => {
            record_push_dropped();
            append_push_dlq(out_dir, sink, endpoint, event_type, seq, reason);
            (false, None, Some(reason.clone()))
        }
    };
    let _ = maint_core::network_envelope::append_network_probe_sample(
        out_dir,
        maint_core::network_envelope::NetworkProbeSample {
            ts_utc: now_iso_utc(),
            target_id: maint_core::redaction::redact_text_cow(endpoint).into_owned(),
            probe_kind: format!("outbound_{sink}"),
            ok,
            elapsed_ms: latency_us as f64 / 1000.0,
            http_status: status,
            error_code: error,
            trace_id: None,
        },
    );
    ok
}

pub(crate) fn append_push_dlq(
    out_dir: &Path,
    sink: &str,
    endpoint: &str,
    event_type: &str,
    seq: u64,
    reason: &str,
) {
    let dlq_path = OutPaths::new(out_dir)
        .analytics_dir()
        .join("push-dlq.jsonl");
    let store = RollingStore::<PushDlqRecord>::new(&dlq_path, 500);
    let rec = PushDlqRecord {
        ts: now_iso_utc(),
        sink: sink.to_owned(),
        endpoint: maint_core::redaction::redact_text_cow(endpoint).into_owned(),
        event_type: event_type.to_owned(),
        seq,
        reason: reason.to_owned(),
    };
    if store.append_serialized_capped(&rec).is_ok() {
        PUSH_DLQ_WRITTEN_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn post_with_bounded_retry(
    url: &str,
    body: &str,
    headers: &str,
    timeout_ms: i32,
    http_pol: &maint_core::config::HttpClientPolicyCfg,
) -> std::result::Result<u32, String> {
    if body.is_empty() {
        return Err("refusing_empty_outbound_body".to_owned());
    }
    let mut last_err = String::new();
    for attempt in 0..2u8 {
        let t0 = Instant::now();
        match maint_core::http_client_port().post_json(
            url,
            None,
            body,
            Some(headers),
            timeout_ms,
            http_pol,
        ) {
            Ok(resp) => {
                PUSH_LAST_LATENCY_US.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                if (200..300).contains(&resp.status) {
                    return Ok(resp.status);
                }
                last_err = format!("http_{}", resp.status);
                if resp.status < 500 && resp.status != 429 {
                    break;
                }
            }
            Err(e) => {
                PUSH_LAST_LATENCY_US.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                last_err = format!("transport_err:{e}");
            }
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    Err(last_err)
}
