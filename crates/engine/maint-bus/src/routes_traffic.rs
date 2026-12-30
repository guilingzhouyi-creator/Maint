//! Read-only, aggregate-only counters. Host details and native error messages stay local.
use crate::PushRuntimeState;
use crate::http_io::{write_http_err_json_with_headers, write_http_response_with_extra};
use crate::traffic::{ProbeError, Sample};
use maint_core::config::DigestPushCfg;
use maint_core::platform_dto::TrafficChange;
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct TrafficReply {
    ok: bool,
    schema_version: &'static str,
    rx_bytes: u64,
    tx_bytes: u64,
}

const NO_STORE: (&str, &str) = ("Cache-Control", "no-store");

pub(crate) fn handle_network_traffic(
    stream: &mut TcpStream,
    shared: &PushRuntimeState,
    cfg: &DigestPushCfg,
    timed: bool,
    origin: Option<&str>,
) {
    // Read the generation under the config guard. An old request must not
    // populate a freshly enabled cache after a policy change.
    let generation = shared.cfg.read().ok().and_then(|current| {
        (current.enabled
            && current.push.enabled
            && &current.push == cfg
            && cfg.traffic.enabled
            && cfg.traffic.validate().is_ok())
        .then(|| shared.traffic.generation())
    });
    let Some(generation) = generation else {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json_with_headers(
            stream,
            "403 Forbidden",
            "E_NETWORK_TRAFFIC_DISABLED",
            "network_traffic_disabled",
            origin,
            &[NO_STORE],
        );
        return;
    };
    // Keep this budget separate from MCP so polling cannot consume tool-call capacity.
    let allowed = shared
        .traffic_limiter
        .lock()
        .is_ok_and(|mut limiter| limiter.try_consume(cfg.rate_limit_rps, Instant::now()));
    if !allowed {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json_with_headers(
            stream,
            "429 Too Many Requests",
            "E_RATE_LIMITED",
            "network_traffic_rate_limit_exceeded",
            origin,
            &[NO_STORE, ("Retry-After", "1")],
        );
        return;
    }
    let response = if timed {
        shared
            .traffic
            .sample(cfg.traffic, generation)
            .map(|(sample, age)| encode_sample(sample, age))
    } else {
        shared.traffic.read().map(|bytes| {
            serde_json::to_vec(&TrafficReply {
                ok: true,
                schema_version: maint_core::open_bus::NETWORK_TRAFFIC_SCHEMA,
                rx_bytes: bytes.rx_bytes,
                tx_bytes: bytes.tx_bytes,
            })
        })
    };
    let response = if shared.traffic.generation() == generation {
        response
    } else {
        Err(ProbeError::Unavailable)
    };
    let (status, code, message) = match response {
        Ok(Ok(bytes)) => {
            write_http_response_with_extra(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                &bytes,
                origin,
                &[NO_STORE],
            );
            return;
        }
        Ok(Err(_)) => (
            "500 Internal Server Error",
            "E_SERIALIZATION",
            "network_traffic_serialization_failed",
        ),
        Err(ProbeError::Busy) => (
            "503 Service Unavailable",
            "E_NETWORK_TRAFFIC_BUSY",
            "network_traffic_busy",
        ),
        Err(ProbeError::Unsupported) => (
            "501 Not Implemented",
            "E_NETWORK_TRAFFIC_UNSUPPORTED",
            "network_traffic_unsupported",
        ),
        Err(ProbeError::Unavailable) => (
            "503 Service Unavailable",
            "E_NETWORK_TRAFFIC_UNAVAILABLE",
            "network_traffic_unavailable",
        ),
    };
    write_http_err_json_with_headers(stream, status, code, message, origin, &[NO_STORE]);
}

// Encode octets as decimal text so JavaScript consumers never round a u64.
struct Octets(u64);

impl serde::Serialize for Octets {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SampleReply<'a> {
    ok: bool,
    schema_version: &'static str,
    captured_at_utc: &'a str,
    probe_duration_ns: u128,
    age_ns: u128,
    reused: bool,
    rx_bytes: Octets,
    tx_bytes: Octets,
    #[serde(flatten)]
    change: ChangeReply,
}

#[derive(serde::Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ChangeReply {
    Baseline,
    Gap,
    CounterDecrease,
    Delta {
        interval_ns: u64,
        rx_delta_bytes: Octets,
        tx_delta_bytes: Octets,
    },
}

fn encode_sample(sample: Sample, age: Option<std::time::Duration>) -> serde_json::Result<Vec<u8>> {
    let mut timestamp = [0; 30];
    let change = match sample.change {
        TrafficChange::Baseline => ChangeReply::Baseline,
        TrafficChange::Gap => ChangeReply::Gap,
        TrafficChange::CounterDecrease => ChangeReply::CounterDecrease,
        TrafficChange::Delta { interval_ns, bytes } => ChangeReply::Delta {
            interval_ns,
            rx_delta_bytes: Octets(bytes.rx_bytes),
            tx_delta_bytes: Octets(bytes.tx_bytes),
        },
    };
    serde_json::to_vec(&SampleReply {
        ok: true,
        schema_version: maint_core::open_bus::NETWORK_SAMPLE_SCHEMA,
        captured_at_utc: sample.captured.format_iso_nanos_z_stack(&mut timestamp),
        probe_duration_ns: sample.duration.as_nanos(),
        age_ns: age.unwrap_or_default().as_nanos(),
        reused: age.is_some(),
        rx_bytes: Octets(sample.bytes.rx_bytes),
        tx_bytes: Octets(sample.bytes.tx_bytes),
        change,
    })
}
