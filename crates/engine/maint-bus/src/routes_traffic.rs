//! Read-only, aggregate-only counters. Host details and native error messages stay local.
use crate::PushRuntimeState;
use crate::http_io::{write_http_err_json_with_headers, write_http_response_with_extra};
use maint_core::PortOutcome;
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
    rate: u32,
    origin: Option<&str>,
) {
    // Keep this budget separate from MCP so polling cannot consume tool-call capacity.
    let allowed = shared
        .traffic_limiter
        .lock()
        .is_ok_and(|mut limiter| limiter.try_consume(rate, Instant::now()));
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
    let (status, code, message) = match maint_core::platform_ports()
        .network_probe
        .query_network_traffic()
    {
        PortOutcome::Ok(sample) => {
            let reply = TrafficReply {
                ok: true,
                schema_version: maint_core::open_bus::NETWORK_TRAFFIC_SCHEMA,
                rx_bytes: sample.rx_bytes,
                tx_bytes: sample.tx_bytes,
            };
            if let Ok(bytes) = serde_json::to_vec(&reply) {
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
            (
                "500 Internal Server Error",
                "E_SERIALIZATION",
                "network_traffic_serialization_failed",
            )
        }
        PortOutcome::Unsupported(_) => (
            "501 Not Implemented",
            "E_NETWORK_TRAFFIC_UNSUPPORTED",
            "network_traffic_unsupported",
        ),
        PortOutcome::Err(_) => (
            "503 Service Unavailable",
            "E_NETWORK_TRAFFIC_UNAVAILABLE",
            "network_traffic_unavailable",
        ),
    };
    write_http_err_json_with_headers(stream, status, code, message, origin, &[NO_STORE]);
}
