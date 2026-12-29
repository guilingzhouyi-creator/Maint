//! Dedicated integration test process because platform registration is process-wide.
use maint_bus::PushBusRuntime;
use maint_core::open_bus::{NETWORK_TRAFFIC_PATH, NETWORK_TRAFFIC_SCHEMA};
use maint_core::{NetworkProbeAndConfigPort, NetworkTrafficCounters, PortOutcome};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct TestPort;
static CALLS: AtomicUsize = AtomicUsize::new(0);
const PRIVATE: &str = "internal-adapter-identifier";

impl NetworkProbeAndConfigPort for TestPort {
    fn query_network_traffic(&self) -> PortOutcome<NetworkTrafficCounters> {
        match CALLS.fetch_add(1, Ordering::SeqCst) {
            0 => PortOutcome::Ok(NetworkTrafficCounters::default()),
            1 => PortOutcome::Ok(NetworkTrafficCounters {
                rx_bytes: u64::MAX,
                tx_bytes: 19,
            }),
            2 => PortOutcome::Err(std::io::Error::other(PRIVATE).into()),
            _ => PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "network.traffic",
                platform_id: "test",
                reason: PRIVATE.into(),
            }),
        }
    }
}

fn start() -> std::io::Result<(tempfile::TempDir, PushBusRuntime)> {
    let root = tempfile::tempdir()?;
    let cfg_dir = root.path().join("config");
    std::fs::create_dir_all(&cfg_dir)?;
    let mut policy = maint_core::config::LoggingPolicy::default();
    let cfg = &mut policy.telemetry_digest;
    cfg.enabled = true;
    cfg.push.enabled = true;
    cfg.push.sse_enabled = true;
    cfg.push.sse_port = 0;
    cfg.push.sse_require_bearer = true;
    cfg.push.rate_limit_rps = 2;
    std::fs::write(
        cfg_dir.join("logging-policy.json"),
        serde_json::to_vec(&policy)?,
    )?;
    let runtime = PushBusRuntime::start_with_bridge_and_token(
        root.path().to_path_buf(),
        root.path().join("out"),
        policy.telemetry_digest,
        None,
        Some("test-traffic".into()),
    );
    Ok((root, runtime))
}

fn request(addr: &str, method: &str, authorized: bool) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let auth = if authorized {
        "Authorization: Bearer test-traffic\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "{method} {NETWORK_TRAFFIC_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: 0\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

#[test]
fn protected_get_distinguishes_idle_data_errors_and_unsupported_platforms() {
    let mut ports = maint_core::pal::default_std_platform_ports();
    assert!(matches!(
        ports.network_probe.query_network_traffic(),
        PortOutcome::Unsupported(_)
    ));
    ports.network_probe = &TestPort;
    maint_core::pal::register_platform_ports(ports);
    let started = start();
    assert!(started.is_ok());
    let Ok((_root, rt)) = started else {
        return;
    };
    let endpoint = (0..60).find_map(|_| {
        std::thread::sleep(Duration::from_millis(50));
        rt.snapshot_meta().2
    });
    assert!(endpoint.is_some());
    let Some(ep) = endpoint else {
        return;
    };
    let addr = ep.trim_start_matches("http://");
    let fetch = |method, auth, code| {
        let raw = request(addr, method, auth).unwrap_or_default();
        assert!(raw.starts_with(&format!("HTTP/1.1 {code} ")), "{raw}");
        assert!(!raw.contains(PRIVATE));
        if code == 200 || code == 501 || code == 503 {
            assert!(raw.contains("Cache-Control: no-store"));
        }
        serde_json::from_str::<Value>(raw.split_once("\r\n\r\n").map_or("", |(_, b)| b))
            .unwrap_or_default()
    };
    fetch("GET", false, 401);
    fetch("POST", true, 405);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    for (rx, tx) in [(0, 0), (u64::MAX, 19)] {
        assert_eq!(
            fetch("GET", true, 200),
            json!({
                "ok":true,"schemaVersion":"maint.network.traffic.v1","rxBytes":rx,"txBytes":tx
            })
        );
    }
    for (status, code, retry) in [
        (503, "E_NETWORK_TRAFFIC_UNAVAILABLE", true),
        (501, "E_NETWORK_TRAFFIC_UNSUPPORTED", false),
    ] {
        let error = fetch("GET", true, status);
        assert_eq!(error["errorCode"], code);
        assert_eq!(error["retryable"], retry);
        assert!(error.get("rxBytes").is_none());
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 4);
    // Consume the remaining burst if a slow test worker allowed a refill.
    let limited = (0..16).any(|_| {
        let before = CALLS.load(Ordering::SeqCst);
        let response = request(addr, "GET", true).unwrap_or_default();
        if response.starts_with("HTTP/1.1 429 ") {
            assert!(response.contains("Retry-After: 1"));
            assert_eq!(CALLS.load(Ordering::SeqCst), before);
            true
        } else {
            assert!(response.starts_with("HTTP/1.1 501 "));
            false
        }
    });
    assert!(
        limited,
        "traffic polling did not exhaust the configured burst"
    );
    let spec: Value = serde_json::from_str(&rt.cached_openapi_json()).unwrap_or_default();
    let path = &spec["paths"][NETWORK_TRAFFIC_PATH];
    assert!(path.get("post").is_none());
    let get = &path["get"];
    assert_eq!(get["operationId"], "networkTraffic");
    let responses = &get["responses"];
    for status in ["200", "401", "403", "429", "501", "503"] {
        assert!(responses.get(status).is_some());
    }
    assert_eq!(
        responses["200"]["content"]["application/json"]["schema"]["properties"]["schemaVersion"]["const"],
        NETWORK_TRAFFIC_SCHEMA
    );
    let op = maint_protocol::operation_ir::lookup_http_operation(NETWORK_TRAFFIC_PATH);
    assert!(
        op.is_some_and(|op| op.tier == maint_core::AccessTier::ReadOnly
            && !op.destructive
            && op.schema_id == NETWORK_TRAFFIC_SCHEMA)
    );
}
