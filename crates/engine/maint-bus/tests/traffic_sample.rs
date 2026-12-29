//! Loopback transport with a deterministic process-local PAL. No host counters are read.
use maint_bus::PushBusRuntime;
use maint_core::config::{LoggingPolicy, TrafficProbeCfg};
use maint_core::open_bus::{NETWORK_SAMPLE_PATH, NETWORK_SAMPLE_SCHEMA, NETWORK_TRAFFIC_PATH};
use maint_core::{NetworkProbeAndConfigPort, NetworkTrafficCounters, PortOutcome};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

static CALLS: AtomicUsize = AtomicUsize::new(0);
static BLOCK: AtomicBool = AtomicBool::new(false);
static ENTERED: AtomicBool = AtomicBool::new(false);
struct Synthetic;

impl NetworkProbeAndConfigPort for Synthetic {
    fn query_network_traffic(&self) -> PortOutcome<NetworkTrafficCounters> {
        if BLOCK.load(Ordering::Acquire) {
            ENTERED.store(true, Ordering::Release);
            for _ in 0..500 {
                if !BLOCK.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let (rx_bytes, tx_bytes) = match CALLS.fetch_add(1, Ordering::SeqCst) {
            0 => (u64::MAX - 8, 1),
            1 => (u64::MAX, 10),
            2 => (3, 11),
            3 => return PortOutcome::Err(std::io::Error::other("private-host").into()),
            _ => (9, 25),
        };
        PortOutcome::Ok(NetworkTrafficCounters { rx_bytes, tx_bytes })
    }
}

fn request(rt: &PushBusRuntime, path: &str, auth: bool) -> std::io::Result<String> {
    let ep = (0..100)
        .find_map(|_| {
            if let Some(endpoint) = rt.snapshot_meta().2 {
                return Some(endpoint);
            }
            std::thread::sleep(Duration::from_millis(20));
            None
        })
        .ok_or_else(|| std::io::Error::other("no listener"))?;
    request_endpoint(&ep, path, auth)
}

fn request_endpoint(ep: &str, path: &str, auth: bool) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(ep.trim_start_matches("http://"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let header = if auth {
        "Authorization: Bearer sample-test\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{header}Connection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    Ok(raw)
}

fn fetch(rt: &PushBusRuntime, path: &str, auth: bool, status: u16) -> String {
    let response = request(rt, path, auth);
    assert!(response.is_ok(), "{response:?}");
    let raw = response.unwrap_or_default();
    assert!(raw.starts_with(&format!("HTTP/1.1 {status} ")), "{raw}");
    assert!(!raw.contains("private-host"));
    if status == 200 && path == NETWORK_SAMPLE_PATH {
        assert!(raw.contains("Cache-Control: no-store"));
    }
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default()
}

fn start() -> std::io::Result<(
    tempfile::TempDir,
    PushBusRuntime,
    maint_core::config::TelemetryDigestCfg,
)> {
    let mut ports = maint_core::pal::default_std_platform_ports();
    ports.network_probe = &Synthetic;
    maint_core::pal::register_platform_ports(ports);
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("config");
    std::fs::create_dir_all(&config)?;
    let mut logging = LoggingPolicy::default();
    let cfg = &mut logging.telemetry_digest;
    cfg.enabled = true;
    cfg.push.enabled = true;
    cfg.push.sse_enabled = true;
    cfg.push.sse_port = 0;
    cfg.push.sse_require_bearer = true;
    cfg.openmetrics_enabled = true;
    std::fs::write(
        config.join("logging-policy.json"),
        serde_json::to_vec(&logging)?,
    )?;
    let cfg = logging.telemetry_digest;
    let rt = PushBusRuntime::start_with_bridge_and_token(
        dir.path().to_owned(),
        dir.path().join("out"),
        cfg.clone(),
        None,
        Some("sample-test".into()),
    );
    Ok((dir, rt, cfg))
}

#[test]
fn agent_can_distinguish_deltas_reuse_decreases_denial_and_failed_reads() {
    let started = start();
    assert!(started.is_ok(), "{:?}", started.as_ref().err());
    let Ok((_dir, mut rt, mut cfg)) = started else {
        return;
    };
    let spec: Value = serde_json::from_str(&rt.cached_openapi_json()).unwrap_or_default();
    let get = &spec["paths"][NETWORK_SAMPLE_PATH]["get"];
    assert_eq!(get["operationId"], "networkTrafficSample");
    assert_eq!(
        get["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["rxBytes"]["type"],
        "string"
    );
    assert!(
        maint_protocol::operation_ir::lookup_http_operation(NETWORK_SAMPLE_PATH).is_some_and(
            |op| op.schema_id == NETWORK_SAMPLE_SCHEMA
                && !op.destructive
                && op.tier == maint_core::AccessTier::ReadOnly
        )
    );
    let read = |rt: &PushBusRuntime| -> Value {
        serde_json::from_str(&fetch(rt, NETWORK_SAMPLE_PATH, true, 200)).unwrap_or_default()
    };
    fetch(&rt, NETWORK_SAMPLE_PATH, false, 401);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    let first = read(&rt);
    assert_eq!(first["state"], "baseline");
    assert_eq!(first["schemaVersion"], NETWORK_SAMPLE_SCHEMA);
    assert_eq!(first["capturedAtUtc"].as_str().map(str::len), Some(30));
    assert!(first["probeDurationNs"].is_u64());
    assert!(first.get("intervalNs").is_none());
    let next = read(&rt);
    assert_eq!(next["state"], "delta");
    assert!(next["intervalNs"].as_u64().is_some_and(|v| v > 0));
    assert_eq!(next["rxBytes"], u64::MAX.to_string());
    assert_eq!(next["rxDeltaBytes"], "8");
    assert_eq!(next["txDeltaBytes"], "9");
    let reset = read(&rt);
    assert_eq!(reset["state"], "counterDecrease");
    assert!(reset.get("rxDeltaBytes").is_none());
    fetch(&rt, NETWORK_SAMPLE_PATH, true, 503);
    assert_eq!(read(&rt)["state"], "baseline");
    let endpoint = rt.snapshot_meta().2;
    cfg.push.traffic.max_age_ms = TrafficProbeCfg::MAX_AGE_MS;
    rt.reconcile(&cfg);
    assert_eq!(rt.snapshot_meta().2, endpoint);
    let fresh = read(&rt);
    assert_eq!(fresh["state"], "baseline");
    assert_eq!(fresh["reused"], false);
    let cached = read(&rt);
    assert_eq!(cached["capturedAtUtc"], fresh["capturedAtUtc"]);
    assert_eq!(cached["reused"], true);
    assert!(cached["ageNs"].is_u64());
    assert_eq!(CALLS.load(Ordering::SeqCst), 6);
    let invalid = fetch(&rt, "/v1/telemetry/stream?lastEventId=invalid", true, 400);
    assert!(invalid.contains("E_INVALID_CURSOR"));
    let metrics = fetch(&rt, "/metrics", true, 200);
    assert!(metrics.contains("maint_openbus_sse_invalid_cursors_total 1\n"));
    assert!(metrics.contains("maint_openbus_ipc_write_failures_total 0\n"));
    for (key, count) in [
        ("reads", 6),
        ("failures", 1),
        ("decreases", 1),
        ("reused", 1),
    ] {
        assert!(metrics.contains(&format!("maint_network_traffic_{key}_total {count}\n")));
    }
    assert!(metrics.ends_with("# EOF\n"));
    cfg.push.traffic.max_age_ms = 0;
    rt.reconcile(&cfg);
    BLOCK.store(true, Ordering::Release);
    let addr = endpoint.clone().unwrap_or_default();
    let inflight = std::thread::spawn(move || request_endpoint(&addr, NETWORK_SAMPLE_PATH, true));
    for _ in 0..200 {
        if ENTERED.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ENTERED.load(Ordering::Acquire));
    assert!(fetch(&rt, NETWORK_SAMPLE_PATH, true, 503).contains("E_NETWORK_TRAFFIC_BUSY"));
    cfg.push.traffic.enabled = false;
    rt.reconcile(&cfg);
    BLOCK.store(false, Ordering::Release);
    let previous = inflight
        .join()
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    assert!(previous.starts_with("HTTP/1.1 503 "), "{previous}");
    assert!(!previous.contains("rxBytes"));
    assert_eq!(rt.snapshot_meta().2, endpoint);
    for path in [NETWORK_SAMPLE_PATH, NETWORK_TRAFFIC_PATH] {
        fetch(&rt, path, true, 403);
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 7);
    cfg.push.traffic.enabled = true;
    rt.reconcile(&cfg);
    assert_eq!(read(&rt)["state"], "baseline");
}
