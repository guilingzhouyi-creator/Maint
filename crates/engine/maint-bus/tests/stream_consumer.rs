//! A headless reader exercises the same discovery and framing as an agent or GUI.
use maint_bus::PushBusRuntime;
use maint_core::{OutPaths, OwnedNdjsonFrameV1, STREAM_SCHEMA_V1, StreamFrameKind};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn fetch(addr: &str, target: &str, media: &str) -> std::io::Result<String> {
    let mut conn = TcpStream::connect(addr)?;
    conn.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        conn,
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: {media}\r\nAuthorization: Bearer example-only\r\n\r\n"
    )?;
    let mut response = String::new();
    conn.read_to_string(&mut response)?;
    Ok(response)
}

// HTTP chunks and NDJSON records do not necessarily share boundaries.
fn read_frames(raw: &str) -> Option<Vec<OwnedNdjsonFrameV1>> {
    let (headers, body) = raw.split_once("\r\n\r\n")?;
    let id = headers.lines().find_map(|s| s.strip_prefix("X-Op-Id: "))?;
    let schema_hdr = headers
        .lines()
        .find_map(|s| s.strip_prefix("X-Stream-Schema: "))?;
    if schema_hdr != STREAM_SCHEMA_V1 {
        return None;
    }
    let mut bytes = body.as_bytes();
    let mut lines = Vec::new();
    loop {
        let at = bytes.windows(2).position(|b| b == b"\r\n")?;
        let length = usize::from_str_radix(std::str::from_utf8(bytes.get(..at)?).ok()?, 16).ok()?;
        bytes = bytes.get(at + 2..)?;
        lines.extend_from_slice(bytes.get(..length)?);
        bytes = bytes.get(length..)?.strip_prefix(b"\r\n")?;
        if length == 0 {
            break;
        }
    }
    let mut frames = Vec::new();
    for line in std::str::from_utf8(&lines).ok()?.lines() {
        let frame: OwnedNdjsonFrameV1 = serde_json::from_str(line).ok()?;
        if frame.op_id != id
            || id.is_empty()
            || frame.schema != STREAM_SCHEMA_V1
            || frame.seq != frames.len() as u64 + 1
            || frame.ts.is_empty()
        {
            return None;
        }
        frames.push(frame);
    }
    if frames.first()?.frame != StreamFrameKind::Meta
        || frames.last()?.frame != StreamFrameKind::Summary
    {
        return None;
    }
    Some(frames)
}

#[test]
fn consume_pages_using_discovery_and_resume_only_after_summary() {
    let root = tempfile::tempdir();
    assert!(root.is_ok());
    let Ok(root) = root else { return };
    let cfg_dir = root.path().join("config");
    let out = root.path().join("out");
    assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
    assert!(std::fs::create_dir_all(OutPaths::new(&out).reports_dir()).is_ok());
    let mut policy = maint_core::config::LoggingPolicy::default();
    let cfg = &mut policy.telemetry_digest;
    cfg.enabled = true;
    cfg.push.enabled = true;
    cfg.push.sse_enabled = true;
    cfg.push.sse_port = 0;
    cfg.push.sse_require_bearer = true;
    assert!(
        std::fs::write(
            cfg_dir.join("logging-policy.json"),
            serde_json::to_vec(&policy).unwrap_or_default()
        )
        .is_ok()
    );
    let rows = concat!(
        "{\"row\":1,\"password\":\"private-fixture\"}\n",
        "{\"row\":2,\"password\":\"private-fixture\"}\n"
    );
    assert!(std::fs::write(OutPaths::new(&out).history_metrics(), rows).is_ok());
    let log_dir = OutPaths::new(&out).logs_dir();
    assert!(std::fs::create_dir_all(&log_dir).is_ok());
    let now = maint_core::UtcTimestamp::now();
    let mut buf = [0; 30];
    let stamp = now.format_iso_nanos_z_stack(&mut buf);
    let record = serde_json::json!({
        "ts":stamp,"component":"network","opId":"test","level":"WARN",
        "event":"probe","message":"path=a\\b \"value\" Bearer private-fixture"
    });
    assert!(std::fs::write(log_dir.join(&policy.central_jsonl), format!("{record}\n")).is_ok());
    let otlp = maint_observe::telemetry_digest::wire_standards::build_otlp_logs_json(
        &out,
        root.path(),
        1,
        10,
    );
    assert_eq!(
        otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["timeUnixNano"],
        now.to_unix_nanos().to_string()
    );
    assert!(!otlp.to_string().contains("private-fixture"));
    let rt = PushBusRuntime::start_with_bridge_and_token(
        root.path().into(),
        out,
        policy.telemetry_digest,
        None,
        Some("example-only".into()),
    );
    let ep = (0..60).find_map(|_| {
        std::thread::sleep(Duration::from_millis(50));
        rt.snapshot_meta().2
    });
    assert!(ep.is_some());
    let Some(ep) = ep else { return };
    let addr = ep.trim_start_matches("http://");
    let get = |path: &str, media: &str| fetch(addr, path, media).unwrap_or_default();
    let json = |path| {
        let raw = get(path, "application/json");
        assert!(raw.starts_with("HTTP/1.1 200 "));
        assert!(!raw.contains("private-fixture"));
        serde_json::from_str::<Value>(raw.split_once("\r\n\r\n").map_or("", |(_, b)| b))
            .unwrap_or_default()
    };
    let page = json("/v1/streams/audit-history?limit=1");
    assert_eq!(page["items"][0]["row"], 1);
    let discovery = json("/v1/telemetry/discovery");
    let contracts = &discovery["streamContracts"];
    let ndjson = &contracts["ndjson"];
    assert_eq!(ndjson["schema"], STREAM_SCHEMA_V1);
    assert_eq!(ndjson["cursorParams"]["streamsLogs"], "cursor");
    assert_eq!(contracts["telemetry"]["resumeHeader"], "Last-Event-ID");
    assert_eq!(contracts["mcp"]["resumable"], false);
    assert!(!discovery["auth"]["methods"].to_string().contains("DELETE"));
    let route = "streamsAuditHistory";
    let param = ndjson["cursorParams"][route].as_str().unwrap_or_default();
    let path = discovery["routes"][route]
        .as_str()
        .and_then(|s| s.strip_prefix(&ep))
        .and_then(|s| s.split_once('{'))
        .map_or("", |(p, _)| p);
    let media = ndjson["contentType"].as_str().unwrap_or_default();
    let mut cursor = String::from("0");
    let mut previous = String::new();
    for row in [1, 2] {
        let raw = get(&format!("{path}?{param}={cursor}&limit=1"), media);
        assert!(!raw.contains("private-fixture"));
        let frames = read_frames(&raw);
        assert!(frames.is_some());
        let Some(frames) = frames else { return };
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[1].frame, StreamFrameKind::Item);
        assert_eq!(frames[1].payload["row"], row);
        assert_ne!(frames[1].op_id, previous);
        previous.clone_from(&frames[1].op_id);
        assert_eq!(frames[2].payload["hasMore"], row == 1);
        cursor = frames[2].payload["nextCursor"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(read_frames(raw.trim_end_matches("0\r\n\r\n")).is_none());
    }
    assert!(cursor.is_empty());
    let invalid = get(&format!("{path}?{param}=bad"), media);
    assert!(invalid.starts_with("HTTP/1.1 400 "));
    assert!(invalid.contains("E_INVALID_CURSOR"));
    for bad_q in ["/v1/streams/logs?hours=0", "/v1/streams/logs?limit=abc"] {
        let bad = get(bad_q, media);
        assert!(bad.starts_with("HTTP/1.1 400 "), "{bad_q}: {bad}");
        assert!(bad.contains("E_INVALID_PARAM"), "{bad_q}: {bad}");
    }
    // Malformed chunked request bodies must fail closed with 400 E_INVALID_REQUEST.
    for bad_body in ["zz\r\nhello\r\n0\r\n\r\n", "5\r\nhello\r\n"] {
        if let Ok(mut sock) = TcpStream::connect(addr) {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = write!(
                sock,
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nAuthorization: Bearer example-only\r\n\r\n{bad_body}"
            );
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut raw = String::new();
            let _ = sock.read_to_string(&mut raw);
            assert!(raw.starts_with("HTTP/1.1 400 "), "bad chunked: {raw}");
            assert!(raw.contains("E_INVALID_REQUEST"), "bad chunked: {raw}");
        }
    }
    let logs = get("/v1/streams/logs?limit=1", media);
    assert!(!logs.contains("private-fixture"));
    let frames = read_frames(&logs).unwrap_or_default();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[1].payload["ts"], stamp);
    assert_eq!(
        json("/v1/streams/logs?limit=1")["items"][0],
        frames[1].payload
    );
    // Verify CORS exposes X-Stream-Schema for browser/webview clients.
    if let Ok(mut cors_conn) = TcpStream::connect(addr) {
        let _ = cors_conn.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = write!(
            cors_conn,
            "GET /v1/streams/logs?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nAccept: {media}\r\nAuthorization: Bearer example-only\r\n\r\n"
        );
        let mut cors_raw = String::new();
        let _ = cors_conn.read_to_string(&mut cors_raw);
        let (hdrs, _) = cors_raw.split_once("\r\n\r\n").unwrap_or(("", ""));
        let expose = hdrs
            .lines()
            .find_map(|s| s.strip_prefix("Access-Control-Expose-Headers: "))
            .unwrap_or("");
        assert!(expose.contains(maint_core::open_bus::STREAM_SCHEMA_HEADER));
    }
    let openapi = json("/v1/telemetry/openapi.json");
    let log_hdrs = &openapi["paths"]["/v1/streams/logs"]["get"]["responses"]["200"]["headers"];
    assert!(log_hdrs["X-Op-Id"].is_object());
    assert_eq!(
        log_hdrs["X-Stream-Schema"]["schema"]["enum"][0],
        STREAM_SCHEMA_V1
    );
    assert_eq!(
        openapi["paths"]["/v1/streams/logs"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/MaintStreamPageReply"
    );
    assert!(
        openapi["components"]["schemas"]["MaintStreamPageReply"]["properties"]["items"].is_object()
    );
    let overrun_json = maint_core::to_json_value(maint_core::open_bus::TelemetryOverrunEvent::new(
        "2026-12-29T00:00:00Z",
        10,
        12,
    ))
    .unwrap_or_default();
    assert_eq!(
        overrun_json["type"],
        maint_core::open_bus::CLOUD_EVENT_OVERRUN
    );
    assert_eq!(overrun_json["expectedSeq"], 10);
    assert_eq!(overrun_json["observedSeq"], 12);
    assert_eq!(overrun_json["time"], "2026-12-29T00:00:00Z");
}
