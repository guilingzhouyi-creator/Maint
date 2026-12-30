use maint_bus::{PipeClientSession, PushBusRuntime, handle_pipe_inbound_command};
use maint_core::{IpcBusListener, IpcBusListenerPort, OutPaths, config::TelemetryDigestCfg};
use maint_observe::telemetry_digest::{
    read_push_stream_since,
    types::{TelemetryCloudEventDataV1, TelemetryCloudEventV1},
};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

fn seed(path: &Path, n: u64) -> std::io::Result<()> {
    let f = OutPaths::new(path).telemetry_push_stream_jsonl();
    std::fs::create_dir_all(f.parent().unwrap_or(path))?;
    let mut out = std::io::BufWriter::new(std::fs::File::create(f)?);
    out.write_all(b"\xef\xbb\xbf")?;
    for seq in (1..=n).filter(|&s| s != 3) {
        if seq == 4 {
            out.write_all(b"invalid\r\n\r\n")?;
        }
        let ev = TelemetryCloudEventV1 {
            specversion: "1.0".to_owned(),
            id: format!("ce-{seq:04}"),
            source: "urn:maint:host-kernel".to_owned(),
            event_type: if seq % 2 == 0 { "even" } else { "odd" }.to_owned(),
            subject: format!("subject-padding-{}", "x".repeat((seq % 263) as usize)),
            time: "2026-12-06T00:00:00Z".to_owned(),
            datacontenttype: "application/json".to_owned(),
            dataschema: "https://maint.invalid/telemetry.json#/$defs/TelemetryCloudEventDataV1"
                .to_owned(),
            maintseq: seq,
            data: TelemetryCloudEventDataV1 {
                window_kind: "1h".to_owned(),
                window_label: "last 1h".to_owned(),
                kpis: Default::default(),
                series_ids: vec!["cpu".to_owned()],
                delta_highlights: vec!["ok".to_owned()],
            },
        };
        serde_json::to_writer(&mut out, &ev)?;
        out.write_all(b"\r\n")?;
    }
    out.write_all(b"{}\n{\"maintseq\":")?;
    out.flush()
}

fn replay(path: &Path, sess: &mut PipeClientSession, cmd: &str) -> Vec<Value> {
    handle_pipe_inbound_command(cmd, sess, Some((path, path)), 140)
        .iter()
        .map(|s| serde_json::from_str(s).unwrap_or_default())
        .collect()
}

#[test]
fn explicit_page_reports_scan_cursor_even_behind_live_session() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    assert!(seed(d.path(), 140).is_ok());
    let mut s = PipeClientSession {
        last_seq: 140,
        filter_types: vec!["even".into()],
    };
    let a = replay(
        d.path(),
        &mut s,
        r#"{"op":"replay","since":1,"limit":3,"traceId":"page-a"}"#,
    );
    assert_eq!(a.last().map(|v| &v["lastSeq"]), Some(&Value::from(5)));
    assert_eq!(a.len(), 4);
    assert_eq!(a[0]["maintseq"], 2);
    assert_eq!(a[1]["expectedSeq"], 3);
    assert_eq!(a[1]["observedSeq"], 4);
    assert_eq!(a[2]["maintseq"], 4);
    assert_eq!(a[3]["traceId"], "page-a");
    assert_eq!(s.last_seq, 140);
    let b = replay(d.path(), &mut s, r#"{"op":"replay","since":140}"#);
    assert_eq!(b[0]["lastSeq"], 140);
}

#[test]
fn invalid_controls_preserve_session() {
    let mut s = PipeClientSession {
        last_seq: 140,
        filter_types: vec!["even".into()],
    };
    for cmd in [
        r#"{"op":"subscribe","types":[4],"since":1}"#,
        r#"{"op":"subscribe","types":["even","even"],"since":1}"#,
        r#"{"op":"subscribe","types":[" even"],"since":1}"#,
        r#"{"op":"subscribe","types":["even*"],"since":1}"#,
        r#"{"op":"subscribe","since":-2}"#,
        r#"{"op":"replay","since":"2"}"#,
        r#"{"op":"replay","limit":null}"#,
        r#"{"op":"replay","limit":0}"#,
        r#"{"op":"replay","limit":257}"#,
        r#"{"op":"replay","afterSeq":1}"#,
        r#"{"op":"subscribe","schema":"maint.pipe.ctrl.v0"}"#,
    ] {
        let out = replay(Path::new(""), &mut s, cmd);
        assert_eq!(out[0]["ok"], false);
        assert_eq!(s.last_seq, 140);
        assert_eq!(s.filter_types, ["even"]);
    }
}

#[test]
fn seeks_match_forward_reference_on_rotated_and_truncated_streams() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    for n in [1800, 150] {
        assert!(seed(d.path(), n).is_ok());
        for since in [
            0,
            1,
            2,
            3,
            4,
            100,
            151,
            509,
            907,
            1223,
            1736,
            1800,
            u64::MAX,
        ] {
            for limit in [0, 1, 64, 256, 650] {
                let got = read_push_stream_since(d.path(), since, limit);
                let expect = (1..=n)
                    .filter(|&x| x != 3 && x > since)
                    .take(limit.clamp(1, 500))
                    .collect::<Vec<_>>();
                assert_eq!(got.iter().map(|v| v.maintseq).collect::<Vec<_>>(), expect);
            }
        }
    }
}

struct Port;
struct Listener(bool);
static LINES: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static LIMITED: AtomicBool = AtomicBool::new(false);
static SECOND_PONG: AtomicBool = AtomicBool::new(false);
static FAILED: AtomicBool = AtomicBool::new(false);
impl IpcBusListenerPort for Port {
    fn supported_schemes(&self) -> &'static [&'static str] {
        &["fixture"]
    }
    fn bind(&self, _: &str) -> maint_core::error::Result<Box<dyn IpcBusListener>> {
        Ok(Box::new(Listener(true)))
    }
}
impl IpcBusListener for Listener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        if self.0 { vec![1, 2] } else { vec![] }
    }
    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        if std::mem::take(&mut self.0) {
            vec![
                (1, r#"{"op":"subscribe","since":1,"types":["even"]}"#.into()),
                (1, r#"{"op":"ping"}"#.into()),
                (1, r#"{"op":"subscribe","types":[]}"#.into()),
                (2, r#"{"op":"ping"}"#.into()),
            ]
        } else {
            vec![]
        }
    }
    fn try_push_to_client(&mut self, id: u64, line: &str) -> bool {
        let val: Value = serde_json::from_str(line).unwrap_or_default();
        if id == 1 && val["errorCode"] == "E_RATE_LIMITED" {
            LIMITED.store(true, Ordering::Release);
        }
        if id == 2 && val["op"] == "pong" {
            SECOND_PONG.store(true, Ordering::Release);
        }
        if let Some(n) = val["maintseq"].as_u64() {
            if n == 8 && !FAILED.swap(true, Ordering::Relaxed) {
                return false;
            }
            if let Ok(mut items) = LINES.lock() {
                items.push(n);
            }
        }
        true
    }
    fn client_ids(&self) -> Vec<u64> {
        vec![1, 2]
    }
    fn is_client_connected(&self) -> bool {
        true
    }
}

fn config() -> TelemetryDigestCfg {
    let mut cfg = TelemetryDigestCfg {
        enabled: true,
        ..Default::default()
    };
    cfg.push.enabled = true;
    cfg.push.sse_port = 0;
    cfg.push.sse_enabled = true;
    cfg.push.named_pipe_enabled = false;
    cfg.push.sse_require_bearer = false;
    cfg
}

#[test]
fn subscription_drains_static_backlog_after_failed_delivery() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    assert!(seed(d.path(), 140).is_ok());
    let mut ports = maint_core::pal::default_std_platform_ports();
    ports.ipc_bus = &Port;
    maint_core::pal::register_platform_ports(ports);
    let mut cfg = config();
    cfg.push.rate_limit_rps = 1;
    cfg.push.named_pipe_enabled = true;
    cfg.push.sse_enabled = false;
    let _rt = PushBusRuntime::start(d.path().into(), d.path().into(), cfg);
    for _ in 0..150 {
        if LINES.lock().is_ok_and(|x| x.last() == Some(&140)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(LIMITED.load(Ordering::Acquire));
    assert!(SECOND_PONG.load(Ordering::Acquire));
    assert_eq!(
        LINES.lock().ok().as_deref().cloned().unwrap_or_default(),
        (2..=140).step_by(2).collect::<Vec<_>>()
    );
}

fn endpoint(rt: &PushBusRuntime) -> String {
    for _ in 0..100 {
        if let Some(ep) = rt.snapshot_meta().2 {
            return ep.trim_start_matches("http://").into();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    String::new()
}
fn request(ep: &str, q: &str, h: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(ep)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET /v1/telemetry/stream{q} HTTP/1.1\r\nHost: {ep}\r\n{h}\r\n"
    )?;
    let mut buf = [0; 2048];
    let n = s.read(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}
#[test]
fn sse_resume_is_strict_after_auth_and_header_wins() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    let mut cfg = config();
    let mut rt = PushBusRuntime::start(d.path().into(), d.path().into(), cfg.clone());
    let ep = endpoint(&rt);
    for (q, h) in [
        ("?types=alpha,,beta", ""),
        ("?afterSeq=42", ""),
        ("?includeSnapshot=off", ""),
        ("?includeSnapshot=true&includeSnapshot=false", ""),
        ("?lastEventId=1&%6castEventId=2", ""),
        ("?types=one&%74ypes=two", ""),
        ("?types=one%0A", ""),
        ("?types=one,one", ""),
        ("?lastEventId=-1", ""),
        ("?lastEventId", ""),
        ("?lastEventId=2&lastEventId=3", ""),
        ("", "Last-Event-ID: +2\r\n"),
        ("?lastEventId=2", "Last-Event-ID: 18446744073709551616\r\n"),
        ("", "Last-Event-ID: 1\r\nlast-event-id: 2\r\n"),
    ] {
        let resp = request(&ep, q, h).unwrap_or_default();
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    }
    assert!(
        request(&ep, "?lastEventId=bad", "Last-Event-ID: 0\r\n")
            .is_ok_and(|v| v.starts_with("HTTP/1.1 200"))
    );
    cfg.push.sse_require_bearer = true;
    rt.reconcile(&cfg);
    assert!(
        request(&endpoint(&rt), "?lastEventId=bad", "")
            .is_ok_and(|v| v.starts_with("HTTP/1.1 401"))
    );
}

#[test]
fn old_connection_cannot_enter_replacement_listener_generation() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    let mut cfg = config();
    let mut rt = PushBusRuntime::start_with_bridge_and_token(
        d.path().into(),
        d.path().into(),
        cfg.clone(),
        None,
        Some("local-test".into()),
    );
    let ep = endpoint(&rt);
    let sock = TcpStream::connect(&ep);
    assert!(sock.is_ok());
    let Ok(mut sock) = sock else { return };
    assert!(sock.set_read_timeout(Some(Duration::from_secs(2))).is_ok());
    assert!(write!(sock,"GET /v1/telemetry/stream HTTP/1.1\r\nHost: {ep}\r\nAuthorization: Bearer local-test\r\n").is_ok());
    // A second complete request proves the accept loop advanced past the first.
    assert!(request(&ep, "?lastEventId=x", "").is_ok_and(|s| s.starts_with("HTTP/1.1 400")));
    cfg.push.sse_require_bearer = true;
    rt.reconcile(&cfg);
    assert!(!endpoint(&rt).is_empty());
    if sock.write_all(b"\r\n").is_ok() {
        let mut buf = [0u8; 64];
        let read = sock.read(&mut buf);
        assert!(
            matches!(read, Ok(0))
                || read.is_err_and(|e| matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ))
        );
    }
}

#[test]
fn replay_pages_scan_exactly_once_across_backlog_and_live_tail() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    assert!(seed(d.path(), 2048).is_ok());
    let mut measures = [Vec::new(), Vec::new()];
    for n in 0..8 {
        let start = std::time::Instant::now();
        let mut cursor = 0;
        let mut seen = 0usize;
        loop {
            let events = read_push_stream_since(d.path(), cursor, 64);
            for event in &events {
                assert_eq!(event.maintseq, if cursor == 2 { 4 } else { cursor + 1 });
                cursor = event.maintseq;
                seen += 1;
            }
            if events.len() < 64 {
                break;
            }
        }
        assert_eq!((cursor, seen), (2048, 2047));
        let backlog = start.elapsed().as_micros();
        let start = std::time::Instant::now();
        for _ in 0..100 {
            let page = read_push_stream_since(d.path(), 2047, 64);
            assert_eq!(page.len(), 1);
            assert_eq!(page[0].maintseq, 2048);
        }
        if n > 0 {
            measures[0].push(backlog);
            measures[1].push(start.elapsed().as_micros());
        }
    }
    println!("backlog_us {:?} live_100_us {:?}", measures[0], measures[1]);
}

#[test]
fn event_filters_match_exactly_with_shared_bounds() {
    use maint_core::open_bus::{
        MAX_EVENT_FILTERS, MAX_EVENT_TYPE_BYTES, event_filters, matches_event_type,
    };
    let f = event_filters(["audit"]).unwrap_or_default();
    assert!(matches_event_type(&f, "audit"));
    assert!(!matches_event_type(&f, "Audit"));
    assert!(!matches_event_type(&f, "audit.completed"));
    assert!(!matches_event_type(&[], "even\n"));
    assert!(event_filters(["a".repeat(MAX_EVENT_TYPE_BYTES + 1).as_str()]).is_none());
    let names = (0..=MAX_EVENT_FILTERS)
        .map(|i| format!("item{i}"))
        .collect::<Vec<_>>();
    assert!(event_filters(names.iter().map(String::as_str)).is_none());
}

#[test]
fn snapshot_stops_before_concurrent_append() {
    use maint_observe::telemetry_digest::PushReplay;
    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    let Ok(d) = dir else { return };
    assert!(seed(d.path(), 140).is_ok());
    let snapshot = PushReplay::open(d.path(), 139);
    assert!(snapshot.is_ok());
    let Ok(Some(mut reader)) = snapshot else {
        return;
    };
    let Some(mut last) = read_push_stream_since(d.path(), 139, 1).pop() else {
        assert_eq!(read_push_stream_since(d.path(), 139, 1).len(), 1);
        return;
    };
    last.maintseq = 141;
    let f = std::fs::OpenOptions::new()
        .append(true)
        .open(OutPaths::new(d.path()).telemetry_push_stream_jsonl());
    assert!(f.is_ok());
    let Ok(mut f) = f else { return };
    assert!(writeln!(f, "\n{}", serde_json::to_string(&last).unwrap_or_default()).is_ok());
    assert_eq!(
        reader.next_event().ok().flatten().map(|v| v.maintseq),
        Some(140)
    );
    assert!(matches!(reader.next_event(), Ok(None)));
    assert_eq!(
        read_push_stream_since(d.path(), 140, 1)
            .first()
            .map(|v| v.maintseq),
        Some(141)
    );
}
