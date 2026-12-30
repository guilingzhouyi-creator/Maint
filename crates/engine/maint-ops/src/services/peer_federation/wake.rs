use super::http::read_bearer_from_env;
use super::{PeerDispatchReq, dispatch_peer_mcp_call};
use maint_core::config::{HttpClientPolicyCfg, PeerNodeSpec};
use maint_core::error::{MaintError, Result};
#[cfg(feature = "telemetry-digest")]
use maint_core::redact_text_cow;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

/// Request descriptor for sending a governed asynchronous wakeup signal (`peer.wake`).
pub struct PeerWakeReq<'a> {
    pub peer_id: &'a str,
    pub topic: &'a str,
    pub reason: &'a str,
    pub urgency: &'a str,
    pub dry_run: bool,
    pub approve: bool,
    pub idempotency_key: Option<&'a str>,
}

fn resolve_wake_event_name(main_dir: &Path) -> String {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.network.profile.resolved_user_wake_event().to_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            maint_core::config::NetworkProfileCfg::default()
                .resolved_user_wake_event()
                .to_owned()
        })
}

/// Emit a local `dev.maint.peer.wake.v1` CloudEvent and signal the resident OS daemon wake handle.
pub fn emit_local_wake_event(
    main_dir: &Path,
    out_dir: &Path,
    source: &str,
    topic: &str,
    reason: &str,
    urgency: &str,
) -> Result<Value> {
    let clean_topic = if topic.trim().is_empty() {
        "wake"
    } else {
        topic.trim()
    };
    let clean_reason = if reason.trim().is_empty() {
        "on_demand"
    } else {
        reason.trim()
    };
    let clean_urgency = if urgency.trim().eq_ignore_ascii_case("high") {
        "high"
    } else {
        "normal"
    };

    #[cfg(feature = "telemetry-digest")]
    let (push_seq, push_path) = {
        let mut cfg = maint_core::cached_logging_policy(main_dir)
            .telemetry_digest
            .clone();
        cfg.enabled = true;
        cfg.push.enabled = true;
        cfg.push.jsonl_stream_enabled = true;
        let highlights = vec![
            format!("source={}", source.trim()),
            format!("topic={clean_topic}"),
            format!("urgency={clean_urgency}"),
            format!("reason={}", redact_text_cow(clean_reason)),
        ];
        crate::persist::append_lifecycle_push_event(
            out_dir,
            main_dir,
            maint_core::open_bus::CLOUD_EVENT_PEER_WAKE,
            clean_topic,
            highlights,
            &cfg,
        )?
    };
    #[cfg(not(feature = "telemetry-digest"))]
    let (push_seq, push_path) = {
        let _ = out_dir;
        (0u64, String::new())
    };

    let wake_name = resolve_wake_event_name(main_dir);
    let daemon_signaled = matches!(
        maint_core::platform_ports()
            .daemon_control
            .signal_wake(&wake_name),
        maint_core::PortOutcome::Ok(true)
    );
    Ok(json!({
        "ok": true,
        "woken": true,
        "eventType": maint_core::open_bus::CLOUD_EVENT_PEER_WAKE,
        "source": source.trim(),
        "topic": clean_topic,
        "reason": clean_reason,
        "urgency": clean_urgency,
        "pushStreamSeq": push_seq,
        "pushStreamPath": push_path,
        "daemonSignaled": daemon_signaled,
    }))
}

/// Dispatch an OCap-governed `bus.wake` invocation to a remote peer node over Zero-SSH `/mcp`.
pub fn wake_peer_node(
    main_dir: &Path,
    out_dir: &Path,
    req: &PeerWakeReq<'_>,
    exec_ctx: &maint_core::ExecutionContext<'_>,
) -> Result<Value> {
    let topic = if req.topic.trim().is_empty() {
        "wake"
    } else {
        req.topic.trim()
    };
    let reason = if req.reason.trim().is_empty() {
        "peer_async_wake"
    } else {
        req.reason.trim()
    };
    let urgency = if req.urgency.trim().eq_ignore_ascii_case("high") {
        "high"
    } else {
        "normal"
    };
    if req.dry_run {
        return Ok(json!({
            "ok": true,
            "dryRun": true,
            "wouldWake": true,
            "peerId": req.peer_id,
            "topic": topic,
            "reason": reason,
            "urgency": urgency,
        }));
    }
    dispatch_peer_mcp_call(
        main_dir,
        out_dir,
        &PeerDispatchReq {
            peer_id: req.peer_id,
            tool: "maint_control_plane",
            tool_args: json!({
                "action": "bus.wake",
                "topic": topic,
                "reason": reason,
                "urgency": urgency,
                "dryRun": false,
                "approve": req.approve,
            }),
            dry_run: req.dry_run,
            approve: req.approve,
            idempotency_key: req.idempotency_key,
        },
        exec_ctx,
    )
}

fn peer_sse_stream_url(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim().trim_end_matches('/');
    let base = trimmed.strip_suffix("/mcp").unwrap_or(trimmed);
    format!(
        "{base}/v1/telemetry/stream?types=dev.maint.peer.wake.v1,dev.maint.telemetry.log.alert.v1,dev.maint.telemetry.audit.completed.v1&includeSnapshot=false"
    )
}

#[derive(Default)]
struct SseFrameAccumulator {
    buf: Vec<u8>,
    cur_id: Option<u64>,
    cur_event: Option<String>,
    cur_data: Vec<String>,
}

impl SseFrameAccumulator {
    fn feed(&mut self, bytes: &[u8], mut on_event: impl FnMut(Option<u64>, &str, &str)) {
        self.buf.extend_from_slice(bytes);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw_line = self.buf.drain(..=pos).collect::<Vec<u8>>();
            if raw_line.ends_with(b"\n") {
                raw_line.pop();
            }
            if raw_line.ends_with(b"\r") {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            if line.is_empty() {
                if !self.cur_data.is_empty() {
                    let ev_name = self.cur_event.as_deref().unwrap_or("message");
                    let payload = self.cur_data.join("\n");
                    on_event(self.cur_id, ev_name, &payload);
                }
                self.cur_event = None;
                self.cur_data.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("id:") {
                self.cur_id = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("event:") {
                self.cur_event = Some(rest.trim().to_owned());
            } else if let Some(rest) = line.strip_prefix("data:") {
                self.cur_data.push(rest.trim_start().to_owned());
            }
        }
    }
}

fn stream_loopback_http_sse(
    url: &str,
    extra_headers: &str,
    stop: &std::sync::atomic::AtomicBool,
    on_chunk: &mut dyn FnMut(&[u8]) -> std::io::Result<bool>,
) -> Result<u32> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(MaintError::InvalidConfig(
            "HTTPS reverse-SSE requires native HttpClientPort".to_owned(),
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr: SocketAddr = if let Ok(sa) = authority.parse() {
        sa
    } else if let Some((h, p_str)) = authority.rsplit_once(':')
        && h.eq_ignore_ascii_case("localhost")
        && let Ok(port) = p_str.parse::<u16>()
    {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "loopback SSE fallback accepts only loopback addresses (got `{authority}`)"
        )));
    };
    if !addr.ip().is_loopback() {
        return Err(MaintError::InvalidConfig(format!(
            "plain HTTP SSE blocked for non-loopback address `{addr}`"
        )));
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n{extra_headers}");
    if !req.ends_with("\r\n") {
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut hdr_buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut header_done = None;
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                hdr_buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_done = Some(p + 4);
                    break;
                }
                if hdr_buf.len() >= 16_384 {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let Some(split) = header_done else {
        return Ok(502);
    };
    let head = String::from_utf8_lossy(&hdr_buf[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(500);
    if !(200..300).contains(&status) {
        return Ok(status);
    }
    if split < hdr_buf.len() && !on_chunk(&hdr_buf[split..])? {
        return Ok(status);
    }
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if !on_chunk(&tmp[..n])? {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(status)
}

/// Long-lived zero-polling reverse-SSE listener subscribing to a cloud/remote peer's wake & alert stream.
/// Wakes local resident daemon + invokes `on_wake` immediately when a remote event arrives.
pub fn run_peer_reverse_sse_listener(
    main_dir: &Path,
    out_dir: &Path,
    peer: &PeerNodeSpec,
    stop: &std::sync::atomic::AtomicBool,
    on_wake: &(dyn Fn() + Send + Sync),
) {
    let url = peer_sse_stream_url(&peer.endpoint_url);
    let policy = HttpClientPolicyCfg::default();
    let mut last_event_id: Option<u64> = None;
    let mut backoff_ms: u64 = 1_000;

    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        let token_opt = read_bearer_from_env(&peer.bearer_env).ok().flatten();
        let mut hdrs = String::from("Accept: text/event-stream\r\nCache-Control: no-cache\r\n");
        if !peer.audience.trim().is_empty() {
            hdrs.push_str(&format!("X-Maint-Audience: {}\r\n", peer.audience.trim()));
        }
        if let Some(ref tok) = token_opt {
            hdrs.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(lid) = last_event_id {
            hdrs.push_str(&format!("Last-Event-ID: {lid}\r\n"));
        }

        let mut acc = SseFrameAccumulator::default();
        let mut got_frame = false;
        let mut handle_chunk = |chunk: &[u8]| -> std::io::Result<bool> {
            acc.feed(chunk, |ev_id, ev_name, payload| {
                if let Some(id) = ev_id {
                    last_event_id = Some(last_event_id.map_or(id, |prev| prev.max(id)));
                }
                if ev_name == "dev.maint.telemetry.connected.v1" {
                    return;
                }
                got_frame = true;
                let source_label = format!("peer:{}", peer.id);
                let _ = emit_local_wake_event(
                    main_dir,
                    out_dir,
                    &source_label,
                    ev_name,
                    payload,
                    "high",
                );
                on_wake();
            });
            Ok(!stop.load(std::sync::atomic::Ordering::Acquire))
        };

        let res = match maint_core::platform_ports().http_client.stream_get(
            &url,
            Some(&hdrs),
            25_000,
            &policy,
            stop,
            &mut handle_chunk,
        ) {
            Ok(s) => Ok(s),
            Err(MaintError::Io(ref io_e)) if io_e.kind() == std::io::ErrorKind::Unsupported => {
                stream_loopback_http_sse(&url, &hdrs, stop, &mut handle_chunk)
            }
            Err(e) => Err(e),
        };
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        if got_frame || res.is_ok_and(|s| (200..300).contains(&s)) {
            backoff_ms = 1_000;
        } else {
            backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
        }
        let mut slept = 0u64;
        while slept < backoff_ms && !stop.load(std::sync::atomic::Ordering::Acquire) {
            let step = (backoff_ms - slept).min(200);
            std::thread::sleep(Duration::from_millis(step));
            slept += step;
        }
    }
}
