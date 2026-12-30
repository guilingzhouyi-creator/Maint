//! Bounded, loopback-only HTTP checks without redirects, proxy inheritance
//! or DNS. Reject unsupported framing and never include body data in errors.
use maint_core::{
    companion::{CompanionLivenessLive, evaluate_liveness_response},
    config::CompanionLivenessProbeSpec,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const HEADERS: usize = 16 * 1024;
const BODY: usize = 256 * 1024;

fn request(spec: &CompanionLivenessProbeSpec) -> Option<(u16, Vec<u8>)> {
    let raw = maint_core::config::expand_env_vars(spec.url.trim());
    if !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || raw.contains(['@', '#'])
    {
        return None;
    }
    let url = maint_core::net_url::parse_http_url(&raw, true, false).ok()?;
    let ip = if url.host.eq_ignore_ascii_case("localhost") {
        IpAddr::from([127, 0, 0, 1])
    } else {
        url.host.parse().ok()?
    };
    if !ip.is_loopback() {
        return None;
    }
    let addr = SocketAddr::new(ip, url.port);
    let timeout = Duration::from_millis(spec.resolved_timeout_ms());
    let deadline = Instant::now() + timeout;
    let mut headers = String::new();
    if !spec.bearer_token_env.trim().is_empty() {
        let key = spec.bearer_token_env.trim();
        if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let token = std::env::var(key).ok()?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        headers = format!("Authorization: Bearer {token}\r\n");
    }
    let mut socket = TcpStream::connect_timeout(&addr, timeout).ok()?;
    socket
        .set_write_timeout(Some(deadline.checked_duration_since(Instant::now())?))
        .ok()?;
    let target = if url.path.starts_with('?') {
        format!("/{}", url.path)
    } else {
        url.path.to_owned()
    };
    let request = format!(
        "{} {target} HTTP/1.1\r\nHost: {addr}\r\n{headers}Connection: close\r\nContent-Length: 0\r\n\r\n",
        spec.resolved_method()
    );
    socket.write_all(request.as_bytes()).ok()?;
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    let mut parsed = None;
    loop {
        socket
            .set_read_timeout(Some(deadline.checked_duration_since(Instant::now())?))
            .ok()?;
        let n = socket.read(&mut chunk).ok()?;
        bytes.extend_from_slice(&chunk[..n]);
        if parsed.is_none() {
            let Some(boundary) = bytes.windows(4).position(|s| s == b"\r\n\r\n") else {
                if n == 0 || bytes.len() > HEADERS {
                    return None;
                }
                continue;
            };
            if boundary > HEADERS {
                return None;
            }
            let mut lines = std::str::from_utf8(&bytes[..boundary]).ok()?.split("\r\n");
            let mut status_line = lines.next()?.split_ascii_whitespace();
            if !matches!(status_line.next()?, "HTTP/1.1" | "HTTP/1.0") {
                return None;
            }
            let status = status_line.next()?.parse::<u16>().ok()?;
            let mut length = None;
            for line in lines {
                let (key, value) = line.split_once(':')?;
                if key.trim() != key || key.eq_ignore_ascii_case("transfer-encoding") {
                    return None;
                }
                if key.eq_ignore_ascii_case("content-length") {
                    if length.is_some() {
                        return None;
                    }
                    length = Some(value.trim().parse::<usize>().ok()?);
                }
            }
            if length.is_some_and(|len| len > BODY) {
                return None;
            }
            parsed = Some((status, boundary + 4, length));
        }
        let (status, offset, length) = parsed?;
        let actual = bytes.len() - offset;
        if actual > length.unwrap_or(BODY) {
            return None;
        }
        if length == Some(actual) || n == 0 && length.is_none() {
            bytes.drain(..offset);
            return Some((status, bytes));
        }
        if n == 0 {
            return None;
        }
    }
}

pub(super) fn probe(spec: &CompanionLivenessProbeSpec) -> CompanionLivenessLive {
    let (status, ok, detail) = if let Some((status, payload)) = request(spec) {
        let (ok, msg) = evaluate_liveness_response(spec, status, &payload);
        (Some(status), ok, msg)
    } else {
        (None, false, "local_http_probe_unavailable".into())
    };
    CompanionLivenessLive {
        id: spec.id.clone(),
        status,
        ok,
        detail,
    }
}
