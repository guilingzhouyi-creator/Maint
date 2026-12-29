//! Loopback DNS-rebinding guards and unified CORS header writer for Open Telemetry Bus HTTP responses.

use maint_core::config::DigestPushCfg;

const CORS_ALLOW_METHODS: &str = "GET, POST, OPTIONS";
const CORS_ALLOW_HEADERS: &str = "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID, Idempotency-Key, X-Maint-Audience, X-Trace-Id, Traceparent";
const CORS_EXPOSE_HEADERS: &str =
    "MCP-Protocol-Version, X-Trace-Id, X-Op-Id, X-Stream-Schema, X-Idempotent-Replay";

pub(crate) fn is_loopback_host_header(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    low == "127.0.0.1"
        || low.starts_with("127.0.0.1:")
        || low == "localhost"
        || low.starts_with("localhost:")
        || low == "[::1]"
        || low.starts_with("[::1]:")
}

pub(crate) fn is_loopback_origin(origin: &str) -> bool {
    let low = origin.trim().to_ascii_lowercase();
    let Some(authority) = low
        .strip_prefix("http://")
        .or_else(|| low.strip_prefix("https://"))
    else {
        return false;
    };
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    is_loopback_host_header(authority)
}

fn host_matches_trusted(host: &str, trusted: &str) -> bool {
    let host_low = host.trim().to_ascii_lowercase();
    let t_low = trusted.trim().to_ascii_lowercase();
    if t_low.is_empty() {
        return false;
    }
    if t_low.contains(':') {
        return host_low == t_low;
    }
    if host_low == t_low {
        return true;
    }
    let Some(rest) = host_low.strip_prefix(&t_low) else {
        return false;
    };
    rest.starts_with(':') && !rest[1..].is_empty() && rest[1..].bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_allowed_host_header(host: &str, push: &DigestPushCfg) -> bool {
    if is_loopback_host_header(host) {
        return true;
    }
    push.sse_require_bearer
        && push
            .trusted_hosts
            .iter()
            .any(|t| host_matches_trusted(host, t))
}

pub(crate) fn is_allowed_origin(origin: &str, push: &DigestPushCfg) -> bool {
    if is_loopback_origin(origin) {
        return true;
    }
    if !push.sse_require_bearer || push.trusted_hosts.is_empty() {
        return false;
    }
    let low = origin.trim().to_ascii_lowercase();
    let Some(authority) = low.strip_prefix("https://") else {
        return false;
    };
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    push.trusted_hosts
        .iter()
        .any(|t| host_matches_trusted(authority, t))
}

/// Append canonical CORS headers onto an HTTP response header buffer whenever `cors_origin` is permitted.
pub(crate) fn push_cors_headers(hdr: &mut String, cors_origin: Option<&str>) {
    let Some(org) = cors_origin else {
        return;
    };
    use std::fmt::Write as _;
    let _ = write!(
        hdr,
        "Access-Control-Allow-Origin: {org}\r\n\
         Access-Control-Allow-Methods: {CORS_ALLOW_METHODS}\r\n\
         Access-Control-Allow-Headers: {CORS_ALLOW_HEADERS}\r\n\
         Access-Control-Expose-Headers: {CORS_EXPOSE_HEADERS}\r\n\
         Vary: Origin\r\n"
    );
}
