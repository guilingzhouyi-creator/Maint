//! HTTP/1.1 request parser, query parameter helpers, and response writers.

use crate::cors::push_cors_headers;
use maint_core::{
    StreamFrameKind, current_trace_context, format_ndjson_frame_redacted, redact_text_cow,
};
use maint_observe::telemetry_digest::DigestWindowQuery;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX_HTTP_HDR_BYTES: usize = maint_core::config::catalog::BUS_MAX_HTTP_HDR_BYTES;

pub(crate) struct ParsedHttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub body: Vec<u8>,
    pub payload_too_large: bool,
    pub auth_header: Option<String>,
    pub last_event_id: Option<u64>,
    pub origin_header: Option<String>,
    pub host_header: Option<String>,
    pub accept_header: Option<String>,
    pub if_none_match_header: Option<String>,
    pub mcp_proto_ver_header: Option<String>,
    pub mcp_method_header: Option<String>,
    pub mcp_name_header: Option<String>,
    pub trace_header: Option<String>,
    pub op_header: Option<String>,
    pub audience_header: Option<String>,
    pub idempotency_key_header: Option<String>,
}

pub(crate) fn parse_query_param(target: &str, key: &str) -> Option<String> {
    let (_, qs) = target.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(maint_core::percent_decode(v));
        }
    }
    None
}

pub(crate) fn parse_query_bool(target: &str, key: &str) -> Option<bool> {
    parse_query_param(target, key).map(|v| {
        let low = v.trim().to_ascii_lowercase();
        !matches!(low.as_str(), "" | "0" | "false" | "no" | "off")
    })
}

pub(crate) fn parse_sse_type_filters(target: &str) -> Vec<String> {
    let Some(raw) = parse_query_param(target, "types") else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// Parse time-window query parameters from an Open Bus HTTP request target string.
#[must_use]
pub fn parse_digest_window_query(target: &str) -> DigestWindowQuery {
    DigestWindowQuery {
        preset: parse_query_param(target, "window"),
        days: parse_query_param(target, "days").and_then(|s| s.parse::<f64>().ok()),
        hours: parse_query_param(target, "hours").and_then(|s| s.parse::<i64>().ok()),
        from_utc: parse_query_param(target, "fromUtc"),
        to_utc: parse_query_param(target, "toUtc"),
        bucket: parse_query_param(target, "bucket"),
        tz_offset_minutes: parse_query_param(target, "tzOffsetMinutes")
            .and_then(|s| s.parse::<i32>().ok()),
        week_start_day: parse_query_param(target, "weekStartDay"),
    }
}

fn read_raw_http_frame(stream: &mut TcpStream) -> Option<(String, Vec<u8>, bool)> {
    let mut acc = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_HDR_BYTES.saturating_sub(acc.len()));
                acc.extend_from_slice(&chunk[..take]);
                if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
                if let Some(pos) = acc.windows(2).position(|w| w == b"\n\n") {
                    header_end = Some(pos + 2);
                    break;
                }
                if acc.len() >= MAX_HTTP_HDR_BYTES {
                    break;
                }
            }
        }
    }
    if acc.is_empty() {
        return None;
    }
    let split_at = header_end.unwrap_or(acc.len());
    let head_txt = String::from_utf8_lossy(&acc[..split_at]).into_owned();
    let mut content_len: usize = 0;
    let mut is_chunked = false;
    for ln in head_txt.lines().skip(1) {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    const MAX_MCP_BODY_BYTES: usize = maint_core::config::catalog::BUS_MAX_MCP_BODY_BYTES;
    if is_chunked {
        let mut raw = Vec::new();
        if split_at < acc.len() {
            raw.extend_from_slice(&acc[split_at..]);
        }
        while !raw.windows(5).any(|w| w == b"0\r\n\r\n") && raw.len() <= MAX_MCP_BODY_BYTES + 1024 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = String::from_utf8_lossy(&raw[pos..pos + crlf]);
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_sz) = usize::from_str_radix(hex_part, 16) else {
                break;
            };
            pos += crlf + 2;
            if chunk_sz == 0 {
                break;
            }
            if decoded.len().saturating_add(chunk_sz) > MAX_MCP_BODY_BYTES {
                return Some((head_txt, Vec::new(), true));
            }
            let end = pos.saturating_add(chunk_sz).min(raw.len());
            decoded.extend_from_slice(&raw[pos..end]);
            pos = end.saturating_add(2);
        }
        return Some((head_txt, decoded, false));
    }
    if content_len > MAX_MCP_BODY_BYTES {
        return Some((head_txt, Vec::new(), true));
    }
    let mut body = Vec::with_capacity(content_len);
    if split_at < acc.len() {
        let take = (acc.len() - split_at).min(content_len);
        body.extend_from_slice(&acc[split_at..split_at + take]);
    }
    while body.len() < content_len {
        let want = (content_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    Some((head_txt, body, false))
}

pub(crate) fn read_parsed_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let (req_txt, body, payload_too_large) = read_raw_http_frame(stream)?;
    let mut lines = req_txt.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("/").to_owned();
    let path = target.split('?').next().unwrap_or("/").to_owned();

    let mut req = ParsedHttpRequest {
        method,
        target: target.clone(),
        path,
        body,
        payload_too_large,
        auth_header: None,
        last_event_id: None,
        origin_header: None,
        host_header: None,
        accept_header: None,
        if_none_match_header: None,
        mcp_proto_ver_header: None,
        mcp_method_header: None,
        mcp_name_header: None,
        trace_header: None,
        op_header: None,
        audience_header: None,
        idempotency_key_header: None,
    };
    for ln in lines {
        if ln.trim().is_empty() {
            break;
        }
        let Some((k, v)) = ln.split_once(':') else {
            continue;
        };
        let val = v.trim();
        if k.eq_ignore_ascii_case("authorization") {
            req.auth_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("last-event-id") {
            req.last_event_id = val.parse::<u64>().ok();
        } else if k.eq_ignore_ascii_case("origin") {
            req.origin_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("host") {
            req.host_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("accept") {
            req.accept_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("if-none-match") {
            req.if_none_match_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("mcp-protocol-version") {
            req.mcp_proto_ver_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("mcp-method") {
            req.mcp_method_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("mcp-name") {
            req.mcp_name_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("x-maint-audience") {
            req.audience_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("idempotency-key") {
            req.idempotency_key_header = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("x-trace-id") {
            if !val.is_empty() {
                req.trace_header = Some(val.to_owned());
            }
        } else if k.eq_ignore_ascii_case("traceparent") && req.trace_header.is_none() {
            if let Some(tid) = val.split('-').nth(1)
                && !tid.is_empty()
            {
                req.trace_header = Some(tid.to_owned());
            }
        } else if (k.eq_ignore_ascii_case("x-request-id") || k.eq_ignore_ascii_case("x-op-id"))
            && !val.is_empty()
        {
            req.op_header = Some(val.to_owned());
        }
    }
    if req.last_event_id.is_none() {
        req.last_event_id =
            parse_query_param(&target, "lastEventId").and_then(|s| s.trim().parse::<u64>().ok());
    }
    Some(req)
}

pub(crate) fn write_http_err_json_with_headers(
    stream: &mut TcpStream,
    status: &str,
    error_code: &str,
    message: &str,
    cors_origin: Option<&str>,
    extra_headers: &[(&str, &str)],
) {
    let clean = redact_text_cow(message);
    let exit_code =
        if status.starts_with("400") || status.starts_with("404") || status.starts_with("422") {
            30
        } else if status.starts_with("401") || status.starts_with("403") {
            20
        } else {
            1
        };
    let retryable =
        status.starts_with("503") || status.starts_with("429") || error_code == "E_CANCELLED";
    let hint =
        "Inspect Open Bus status via `/v1/telemetry/health` or `maint report logs --hours 24`";
    let payload = json!({
        "ok": false,
        "exitCode": exit_code,
        "errorCode": error_code,
        "error": clean.as_ref(),
        "message": clean.as_ref(),
        "retryable": retryable,
        "hint": hint,
    });
    let body = serde_json::to_string(&payload)
        .unwrap_or_else(|_| r#"{"ok":false,"errorCode":"E_SERIALIZATION"}"#.to_owned());
    write_http_response_with_extra(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        cors_origin,
        extra_headers,
    );
}

pub(crate) fn write_http_err_json(
    stream: &mut TcpStream,
    status: &str,
    error_code: &str,
    message: &str,
    cors_origin: Option<&str>,
) {
    write_http_err_json_with_headers(stream, status, error_code, message, cors_origin, &[]);
}

pub(crate) fn write_json_response<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    cors_origin: Option<&str>,
) {
    match serde_json::to_string(payload) {
        Ok(body) => write_http_response(
            stream,
            status,
            "application/json; charset=utf-8",
            body.as_bytes(),
            cors_origin,
        ),
        Err(e) => write_http_err_json(
            stream,
            "500 Internal Server Error",
            "E_SERIALIZATION",
            &e.to_string(),
            cors_origin,
        ),
    }
}

pub(crate) fn write_http_response_with_etag(
    stream: &mut TcpStream,
    content_type: &str,
    body: &[u8],
    if_none_match: Option<&str>,
    cors_origin: Option<&str>,
) {
    let etag = format!("\"{}\"", maint_core::sync::sha256_hex_bytes(body));
    let matched = if_none_match.is_some_and(|hdr| {
        hdr.split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || tag == etag || tag.trim_start_matches("W/") == etag)
    });
    if matched {
        write_http_response_with_extra(
            stream,
            "304 Not Modified",
            content_type,
            b"",
            cors_origin,
            &[("ETag", &etag), ("Cache-Control", "no-cache")],
        );
    } else {
        write_http_response_with_extra(
            stream,
            "200 OK",
            content_type,
            body,
            cors_origin,
            &[("ETag", &etag), ("Cache-Control", "no-cache")],
        );
    }
}

pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    cors_origin: Option<&str>,
) {
    write_http_response_with_extra(stream, status, content_type, body, cors_origin, &[]);
}

pub(crate) fn write_http_response_with_extra(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    cors_origin: Option<&str>,
    extra_headers: &[(&str, &str)],
) {
    let tc = current_trace_context();
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ref tid) = tc.trace_id {
        hdr.push_str(&format!("X-Trace-Id: {tid}\r\n"));
    }
    if let Some(ref oid) = tc.parent_op_id {
        hdr.push_str(&format!("X-Op-Id: {oid}\r\n"));
    }
    for &(k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

pub(crate) fn write_chunked_ndjson_head(stream: &mut TcpStream, cors_origin: Option<&str>) -> bool {
    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: close\r\n",
    );
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).is_ok()
}

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let prefix = format!("{:x}\r\n", data.len());
    stream.write_all(prefix.as_bytes()).is_ok()
        && stream.write_all(data).is_ok()
        && stream.write_all(b"\r\n").is_ok()
}

pub(crate) fn write_ndjson_frame_chunk<T: serde::Serialize>(
    stream: &mut TcpStream,
    op_id: &str,
    seq: &mut u64,
    kind: StreamFrameKind,
    payload: &T,
) -> bool {
    *seq = seq.saturating_add(1);
    let Ok(val) = maint_core::to_json_value(payload) else {
        return false;
    };
    let Ok(line) = format_ndjson_frame_redacted(kind, *seq, op_id, &val, true) else {
        return false;
    };
    write_http_chunk(stream, line.as_bytes())
}
