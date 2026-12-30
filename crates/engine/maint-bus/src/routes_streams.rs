//! Chunked NDJSON HTTP stream handlers (`/v1/streams/logs`, `/v1/streams/audit-history`).

use crate::PushRuntimeState;
use crate::cors::push_cors_headers;
use crate::http_io::{
    parse_query_bool, parse_query_param, write_http_err_json, write_json_response,
};
use maint_core::open_bus::{
    STREAM_HISTORY_CURSOR, STREAM_LOGS_CURSOR, STREAM_PAGE_DEFAULT_ITEMS, STREAM_PAGE_MAX_ITEMS,
};
use maint_core::store::RollingStore;
use maint_core::{
    NdjsonWriterSink, OutPaths, StreamFrameKind, StreamPageSummary, emit_typed_frame, new_op_id,
};
use serde::Serialize;
use std::io::Write;
use std::net::TcpStream;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamJsonReply<'a, T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<&'a str>,
    count: usize,
    total: usize,
    limit: usize,
    has_more: bool,
    next_cursor: Option<&'a str>,
    #[serde(serialize_with = "maint_core::stream::serialize_redacted_items")]
    items: &'a [T],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogsStreamMeta<'a> {
    route: &'static str,
    verdict: &'a str,
    total: usize,
    cursor: usize,
    limit: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryStreamMeta {
    route: &'static str,
    total: usize,
    after_seq: usize,
}

fn page_cursor(
    stream: &mut TcpStream,
    target: &str,
    key: &str,
    origin: Option<&str>,
) -> Option<usize> {
    let Some(value) = parse_query_param(target, key) else {
        return Some(0);
    };
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(cursor) = value.parse::<usize>()
    {
        return Some(cursor);
    }
    write_http_err_json(
        stream,
        "400 Bad Request",
        "E_INVALID_CURSOR",
        "invalid_stream_cursor",
        origin,
    );
    None
}

fn parse_positive_usize_param(
    stream: &mut TcpStream,
    target: &str,
    key: &str,
    default: usize,
    max: usize,
    origin: Option<&str>,
) -> Option<usize> {
    let Some(raw) = parse_query_param(target, key) else {
        return Some(default);
    };
    let value = raw.trim();
    if !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(parsed) = value.parse::<usize>()
        && parsed >= 1
    {
        return Some(parsed.min(max));
    }
    write_http_err_json(
        stream,
        "400 Bad Request",
        "E_INVALID_PARAM",
        &format!("invalid_stream_param:{key}"),
        origin,
    );
    None
}

struct ChunkedHttpWriter<'a>(&'a mut TcpStream);

impl Write for ChunkedHttpWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut hdr = [0u8; 20];
        let mut cursor = std::io::Cursor::new(&mut hdr[..]);
        write!(cursor, "{:x}\r\n", buf.len())?;
        let n = cursor.position() as usize;
        self.0.write_all(&hdr[..n])?;
        self.0.write_all(buf)?;
        self.0.write_all(b"\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn write_page<T: Serialize, M: Serialize>(
    stream: &mut TcpStream,
    origin: Option<&str>,
    prefix: &str,
    meta: &M,
    items: &[T],
    next_cursor: Option<&str>,
) {
    let op_id = new_op_id(prefix);
    if !write_chunked_ndjson_head(stream, origin, &op_id) {
        return;
    }
    let mut sink = NdjsonWriterSink::new(ChunkedHttpWriter(stream), op_id);
    if emit_typed_frame(&mut sink, StreamFrameKind::Meta, meta).is_err() {
        return;
    }
    for item in items {
        if emit_typed_frame(&mut sink, StreamFrameKind::Item, item).is_err() {
            return;
        }
    }
    let summary = StreamPageSummary {
        ok: true,
        emitted: items.len(),
        has_more: next_cursor.is_some(),
        next_cursor,
    };
    if emit_typed_frame(&mut sink, StreamFrameKind::Summary, &summary).is_err() {
        return;
    }
    if let Ok(w) = sink.into_inner() {
        let _ = w.0.write_all(b"0\r\n\r\n");
        let _ = w.0.flush();
    }
}

pub(crate) fn handle_logs_stream(
    stream: &mut TcpStream,
    shared: &PushRuntimeState,
    target: &str,
    accept_header: Option<&str>,
    cors_origin: Option<&str>,
) {
    let Some(hours_u) =
        parse_positive_usize_param(stream, target, "hours", 24, 24 * 30, cors_origin)
    else {
        return;
    };
    let hours = hours_u as i64;
    let Some(limit) = parse_positive_usize_param(
        stream,
        target,
        "limit",
        STREAM_PAGE_DEFAULT_ITEMS,
        STREAM_PAGE_MAX_ITEMS,
        cors_origin,
    ) else {
        return;
    };
    let Some(cursor_idx) = page_cursor(stream, target, STREAM_LOGS_CURSOR, cors_origin) else {
        return;
    };
    let wants_json = accept_header.is_some_and(|a| {
        let l = a.to_ascii_lowercase();
        l.contains(maint_protocol::strings::MIME_APPLICATION_JSON) && !l.contains("ndjson")
    }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
    let opts = maint_observe::logs::LogFilterOpts {
        hours,
        levels: parse_query_param(target, "level").into_iter().collect(),
        components: parse_query_param(target, "component").into_iter().collect(),
        domains: parse_query_param(target, "domain").into_iter().collect(),
        include_external: parse_query_bool(target, "includeExternal").unwrap_or(false),
        source_scope: parse_query_param(target, "scope"),
        ..Default::default()
    };
    match maint_observe::logs::get_maint_log_analytics(
        Some(&shared.out_dir),
        &shared.main_dir,
        &opts,
    ) {
        Ok(an) => {
            let total = an.recent_warn_errors.len();
            let start = cursor_idx.min(total);
            let end = start.saturating_add(limit).min(total);
            let slice = &an.recent_warn_errors[start..end];
            let next_cursor = (end < total).then(|| end.to_string());
            if wants_json {
                write_json_response(
                    stream,
                    "200 OK",
                    &StreamJsonReply {
                        ok: true,
                        verdict: Some(&an.triage_verdict),
                        count: slice.len(),
                        total,
                        limit,
                        has_more: next_cursor.is_some(),
                        next_cursor: next_cursor.as_deref(),
                        items: slice,
                    },
                    cors_origin,
                );
            } else {
                write_page(
                    stream,
                    cors_origin,
                    "buslog",
                    &LogsStreamMeta {
                        route: "/v1/streams/logs",
                        verdict: &an.triage_verdict,
                        total,
                        cursor: start,
                        limit,
                    },
                    slice,
                    next_cursor.as_deref(),
                );
            }
        }
        Err(e) => write_http_err_json(
            stream,
            "500 Internal Server Error",
            "E_LOGS_STREAM",
            &e.to_string(),
            cors_origin,
        ),
    }
}

pub(crate) fn handle_audit_history_stream(
    stream: &mut TcpStream,
    shared: &PushRuntimeState,
    target: &str,
    accept_header: Option<&str>,
    cors_origin: Option<&str>,
) {
    let Some(limit) = parse_positive_usize_param(
        stream,
        target,
        "limit",
        STREAM_PAGE_DEFAULT_ITEMS,
        STREAM_PAGE_MAX_ITEMS,
        cors_origin,
    ) else {
        return;
    };
    let Some(after_seq) = page_cursor(stream, target, STREAM_HISTORY_CURSOR, cors_origin) else {
        return;
    };
    let wants_json = accept_header.is_some_and(|a| {
        let l = a.to_ascii_lowercase();
        l.contains(maint_protocol::strings::MIME_APPLICATION_JSON) && !l.contains("ndjson")
    }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
    let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
    let all_rows = if hist_p.is_file() {
        RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0)
            .read_tail(STREAM_PAGE_MAX_ITEMS)
    } else {
        Vec::new()
    };
    let total = all_rows.len();
    let start = after_seq.min(total);
    let end = start.saturating_add(limit).min(total);
    let slice = &all_rows[start..end];
    let next_cursor = (end < total).then(|| end.to_string());
    if wants_json {
        write_json_response(
            stream,
            "200 OK",
            &StreamJsonReply {
                ok: true,
                verdict: None,
                count: slice.len(),
                total,
                limit,
                has_more: next_cursor.is_some(),
                next_cursor: next_cursor.as_deref(),
                items: slice,
            },
            cors_origin,
        );
    } else {
        write_page(
            stream,
            cors_origin,
            "bushist",
            &HistoryStreamMeta {
                route: "/v1/streams/audit-history",
                total,
                after_seq: start,
            },
            slice,
            next_cursor.as_deref(),
        );
    }
}

fn write_chunked_ndjson_head(
    stream: &mut TcpStream,
    cors_origin: Option<&str>,
    op_id: &str,
) -> bool {
    use maint_core::open_bus::{
        STREAM_NDJSON_MEDIA, STREAM_OPERATION_HEADER, STREAM_SCHEMA_HEADER,
    };
    let schema = maint_core::STREAM_SCHEMA_V1;
    let mut hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {STREAM_NDJSON_MEDIA}; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n{STREAM_OPERATION_HEADER}: {op_id}\r\n{STREAM_SCHEMA_HEADER}: {schema}\r\nConnection: close\r\n",
    );
    push_cors_headers(&mut hdr, cors_origin);
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).is_ok()
}
