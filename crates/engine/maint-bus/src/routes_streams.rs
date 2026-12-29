//! Chunked NDJSON HTTP stream handlers (`/v1/streams/logs`, `/v1/streams/audit-history`).

use crate::PushRuntimeState;
use crate::cors::push_cors_headers;
use crate::http_io::{
    parse_query_bool, parse_query_param, write_http_err_json, write_json_response,
};
use maint_core::format_ndjson_frame_redacted;
use maint_core::open_bus::{
    STREAM_HISTORY_CURSOR, STREAM_LOGS_CURSOR, STREAM_PAGE_DEFAULT_ITEMS, STREAM_PAGE_MAX_ITEMS,
};
use maint_core::store::RollingStore;
use maint_core::{OutPaths, StreamFrameKind, new_op_id};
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamSummary<'a> {
    ok: bool,
    emitted: usize,
    has_more: bool,
    next_cursor: Option<&'a str>,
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

fn write_page<T: Serialize, M: Serialize>(
    stream: &mut TcpStream,
    origin: Option<&str>,
    prefix: &str,
    meta: &M,
    items: &[T],
    next_cursor: Option<&str>,
) {
    let op_id = new_op_id(prefix);
    let mut seq = 0;
    if !write_chunked_ndjson_head(stream, origin, &op_id)
        || !write_ndjson_frame_chunk(stream, &op_id, &mut seq, StreamFrameKind::Meta, meta)
    {
        return;
    }
    for item in items {
        if !write_ndjson_frame_chunk(stream, &op_id, &mut seq, StreamFrameKind::Item, item) {
            return;
        }
    }
    let summary = StreamSummary {
        ok: true,
        emitted: items.len(),
        has_more: next_cursor.is_some(),
        next_cursor,
    };
    if write_ndjson_frame_chunk(stream, &op_id, &mut seq, StreamFrameKind::Summary, &summary) {
        let _ = stream.write_all(b"0\r\n\r\n");
        let _ = stream.flush();
    }
}

pub(crate) fn handle_logs_stream(
    stream: &mut TcpStream,
    shared: &PushRuntimeState,
    target: &str,
    accept_header: Option<&str>,
    cors_origin: Option<&str>,
) {
    let hours = parse_query_param(target, "hours")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(24)
        .clamp(1, 24 * 30);
    let limit = parse_query_param(target, "limit")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(STREAM_PAGE_DEFAULT_ITEMS)
        .clamp(1, STREAM_PAGE_MAX_ITEMS);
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
    let limit = parse_query_param(target, "limit")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(STREAM_PAGE_DEFAULT_ITEMS)
        .clamp(1, STREAM_PAGE_MAX_ITEMS);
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
    use maint_core::open_bus::{STREAM_NDJSON_MEDIA, STREAM_OPERATION_HEADER};
    let mut hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {STREAM_NDJSON_MEDIA}; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n{STREAM_OPERATION_HEADER}: {op_id}\r\nConnection: close\r\n",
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

fn write_ndjson_frame_chunk<T: serde::Serialize>(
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
