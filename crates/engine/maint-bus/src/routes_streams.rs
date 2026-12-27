//! Chunked NDJSON HTTP stream handlers (`/v1/streams/logs`, `/v1/streams/audit-history`).

use crate::PushRuntimeState;
use crate::http_io::{
    parse_query_bool, parse_query_param, write_chunked_ndjson_head, write_http_err_json,
    write_json_response, write_ndjson_frame_chunk,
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
        .unwrap_or(100)
        .clamp(1, 500);
    let cursor_idx = parse_query_param(target, "cursor")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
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
            } else if write_chunked_ndjson_head(stream, cors_origin) {
                let op_id = new_op_id("buslog");
                let mut seq = 0u64;
                let _ = write_ndjson_frame_chunk(
                    stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Meta,
                    &LogsStreamMeta {
                        route: "/v1/streams/logs",
                        verdict: &an.triage_verdict,
                        total,
                        cursor: start,
                        limit,
                    },
                );
                for item in slice {
                    if !write_ndjson_frame_chunk(
                        stream,
                        &op_id,
                        &mut seq,
                        StreamFrameKind::Item,
                        item,
                    ) {
                        return;
                    }
                }
                let _ = write_ndjson_frame_chunk(
                    stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Summary,
                    &StreamSummary {
                        ok: true,
                        emitted: slice.len(),
                        has_more: next_cursor.is_some(),
                        next_cursor: next_cursor.as_deref(),
                    },
                );
                let _ = stream.write_all(b"0\r\n\r\n");
                let _ = stream.flush();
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
        .unwrap_or(100)
        .clamp(1, 500);
    let after_seq = parse_query_param(target, "afterSeq")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let wants_json = accept_header.is_some_and(|a| {
        let l = a.to_ascii_lowercase();
        l.contains(maint_protocol::strings::MIME_APPLICATION_JSON) && !l.contains("ndjson")
    }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
    let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
    let all_rows = if hist_p.is_file() {
        RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0).read_tail(500)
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
    } else if write_chunked_ndjson_head(stream, cors_origin) {
        let op_id = new_op_id("bushist");
        let mut seq = 0u64;
        let _ = write_ndjson_frame_chunk(
            stream,
            &op_id,
            &mut seq,
            StreamFrameKind::Meta,
            &HistoryStreamMeta {
                route: "/v1/streams/audit-history",
                total,
                after_seq: start,
            },
        );
        for item in slice {
            if !write_ndjson_frame_chunk(stream, &op_id, &mut seq, StreamFrameKind::Item, item) {
                return;
            }
        }
        let _ = write_ndjson_frame_chunk(
            stream,
            &op_id,
            &mut seq,
            StreamFrameKind::Summary,
            &StreamSummary {
                ok: true,
                emitted: slice.len(),
                has_more: next_cursor.is_some(),
                next_cursor: next_cursor.as_deref(),
            },
        );
        let _ = stream.write_all(b"0\r\n\r\n");
        let _ = stream.flush();
    }
}
