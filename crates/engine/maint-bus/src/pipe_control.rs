//! Pipe control protocol (`ping`, `subscribe`, `replay`, `query`) for Open Telemetry Bus IPC listeners.

use maint_core::{OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::PushReplay;
use serde::Serialize;
use std::path::Path;

use maint_core::open_bus::{TELEMETRY_PAGE_SIZE, TelemetryOverrunEvent, ipc::*};

#[derive(Clone)]
pub struct PipeClientSession {
    pub filter_types: Vec<String>,
    pub last_seq: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PipeErrorFrame<'a> {
    schema: &'static str,
    op: &'static str,
    ok: bool,
    error_code: &'a str,
    message: &'a str,
    ts: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PipePongFrame<'a> {
    schema: &'static str,
    op: &'static str,
    ok: bool,
    trace_id: &'a str,
    latest_seq: u64,
    ts: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PipeSubscribedFrame<'a> {
    schema: &'static str,
    op: &'static str,
    ok: bool,
    trace_id: &'a str,
    types: &'a [String],
    since: u64,
    latest_seq: u64,
    ts: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PipeReplayedFrame<'a> {
    schema: &'static str,
    op: &'static str,
    ok: bool,
    trace_id: &'a str,
    last_seq: u64,
    latest_seq: u64,
    ts: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PipeQueryResultFrame<'a> {
    schema: &'static str,
    op: &'static str,
    ok: bool,
    target: &'a str,
    trace_id: &'a str,
    result: serde_json::Value,
    ts: String,
}

pub(crate) fn pipe_error_frame(code: &str, msg: &str) -> String {
    let clean = maint_core::redact_text_cow(msg);
    serde_json::to_string(&PipeErrorFrame {
        schema: CONTROL_SCHEMA,
        op: "error",
        ok: false,
        error_code: code,
        message: clean.as_ref(),
        ts: now_iso_utc(),
    })
    .unwrap_or_default()
}

pub fn handle_pipe_inbound_command(
    raw_line: &str,
    sess: &mut PipeClientSession,
    shared_dirs: Option<(&Path, &Path)>,
    latest_seq: u64,
) -> Vec<String> {
    let Ok(val) = maint_core::from_json_bytes::<serde_json::Value>(raw_line.as_bytes()) else {
        return vec![pipe_error_frame(
            "E_INVALID_JSON",
            "invalid pipe control JSON",
        )];
    };
    let Some(op) = val.get("op").and_then(serde_json::Value::as_str) else {
        return vec![pipe_error_frame(
            "E_MISSING_OP",
            "missing `op` in pipe control frame",
        )];
    };
    if val
        .get("schema")
        .is_some_and(|v| v.as_str() != Some(CONTROL_SCHEMA))
    {
        return vec![pipe_error_frame("E_INVALID_SCHEMA", "unknown IPC schema")];
    }
    if matches!(op, "subscribe" | "replay")
        && val.as_object().is_some_and(|obj| {
            obj.keys().any(|key| {
                !matches!(key.as_str(), "op" | "schema" | "traceId" | "since")
                    && !matches!(
                        (op, key.as_str()),
                        ("subscribe", "types") | ("replay", "limit")
                    )
            })
        })
    {
        return vec![pipe_error_frame(
            "E_INVALID_PARAMS",
            "unsupported subscription or replay field",
        )];
    }
    let trace_id = val
        .get("traceId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| maint_core::new_op_id("pipe"));
    let _scope = maint_core::TraceScope::enter(&trace_id, None);
    match op {
        "ping" => vec![
            serde_json::to_string(&PipePongFrame {
                schema: CONTROL_SCHEMA,
                op: "pong",
                ok: true,
                trace_id: &trace_id,
                latest_seq,
                ts: now_iso_utc(),
            })
            .unwrap_or_default(),
        ],
        "subscribe" => {
            let Some(filters) = (match val.get("types") {
                None => Some(Vec::new()),
                Some(serde_json::Value::Array(values)) if values.len() <= MAX_FILTERS => {
                    maint_core::open_bus::event_filters(
                        values.iter().map(|v| v.as_str().unwrap_or_default()),
                    )
                }
                _ => None,
            }) else {
                return vec![pipe_error_frame(
                    "E_INVALID_FILTER",
                    "invalid subscription types",
                )];
            };
            if let Some(since) = val.get("since") {
                let Some(since) = since.as_u64() else {
                    return invalid_cursor();
                };
                sess.last_seq = since.min(latest_seq);
            }
            sess.filter_types = filters;
            vec![
                serde_json::to_string(&PipeSubscribedFrame {
                    schema: CONTROL_SCHEMA,
                    op: "subscribed",
                    ok: true,
                    trace_id: &trace_id,
                    types: &sess.filter_types,
                    since: sess.last_seq,
                    latest_seq,
                    ts: now_iso_utc(),
                })
                .unwrap_or_default(),
            ]
        }
        "replay" => {
            let Some((_, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "replay dirs unavailable")];
            };
            let Some(since) = val
                .get("since")
                .map_or(Some(sess.last_seq), serde_json::Value::as_u64)
            else {
                return invalid_cursor();
            };
            let Some(limit) = val
                .get("limit")
                .map_or(Some(TELEMETRY_PAGE_SIZE as u64), serde_json::Value::as_u64)
            else {
                return vec![pipe_error_frame("E_INVALID_LIMIT", "invalid replay limit")];
            };
            if !(1..=MAX_REPLAY_ITEMS as u64).contains(&limit) {
                return vec![pipe_error_frame("E_INVALID_LIMIT", "invalid replay limit")];
            }
            let limit = limit as usize;
            let mut out = Vec::new();
            let mut cursor = since;
            if send_page(out_dir, &sess.filter_types, &mut cursor, limit, |line| {
                out.push(line);
                true
            })
            .is_none()
            {
                return vec![pipe_error_frame(
                    "E_UNAVAILABLE",
                    "could not serialize replay",
                )];
            }
            sess.last_seq = sess.last_seq.max(cursor);
            out.push(
                serde_json::to_string(&PipeReplayedFrame {
                    schema: CONTROL_SCHEMA,
                    op: "replayed",
                    ok: true,
                    trace_id: &trace_id,
                    last_seq: cursor,
                    latest_seq,
                    ts: now_iso_utc(),
                })
                .unwrap_or_default(),
            );
            out
        }
        "query" => {
            let Some((main_dir, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "query dirs unavailable")];
            };
            let target = val
                .get("target")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result_val = match target {
                "daemons" => maint_core::platform_ports()
                    .daemon_control
                    .build_daemon_status_payload(main_dir, out_dir),
                "capabilities" => maint_observe::facade::build_capabilities_payload(
                    &maint_observe::facade::CapabilitiesInput {
                        main_dir,
                        out_dir,
                        home_source: "named_pipe",
                        initialized: true,
                        include_open_bus: false,
                        include_mcp_snippet: false,
                    },
                ),
                "config.domains" => {
                    maint_observe::facade::build_config_domains_payload(main_dir, out_dir)
                }
                "config.get" => {
                    let dom = val.get("domain").and_then(serde_json::Value::as_str);
                    let cfg_target = val.get("configTarget").and_then(serde_json::Value::as_str);
                    let ptr = val.get("pointer").and_then(serde_json::Value::as_str);
                    match maint_observe::facade::read_config_slice_payload(
                        main_dir,
                        out_dir,
                        cfg_target,
                        dom.or(Some("observability_logs")),
                        ptr,
                        maint_observe::facade::ConfigReadView::Effective,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                "telemetry" => {
                    let kind = val
                        .get("kind")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("digest");
                    let section = val
                        .get("section")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("summary");
                    let req = maint_observe::facade::TelemetryQueryReq {
                        kind,
                        section,
                        hours: val
                            .get("hours")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(24),
                        limit: val
                            .get("limit")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(20) as usize,
                        compact: true,
                        ..Default::default()
                    };
                    let ledger = maint_observe::facade::CachedJsonSessionProvider;
                    match maint_observe::facade::query_telemetry_report(
                        main_dir, out_dir, &req, None, &ledger,
                    ) {
                        Ok((v, _)) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                other => {
                    return vec![pipe_error_frame(
                        "E_UNKNOWN_QUERY_TARGET",
                        &format!("unsupported pipe T0 query target `{other}`"),
                    )];
                }
            };
            vec![
                serde_json::to_string(&PipeQueryResultFrame {
                    schema: CONTROL_SCHEMA,
                    op: "queryResult",
                    ok: true,
                    target,
                    trace_id: &trace_id,
                    result: result_val,
                    ts: now_iso_utc(),
                })
                .unwrap_or_default(),
            ]
        }
        other => vec![pipe_error_frame(
            "E_UNKNOWN_PIPE_OP",
            &format!("unknown pipe control op `{other}`"),
        )],
    }
}

pub(crate) fn read_stream_file_sig(out_dir: &Path) -> Option<(u64, u128)> {
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let meta = std::fs::metadata(&stream_p).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

fn invalid_cursor() -> Vec<String> {
    vec![pipe_error_frame(
        "E_INVALID_CURSOR",
        "expected unsigned sequence number",
    )]
}

/// Advance only past delivered or intentionally filtered records. Inspect
/// sequence gaps before filtering so a sparse subscription reports real loss.
pub(crate) fn send_page(
    dir: &Path,
    filters: &[String],
    cursor: &mut u64,
    limit: usize,
    mut send: impl FnMut(String) -> bool,
) -> Option<usize> {
    let Some(mut replay) = PushReplay::open(dir, *cursor).ok()? else {
        return Some(0);
    };
    let mut count = 0;
    while count < limit {
        let Some(ev) = replay.next_event().ok()? else {
            break;
        };
        count += 1;
        if *cursor != 0 && ev.maintseq > *cursor + 1 {
            let now = now_iso_utc();
            let gap = TelemetryOverrunEvent::new(&now, *cursor + 1, ev.maintseq);
            if !send(serde_json::to_string(&gap).ok()?) {
                return None;
            }
        }
        if maint_core::open_bus::matches_event_type(filters, &ev.event_type)
            && !send(serde_json::to_string(&ev).ok()?)
        {
            return None;
        }
        *cursor = ev.maintseq;
    }
    Some(count)
}
