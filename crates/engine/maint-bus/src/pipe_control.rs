//! Pipe control protocol (`ping`, `subscribe`, `replay`, `query`) for Open Telemetry Bus IPC listeners.

use maint_core::{OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::read_push_stream_since;
use serde::Serialize;
use std::path::Path;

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

fn pipe_error_frame(code: &str, msg: &str) -> String {
    let clean = maint_core::redact_text_cow(msg);
    serde_json::to_string(&PipeErrorFrame {
        schema: "maint.pipe.ctrl.v1",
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
                schema: "maint.pipe.ctrl.v1",
                op: "pong",
                ok: true,
                trace_id: &trace_id,
                latest_seq,
                ts: now_iso_utc(),
            })
            .unwrap_or_default(),
        ],
        "subscribe" => {
            sess.filter_types.clear();
            if let Some(arr) = val.get("types").and_then(serde_json::Value::as_array) {
                for t in arr.iter().take(32) {
                    if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        sess.filter_types.push(s.to_owned());
                    }
                }
            }
            if let Some(since) = val.get("since").and_then(serde_json::Value::as_u64) {
                sess.last_seq = since.min(latest_seq);
            }
            vec![
                serde_json::to_string(&PipeSubscribedFrame {
                    schema: "maint.pipe.ctrl.v1",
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
            let since = val
                .get("since")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(sess.last_seq);
            let limit = val
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 256) as usize;
            let events = read_push_stream_since(out_dir, since, limit);
            let mut out = Vec::with_capacity(events.len() + 1);
            for ev in events {
                if (sess.filter_types.is_empty()
                    || sess.filter_types.iter().any(|t| t == &ev.event_type))
                    && let Ok(line) = serde_json::to_string(&ev)
                {
                    out.push(line);
                }
                sess.last_seq = sess.last_seq.max(ev.maintseq);
            }
            out.push(
                serde_json::to_string(&PipeReplayedFrame {
                    schema: "maint.pipe.ctrl.v1",
                    op: "replayed",
                    ok: true,
                    trace_id: &trace_id,
                    last_seq: sess.last_seq,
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
                    schema: "maint.pipe.ctrl.v1",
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
