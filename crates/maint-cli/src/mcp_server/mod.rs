#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use maint_core::{sync::write_atomic_utf8, OutPaths, Policy};
#[cfg(test)]
pub(crate) use maint_ops::mcp::{
    collect_updated_resource_notifications, handle_jsonrpc_value,
    handle_jsonrpc_value_with_profile, process_mcp_request_with_subscriptions, tool_defs,
};
pub(crate) use maint_ops::mcp::{
    compute_exposure_context, record_startup_exe_sig, McpExposureContext, McpExposureProfile,
};

use maint_core::{
    rpc_err, ExecutionContext, ExposurePolicy, ExposureTier, MaintError, StreamFrameKind,
    StreamSink, MAX_MCP_STDIO_LINE_BYTES,
};
use maint_ops::mcp::{process_mcp_request_with_subscriptions_and_ctx, McpRequestSession};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::io::{self, BufRead, BufWriter, Stdout, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

fn exe_visibility_key(ctx: &McpExposureContext) -> (bool, bool, bool, bool) {
    (
        ctx.prod_initialized,
        ctx.manual_present,
        ctx.telemetry_enabled,
        ctx.schema_discovery_enabled,
    )
}

fn write_stdio_json_line(out: &Arc<Mutex<BufWriter<Stdout>>>, val: &Value) -> io::Result<()> {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_owned());
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.write_all(raw.as_bytes())?;
    guard.write_all(b"\n")?;
    Ok(())
}

fn flush_stdio(out: &Arc<Mutex<BufWriter<Stdout>>>) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.flush()
}

/// Canonical JSON-RPC `requestId` lookup key shared between reader cancel notifications and worker cancellation.
fn jsonrpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        _ => None,
    }
}

/// Real-time `StreamSink` bridging kernel scan/remediate progress into MCP `notifications/progress` frames.
struct McpStdioProgressSink {
    op_id: String,
    trace_id: String,
    seq: u64,
    progress_token: Option<Value>,
    cancel: Arc<AtomicBool>,
    out: Arc<Mutex<BufWriter<Stdout>>>,
}

impl McpStdioProgressSink {
    fn new(
        op_id: String,
        trace_id: String,
        progress_token: Option<Value>,
        cancel: Arc<AtomicBool>,
        out: Arc<Mutex<BufWriter<Stdout>>>,
    ) -> Self {
        Self {
            op_id,
            trace_id,
            seq: 0,
            progress_token,
            cancel,
            out,
        }
    }
}

impl StreamSink for McpStdioProgressSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn should_cancel(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || maint_win32::stop_requested()
    }

    fn emit_frame_value(
        &mut self,
        kind: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        if self.progress_token.is_none() {
            return Ok(());
        }
        let seq = self.next_seq();
        let Some(ref tok) = self.progress_token else {
            return Ok(());
        };
        let msg = payload
            .get("message")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{kind:?} trace={}", self.trace_id));
        let prog = payload
            .get("progress")
            .and_then(Value::as_u64)
            .unwrap_or(seq);
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {
                "progressToken": tok,
                "progress": prog,
                "message": msg,
            }
        });
        write_stdio_json_line(&self.out, &notif).map_err(|source| MaintError::IoPath {
            path: std::path::PathBuf::from("stdout"),
            source,
        })?;
        let _ = flush_stdio(&self.out);
        Ok(())
    }
}

/// Read a UTF-8 newline-delimited JSON-RPC frame bounded by `max_bytes`.
fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> io::Result<Option<bool>> {
    buf.clear();
    let mut overflow = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if buf.is_empty() && !overflow {
                None
            } else {
                Some(!overflow)
            });
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=nl];
            if !overflow && buf.len().saturating_add(chunk.len()) <= max_bytes {
                if let Ok(s) = std::str::from_utf8(chunk) {
                    buf.push_str(s);
                } else {
                    buf.push_str(&String::from_utf8_lossy(chunk));
                }
            } else {
                overflow = true;
            }
            reader.consume(nl + 1);
            return Ok(Some(!overflow));
        }
        let n = avail.len();
        if !overflow && buf.len().saturating_add(n) <= max_bytes {
            if let Ok(s) = std::str::from_utf8(avail) {
                buf.push_str(s);
            } else {
                buf.push_str(&String::from_utf8_lossy(avail));
            }
        } else {
            overflow = true;
        }
        reader.consume(n);
    }
}

enum StdinFrame {
    Request {
        req: Value,
        id_key: Option<String>,
        cancel: Arc<AtomicBool>,
    },
    ParseError(String),
    LineOverflow,
}

/// Cold-start concurrent reader + worker stdio JSON-RPC 2.0 MCP loop supporting `notifications/cancelled`.
pub(crate) fn run_mcp_serve(
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> anyhow::Result<i32> {
    record_startup_exe_sig();
    let out = Arc::new(Mutex::new(BufWriter::new(io::stdout())));
    let inflight_cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (tx, rx) = mpsc::channel::<StdinFrame>();

    let reader_cancels = Arc::clone(&inflight_cancels);
    let reader_handle = std::thread::Builder::new()
        .name("maint-mcp-stdin-reader".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut locked_in = io::BufReader::with_capacity(16 * 1024, stdin.lock());
            let mut req_buf = String::new();
            while let Ok(Some(within_cap)) =
                read_bounded_stdio_line(&mut locked_in, &mut req_buf, MAX_MCP_STDIO_LINE_BYTES)
            {
                if !within_cap {
                    if tx.send(StdinFrame::LineOverflow).is_err() {
                        break;
                    }
                    continue;
                }
                let trimmed = req_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(req) => {
                        if req.get("method").and_then(Value::as_str)
                            == Some("notifications/cancelled")
                        {
                            if let Some(key) =
                                req.pointer("/params/requestId").and_then(jsonrpc_id_key)
                            {
                                if let Ok(map) = reader_cancels.lock() {
                                    if let Some(flag) = map.get(&key) {
                                        flag.store(true, Ordering::Release);
                                    }
                                }
                            }
                            continue;
                        }
                        let cancel = Arc::new(AtomicBool::new(false));
                        let id_key = req.get("id").and_then(jsonrpc_id_key);
                        if let Some(ref k) = id_key {
                            if let Ok(mut map) = reader_cancels.lock() {
                                map.insert(k.clone(), Arc::clone(&cancel));
                            }
                        }
                        if tx
                            .send(StdinFrame::Request {
                                req,
                                id_key,
                                cancel,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        if tx.send(StdinFrame::ParseError(e.to_string())).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;

    let mut last_ctx = compute_exposure_context(main_dir, profile_override);
    let mut subscribed_uris: BTreeSet<String> = BTreeSet::new();
    #[cfg(feature = "telemetry-digest")]
    let mut last_push_seq = maint_analytics::telemetry_digest::read_latest_push_seq(out_dir);
    #[cfg(not(feature = "telemetry-digest"))]
    let mut last_push_seq = 0_u64;

    while let Ok(frame) = rx.recv() {
        match frame {
            StdinFrame::LineOverflow => {
                let err_val = rpc_err(
                    Value::Null,
                    -32600,
                    "JSON-RPC request line exceeds 1 MiB stdio ceiling",
                );
                write_stdio_json_line(&out, &err_val)?;
                flush_stdio(&out)?;
            }
            StdinFrame::ParseError(msg) => {
                let err_val = rpc_err(Value::Null, -32700, &format!("parse error: {msg}"));
                write_stdio_json_line(&out, &err_val)?;
                flush_stdio(&out)?;
            }
            StdinFrame::Request {
                req,
                id_key,
                cancel,
            } => {
                let is_call = req.get("method").and_then(Value::as_str) == Some("tools/call");
                let progress_tok = is_call
                    .then(|| req.pointer("/params/_meta/progressToken").cloned())
                    .flatten();
                let progress_tool = is_call
                    .then(|| {
                        req.pointer("/params/name")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .flatten();
                if let Some(ref tok) = progress_tok {
                    let start_notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": tok,
                            "progress": 0,
                            "total": 1,
                            "message": format!(
                                "executing {}",
                                progress_tool.as_deref().unwrap_or("tool")
                            ),
                        }
                    });
                    write_stdio_json_line(&out, &start_notif)?;
                    flush_stdio(&out)?;
                }

                let op_id = maint_core::new_op_id("mcp");
                let trace_id = req
                    .pointer("/params/_meta/traceId")
                    .and_then(Value::as_str)
                    .map_or_else(|| op_id.clone(), ToOwned::to_owned);
                let mut sink = McpStdioProgressSink::new(
                    op_id.clone(),
                    trace_id.clone(),
                    progress_tok.clone(),
                    Arc::clone(&cancel),
                    Arc::clone(&out),
                );
                let mut exec_ctx = ExecutionContext::enter(
                    Some(&trace_id),
                    Some(&op_id),
                    Some(Arc::clone(&cancel)),
                    ExposurePolicy {
                        tier: ExposureTier::T2Elevated,
                        ..Default::default()
                    },
                    Some(&mut sink),
                );

                let mut sess = McpRequestSession {
                    main_dir,
                    out_dir,
                    profile_override,
                    cli_schema_fn: Some(&crate::protocol::build_cli_schema),
                    subscribed_uris: &mut subscribed_uris,
                    last_push_seq: &mut last_push_seq,
                };
                let (resp, resource_notifs) =
                    process_mcp_request_with_subscriptions_and_ctx(&req, &mut sess, &mut exec_ctx);
                drop(exec_ctx);
                if let Some(k) = id_key {
                    if let Ok(mut map) = inflight_cancels.lock() {
                        map.remove(&k);
                    }
                }

                if let Some(tok) = progress_tok {
                    let done_notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": tok,
                            "progress": 1,
                            "total": 1,
                            "message": format!(
                                "completed {}",
                                progress_tool.as_deref().unwrap_or("tool")
                            ),
                        }
                    });
                    write_stdio_json_line(&out, &done_notif)?;
                }
                if let Some(val) = resp {
                    write_stdio_json_line(&out, &val)?;
                    if is_call {
                        let cur_ctx = compute_exposure_context(main_dir, profile_override);
                        if cur_ctx != last_ctx {
                            let resources_changed =
                                exe_visibility_key(&cur_ctx) != exe_visibility_key(&last_ctx);
                            last_ctx = cur_ctx;
                            let tool_notif = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/tools/list_changed"
                            });
                            write_stdio_json_line(&out, &tool_notif)?;
                            if resources_changed {
                                let res_notif = json!({
                                    "jsonrpc": "2.0",
                                    "method": "notifications/resources/list_changed"
                                });
                                write_stdio_json_line(&out, &res_notif)?;
                            }
                        }
                    }
                    for rn in resource_notifs {
                        write_stdio_json_line(&out, &rn)?;
                    }
                    flush_stdio(&out)?;
                }
            }
        }
    }
    let _ = reader_handle.join();
    Ok(0)
}
