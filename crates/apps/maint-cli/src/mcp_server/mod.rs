mod framing;
mod progress;
mod push;

pub use framing::read_bounded_stdio_line;
pub(crate) use maint_ops::mcp::{
    McpExposureContext, McpExposureProfile, compute_exposure_context, record_startup_exe_sig,
};

use framing::{
    CancelRegistry, StdinFrame, flush_stdio, spawn_stdin_reader, write_progress_notif,
    write_stdio_json_line, write_stdio_raw_line,
};
use maint_core::{AccessTier, ExecutionContext, logging::LogLevel, rpc_err};
use maint_ops::mcp::{
    McpRequestSession, exposure_policy_from_rpc, process_mcp_request_with_role_and_ctx,
};
use progress::McpStdioProgressSink;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, BufWriter};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};

struct SharedStdioSession {
    last_ctx: McpExposureContext,
    subscribed_uris: BTreeSet<String>,
}

fn exe_visibility_key(ctx: &McpExposureContext) -> (bool, bool, bool, bool) {
    (
        ctx.prod_initialized,
        ctx.manual_present,
        ctx.telemetry_enabled,
        ctx.schema_discovery_enabled,
    )
}

fn stateless_log_allows_warn(req: &Value) -> bool {
    let raw = req
        .pointer("/params/_meta/logLevel")
        .and_then(Value::as_str)
        .unwrap_or("info");
    let rank = match raw {
        "debug" => LogLevel::Debug.rank(),
        "warning" => LogLevel::Warn.rank(),
        "error" => LogLevel::Error.rank(),
        "critical" | "alert" | "emergency" => LogLevel::Fatal.rank(),
        _ => LogLevel::Info.rank(),
    };
    rank <= LogLevel::Warn.rank()
}

/// Apply an atomic single-URI subscription insert or removal under a held session lock.
pub fn apply_subscription_delta(
    subscribed_uris: &mut BTreeSet<String>,
    method: &str,
    uri: Option<&str>,
    handler_succeeded: bool,
) {
    if !handler_succeeded {
        return;
    }
    let Some(target) = uri.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    match method {
        "resources/subscribe" => {
            subscribed_uris.insert(target.to_owned());
        }
        "resources/unsubscribe" => {
            subscribed_uris.remove(target);
        }
        _ => {}
    }
}

/// Cold-start concurrent reader + worker stdio JSON-RPC 2.0 stateless MCP `2026-07-28` loop.
pub(crate) fn run_mcp_serve_with_role(
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    role_override: Option<maint_core::WorkspaceRoleScope>,
) -> anyhow::Result<i32> {
    record_startup_exe_sig();
    let out = Arc::new(Mutex::new(BufWriter::new(io::stdout())));
    let inflight_cancels = CancelRegistry::new();
    let (tx, rx) = mpsc::channel::<StdinFrame>();

    let reader_handle = spawn_stdin_reader(tx, Arc::clone(&inflight_cancels))?;

    let initial_seq = maint_ops::services::read_latest_push_seq(out_dir);
    let shared_session = Arc::new(Mutex::new(SharedStdioSession {
        last_ctx: compute_exposure_context(main_dir, profile_override),
        subscribed_uris: BTreeSet::new(),
    }));
    let shared_rx = Arc::new(Mutex::new(rx));
    let stop_async = Arc::new(AtomicBool::new(false));
    let async_wake: Arc<(Mutex<u64>, Condvar)> = Arc::new((Mutex::new(0), Condvar::new()));
    const STDIO_MCP_WORKERS: usize = 4;

    let enabled_async_peers: Vec<maint_core::config::PeerNodeSpec> =
        maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| {
                s.policy
                    .mcp
                    .peers
                    .iter()
                    .filter(|p| p.enabled && p.async_wake_enabled)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

    for peer in &enabled_async_peers {
        let stop_p = Arc::clone(&stop_async);
        let wake_p = Arc::clone(&async_wake);
        let p_main = main_dir.to_path_buf();
        let p_out = out_dir.to_path_buf();
        let peer_cloned = peer.clone();
        let _ = std::thread::Builder::new()
            .name(format!("mcp-peer-sse-{}", peer.id))
            .stack_size(256 * 1024)
            .spawn(move || {
                maint_ops::services::run_peer_reverse_sse_listener(
                    &p_main,
                    &p_out,
                    &peer_cloned,
                    &stop_p,
                    &|| {
                        if let Ok(mut g) = wake_p.0.lock() {
                            *g = g.wrapping_add(1);
                        }
                        wake_p.1.notify_all();
                    },
                );
            });
    }

    std::thread::scope(|scope| {
        {
            let stop_a = Arc::clone(&stop_async);
            let wake_a = Arc::clone(&async_wake);
            let out_a = Arc::clone(&out);
            let sess_a = Arc::clone(&shared_session);
            std::thread::Builder::new()
                .name("mcp-stdio-async-pump".to_owned())
                .stack_size(256 * 1024)
                .spawn_scoped(scope, move || {
                    push::run(
                        (main_dir, out_dir),
                        initial_seq,
                        &sess_a,
                        &out_a,
                        &stop_a,
                        &wake_a,
                    );
                })?;
        }

        let mut worker_handles = Vec::with_capacity(STDIO_MCP_WORKERS);
        for _ in 0..STDIO_MCP_WORKERS {
            let rx_w = Arc::clone(&shared_rx);
            let out_w = Arc::clone(&out);
            let cancels_w = Arc::clone(&inflight_cancels);
            let sess_w = Arc::clone(&shared_session);
            worker_handles.push(scope.spawn(move || {
                loop {
                    let frame = match rx_w.lock() {
                        Ok(guard) => match guard.recv() {
                            Ok(f) => f,
                            Err(_) => break,
                        },
                        Err(_) => break,
                    };
                    match frame {
                        StdinFrame::LineOverflow => {
                            let err_val = rpc_err(
                                Value::Null,
                                -32600,
                                "JSON-RPC request line exceeds 1 MiB stdio ceiling",
                            );
                            let _ = write_stdio_json_line(&out_w, &err_val);
                            let _ = flush_stdio(&out_w);
                        }
                        StdinFrame::ParseError(msg) => {
                            let err_val =
                                rpc_err(Value::Null, -32700, &format!("parse error: {msg}"));
                            let _ = write_stdio_json_line(&out_w, &err_val);
                            let _ = flush_stdio(&out_w);
                        }
                        StdinFrame::Request {
                            req,
                            id_key,
                            cancel,
                        } => {
                            let method = req.get("method").and_then(Value::as_str);
                            let is_call = matches!(
                                method,
                                Some("tools/call" | "tasks/update" | "server/discover")
                            );
                            let progress_tok = req
                                .pointer("/params/_meta/progressToken")
                                .filter(|v| !v.is_null())
                                .cloned();
                            let progress_tool = req
                                .pointer("/params/name")
                                .and_then(Value::as_str)
                                .or(method)
                                .map(ToOwned::to_owned);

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
                                Arc::clone(&out_w),
                            );
                            let mut exec_ctx = ExecutionContext::enter(
                                Some(&trace_id),
                                Some(&op_id),
                                Some(Arc::clone(&cancel)),
                                exposure_policy_from_rpc(&req, AccessTier::ElevatedBatch),
                                Some(&mut sink),
                            );

                            let is_sub_method = matches!(
                                method,
                                Some("resources/subscribe" | "resources/unsubscribe")
                            );
                            let mut local_subs = sess_w
                                .lock()
                                .map(|g| {
                                    if is_sub_method {
                                        BTreeSet::new()
                                    } else {
                                        g.subscribed_uris.clone()
                                    }
                                })
                                .unwrap_or_default();
                            let mut sess = McpRequestSession {
                                main_dir,
                                out_dir,
                                profile_override,
                                cli_schema_fn: Some(&crate::protocol::build_cli_schema),
                                subscribed_uris: &mut local_subs,
                                last_push_seq: None,
                            };
                            let (resp, resource_notifs) = process_mcp_request_with_role_and_ctx(
                                &req,
                                &mut sess,
                                role_override,
                                &mut exec_ctx,
                            );
                            drop(exec_ctx);
                            let emitted_any = sink.emitted_any;
                            if let Some(k) = id_key {
                                cancels_w.remove(&k);
                            }

                            let handler_ok = resp
                                .as_ref()
                                .is_some_and(|v| v.get("error").is_none());
                            if is_sub_method && let Some(m)=method && let Ok(mut g)=sess_w.lock() {
                                let uri=req.pointer("/params/uri").and_then(Value::as_str);
                                apply_subscription_delta(&mut g.subscribed_uris,m,uri,handler_ok);
                            }

                            if let Some(tok) = progress_tok
                                && !emitted_any
                            {
                                let msg = format!(
                                    "completed {}",
                                    progress_tool.as_deref().unwrap_or("request")
                                );
                                let _ = write_progress_notif(&out_w, &tok, 1, Some(1), &msg, None);
                            }
                            if let Some(val) = resp {
                                if method == Some("tools/call")
                                    && val.pointer("/result/isError").and_then(Value::as_bool)
                                        == Some(true)
                                    && stateless_log_allows_warn(&req)
                                {
                                    let log_notif = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/message",
                                        "params": {
                                            "level": "warning",
                                            "logger": "maint.mcp",
                                            "data": {
                                                "tool": progress_tool.as_deref().unwrap_or("unknown"),
                                                "errorCode": val.pointer("/result/structuredContent/errorCode"),
                                                "traceId": trace_id,
                                                "opId": op_id,
                                            }
                                        }
                                    });
                                    let _ = write_stdio_json_line(&out_w, &log_notif);
                                }
                                let _ = write_stdio_json_line(&out_w, &val);
                                if is_call {
                                    let cur_ctx =
                                        compute_exposure_context(main_dir, profile_override);
                                    if let Ok(mut g) = sess_w.lock()
                                        && cur_ctx != g.last_ctx
                                    {
                                        let resources_changed = exe_visibility_key(&cur_ctx)
                                            != exe_visibility_key(&g.last_ctx);
                                        g.last_ctx = cur_ctx;
                                        let _ = write_stdio_raw_line(
                                            &out_w,
                                            b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n",
                                        );
                                        if resources_changed {
                                            let _ = write_stdio_raw_line(
                                                &out_w,
                                                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/list_changed\"}\n",
                                            );
                                        }
                                    }
                                }
                                for rn in resource_notifs {
                                    let _ = write_stdio_json_line(&out_w, &rn);
                                }
                                let _ = flush_stdio(&out_w);
                            }
                        }
                    }
                }
            }));
        }
        for wh in worker_handles {
            let _ = wh.join();
        }
        stop_async.store(true, Ordering::Release);
        if let Ok(mut g) = async_wake.0.lock() {
            *g = g.wrapping_add(1);
        }
        async_wake.1.notify_all();
        Ok::<(), io::Error>(())
    })?;
    let _ = reader_handle.join();
    Ok(0)
}
