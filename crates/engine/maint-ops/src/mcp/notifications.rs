use super::McpControlBackend;
use crate::config::{ConfigTargetKind, resolve_target_and_domain};
use maint_core::ExecutionContext;
use maint_protocol::dispatch_mcp_jsonrpc_with_ctx;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

/// Handle a single decoded JSON-RPC 2.0 request/notification with explicit execution context and schema hook.
pub fn handle_jsonrpc_value_with_ctx(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<super::McpExposureProfile>,
    cli_schema_fn: Option<&super::CliSchemaFn>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> Option<Value> {
    let mut backend = McpControlBackend::new(main_dir, out_dir, profile_override, cli_schema_fn);
    let mut ts_buf = [0u8; 20];
    dispatch_mcp_jsonrpc_with_ctx(
        req,
        &mut backend,
        exec_ctx,
        maint_core::now_iso_utc_stack(&mut ts_buf),
    )
}

#[must_use]
pub fn collect_updated_resource_notifications(
    req: &Value,
    resp: Option<&Value>,
    main_dir: &Path,
    out_dir: &Path,
    subscribed_uris: &BTreeSet<String>,
    last_push_seq: &mut u64,
) -> Vec<Value> {
    if subscribed_uris.is_empty() {
        #[cfg(feature = "telemetry-digest")]
        {
            *last_push_seq = crate::services::read_latest_push_seq(out_dir);
        }
        #[cfg(not(feature = "telemetry-digest"))]
        let _ = (main_dir, out_dir);
        return Vec::new();
    }
    let telemetry_notify_allowed = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .is_ok_and(|s| {
            s.observability.telemetry_digest.enabled
                && s.observability.telemetry_digest.push.mcp_subscribe_enabled
        });
    let mut notify_uris: BTreeSet<String> = BTreeSet::new();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "tools/call" {
        let name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tool_ok = resp.and_then(|r| r.get("result")).is_some()
            && resp
                .and_then(|r| r.pointer("/result/isError"))
                .and_then(Value::as_bool)
                != Some(true);
        let sc = resp.and_then(|r| r.pointer("/result/structuredContent"));
        let persisted = sc
            .and_then(|v| v.get("persisted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mutating_completed = tool_ok
            && (persisted
                || sc.and_then(|v| v.get("dryRun")).and_then(Value::as_bool) == Some(false)
                || sc.and_then(|v| v.get("mode")).and_then(Value::as_str) == Some("distill"));
        if persisted {
            collect_persisted_config_notifications(req, name, subscribed_uris, &mut notify_uris);
        }
        let call_action = req
            .pointer("/params/arguments/action")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool_ok
            && name == "maint_observe"
            && (call_action == "audit"
                || (call_action.is_empty() && req.pointer("/params/arguments/target").is_none()))
        {
            for u in [
                "maint://reports/audit-latest",
                "maint://reports/audit-history",
                "maint://reports/memory-file-cache",
                "maint://reports/storage-reclaim",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if tool_ok && name == "maint_control_plane" && call_action == "daemon.reload" {
            for u in [
                "maint://runtime/daemons",
                "maint://telemetry/endpoints",
                "maint://telemetry/discovery",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if mutating_completed && name == "maint_remediate" && call_action != "plan" {
            for u in subscribed_uris {
                if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                    notify_uris.insert(u.clone());
                }
            }
        } else if tool_ok && name == "maint_telemetry" {
            let kind = req
                .pointer("/params/arguments/kind")
                .and_then(Value::as_str)
                .unwrap_or("");
            if kind == "digest"
                && telemetry_notify_allowed
                && req
                    .pointer("/params/arguments/refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                for u in [
                    "maint://telemetry/snapshot",
                    "maint://telemetry/series",
                    "maint://telemetry/openmetrics",
                    "maint://telemetry/otlp-metrics",
                ] {
                    if subscribed_uris.contains(u) {
                        notify_uris.insert(u.to_owned());
                    }
                }
            } else if persisted {
                for u in subscribed_uris {
                    if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(feature = "telemetry-digest")]
    if !subscribed_uris.is_empty() {
        let cur_seq = crate::services::read_latest_push_seq(out_dir);
        if cur_seq > *last_push_seq {
            *last_push_seq = cur_seq;
            if telemetry_notify_allowed {
                for u in subscribed_uris {
                    if u.starts_with("maint://telemetry/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, last_push_seq, telemetry_notify_allowed);
    }
    notify_uris
        .into_iter()
        .map(|uri| {
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": { "uri": uri }
            })
        })
        .collect()
}

fn collect_persisted_config_notifications(
    req: &Value,
    name: &str,
    subscribed_uris: &BTreeSet<String>,
    notify_uris: &mut BTreeSet<String>,
) {
    match name {
        "maint_control_plane" => {
            let act = req
                .pointer("/params/arguments/action")
                .and_then(Value::as_str)
                .unwrap_or("");
            if act.starts_with("net.") {
                for u in [
                    "maint://config/target/network",
                    "maint://config/target/policy",
                    "maint://config/domains",
                ] {
                    if subscribed_uris.contains(u) {
                        notify_uris.insert(u.to_owned());
                    }
                }
            } else {
                let tgt = resolve_target_and_domain(
                    req.pointer("/params/arguments/target")
                        .and_then(Value::as_str),
                    req.pointer("/params/arguments/domain")
                        .and_then(Value::as_str),
                    None,
                )
                .ok()
                .map(|(t, _, _)| t);
                for u in ["maint://config/catalog", "maint://config/domains"] {
                    if subscribed_uris.contains(u) {
                        notify_uris.insert(u.to_owned());
                    }
                }
                if let Some(t) = tgt {
                    let uri = format!("maint://config/target/{}", t.id());
                    if subscribed_uris.contains(&uri) {
                        notify_uris.insert(uri);
                    }
                    if t == ConfigTargetKind::Policy {
                        for u in [
                            "maint://config/zones",
                            "maint://config/rules",
                            "maint://config/gateway-interop",
                        ] {
                            if subscribed_uris.contains(u) {
                                notify_uris.insert(u.to_owned());
                            }
                        }
                    } else if t == ConfigTargetKind::Network
                        && subscribed_uris.contains("maint://runtime/daemons")
                    {
                        notify_uris.insert("maint://runtime/daemons".to_owned());
                    }
                }
            }
            if subscribed_uris.contains("maint://config/extensions") {
                notify_uris.insert("maint://config/extensions".to_owned());
            }
        }
        "maint_extensions" => {
            for u in [
                "maint://config/extensions",
                "maint://config/target/policy",
                "maint://config/domains",
                "maint://analytics/session-lifecycle",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        }
        "maint_storage_policy" => {
            for u in [
                "maint://config/zones",
                "maint://config/rules",
                "maint://config/target/policy",
                "maint://config/domains",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        }
        _ => {}
    }
}

/// Drain asynchronous push-stream updates while stdio MCP is idle, emitting `notifications/message`
/// and `notifications/resources/updated` for subscribed telemetry URIs.
#[must_use]
pub fn drain_async_push_notifications(
    out_dir: &Path,
    subscribed_uris: &BTreeSet<String>,
    last_push_seq: &mut u64,
) -> Vec<Value> {
    #[cfg(feature = "telemetry-digest")]
    {
        let cur_seq = crate::services::read_latest_push_seq(out_dir);
        if cur_seq <= *last_push_seq {
            return Vec::new();
        }
        let prev = *last_push_seq;
        *last_push_seq = cur_seq;
        let events = maint_observe::telemetry_digest::read_push_stream_since(out_dir, prev, 16);
        let mut out = Vec::new();
        for ev in events {
            out.push(json!({
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {
                    "level": "info",
                    "logger": "maint.async_wake",
                    "data": {
                        "eventType": ev.event_type,
                        "seq": ev.maintseq,
                        "subject": ev.subject,
                        "time": ev.time,
                        "highlights": ev.data.delta_highlights,
                    }
                }
            }));
        }
        for uri in subscribed_uris {
            if uri.starts_with("maint://telemetry/") {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": uri }
                }));
            }
        }
        out
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, subscribed_uris, last_push_seq);
        Vec::new()
    }
}

/// Process one JSON-RPC request while updating resource subscriptions and generating change notifications.
pub fn process_mcp_request_with_subscriptions_and_ctx(
    req: &Value,
    sess: &mut super::McpRequestSession<'_>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> (Option<Value>, Vec<Value>) {
    process_mcp_request_with_role_and_ctx(req, sess, None, exec_ctx)
}

/// Process one JSON-RPC request with optional per-server [`maint_core::WorkspaceRoleScope`] override.
pub fn process_mcp_request_with_role_and_ctx(
    req: &Value,
    sess: &mut super::McpRequestSession<'_>,
    role_override: Option<maint_core::WorkspaceRoleScope>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> (Option<Value>, Vec<Value>) {
    let mut backend = McpControlBackend::new_with_role(
        sess.main_dir,
        sess.out_dir,
        sess.profile_override,
        role_override,
        sess.cli_schema_fn,
    );
    let mut ts_buf = [0u8; 20];
    let resp = dispatch_mcp_jsonrpc_with_ctx(
        req,
        &mut backend,
        exec_ctx,
        maint_core::now_iso_utc_stack(&mut ts_buf),
    );
    let rpc_succeeded = resp.as_ref().is_some_and(|r| r.get("result").is_some());
    if rpc_succeeded {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "resources/subscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                sess.subscribed_uris.insert(uri.to_owned());
            }
        } else if method == "resources/unsubscribe"
            && let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str)
        {
            sess.subscribed_uris.remove(uri);
        }
    }
    let notifs = collect_updated_resource_notifications(
        req,
        resp.as_ref(),
        sess.main_dir,
        sess.out_dir,
        sess.subscribed_uris,
        sess.last_push_seq,
    );
    (resp, notifs)
}
