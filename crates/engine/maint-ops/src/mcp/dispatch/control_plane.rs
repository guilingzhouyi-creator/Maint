use super::super::parse_typed_args;
use super::tasks_dispatch::handle_tasks_control_action;
use super::*;
use crate::agent_ops::build_daemon_status_payload;
use maint_core::ExecutionContext;
use serde::Serialize;
use serde_json::{Map, Value};
use std::path::Path;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DaemonReloadDryRunReply {
    ok: bool,
    dry_run: bool,
    status: &'static str,
    daemons: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BusWakeDryRunReply<'a> {
    ok: bool,
    dry_run: bool,
    would_wake: bool,
    topic: &'a str,
    reason: &'a str,
    urgency: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeCheckReply<'a> {
    ok: bool,
    workspace_role: &'a str,
    path: &'a str,
    write_allowed: bool,
    read_allowed: bool,
}

#[derive(Default)]
struct DryApproveArgs {
    dry_run: Option<bool>,
    approve: Option<bool>,
}
impl FromJsonArgs for DryApproveArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
        })
    }
}

pub(super) fn dispatch_control_plane(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    if action == "config.sampling" {
        return super::super::sampling::dispatch(main_dir, args, ctx);
    }
    if args.get("refreshSeconds").is_some() || args.get("expectedRevision").is_some() {
        return Err(DispatchErr::Protocol(
            -32602,
            "sampling fields require config.sampling".into(),
        ));
    }
    if let Some(sub) = action.strip_prefix("config.") {
        let doctor_fix =
            sub == "doctor" && args.get("fix").and_then(Value::as_bool).unwrap_or(false);
        if !ctx.expose_mutations && (matches!(sub, "set" | "patch" | "reset_overlay") || doctor_fix)
        {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(config.*)` actions are disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        return handlers_config::handle_config_control_action(
            sub,
            args,
            main_dir,
            out_dir,
            ctx.default_dry_run,
        );
    }
    if let Some(sub) = action.strip_prefix("net.") {
        if !ctx.expose_mutations
            && !matches!(
                sub,
                "get"
                    | "list_presets"
                    | "get_stacks"
                    | "compile_diagnostics"
                    | "last_known_good_history"
                    | "diff_stacks"
            )
        {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(net.*)` actions are disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        return handlers_config::handle_net_control_action(
            sub,
            args,
            main_dir,
            out_dir,
            ctx.default_dry_run,
        );
    }
    if action == "daemon.status" {
        let mut val = build_daemon_status_payload(main_dir, out_dir);
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".to_owned(), Value::Bool(true));
            obj.insert(
                "binaryStale".to_owned(),
                Value::Bool(super::super::detect_running_binary_stale()),
            );
        }
        return Ok(val);
    }
    if action == "daemon.reload" {
        if !ctx.expose_mutations {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(daemon.reload)` is disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        let a: DryApproveArgs = parse_typed_args(args)?;
        let dry_run = a.dry_run.unwrap_or(ctx.default_dry_run);
        let approve = a.approve.unwrap_or(false);
        if dry_run || !approve {
            return Ok(maint_core::to_json_value(DaemonReloadDryRunReply {
                ok: true,
                dry_run: true,
                status: "REQUIRES_APPROVE_AND_NO_DRYRUN",
                daemons: build_daemon_status_payload(main_dir, out_dir),
            })?);
        }
        return Ok(crate::services::trigger_daemon_reload_and_verify(
            main_dir, out_dir,
        )?);
    }
    if action == "peer.status" {
        return Ok(crate::services::probe_all_peers_telemetry(
            main_dir, out_dir,
        ));
    }
    if action == "peer.dispatch" {
        return dispatch_peer_action(args, main_dir, out_dir, ctx, exec_ctx);
    }
    if action == "peer.wake" {
        if !ctx.expose_mutations {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(peer.wake)` is disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        let peer_id = args
            .get("peerId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DispatchErr::Protocol(-32602, "missing peerId".to_owned()))?;
        let topic = args.get("topic").and_then(Value::as_str).unwrap_or("wake");
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("peer_async_wake");
        let urgency = args
            .get("urgency")
            .and_then(Value::as_str)
            .unwrap_or("normal");
        let approve = args
            .get("approve")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dry_run = args
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(!approve || ctx.default_dry_run);
        let idem_key = args.get("idempotencyKey").and_then(Value::as_str);
        return Ok(crate::services::wake_peer_node(
            main_dir,
            out_dir,
            &crate::services::PeerWakeReq {
                peer_id,
                topic,
                reason,
                urgency,
                dry_run,
                approve,
                idempotency_key: idem_key,
            },
            exec_ctx,
        )?);
    }
    if action == "bus.wake" {
        if !ctx.expose_mutations {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(bus.wake)` is disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        let topic = args.get("topic").and_then(Value::as_str).unwrap_or("wake");
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("on_demand");
        let urgency = args
            .get("urgency")
            .and_then(Value::as_str)
            .unwrap_or("normal");
        let approve = args
            .get("approve")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dry_run = args
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(!approve || ctx.default_dry_run);
        if dry_run {
            return Ok(maint_core::to_json_value(BusWakeDryRunReply {
                ok: true,
                dry_run: true,
                would_wake: true,
                topic,
                reason,
                urgency,
            })?);
        }
        let wake_ctx = ExecutionContext::enter(
            (!exec_ctx.trace_id.is_empty()).then_some(exec_ctx.trace_id.as_str()),
            (!exec_ctx.op_id.is_empty()).then_some(exec_ctx.op_id.as_str()),
            Some(exec_ctx.cancel.clone()),
            maint_core::ExposurePolicy {
                tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve,
                ..Default::default()
            },
            None,
        );
        let _receipt = crate::governance_gate::authorize_ops_mutation_req(
            main_dir,
            Some(out_dir),
            crate::governance_gate::OpsMutationGateReq {
                ctx: Some(&wake_ctx),
                action_name: "bus.wake",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                approve,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        return Ok(crate::services::emit_local_wake_event(
            main_dir,
            out_dir,
            "mcp.bus.wake",
            topic,
            reason,
            urgency,
        )?);
    }
    if action == "scope.check" {
        let target_path = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DispatchErr::Protocol(-32602, "missing path".to_owned()))?;
        let allowed = ctx.workspace_role.allows_write_path(target_path);
        return Ok(maint_core::to_json_value(ScopeCheckReply {
            ok: true,
            workspace_role: ctx.workspace_role.as_str(),
            path: target_path,
            write_allowed: allowed,
            read_allowed: true,
        })?);
    }
    if let Some(sub) = action.strip_prefix("governance.") {
        let is_ro = matches!(sub, "presets" | "inspect" | "plan_apply");
        if !is_ro && !ctx.expose_mutations {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(governance.*)` actions are disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        return handlers_config::handle_gov_control_action(
            sub,
            args,
            main_dir,
            out_dir,
            ctx.default_dry_run,
            exec_ctx,
        );
    }
    if let Some(sub) = action.strip_prefix("tasks.") {
        if !ctx.expose_mutations && sub != "status" {
            return Err(DispatchErr::Protocol(
                -32601,
                "mutating `maint_control_plane(tasks.*)` actions are disabled (expose_mutation_tools=false)"
                    .to_owned(),
            ));
        }
        return handle_tasks_control_action(sub, args, main_dir, ctx.default_dry_run);
    }
    Err(DispatchErr::Protocol(
        -32602,
        format!("unknown maint_control_plane action `{action}`"),
    ))
}

fn dispatch_peer_action(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    let peer_id = args
        .get("peerId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing peerId".to_owned()))?;
    let tool = args
        .get("tool")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing tool".to_owned()))?;
    let tool_args = args
        .get("toolArgs")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(!approve || ctx.default_dry_run);
    let is_ro = tool == "maint_observe"
        || (tool == "maint_telemetry"
            && !tool_args
                .get("refresh")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && !tool_args
                .get("push")
                .and_then(Value::as_bool)
                .unwrap_or(false))
        || (tool == "maint_remediate"
            && tool_args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("plan")
                == "plan");
    if !is_ro && !ctx.expose_mutations {
        return Err(DispatchErr::Protocol(
            -32601,
            "mutating `maint_control_plane(peer.dispatch)` is disabled (expose_mutation_tools=false)"
                .to_owned(),
        ));
    }
    let idem_key = args.get("idempotencyKey").and_then(Value::as_str);
    Ok(crate::services::dispatch_peer_mcp_call(
        main_dir,
        out_dir,
        &crate::services::PeerDispatchReq {
            peer_id,
            tool,
            tool_args,
            dry_run,
            approve,
            idempotency_key: idem_key,
        },
        exec_ctx,
    )?)
}
