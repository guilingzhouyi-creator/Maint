use super::*;
use maint_core::ExecutionContext;
use maint_core::config::OutPaths;
use maint_core::platform_dto::AuditScope;
use serde_json::Value;
#[cfg(not(windows))]
use serde_json::json;
use std::path::Path;

mod cache;
mod control_plane;
mod inspect;
mod inspect_exec;
mod remediate;
mod tasks_dispatch;

pub(super) fn dispatch_tool_call(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    if !is_tool_exposed(name, ctx) {
        return Err(DispatchErr::Protocol(
            -32601,
            format!("tool `{name}` is not exposed in active MCP profile/policy"),
        ));
    }
    let act = resolve_tool_action(name, args);
    if name == "maint_observe" && args.get("steps").is_some() && act != "workflow" {
        return Err(DispatchErr::Protocol(
            -32602,
            "steps requires workflow".into(),
        ));
    }
    if name == "maint_observe" && act != "collect" && args.get("probes").is_some() {
        return Err(DispatchErr::Protocol(
            -32602,
            "probes requires action=collect".into(),
        ));
    }
    if !act.is_empty()
        && let Err(msg) = maint_protocol::validate_clustered_action_args(name, act, args)
    {
        return Err(DispatchErr::Protocol(-32602, msg));
    }
    dispatch_tool_call_inner(name, act, args, main_dir, out_dir, ctx, exec_ctx)
}

fn is_tool_exposed(name: &str, ctx: &McpExposureContext) -> bool {
    match name {
        "maint_observe" | "maint_telemetry" | "maint_remediate" => true,
        "maint_storage_policy" => ctx.expose_mutations,
        "maint_control_plane" => ctx.profile != McpExposureProfile::Core,
        "maint_extensions" => {
            if ctx.profile == McpExposureProfile::Core || ctx.extensions_exposure == "off" {
                return false;
            }
            if ctx.extensions_exposure == "full_only" && ctx.profile != McpExposureProfile::Full {
                return false;
            }
            ctx.expose_mutations || ctx.should_expose_extensions()
        }
        _ => false,
    }
}

fn resolve_tool_action<'a>(name: &str, args: &'a Value) -> &'a str {
    match name {
        "maint_observe" => args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                if args.get("target").and_then(Value::as_str).is_some() {
                    "inspect"
                } else {
                    "audit"
                }
            }),
        "maint_remediate" => args.get("action").and_then(Value::as_str).unwrap_or("plan"),
        "maint_storage_policy" | "maint_extensions" => {
            args.get("action").and_then(Value::as_str).unwrap_or("list")
        }
        "maint_control_plane" => args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("config.inventory"),
        _ => "",
    }
}

#[derive(Default)]
struct AuditArgs {
    cached_only: Option<bool>,
    scope: Option<String>,
    no_wsl: Option<bool>,
    include_context: Option<bool>,
    all_zones: Option<bool>,
}
impl FromJsonArgs for AuditArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            cached_only: a.opt_bool("cachedOnly")?,
            scope: a.opt_str("scope")?,
            no_wsl: a.opt_bool("noWsl")?,
            include_context: a.opt_bool("includeContext")?,
            all_zones: a.opt_bool("allZones")?,
        })
    }
}

fn dispatch_tool_call_inner(
    name: &str,
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled(name)?;
    match name {
        "maint_observe" => match action {
            "audit" => {
                let a: AuditArgs = parse_typed_args(args)?;
                if a.cached_only.unwrap_or(false) {
                    let p = OutPaths::new(out_dir).audit_latest_json();
                    let raw = resources::read_mcp_resource_bounded(
                        &p,
                        maint_protocol::strings::MIME_APPLICATION_JSON,
                    )
                    .map_err(|e| {
                        DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                    })?;
                    return maint_core::from_json_bytes::<Value>(raw.as_bytes()).map_err(|e| {
                        DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                    });
                }
                let scope_raw = a.scope.as_deref().unwrap_or("Quick");
                let scope = match scope_raw {
                    "Quick" => AuditScope::Quick,
                    "Full" => AuditScope::Full,
                    "Security" => AuditScope::Security,
                    "Network" => AuditScope::Network,
                    "Context" => AuditScope::Context,
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown maint_observe(audit) scope `{other}`"),
                        ));
                    }
                };
                let _ = exec_ctx.emit_progress(0, 1, "starting host audit");
                #[cfg(windows)]
                {
                    let res = maint_observe::audit::run_audit_with_sink(
                        &maint_observe::audit::AuditOpts {
                            main_dir,
                            out_dir_override: Some(out_dir),
                            scope,
                            no_wsl: a.no_wsl.unwrap_or(true),
                            quiet: true,
                            agent_summary: true,
                            include_context: a.include_context.unwrap_or(false),
                            all_zones: a.all_zones.unwrap_or(false),
                        },
                        exec_ctx.sink_mut(),
                    )?;
                    let _ =
                        crate::persist::persist_audit_run_result(main_dir, out_dir, &res, false);
                    let _ = exec_ctx.emit_progress(1, 1, "completed host audit");
                    maint_core::from_json_bytes::<Value>(res.agent_summary_json.as_bytes()).map_err(
                        |e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))),
                    )
                }
                #[cfg(not(windows))]
                {
                    let _ = (a.no_wsl, a.include_context, a.all_zones, scope);
                    let budgets = maint_data::audit_dataset_budgets_full(main_dir, out_dir);
                    let hw = maint_observe::facade::build_portable_host_hardware_payload(
                        main_dir, out_dir,
                    );
                    let _ = exec_ctx.emit_progress(1, 1, "completed portable audit");
                    Ok(json!({
                        "ok": true,
                        "supported": true,
                        "scope": scope.as_str(),
                        "platform": maint_core::platform_ports().identity.id,
                        "datasetBudgetsCount": budgets.len(),
                        "hostTelemetry": hw,
                    }))
                }
            }
            "workflow" | "capabilities" if ctx.profile == McpExposureProfile::Core => Err(
                DispatchErr::Protocol(-32601, "requires standard or full".into()),
            ),
            "capabilities" if args.as_object().is_some_and(|o| o.len() == 1) => {
                Ok(super::workflow::capabilities(ctx, exec_ctx)?)
            }
            "workflow" => super::workflow::run(args, main_dir, out_dir, ctx, exec_ctx),
            "collect" => {
                if ctx.profile == McpExposureProfile::Core {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "collect requires standard or full".into(),
                    ));
                }
                let ids = maint_protocol::mcp_contract::collect_probes(args)
                    .map_err(|msg| DispatchErr::Protocol(-32602, msg))?;
                Ok(maint_observe::facade::collect::collect(
                    &ids,
                    main_dir,
                    out_dir,
                    exec_ctx,
                    ctx.telemetry_enabled,
                )?)
            }
            "inspect" => {
                if ctx.profile == McpExposureProfile::Core {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "maint_observe action `inspect` requires standard or full MCP profile"
                            .to_owned(),
                    ));
                }
                inspect::handle_observe_inspect(args, main_dir, out_dir, ctx, exec_ctx)
            }
            other => Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_observe action `{other}`"),
            )),
        },
        "maint_telemetry" => handlers_ops::handle_maint_reports(args, main_dir, out_dir, ctx),
        "maint_remediate" => {
            remediate::dispatch_remediate(action, args, main_dir, out_dir, ctx, exec_ctx)
        }
        "maint_storage_policy" => {
            handlers_config::handle_maint_storage_policy(args, main_dir, ctx.default_dry_run)
        }
        "maint_control_plane" => {
            control_plane::dispatch_control_plane(action, args, main_dir, out_dir, ctx, exec_ctx)
        }
        "maint_extensions" => {
            if !ctx.expose_mutations
                && !matches!(
                    action,
                    "list"
                        | "show"
                        | "discover_optional"
                        | "probe_custom_markers"
                        | "list_companions"
                        | "companion_logs"
                        | "topology"
                        | "get_session_lifecycle"
                        | "list_session_presets"
                        | "preview_session_lifecycle"
                        | "get_subagent_gc"
                        | "preview_subagent_gc"
                )
            {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_extensions` actions are disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            handlers_config::handle_maint_extensions(args, main_dir, out_dir, ctx.default_dry_run)
        }
        _ => Err(DispatchErr::Protocol(
            -32601,
            format!("unknown tool `{name}`"),
        )),
    }
}
