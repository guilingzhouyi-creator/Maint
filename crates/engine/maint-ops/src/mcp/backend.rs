use super::{
    CliSchemaFn, DispatchErr, McpExposureContext, McpExposureProfile, ToolRpcErr,
    complete::complete_impl,
    compute_exposure_context, detect_running_binary_stale, dispatch_tool_call, mrtr_confirm,
    record_startup_exe_sig, resources,
    surface::{prompt_defs, resource_defs, resource_template_defs},
    tasks, tool_defs, tool_resource_link,
};
use maint_core::ExecutionContext;
use maint_protocol::{
    McpBackendEngine, McpRequestMeta, McpToolCallErr, McpToolCallResult, build_discover_result,
    require_client_capability,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Shared MCP server backend used by thin stdio transport in `maint-cli` and contract tests.
pub struct McpControlBackend<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    lazy_ctx: std::cell::OnceCell<McpExposureContext>,
}

impl<'a> McpControlBackend<'a> {
    #[must_use]
    pub fn new(
        main_dir: &'a Path,
        out_dir: &'a Path,
        profile_override: Option<McpExposureProfile>,
        cli_schema_fn: Option<&'a CliSchemaFn>,
    ) -> Self {
        Self::new_with_role(main_dir, out_dir, profile_override, None, cli_schema_fn)
    }

    #[must_use]
    pub fn new_with_role(
        main_dir: &'a Path,
        out_dir: &'a Path,
        profile_override: Option<McpExposureProfile>,
        role_override: Option<maint_core::WorkspaceRoleScope>,
        cli_schema_fn: Option<&'a CliSchemaFn>,
    ) -> Self {
        Self {
            main_dir,
            out_dir,
            profile_override,
            role_override,
            cli_schema_fn,
            lazy_ctx: std::cell::OnceCell::new(),
        }
    }

    fn get_ctx(&self) -> &McpExposureContext {
        self.lazy_ctx.get_or_init(|| {
            let mut ctx = compute_exposure_context(self.main_dir, self.profile_override);
            if let Some(role) = self.role_override {
                ctx.workspace_role = role;
            }
            ctx
        })
    }

    fn cached_defs_arc(&self, need_tools: bool) -> std::sync::Arc<Value> {
        use std::sync::Arc;
        struct CachedSurface {
            main_dir: PathBuf,
            profile_override: Option<McpExposureProfile>,
            ctx: McpExposureContext,
            tools: Option<Arc<Value>>,
            resources: Option<Arc<Value>>,
        }
        static SURFACE_CACHE: OnceLock<Mutex<Vec<CachedSurface>>> = OnceLock::new();

        let ctx = self.get_ctx();
        let cell = SURFACE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cell.lock() {
            if let Some(hit) = guard.iter_mut().find(|c| {
                c.main_dir == self.main_dir
                    && c.profile_override == self.profile_override
                    && &c.ctx == ctx
            }) {
                let slot = if need_tools {
                    &mut hit.tools
                } else {
                    &mut hit.resources
                };
                if let Some(existing) = slot {
                    return Arc::clone(existing);
                }
                let built = Arc::new(if need_tools {
                    tool_defs(ctx)
                } else {
                    resource_defs(ctx)
                });
                *slot = Some(Arc::clone(&built));
                return built;
            }
            let built = Arc::new(if need_tools {
                tool_defs(ctx)
            } else {
                resource_defs(ctx)
            });
            guard.retain(|c| {
                !(c.main_dir == self.main_dir && c.profile_override == self.profile_override)
            });
            if guard.len() >= 8 {
                guard.remove(0);
            }
            guard.push(CachedSurface {
                main_dir: self.main_dir.to_path_buf(),
                profile_override: self.profile_override,
                ctx: *ctx,
                tools: if need_tools {
                    Some(Arc::clone(&built))
                } else {
                    None
                },
                resources: if need_tools {
                    None
                } else {
                    Some(Arc::clone(&built))
                },
            });
            return built;
        }
        Arc::new(if need_tools {
            tool_defs(ctx)
        } else {
            resource_defs(ctx)
        })
    }

    fn cached_defs(&self, need_tools: bool) -> Value {
        (*self.cached_defs_arc(need_tools)).clone()
    }
}

impl McpBackendEngine for McpControlBackend<'_> {
    fn discover_result(&mut self) -> Value {
        record_startup_exe_sig();
        let stale = detect_running_binary_stale();
        let mut res = build_discover_result(
            "Maint",
            env!("CARGO_PKG_VERSION"),
            json!({
                "tools": { "listChanged": true },
                "resources": { "subscribe": true, "listChanged": true },
                "prompts": { "listChanged": false },
                "completions": {},
                "tasks": {
                    "list": {},
                    "cancel": {},
                    "update": {},
                    "requests": { "tools": { "call": {} } }
                }
            }),
        );
        if let Some(obj) = res.as_object_mut() {
            obj.insert(
                "instructions".to_owned(),
                json!("Maint exposes stateless host telemetry, audits, remediation planning, and optional safe mutations. All mutating tools default to dryRun=true and require explicit dryRun=false + approve=true (or stateless MRTR elicitation confirmation) to modify host state."),
            );
            if let Some(si) = obj
                .get_mut("_meta")
                .and_then(Value::as_object_mut)
                .and_then(|m| m.get_mut(maint_protocol::strings::MCP_META_SERVER_INFO))
                .and_then(Value::as_object_mut)
            {
                si.insert("title".to_owned(), json!("Maint Host Governance Kernel"));
                si.insert(
                    "_meta".to_owned(),
                    json!({
                        "binaryStale": stale,
                        "runningVersion": env!("CARGO_PKG_VERSION"),
                    }),
                );
            }
        }
        res
    }

    fn tools_cache_scope(&self) -> &'static str {
        "private"
    }

    fn list_tools(&mut self) -> Value {
        self.cached_defs(true)
    }

    fn list_tools_arc(&mut self) -> Option<std::sync::Arc<Value>> {
        Some(self.cached_defs_arc(true))
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut exec_ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut exec_ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        exec_ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        match dispatch_tool_call(
            name,
            args,
            self.main_dir,
            self.out_dir,
            self.get_ctx(),
            exec_ctx,
        ) {
            Ok(raw_payload) => Ok((raw_payload, tool_resource_link(name, args))),
            Err(DispatchErr::Protocol(code, msg)) => Err(McpToolCallErr::Protocol(code, msg)),
            Err(DispatchErr::Tool(ToolRpcErr(env))) => Err(McpToolCallErr::Envelope(env)),
        }
    }

    fn call_tool_with_meta(
        &mut self,
        exec_ctx: &mut ExecutionContext<'_>,
        meta: &McpRequestMeta,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        if let Some(token) = meta.request_state.as_deref() {
            let confirmed_args = mrtr_confirm::verify_and_apply_mrtr(
                self.out_dir,
                token,
                &meta.input_responses,
                name,
            )
            .map_err(|(code, msg)| McpToolCallErr::Protocol(code, msg))?;
            return self.call_tool_with_ctx(exec_ctx, name, &confirmed_args);
        }

        let ctx = *self.get_ctx();
        let client_has_elicitation = require_client_capability(meta, "elicitation").is_ok();
        if client_has_elicitation
            && let Some(prompt_val) =
                mrtr_confirm::maybe_build_confirmation_prompt(self.out_dir, &ctx, name, args)
                    .map_err(|(code, msg)| McpToolCallErr::Protocol(code, msg))?
        {
            return Ok((prompt_val, None));
        }

        self.call_tool_with_ctx(exec_ctx, name, args)
    }

    fn call_tool_as_task(
        &mut self,
        name: &str,
        args: &Value,
        ttl_ms: Option<u64>,
    ) -> std::result::Result<Value, (i64, String)> {
        let ctx = *self.get_ctx();
        if name == "maint_control_plane" && args["action"] == "config.sampling" {
            return Err((-32602, "sampling configuration is synchronous".into()));
        }
        if name == "maint_observe"
            && (args["action"] == "workflow"
                || args.get("steps").is_some()
                || args["action"] == "capabilities")
        {
            if ctx.profile == McpExposureProfile::Core {
                return Err((-32601, "requires standard or full".into()));
            }
            if args["action"] != "capabilities" || args.as_object().is_none_or(|o| o.len() != 1) {
                super::workflow::plan(args)?;
            }
        }
        if name == "maint_observe" && (args.get("probes").is_some() || args["action"] == "collect")
        {
            if ctx.profile == McpExposureProfile::Core {
                return Err((-32601, "collect requires standard or full".into()));
            }
            maint_protocol::mcp_contract::collect_probes(args).map_err(|msg| (-32602, msg))?;
        }
        tasks::spawn_mcp_tool_task(name, args, self.main_dir, self.out_dir, ctx, ttl_ms)
    }

    fn task_get(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::get_mcp_task((self.main_dir, self.out_dir, self.get_ctx()), task_id)
    }

    fn task_page(&mut self, id: &str, after: u64, limit: usize) -> Result<Value, (i64, String)> {
        tasks::events::page(
            id,
            (self.main_dir, self.out_dir, self.get_ctx()),
            after,
            limit,
        )
    }
    fn task_result(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::get_mcp_task_result((self.main_dir, self.out_dir, self.get_ctx()), task_id)
    }

    fn task_list(&mut self, cursor: Option<&str>) -> std::result::Result<Value, (i64, String)> {
        tasks::list_mcp_tasks((self.main_dir, self.out_dir, self.get_ctx()), cursor)
    }

    fn task_cancel(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::cancel_mcp_task((self.main_dir, self.out_dir, self.get_ctx()), task_id)
    }

    fn task_update(
        &mut self,
        task_id: &str,
        patch: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        tasks::update_mcp_task(
            (self.main_dir, self.out_dir, self.get_ctx()),
            task_id,
            patch,
        )
    }

    fn complete(
        &mut self,
        ref_obj: &Value,
        arg_name: &str,
        arg_value: &str,
    ) -> std::result::Result<Value, (i64, String)> {
        complete_impl(self.main_dir, ref_obj, arg_name, arg_value)
    }

    fn list_resources(&mut self) -> Value {
        self.cached_defs(false)
    }

    fn list_resource_templates(&mut self) -> Value {
        resource_template_defs(self.get_ctx())
    }

    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)> {
        if uri.starts_with("maint://telemetry/") && !self.get_ctx().telemetry_enabled {
            return Err((-32002, "telemetry unavailable".to_owned()));
        }
        resources::read_mcp_resource(uri, self.main_dir, self.out_dir, self.cli_schema_fn)
    }

    fn list_prompts(&mut self) -> Value {
        prompt_defs()
    }

    fn get_prompt(
        &mut self,
        name: &str,
        args: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        resources::get_mcp_prompt(name, args, self.get_ctx().expose_mutations)
    }

    fn subscribe_resource(&mut self, uri: &str) -> std::result::Result<(), (i64, String)> {
        if !resources::is_known_resource_uri(uri, self.get_ctx()) {
            return Err((
                -32602,
                format!("unknown or unavailable resource URI `{uri}`"),
            ));
        }
        Ok(())
    }

    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Ok(())
    }
}
