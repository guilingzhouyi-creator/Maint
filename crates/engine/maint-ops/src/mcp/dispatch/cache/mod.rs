//! Scope validation and streaming live in the MCP facade. Filesystem evidence
//! belongs to maint-observe; this module cannot issue mutation requests.
mod blocks;
mod git;
mod page;
mod selection;
mod store;
use super::{DispatchErr, McpExposureContext};
use maint_core::ExecutionContext;
use maint_observe::project_cache::{inspect, observe_selected, validated_root};
use maint_protocol::mcp_contract::project_cache::{CacheMode, parse};
use serde_json::Value;
use std::{path::Path, sync::Arc, time::Instant};

fn invalid(message: &str) -> DispatchErr {
    DispatchErr::Protocol(-32602, message.to_owned())
}

pub(super) fn run(
    args: &Value,
    home: &Path,
    output: &Path,
    access: &McpExposureContext,
    exec: &mut ExecutionContext<'_>,
) -> Result<Value, DispatchErr> {
    let req = parse(args).map_err(|e| invalid(&e))?;
    exec.check_cancelled("project_caches")?;
    let config = maint_core::config_plane::global_config_plane_pool().snapshot_for(home)?;
    if config.loaded_from_lkg {
        return Err(DispatchErr::Protocol(
            -32603,
            "current project cache policy unavailable".into(),
        ));
    }
    let policy = &config.policy;
    if req.mode != CacheMode::Rules && req.roots.iter().any(|&i| i >= policy.code_roots.len()) {
        return Err(invalid("select configured code_roots indices"));
    }
    if args["target"] == "git_repositories" {
        return git::run(&req, &config, exec);
    }
    if !req.extended {
        let report = inspect(policy, req.roots[0], req.limit, exec)?;
        let page = maint_core::to_json_value(report)?;
        blocks::emit(exec, &page, req.chunk_size)?;
        return Ok(page);
    }
    let cfg = policy
        .project_cache_probe
        .as_ref()
        .ok_or_else(|| invalid("project_cache_probe is not configured"))?;
    let selected = selection::mask(cfg, &req.rules)?;
    if req.mode == CacheMode::Rules {
        return selection::describe(cfg, selected, exec, blocks::chunk(&req));
    }
    let mut scopes = Vec::with_capacity(req.roots.len());
    for &index in &req.roots {
        let root = validated_root(policy, index, exec)?;
        scopes.push(store::Scope {
            home: home.into(),
            output: output.into(),
            access: *access,
            policy: Arc::clone(&config.fingerprints.core),
            budget: policy.resource_gc,
            rules: selected,
            root,
            index,
        });
    }
    let mut pages = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let start = Instant::now();
        exec.check_cancelled("project_caches")?;
        if req.mode == CacheMode::Stateless {
            let page = selection::stateless(&req, policy, &scope, cfg.snapshot_rows, exec, start)?;
            blocks::emit(exec, &page, Some(blocks::chunk(&req)))?;
            if !req.batch {
                return Ok(page);
            }
            pages.push(page);
            continue;
        }
        let previous = req.after.map(|id| store::lookup(&scope, id)).transpose()?;
        let (current, source) = if let Some((id, _)) = req.cursor {
            (store::lookup(&scope, id)?, "page")
        } else if req.mode == CacheMode::Reuse
            && let Some(hit) = store::reuse(&scope, policy, exec)?
        {
            hit
        } else {
            let (report, watch) = observe_selected(
                policy,
                scope.index,
                cfg.snapshot_rows,
                exec,
                req.mode == CacheMode::Reuse,
                scope.rules,
            )?;
            (
                store::publish(
                    scope,
                    report,
                    watch,
                    start + std::time::Duration::from_millis(cfg.watch_ttl_ms),
                ),
                "scan",
            )
        };
        let page = page::render(&req, &current, previous.as_deref(), source, start)?;
        blocks::emit(exec, &page, req.chunk_size)?;
        if !req.batch {
            return Ok(page);
        }
        pages.push(page);
    }
    let mut result = Value::Object(Default::default());
    result["readOnly"] = true.into();
    result["complete"] = pages.iter().all(|p| p["complete"] == true).into();
    result["results"] = Value::Array(pages);
    Ok(result)
}
