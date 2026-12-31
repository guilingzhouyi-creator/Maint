//! Scope validation and streaming live in the MCP facade. Filesystem evidence
//! belongs to maint-observe; this module cannot issue mutation requests.
mod blocks;
mod git;
mod page;
mod store;
use super::{DispatchErr, McpExposureContext};
use maint_core::{ExecutionContext, stream::StreamFrameKind};
use maint_observe::project_cache::{inspect, observe, validated_root};
use maint_protocol::mcp_contract::project_cache::parse;
use serde_json::Value;
use std::{path::Path, sync::Arc, time::Instant};

fn invalid(message: &str) -> DispatchErr {
    DispatchErr::Protocol(-32602, message.to_owned())
}

fn stream(exec: &mut ExecutionContext<'_>, page: &Value) -> Result<(), DispatchErr> {
    if !exec.has_sink() {
        return Ok(());
    }
    let mut header = Value::Object(Default::default());
    header["kind"] = "meta".into();
    for k in [
        "rootIndex",
        "source",
        "columns",
        "evidenceByRule",
        "snapshotId",
        "afterSnapshot",
        "complete",
    ] {
        if let Some(v) = page.get(k) {
            header[k] = v.clone();
        }
    }
    exec.emit_value(StreamFrameKind::Meta, &header)?;
    if let Some(rows) = page["items"].as_array() {
        for row in rows {
            exec.check_cancelled("project_caches")?;
            exec.emit_value(StreamFrameKind::Item, row)?;
        }
    }
    let mut summary = Value::Object(Default::default());
    summary["kind"] = "summary".into();
    for k in [
        "rootIndex",
        "eligibleCount",
        "truncated",
        "windowTruncated",
        "changeCount",
        "nextCursor",
        "stoppedBy",
    ] {
        if let Some(v) = page.get(k) {
            summary[k] = v.clone();
        }
    }
    exec.emit_value(StreamFrameKind::Summary, &summary)?;
    Ok(())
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
    if req.roots.iter().any(|&i| i >= policy.code_roots.len()) {
        return Err(invalid("select configured code_roots indices"));
    }
    if args["target"] == "git_repositories" {
        return git::run(&req, &config, exec);
    }
    if !req.extended {
        let report = inspect(policy, req.roots[0], req.limit, exec)?;
        let page = maint_core::to_json_value(report)?;
        if let Some(size) = req.chunk_size {
            blocks::emit(exec, &page, size)?;
        } else {
            stream(exec, &page)?;
        }
        return Ok(page);
    }
    let cfg = policy
        .project_cache_probe
        .as_ref()
        .ok_or_else(|| invalid("project_cache_probe is not configured"))?;
    let mut scopes = Vec::with_capacity(req.roots.len());
    for &index in &req.roots {
        let root = validated_root(policy, index, exec)?;
        scopes.push(store::Scope {
            home: home.into(),
            output: output.into(),
            access: *access,
            policy: Arc::clone(&config.fingerprints.core),
            budget: policy.resource_gc,
            root,
            index,
        });
    }
    let mut pages = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let start = Instant::now();
        exec.check_cancelled("project_caches")?;
        let previous = req.after.map(|id| store::lookup(&scope, id)).transpose()?;
        let (current, source) = if let Some((id, _)) = req.cursor {
            (store::lookup(&scope, id)?, "page")
        } else if req.reuse
            && let Some(hit) = store::reuse(&scope, policy, exec)?
        {
            hit
        } else {
            let (report, watch) = observe(policy, scope.index, cfg.snapshot_rows, exec, req.reuse)?;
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
        if let Some(size) = req.chunk_size {
            blocks::emit(exec, &page, size)?;
        } else {
            stream(exec, &page)?;
        }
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
