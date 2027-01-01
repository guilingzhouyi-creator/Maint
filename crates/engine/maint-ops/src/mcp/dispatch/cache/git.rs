//! Repository pages are revalidated by content, never persisted or resumed by offset alone.
use super::{DispatchErr, invalid};
use maint_core::{
    ExecutionContext, config_plane::ConfigPlaneSnapshot, sync::Sha256Writer, to_json_value,
};
use maint_observe::git_inventory::{Branch, inspect};
use maint_protocol::mcp_contract::project_cache::Request;
use serde_json::Value;
use std::time::Instant;

const COLUMNS: [&str; 14] = [
    "repo",
    "name",
    "kind",
    "relation",
    "upstream",
    "tip",
    "tipDays",
    "activityDays",
    "worktree",
    "primary",
    "state",
    "review",
    "cacheUnits",
    "cacheBytes",
];
const PAGE_BYTES: usize = 256 * 1024;

fn row(b: &Branch, columnar: bool) -> Result<Value, DispatchErr> {
    if !columnar {
        return Ok(to_json_value(b)?);
    }
    Ok(to_json_value((
        b.repo,
        &b.name,
        b.kind,
        b.relation,
        b.upstream,
        &b.tip,
        b.tip_days,
        b.activity_days,
        &b.worktree,
        b.primary,
        b.state,
        b.review,
        b.cache_units,
        b.cache_bytes,
    ))?)
}

pub(super) fn run(
    req: &Request<'_>,
    config: &ConfigPlaneSnapshot,
    exec: &mut ExecutionContext<'_>,
) -> Result<Value, DispatchErr> {
    let started = Instant::now();
    let index = req.roots[0];
    let Some(cfg) = &config.policy.git_probe else {
        return Err(invalid("git_probe is not configured"));
    };
    if !cfg.root_indices.contains(&index)
        || req.include_caches && config.policy.project_cache_probe.is_none()
    {
        return Err(invalid(
            "unapproved repository root or missing cache configuration",
        ));
    }
    let inv = inspect(&config.policy, index, req.include_caches, exec)?;
    let mut hash = Sha256Writer::new();
    serde_json::to_writer(
        &mut hash,
        &(
            config.fingerprints.core.as_ref(),
            index,
            req.include_caches,
            &inv.repositories,
            &inv.items,
            inv.cache_complete,
        ),
    )?;
    let digest = hash.finalize_hex();
    let id = &digest[..32];
    let complete = inv.stopped_by.is_none() && inv.cache_complete != Some(false);
    let offset = if let Some((prev, offset)) = req.cursor {
        if !complete || id != prev || offset >= inv.items.len() {
            return Err(invalid(
                "inventory changed or cursor invalid; restart from first page",
            ));
        }
        offset
    } else {
        0
    };
    let mut rows = Vec::new();
    let mut spent = 0;
    for b in inv.items.iter().skip(offset).take(req.limit) {
        let cost = 512
            + 2 * (b.name.as_ref().map_or(0, String::len)
                + b.worktree.as_ref().map_or(0, String::len));
        if spent + cost > PAGE_BYTES {
            break;
        }
        spent += cost;
        rows.push(row(b, req.columnar)?);
    }
    let next = offset + rows.len();
    let mut page = Value::Object(Default::default());
    page["readOnly"] = true.into();
    page["rootIndex"] = index.into();
    if let Some(gc) = config.policy.resource_gc {
        let resources = &mut page["resources"];
        resources["snapshotBudgetKiB"] = gc.snapshot_budget_kib.into();
        resources["governorAutoTrigger"] = config.policy.autogc.governor_auto_trigger.into();
        resources["gitGcEnabled"] = config.policy.autogc.git_gc.enabled.into();
        if let maint_core::PortOutcome::Ok(sample) = maint_core::platform_ports()
            .host_telemetry
            .physical_memory()
        {
            resources["availableBytes"] = sample.available_bytes.into();
            resources["totalBytes"] = sample.total_bytes.into();
            resources["memoryLow"] = gc.memory_low(&sample).into();
        }
    }
    page["complete"] = complete.into();
    page["skippedRepositories"] = inv.skipped.into();
    page["commands"] = inv.commands.into();
    page["entriesVisited"] = inv.entries_visited.into();
    page["repositories"] = to_json_value(&inv.repositories)?;
    page["rowCount"] = inv.items.len().into();
    page["truncated"] = (next < inv.items.len()).into();
    if let Some(reason) = inv.stopped_by {
        page["stoppedBy"] = reason.into();
    }
    if let Some(ok) = inv.cache_complete {
        page["cacheComplete"] = ok.into();
    }
    if req.columnar {
        page["columns"] = to_json_value(COLUMNS)?;
    }
    if complete {
        page["digest"] = id.into();
        if next < inv.items.len() {
            page["nextCursor"] = format!("{id}.{next}").into();
        }
    }
    page["items"] = Value::Array(rows);
    page["elapsedMicros"] = (started.elapsed().as_micros() as u64).into();
    super::blocks::emit(exec, &page, Some(super::blocks::chunk(req)))?;
    Ok(page)
}
