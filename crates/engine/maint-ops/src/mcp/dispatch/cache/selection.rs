//! Read-only rule discovery and process-independent page cursors.
use super::{
    DispatchErr, blocks, invalid, page,
    store::{Scope, Snapshot},
};
use maint_core::{
    ExecutionContext, Policy, config::policy::project_cache::ProjectCacheProbe, sync::Sha256Writer,
};
use maint_protocol::mcp_contract::project_cache::Request;
use serde_json::Value;
use std::time::Instant;

pub(super) fn mask(cfg: &ProjectCacheProbe, ids: &[&str]) -> Result<u64, DispatchErr> {
    if ids.is_empty() {
        return Ok(u64::MAX);
    }
    let mut mask = 0;
    for id in ids {
        let index = cfg
            .rules
            .iter()
            .position(|r| r.id == *id)
            .ok_or_else(|| invalid("unknown rule id"))?;
        mask |= 1u64 << index;
    }
    Ok(mask)
}
pub(super) fn describe(
    cfg: &ProjectCacheProbe,
    selected: u64,
    exec: &mut ExecutionContext<'_>,
    size: usize,
) -> Result<Value, DispatchErr> {
    let mut p = Value::Object(Default::default());
    p["source"] = "rules".into();
    p["readOnly"] = true.into();
    p["complete"] = true.into();
    let rows = cfg
        .rules
        .iter()
        .enumerate()
        .filter(|(i, _)| selected & (1 << i) != 0)
        .map(|(_, rule)| maint_core::to_json_value(rule))
        .collect::<Result<Vec<_>, _>>()?;
    p["rowCount"] = rows.len().into();
    p["items"] = Value::Array(rows);
    blocks::emit(exec, &p, Some(size))?;
    Ok(p)
}

pub(super) fn stateless(
    req: &Request<'_>,
    policy: &Policy,
    scope: &Scope,
    limit: usize,
    exec: &ExecutionContext<'_>,
    start: Instant,
) -> Result<Value, DispatchErr> {
    let (report, _) =
        super::observe_selected(policy, scope.index, limit, exec, false, scope.rules)?;
    let mut writer = Sha256Writer::new();
    serde_json::to_writer(
        &mut writer,
        &(
            scope.policy.as_ref(),
            scope.index,
            scope.rules,
            report.eligible_count,
            &report.skipped,
            &report.items,
        ),
    )?;
    let digest = writer.finalize_hex();
    let id = &digest[..32];
    if req
        .cursor
        .is_some_and(|(given, _)| !report.complete || given != id)
    {
        return Err(invalid("changed cache inventory; restart from first page"));
    }
    let view = Snapshot {
        id: id.to_owned(),
        report,
        created: Instant::now(),
    };
    let mut result = page::render(req, &view, None, "stateless", start)?;
    if view.report.complete {
        result["digest"] = id.into();
    }
    Ok(result)
}
