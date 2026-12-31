//! An in-place file event may affect one measured unit. Re-evaluate only
//! previously eligible units. Unknown units and topology changes require discovery.
use super::{Report, Watch, prepare};
use maint_core::{ExecutionContext, Policy, error::Result};
use std::{
    path::{Component, Path},
    time::{Instant, SystemTime},
};

pub fn refresh_units(
    policy: &Policy,
    previous: &Report,
    units: &[usize],
    ctx: &ExecutionContext<'_>,
    watch: &mut Watch,
) -> Result<Option<Report>> {
    let Some(cfg) = policy.project_cache_probe.as_ref() else {
        return Ok(None);
    };
    if cfg.check_active
        || !previous.complete
        || previous.truncated
        || units.is_empty()
        || !units.is_sorted()
        || units
            .iter()
            .any(|id| !previous.items.iter().any(|item| item.unit == *id))
    {
        return Ok(None);
    }
    cfg.validate()?;
    let start = Instant::now();
    let (root, mut walker) = prepare(policy, previous.root_index, cfg, ctx, start)?;
    walker.configure(&root, cfg, false);
    walker.skipped = previous.skipped.clone();
    let now = SystemTime::now();
    let mut items = Vec::new();
    for item in &previous.items {
        if !walker.running() || !walker.charge(item.charge_bytes()) {
            break;
        }
        if units.binary_search(&item.unit).is_err() {
            items.push(item.clone());
            continue;
        }
        let Some(rule) = cfg.rules.iter().find(|r| r.id == item.rule_id) else {
            return Ok(None);
        };
        if !Path::new(&item.path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Ok(None);
        }
        let dir = root.join(&item.path);
        if !walker.root_allowed(&dir) {
            return Ok(None);
        }
        if let Some(total) = walker.measure(&dir, rule, now, rule.partition_dir.is_none()) {
            let mut value = item.clone();
            value.logical_bytes = total.bytes;
            value.unique_bytes = total.unique;
            value.files = total.files;
            value.idle_days = total.days;
            items.push(value);
        }
    }
    ctx.check_cancelled("project_caches")?;
    if walker.has_alias || !watch.unchanged() {
        return Ok(None);
    }
    items.sort_unstable_by(|a, b| b.cmp(a));
    let complete = walker.stop.is_none() && walker.skipped.incomplete == 0;
    if !complete {
        return Ok(None);
    }
    Ok(Some(Report {
        read_only: true,
        root_index: previous.root_index,
        complete,
        stopped_by: walker.stop,
        entries_visited: walker.visited,
        directories_read: walker.dirs,
        matched_projects: previous.matched_projects,
        eligible_count: items.len(),
        truncated: false,
        elapsed_micros: start.elapsed().as_micros() as u64,
        budget_bytes: cfg.memory_budget_kib * 1024 - walker.remaining,
        skipped: walker.skipped,
        items,
    }))
}
