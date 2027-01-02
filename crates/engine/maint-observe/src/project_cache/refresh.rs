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
        || units.len() > previous.items.len()
        || units.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Ok(None);
    }
    cfg.validate()?;
    let start = Instant::now();
    let (root, mut walker) = prepare(policy, previous.root_index, cfg, ctx, start)?;
    walker.configure(&root, cfg, false);
    // The caller owns the live watch until we finish validation.
    walker.refreshing = true;
    walker.verify_dirty_alias = !cfg.check_links
        && !maint_core::platform_ports()
            .fs_volume
            .supports_cheap_file_links()
        && cfg.watch_alias_policy
            == maint_core::config::policy::project_cache::WatchAliasPolicy::VerifyDirtyUnit;
    // Snapshot rows are in rank order, while watch IDs are in discovery order.
    // Mark positions once, validating all IDs before touching any affected unit.
    if !walker.charge(previous.items.len()) {
        return Ok(None);
    }
    let mut hits = 0;
    let affected: Vec<bool> = previous
        .items
        .iter()
        .map(|row| {
            let dirty = units.binary_search(&row.unit).is_ok();
            hits += usize::from(dirty);
            dirty
        })
        .collect();
    if hits != units.len() {
        return Ok(None);
    }
    walker.skipped = previous.skipped.clone();
    let now = SystemTime::now();
    let mut items = Vec::with_capacity(previous.items.len());
    let mut reorder = false;
    let mut previous_dirty = false;
    for (item, dirty) in previous.items.iter().zip(affected) {
        if !walker.running() || !walker.charge(item.charge_bytes()) {
            break;
        }
        let value = if dirty {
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
            let Some(total) = walker.measure(&dir, rule, now, rule.partition_dir.is_none()) else {
                continue;
            };
            let mut value = item.clone();
            value.logical_bytes = total.bytes;
            value.unique_bytes = total.unique;
            value.files = total.files;
            value.idle_days = total.days;
            value
        } else {
            item.clone()
        };
        // Removing a row preserves the order of its unchanged neighbors.
        // Only an edge touching a refreshed row can introduce an inversion.
        if !reorder && (dirty || previous_dirty) && items.last().is_some_and(|prev| prev < &value) {
            reorder = true;
        }
        previous_dirty = dirty;
        items.push(value);
    }
    ctx.check_cancelled("project_caches")?;
    if walker.has_alias || !watch.unchanged() {
        return Ok(None);
    }
    let complete = walker.stop.is_none() && walker.skipped.incomplete == 0;
    if !complete {
        return Ok(None);
    }
    if reorder {
        items.sort_unstable_by(|a, b| b.cmp(a));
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
