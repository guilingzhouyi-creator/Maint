//! Deterministic full and delta pages; compact rows share a per-page evidence table.
use super::{DispatchErr, invalid, store::Snapshot};
use maint_core::FastHashMap;
use maint_observe::project_cache::Candidate;
use maint_protocol::mcp_contract::project_cache::{CacheMode, Request};
use serde::Serialize;
use serde_json::Value;
use std::time::Instant;

const PAGE_BYTES: usize = 192 * 1024;
const COLUMNS: [&str; 8] = [
    "op",
    "path",
    "ruleId",
    "logicalBytes",
    "uniqueBytes",
    "files",
    "idleDays",
    "marker",
];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata<'a> {
    read_only: bool,
    root_index: usize,
    source: &'static str,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    stopped_by: Option<&'static str>,
    entries_visited: usize,
    directories_read: usize,
    budget_bytes: usize,
    matched_projects: usize,
    eligible_count: usize,
    truncated: bool,
    skipped: &'a maint_observe::project_cache::Skipped,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_age_ms: Option<u64>,
    scan_micros: u64,
}

fn changes<'a>(now: &'a Snapshot, previous: &'a Snapshot) -> Vec<(&'static str, &'a Candidate)> {
    let mut old: FastHashMap<_, _> = previous.report.items.iter().map(|v| (&v.path, v)).collect();
    let mut changes = Vec::new();
    for item in &now.report.items {
        if !old
            .remove(&item.path)
            .is_some_and(|v| item.same_evidence(v))
        {
            changes.push(("upsert", item));
        }
    }
    for item in &previous.report.items {
        if old.contains_key(&item.path) {
            changes.push(("remove", item));
        }
    }
    changes
}

pub(super) fn render(
    req: &Request<'_>,
    current: &Snapshot,
    previous: Option<&Snapshot>,
    source: &'static str,
    started: Instant,
) -> Result<Value, DispatchErr> {
    let r = &current.report;
    if previous.is_some_and(|p| p.report.truncated || r.truncated || !r.complete) {
        return Err(invalid("delta requires two complete untruncated snapshots"));
    }
    let scanned = matches!(source, "scan" | "refresh" | "stateless");
    let mut result = maint_core::to_json_value(Metadata {
        read_only: true,
        root_index: r.root_index,
        source,
        complete: r.complete,
        stopped_by: r.stopped_by,
        entries_visited: if scanned { r.entries_visited } else { 0 },
        directories_read: if scanned { r.directories_read } else { 0 },
        budget_bytes: if scanned { r.budget_bytes } else { 0 },
        matched_projects: r.matched_projects,
        eligible_count: r.eligible_count,
        truncated: r.truncated,
        skipped: &r.skipped,
        snapshot_id: (r.complete && req.mode != CacheMode::Stateless)
            .then_some(current.id.as_str()),
        snapshot_age_ms: (req.mode != CacheMode::Stateless)
            .then(|| current.created.elapsed().as_millis() as u64),
        scan_micros: r.elapsed_micros,
    })?;
    let offset = req.cursor.map_or(0, |(_, n)| n);
    let diff = previous.map(|old| changes(current, old));
    let total = diff.as_ref().map_or(r.items.len(), Vec::len);
    if offset > 0 && offset >= total {
        return Err(invalid("cursor outside result"));
    }
    if let Some(old) = previous {
        result["afterSnapshot"] = old.id.clone().into();
        result["changeCount"] = total.into();
    }
    let mut items = Vec::new();
    let mut evidence = Value::Object(Default::default());
    let mut used = 0;
    for i in offset..total.min(offset + req.limit) {
        let (op, item) = match &diff {
            Some(rows) => rows[i],
            None => ("item", &r.items[i]),
        };
        // Escape expansion of trusted leaf names and paths is at most 2x (controls rejected).
        let cost = 256
            + 2 * (item.path.len()
                + item.rule_id.len()
                + item.marker.len()
                + item.evidence_files.iter().map(String::len).sum::<usize>());
        if used + cost > PAGE_BYTES {
            break;
        }
        used += cost;
        let row = if req.columnar {
            if op != "remove" && evidence.get(&item.rule_id).is_none() {
                evidence[&item.rule_id] = maint_core::to_json_value(&item.evidence_files)?;
            }
            if op == "remove" {
                maint_core::to_json_value((op, &item.path, &item.rule_id, (), (), (), (), ()))?
            } else {
                maint_core::to_json_value((
                    op,
                    &item.path,
                    &item.rule_id,
                    item.logical_bytes,
                    item.unique_bytes,
                    item.files,
                    item.idle_days,
                    &item.marker,
                ))?
            }
        } else if op == "remove" {
            let mut v = Value::Object(Default::default());
            v["op"] = op.into();
            v["path"] = item.path.clone().into();
            v["ruleId"] = item.rule_id.clone().into();
            v
        } else {
            let mut v = maint_core::to_json_value(item)?;
            if diff.is_some() {
                v["op"] = op.into();
            }
            v
        };
        items.push(row);
    }
    let next = offset + items.len();
    if next < total && r.complete {
        let mut cursor = format!("{}.{next}", current.id);
        if let Some(old) = previous {
            cursor.push('.');
            cursor.push_str(&old.id);
        }
        result["nextCursor"] = cursor.into();
    }
    result["truncated"] = (r.truncated || next < total).into();
    result["windowTruncated"] = r.truncated.into();
    if req.columnar {
        result["columns"] = maint_core::to_json_value(COLUMNS)?;
        result["evidenceByRule"] = evidence;
    }
    result["items"] = Value::Array(items);
    result["elapsedMicros"] = (started.elapsed().as_micros() as u64).into();
    Ok(result)
}
