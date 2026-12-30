//! A closed set of read-only operations. Each operation is its own step ID.
use super::{DispatchErr, McpExposureContext, McpExposureProfile, serialize_tool_result};
use maint_core::{ExecutionContext, probes::Probe, stream::StreamFrameKind};
use serde::Serialize;
use serde_json::Value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

use maint_core::probes::{INTERVAL_MS, MAX_SAMPLES};
const CANCEL_POLL: Duration = Duration::from_millis(10);
const OPS: [&str; 3] = ["collect", "config.generations", "capabilities"];

pub(super) fn permits_sampling(ctx: &McpExposureContext) -> bool {
    ctx.sampling_allowed
        && ctx.expose_mutations
        && ctx.profile != McpExposureProfile::Core
        && ctx.workspace_role == maint_core::WorkspaceRoleScope::Full
}

pub(super) fn capabilities(
    ctx: &McpExposureContext,
    exec: &ExecutionContext<'_>,
) -> maint_core::Result<Value> {
    let profile = match ctx.profile {
        McpExposureProfile::Core => "core",
        McpExposureProfile::Standard => "standard",
        McpExposureProfile::Full => "full",
    };
    maint_observe::facade::collect::capabilities(
        profile,
        ctx.workspace_role.as_str(),
        true,
        ctx.telemetry_enabled && exec.exposure.telemetry_enabled,
        permits_sampling(ctx),
    )
}

pub(super) struct Step {
    op: &'static str,
    after: Option<usize>,
    probes: Vec<Probe>,
    samples: u64,
    interval: Duration,
}

fn invalid() -> (i64, String) {
    (
        -32602,
        "invalid workflow selection, dependency or sampling budget".into(),
    )
}

pub(super) fn plan(args: &Value) -> Result<Vec<Step>, (i64, String)> {
    if args["action"] != "workflow" || args.as_object().is_none_or(|o| o.len() != 2) {
        return Err(invalid());
    }
    let items = args["steps"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= OPS.len())
        .ok_or_else(invalid)?;
    let mut steps: Vec<Step> = Vec::with_capacity(items.len());
    for item in items {
        let op = OPS
            .into_iter()
            .find(|&n| item["op"] == n)
            .ok_or_else(invalid)?;
        if steps.iter().any(|s| s.op == op) {
            return Err(invalid());
        }
        let after = item
            .get("after")
            .map(|dep| steps.iter().position(|s| dep == s.op).ok_or_else(invalid))
            .transpose()?;
        let obj = item.as_object().ok_or_else(invalid)?;
        if obj.keys().any(|k| {
            !matches!(k.as_str(), "op" | "after")
                && (op != "collect" || !matches!(k.as_str(), "probes" | "samples" | "intervalMs"))
        }) {
            return Err(invalid());
        }
        let probes = if op == "collect" {
            maint_protocol::mcp_contract::parse_probes(&item["probes"]).map_err(|_| invalid())?
        } else {
            Vec::new()
        };
        let samples = item
            .get("samples")
            .map_or(Some(1), Value::as_u64)
            .filter(|n| (1..=MAX_SAMPLES).contains(n))
            .ok_or_else(invalid)?;
        let interval = match (samples, item.get("intervalMs")) {
            (1, None) => Duration::ZERO,
            (2.., Some(v)) => Duration::from_millis(
                v.as_u64()
                    .filter(|ms| INTERVAL_MS.contains(ms))
                    .ok_or_else(invalid)?,
            ),
            _ => return Err(invalid()),
        };
        steps.push(Step {
            op,
            after,
            probes,
            samples,
            interval,
        });
    }
    Ok(steps)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Generations {
    core: String,
    network: String,
    observability: String,
    catalog_overrides: String,
}

// Same source as config.inventory, without loading every target or forwarding paths.
fn generations(main: &Path) -> Option<Value> {
    let snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main)
        .ok()?;
    if snap.loaded_from_lkg {
        return None;
    }
    let g = snap.generations;
    maint_core::to_json_value(Generations {
        core: g.core.to_string(),
        network: g.network.to_string(),
        observability: g.observability.to_string(),
        catalog_overrides: g.catalog_overrides.to_string(),
    })
    .ok()
}

#[derive(Serialize)]
struct Progress {
    op: &'static str,
    status: &'static str,
}
#[derive(Serialize)]
struct Summary {
    ok: bool,
}
#[derive(Serialize)]
struct Row {
    op: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultSet {
    ok: bool,
    schema_version: &'static str,
    results: Vec<Row>,
}

fn sample(
    step: &Step,
    main: &Path,
    out: &Path,
    ctx: &McpExposureContext,
    exec: &mut ExecutionContext<'_>,
) -> Result<Row, DispatchErr> {
    let mut samples = Vec::with_capacity(step.samples as usize);
    let mut success = true;
    let mut due = Instant::now();
    let needs_telemetry = step
        .probes
        .iter()
        .any(|p| matches!(p, Probe::LogsHealth | Probe::Digest));
    for _ in 0..step.samples {
        while let Some(left) = due.checked_duration_since(Instant::now()) {
            exec.check_cancelled("workflow")?;
            std::thread::sleep(left.min(CANCEL_POLL));
        }
        due = Instant::now() + step.interval;
        let live = needs_telemetry
            && ctx.telemetry_enabled
            && (step.samples == 1
                || super::compute_exposure_context(main, Some(ctx.profile)).telemetry_enabled);
        let data = maint_observe::facade::collect::collect(&step.probes, main, out, exec, live)?;
        success &= data["ok"] == true;
        exec.emit_value(StreamFrameKind::Item, &data)?;
        samples.push(data);
    }
    Ok(Row {
        op: step.op,
        status: if success { "ok" } else { "partial" },
        data: Some(Value::Array(samples)),
    })
}

pub(super) fn run(
    args: &Value,
    main: &Path,
    out: &Path,
    ctx: &McpExposureContext,
    exec: &mut ExecutionContext<'_>,
) -> Result<Value, DispatchErr> {
    let steps = plan(args).map_err(|(c, m)| DispatchErr::Protocol(c, m))?;
    if steps.iter().any(|s| s.samples > 1) && !exec.has_sink() {
        return Err(DispatchErr::Protocol(
            -32602,
            "multiple samples require a workflow task".into(),
        ));
    }
    exec.check_cancelled("workflow")?;
    std::thread::scope(|scope| {
        // Only independent config reads can overlap collection. Dependent steps
        // must wait for their validated predecessor to succeed.
        let parallel = steps.iter().any(|s| s.op == "collect" && s.after.is_none())
            && steps
                .iter()
                .any(|s| s.op == "config.generations" && s.after.is_none());
        let mut job = if parallel {
            std::thread::Builder::new()
                .name("maint-generations".into())
                .spawn_scoped(scope, || generations(main))
                .ok()
        } else {
            None
        };
        // Start sampling while the independent config projection is running
        // even when config is first in the requested result order.
        let mut ready = if job.is_some() {
            steps
                .iter()
                .find(|s| s.op == "collect")
                .map(|s| sample(s, main, out, ctx, exec))
                .transpose()?
        } else {
            None
        };
        let mut results: Vec<Row> = Vec::with_capacity(steps.len());
        for step in &steps {
            exec.check_cancelled("workflow")?;
            let op = step.op;
            let row = if step
                .after
                .is_some_and(|i| results.get(i).is_none_or(|r| r.status != "ok"))
            {
                Row {
                    op,
                    status: "skipped",
                    data: None,
                }
            } else if op == "collect" {
                match ready.take() {
                    Some(row) => row,
                    None => sample(step, main, out, ctx, exec)?,
                }
            } else {
                let data = if op == "capabilities" {
                    Some(capabilities(ctx, exec)?)
                } else if let Some(worker) = job.take() {
                    worker.join().ok().flatten()
                } else {
                    generations(main)
                };
                Row {
                    op,
                    status: if data.is_some() { "ok" } else { "unavailable" },
                    data,
                }
            };
            if exec.has_sink() {
                exec.emit_value(
                    StreamFrameKind::Progress,
                    &maint_core::to_json_value(Progress {
                        op: row.op,
                        status: row.status,
                    })?,
                )?;
            }
            results.push(row);
        }
        exec.check_cancelled("workflow")?;
        let ok = results.iter().all(|r| r.status == "ok");
        if exec.has_sink() {
            exec.emit_value(
                StreamFrameKind::Summary,
                &maint_core::to_json_value(Summary { ok })?,
            )?;
        }
        serialize_tool_result(ResultSet {
            ok,
            schema_version: "maint.workflow.v1",
            results,
        })
    })
}
