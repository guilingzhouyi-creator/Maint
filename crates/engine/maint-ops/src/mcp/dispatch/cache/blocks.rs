//! Bounded row blocks shared by live stdio progress and async task replay.
use super::DispatchErr;
use maint_core::{ExecutionContext, StreamFrameKind};
use serde_json::Value;

pub(super) fn chunk(req: &maint_protocol::mcp_contract::project_cache::Request<'_>) -> usize {
    req.chunk_size.unwrap_or(32)
}
pub(super) fn emit(
    exec: &mut ExecutionContext<'_>,
    page: &Value,
    size: Option<usize>,
) -> Result<(), DispatchErr> {
    if !exec.has_sink() {
        return Ok(());
    }
    let Some(rows) = page["items"].as_array() else {
        return Ok(());
    };
    let mut header = Value::Object(Default::default());
    header["kind"] = "meta".into();
    for k in [
        "rootIndex",
        "source",
        "snapshotId",
        "afterSnapshot",
        "complete",
        "columns",
        "repositories",
        "resources",
        "cacheComplete",
        "evidenceByRule",
        "digest",
    ] {
        if let Some(v) = page.get(k) {
            header[k] = v.clone();
        }
    }
    exec.emit_value(StreamFrameKind::Meta, &header)?;
    for (i, chunk) in rows.chunks(size.unwrap_or(1)).enumerate() {
        exec.check_cancelled("inventory")?;
        let Some(size) = size else {
            // The original unchunked MCP contract emits one bare item per frame.
            exec.emit_value(StreamFrameKind::Item, &chunk[0])?;
            continue;
        };
        let mut body = Value::Object(Default::default());
        body["kind"] = "rows".into();
        if let Some(root) = page.get("rootIndex") {
            body["rootIndex"] = root.clone();
        }
        body["offset"] = (i * size).into();
        body["items"] = Value::Array(chunk.to_vec());
        exec.emit_value(StreamFrameKind::Item, &body)?;
    }
    let mut body = Value::Object(Default::default());
    body["kind"] = "summary".into();
    for k in [
        "rootIndex",
        "eligibleCount",
        "matchedProjects",
        "scanMicros",
        "complete",
        "skipped",
        "entriesVisited",
        "directoriesRead",
        "budgetBytes",
        "elapsedMicros",
        "source",
        "digest",
        "changeCount",
        "rowCount",
        "nextCursor",
        "truncated",
        "windowTruncated",
        "stoppedBy",
    ] {
        if let Some(v) = page.get(k) {
            body[k] = v.clone();
        }
    }
    body["emitted"] = rows.len().into();
    exec.emit_value(StreamFrameKind::Summary, &body)?;
    Ok(())
}
