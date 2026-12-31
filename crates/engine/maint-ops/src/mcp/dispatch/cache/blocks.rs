//! Bounded row blocks shared by live stdio progress and async task replay.
use super::DispatchErr;
use maint_core::{ExecutionContext, StreamFrameKind};
use serde_json::Value;

pub(super) fn emit(
    exec: &mut ExecutionContext<'_>,
    page: &Value,
    size: usize,
) -> Result<(), DispatchErr> {
    if !exec.has_sink() {
        return Ok(());
    }
    let Some(rows) = page["items"].as_array() else {
        return Ok(());
    };
    let mut frame = Value::Object(Default::default());
    let header = &mut frame["maint.stream.v1"];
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
    exec.emit_value(StreamFrameKind::Meta, &frame)?;
    for (i, chunk) in rows.chunks(size).enumerate() {
        exec.check_cancelled("inventory")?;
        let mut frame = Value::Object(Default::default());
        let body = &mut frame["maint.stream.v1"];
        body["kind"] = "rows".into();
        body["rootIndex"] = page["rootIndex"].clone();
        body["offset"] = (i * size).into();
        body["items"] = Value::Array(chunk.to_vec());
        exec.emit_value(StreamFrameKind::Item, &frame)?;
    }
    let mut end = Value::Object(Default::default());
    let body = &mut end["maint.stream.v1"];
    body["kind"] = "summary".into();
    for k in [
        "rootIndex",
        "eligibleCount",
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
    exec.emit_value(StreamFrameKind::Summary, &end)?;
    Ok(())
}
