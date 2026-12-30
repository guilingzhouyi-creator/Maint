//! Pull-only workflow frames. Each task owns a bounded replay window.
use super::{McpExposureContext, TaskRecord, global_task_registry};
use maint_core::stream::{NdjsonFrameV1, STREAM_SCHEMA_V1, StreamFrameKind, StreamSink};
use serde::Serialize;
use serde_json::Value;
use std::{collections::VecDeque, path::Path};

use maint_core::probes::REPLAY_FRAMES as RETAINED;
pub(crate) type Scope<'a> = (&'a Path, &'a Path, &'a McpExposureContext);

impl TaskRecord {
    pub(super) fn visible(&self, scope: Scope<'_>) -> bool {
        self.owner.0 == scope.0
            && self.owner.1 == scope.1
            && self.owner.2.workspace_role == scope.2.workspace_role
            && self.owner.2.profile == scope.2.profile
            && (!self.owner.2.telemetry_enabled || scope.2.telemetry_enabled)
            && (!self.owner.2.expose_mutations || scope.2.expose_mutations)
    }
}

#[derive(Default)]
pub(super) struct Journal {
    seq: u64,
    frames: VecDeque<Value>,
}
pub(super) struct Sink<'a>(pub &'a str, pub u64);
impl StreamSink for Sink<'_> {
    fn op_id(&self) -> &str {
        self.0
    }
    fn next_seq(&mut self) -> u64 {
        self.1 = self.1.saturating_add(1);
        self.1
    }
    fn emit_frame_value(
        &mut self,
        frame: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        let mut map = global_task_registry().tasks.lock().map_err(|_| {
            maint_core::MaintError::InvalidConfig("task registry unavailable".into())
        })?;
        let Some(record) = map.get_mut(self.0).filter(|r| !r.is_terminal()) else {
            return Ok(());
        };
        let Some(journal) = &mut record.journal else {
            return Ok(());
        };
        let seq = self.next_seq();
        let mut buf = [0; 30];
        let ts = maint_core::UtcTimestamp::now().format_iso_nanos_z_stack(&mut buf);
        let value = maint_core::to_json_value(NdjsonFrameV1 {
            schema: STREAM_SCHEMA_V1,
            frame,
            seq,
            ts,
            op_id: self.0,
            payload,
        })?;
        if journal.frames.len() >= RETAINED {
            journal.frames.pop_front();
        }
        journal.frames.push_back(value);
        journal.seq = seq;
        record.last_updated_at = ts.to_owned();
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Page<'a> {
    frames: Vec<&'a Value>,
    next_seq: u64,
    gap: bool,
    has_more: bool,
}

pub(crate) fn page(
    id: &str,
    owner: Scope<'_>,
    after: u64,
    limit: usize,
) -> Result<Value, (i64, String)> {
    let mut map = global_task_registry()
        .tasks
        .lock()
        .map_err(|_| (-32603, "task registry unavailable".into()))?;
    super::McpTaskRegistry::prune_locked(&mut map);
    let record = map
        .get(id)
        .filter(|r| r.visible(owner))
        .ok_or_else(|| (-32602, "unknown task".to_owned()))?;
    let journal = record
        .journal
        .as_ref()
        .filter(|j| after <= j.seq && (1..=RETAINED).contains(&limit))
        .ok_or_else(|| (-32602, "invalid workflow cursor or limit".to_owned()))?;
    let base = journal.seq - journal.frames.len() as u64;
    let start = after.max(base);
    let frames: Vec<_> = journal
        .frames
        .iter()
        .skip((start - base) as usize)
        .take(limit)
        .collect();
    let next_seq = start + frames.len() as u64;
    let mut response = record.to_wire_json();
    response["_meta"]["maint.stream.v1"] = maint_core::to_json_value(Page {
        frames,
        next_seq,
        gap: after < base,
        has_more: next_seq < journal.seq,
    })
    .map_err(|_| (-32603, "frame projection failed".into()))?;
    Ok(response)
}
