//! Compact, bounded log views. Keep exact instants until the final projection.
use maint_core::{SymId, UtcTimestamp};
use std::collections::VecDeque;

const RECENT_LIMIT: usize = 25;
const MESSAGE_CHARS: usize = 260;

pub(super) fn display_time(ts: UtcTimestamp) -> Box<str> {
    ts.format_iso_nanos_z_stack(&mut [0; 30]).into()
}

pub(super) struct LastCompSlot {
    pub ts: UtcTimestamp,
    pub event: SymId,
    pub level: SymId,
    pub domain: SymId,
    pub op_id: String,
    pub source_scope: SymId,
    pub msg: String,
}

pub(super) struct WarnErrSlot {
    pub ts: UtcTimestamp,
    pub level: SymId,
    pub domain: SymId,
    pub component: SymId,
    pub event: SymId,
    pub op_id: String,
    pub suppressed_count: Option<u64>,
    pub source_scope: SymId,
    pub message: String,
}

#[derive(Default)]
pub(super) struct RecentWarnings(VecDeque<WarnErrSlot>);

impl RecentWarnings {
    /// Newest first. On ties the last encountered record wins, preserving
    /// legacy ordering for second- and millisecond-precision archives.
    pub(super) fn record(&mut self, mut row: WarnErrSlot, op_id: &str, message: &str) {
        if self.0.len() == RECENT_LIMIT {
            if self.0.back().is_some_and(|old| old.ts > row.ts) {
                return;
            }
            if let Some(old) = self.0.pop_back() {
                row.op_id = old.op_id;
                row.message = old.message;
            }
        }
        op_id.clone_into(&mut row.op_id);
        if message.len() <= MESSAGE_CHARS {
            message.clone_into(&mut row.message);
        } else {
            row.message = super::analytics::truncate_chars(message, MESSAGE_CHARS);
        }
        if self.0.front().is_none_or(|newest| newest.ts <= row.ts) {
            self.0.push_front(row);
        } else {
            let index = self.0.partition_point(|other| other.ts > row.ts);
            self.0.insert(index, row);
        }
    }

    pub(super) fn into_sorted(self) -> VecDeque<WarnErrSlot> {
        self.0
    }
}
