use super::framing::{flush_stdio, write_progress_notif};
use maint_core::{MaintError, StreamFrameKind, StreamSink};
use serde_json::Value;
use std::io::{BufWriter, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Real-time `StreamSink` bridging kernel scan/remediate progress into MCP `notifications/progress` frames.
pub(super) struct McpStdioProgressSink {
    pub(super) op_id: String,
    pub(super) trace_id: String,
    pub(super) seq: u64,
    pub(super) emitted_any: bool,
    pub(super) progress_token: Option<Value>,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) out: Arc<Mutex<BufWriter<Stdout>>>,
}

impl McpStdioProgressSink {
    pub(super) fn new(
        op_id: String,
        trace_id: String,
        progress_token: Option<Value>,
        cancel: Arc<AtomicBool>,
        out: Arc<Mutex<BufWriter<Stdout>>>,
    ) -> Self {
        Self {
            op_id,
            trace_id,
            seq: 0,
            emitted_any: false,
            progress_token,
            cancel,
            out,
        }
    }
}

impl StreamSink for McpStdioProgressSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn should_cancel(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || maint_ops::services::stop_requested()
    }

    fn emit_frame_value(
        &mut self,
        kind: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        if self.progress_token.is_none() {
            return Ok(());
        }
        let seq = self.next_seq();
        let Some(ref tok) = self.progress_token else {
            return Ok(());
        };
        let msg_borrowed = payload.get("message").and_then(Value::as_str);
        let msg_owned;
        let msg = if let Some(m) = msg_borrowed {
            m
        } else {
            msg_owned = format!("{kind:?} trace={}", self.trace_id);
            &msg_owned
        };
        let prog = payload
            .get("progress")
            .and_then(Value::as_u64)
            .unwrap_or(seq);
        let total = payload.get("total").and_then(Value::as_u64);
        let stream_meta = if payload.get("maint.stream.v1").is_some() {
            Some(payload.clone())
        } else if matches!(
            payload.get("kind").and_then(Value::as_str),
            Some("meta" | "rows" | "summary")
        ) {
            let mut wrap = serde_json::Map::new();
            wrap.insert("maint.stream.v1".to_owned(), payload.clone());
            Some(Value::Object(wrap))
        } else {
            None
        };
        write_progress_notif(&self.out, tok, prog, total, msg, stream_meta.as_ref()).map_err(
            |source| MaintError::IoPath {
                path: std::path::PathBuf::from("stdout"),
                source,
            },
        )?;
        self.emitted_any = true;
        let _ = flush_stdio(&self.out);
        Ok(())
    }
}
