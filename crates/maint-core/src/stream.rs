//! Canonical NDJSON/JSONL streaming frame contract (`maint.stream.v1`) and backpressure-aware sink abstraction.

use crate::error::{MaintError, MaintErrorEnvelope, Result};
use crate::math::now_iso_utc;
use crate::redaction::{redact_json_value, redact_text_cow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Schema identifier stamped onto every emitted NDJSON streaming frame.
pub const STREAM_SCHEMA_V1: &str = "maint.stream.v1";

/// Frame discriminant inside [`NdjsonFrameV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamFrameKind {
    Meta,
    Item,
    Progress,
    Summary,
    Error,
}

/// Wire envelope for streaming CLI `--stream`, HTTP chunked NDJSON, and Named Pipe streams.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NdjsonFrameV1<'a, T: Serialize + ?Sized> {
    pub schema: &'static str,
    pub frame: StreamFrameKind,
    pub seq: u64,
    pub ts: &'a str,
    pub op_id: &'a str,
    pub payload: &'a T,
}

/// Owned representation of [`NdjsonFrameV1`] for consumer/test deserialization.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnedNdjsonFrameV1 {
    pub schema: String,
    pub frame: StreamFrameKind,
    pub seq: u64,
    pub ts: String,
    pub op_id: String,
    pub payload: Value,
}

/// Sink trait allowing scanners and pipelines to stream incremental events without transport coupling.
pub trait StreamSink {
    /// Operation identifier correlated across all frames emitted by this pipeline run.
    fn op_id(&self) -> &str;

    /// Allocate the next strictly monotonic 1-based sequence number.
    fn next_seq(&mut self) -> u64;

    /// Emit a single frame payload. Implementations should fail gracefully or flush periodically.
    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()>;

    /// Check cooperative cancellation requested by an upper-layer transport (e.g., MCP `notifications/cancelled`).
    #[inline]
    fn should_cancel(&self) -> bool {
        false
    }
}

/// Serialize a typed payload directly into a [`StreamSink`] using the canonical `maint.stream.v1` envelope.
pub fn emit_typed_frame<S: StreamSink + ?Sized, T: Serialize>(
    sink: &mut S,
    kind: StreamFrameKind,
    payload: &T,
) -> Result<()> {
    let val = serde_json::to_value(payload)?;
    sink.emit_frame_value(kind, &val)
}

/// Format an [`MaintError`] as a redacted error payload and emit it as [`StreamFrameKind::Error`].
pub fn emit_stream_error<S: StreamSink + ?Sized>(sink: &mut S, err: &MaintError) -> Result<()> {
    let mut env = err.to_envelope();
    env.message = redact_text_cow(&env.message).into_owned();
    env.hint = redact_text_cow(&env.hint).into_owned();
    emit_typed_frame(sink, StreamFrameKind::Error, &env)
}

/// Emit a redacted [`MaintErrorEnvelope`] directly onto a [`StreamSink`].
pub fn emit_stream_envelope<S: StreamSink + ?Sized>(
    sink: &mut S,
    mut env: MaintErrorEnvelope,
) -> Result<()> {
    env.message = redact_text_cow(&env.message).into_owned();
    env.hint = redact_text_cow(&env.hint).into_owned();
    emit_typed_frame(sink, StreamFrameKind::Error, &env)
}

/// Format a [`StreamFrameKind`] + JSON payload into a single redacted `maint.stream.v1` NDJSON line (trailing `\n`).
pub fn format_ndjson_frame_redacted(
    kind: StreamFrameKind,
    seq: u64,
    op_id: &str,
    payload: &Value,
    redact: bool,
) -> Result<String> {
    let ts = now_iso_utc();
    let owned_redacted;
    let payload_ref = if redact || kind == StreamFrameKind::Error {
        owned_redacted = {
            let mut v = payload.clone();
            redact_json_value(&mut v);
            v
        };
        &owned_redacted
    } else {
        payload
    };
    let frame = NdjsonFrameV1 {
        schema: STREAM_SCHEMA_V1,
        frame: kind,
        seq,
        ts: &ts,
        op_id,
        payload: payload_ref,
    };
    let mut line = serde_json::to_string(&frame)?;
    line.push('\n');
    Ok(line)
}

/// Streaming NDJSON writer backed by a [`BufWriter`] with throttled flush and optional secret redaction.
pub struct NdjsonWriterSink<W: Write> {
    writer: BufWriter<W>,
    op_id: String,
    seq: u64,
    flush_every_n: u64,
    flush_interval: Duration,
    last_flush: Instant,
    redact_payloads: bool,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl<W: Write> NdjsonWriterSink<W> {
    /// Construct a buffered NDJSON streaming sink wrapping `inner`.
    #[must_use]
    pub fn new(inner: W, op_id: impl Into<String>) -> Self {
        Self {
            writer: BufWriter::with_capacity(16 * 1024, inner),
            op_id: op_id.into(),
            seq: 0,
            flush_every_n: 8,
            flush_interval: Duration::from_millis(75),
            last_flush: Instant::now(),
            redact_payloads: true,
            cancel_flag: None,
        }
    }

    /// Attach an external cooperative cancellation flag (for example from MCP or daemon shutdown).
    #[must_use]
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }

    /// Configure whether non-error payloads pass through [`redact_json_value`] before serialization.
    #[must_use]
    pub fn with_redaction(mut self, enabled: bool) -> Self {
        self.redact_payloads = enabled;
        self
    }

    /// Configure flush cadence (`flush_every_n` items and max interval between flushes).
    #[must_use]
    pub fn with_flush_cadence(mut self, every_n: u64, interval: Duration) -> Self {
        self.flush_every_n = every_n.max(1);
        self.flush_interval = interval;
        self
    }

    /// Flush buffered bytes to the underlying writer.
    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        self.last_flush = Instant::now();
        Ok(())
    }

    /// Consume the sink, flushing any pending frames, and return the inner writer.
    pub fn into_inner(mut self) -> Result<W> {
        self.writer.flush()?;
        self.writer
            .into_inner()
            .map_err(|e| MaintError::Io(e.into_error()))
    }
}

impl<W: Write> StreamSink for NdjsonWriterSink<W> {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()> {
        let seq = self.next_seq();
        let line =
            format_ndjson_frame_redacted(kind, seq, &self.op_id, payload, self.redact_payloads)?;
        self.writer.write_all(line.as_bytes())?;
        if matches!(
            kind,
            StreamFrameKind::Meta | StreamFrameKind::Summary | StreamFrameKind::Error
        ) || seq.is_multiple_of(self.flush_every_n)
            || self.last_flush.elapsed() >= self.flush_interval
        {
            self.flush()?;
        }
        Ok(())
    }

    fn should_cancel(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }
}

/// No-op stream sink for non-streaming batch execution paths.
#[derive(Debug, Default)]
pub struct NoopStreamSink {
    op_id: String,
    seq: u64,
}

impl NoopStreamSink {
    #[must_use]
    pub fn new(op_id: impl Into<String>) -> Self {
        Self {
            op_id: op_id.into(),
            seq: 0,
        }
    }
}

impl StreamSink for NoopStreamSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(&mut self, _kind: StreamFrameKind, _payload: &Value) -> Result<()> {
        let _ = self.next_seq();
        Ok(())
    }
}

/// In-memory frame collector for unit tests and HTTP/MCP progress bridging.
#[derive(Debug, Default)]
pub struct VecStreamSink {
    pub frames: Vec<OwnedNdjsonFrameV1>,
    op_id: String,
    seq: u64,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl VecStreamSink {
    #[must_use]
    pub fn new(op_id: impl Into<String>) -> Self {
        Self {
            frames: Vec::new(),
            op_id: op_id.into(),
            seq: 0,
            cancel_flag: None,
        }
    }

    #[must_use]
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }
}

impl StreamSink for VecStreamSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()> {
        let seq = self.next_seq();
        let mut clean = payload.clone();
        redact_json_value(&mut clean);
        self.frames.push(OwnedNdjsonFrameV1 {
            schema: STREAM_SCHEMA_V1.to_owned(),
            frame: kind,
            seq,
            ts: now_iso_utc(),
            op_id: self.op_id.clone(),
            payload: clean,
        });
        Ok(())
    }

    fn should_cancel(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ndjson_writer_sink_streams_valid_frames_and_redacts_secrets() {
        let sink = NdjsonWriterSink::new(Vec::<u8>::new(), "op-test-1");
        let mut sink = sink;
        assert!(!sink.should_cancel());
        assert!(sink
            .emit_frame_value(StreamFrameKind::Meta, &json!({ "command": "audit" }))
            .is_ok());
        assert!(sink
            .emit_frame_value(
                StreamFrameKind::Item,
                &json!({ "note": "Authorization: Bearer super_secret_tok_123456" })
            )
            .is_ok());
        assert!(sink
            .emit_frame_value(StreamFrameKind::Summary, &json!({ "ok": true, "count": 1 }))
            .is_ok());
        let bytes = sink.into_inner().unwrap_or_default();
        let text = String::from_utf8(bytes).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let parsed0: OwnedNdjsonFrameV1 =
            serde_json::from_str(lines[0]).unwrap_or_else(|e| OwnedNdjsonFrameV1 {
                schema: e.to_string(),
                frame: StreamFrameKind::Error,
                seq: 0,
                ts: String::new(),
                op_id: String::new(),
                payload: Value::Null,
            });
        assert_eq!(parsed0.schema, STREAM_SCHEMA_V1);
        assert_eq!(parsed0.frame, StreamFrameKind::Meta);
        assert_eq!(parsed0.seq, 1);
        assert!(!lines[1].contains("super_secret_tok_123456"));
    }

    #[test]
    fn vec_sink_respects_cancel_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let sink = VecStreamSink::new("op-cancel").with_cancel_flag(Arc::clone(&flag));
        assert!(!sink.should_cancel());
        flag.store(true, Ordering::Release);
        assert!(sink.should_cancel());
    }
}
