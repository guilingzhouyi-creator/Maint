//! Canonical NDJSON/JSONL streaming frame contract (`maint.stream.v1`) and backpressure-aware sink abstraction.

use crate::error::{MaintError, MaintErrorEnvelope, Result};
use crate::redaction::{is_sensitive_json_key, json_bytes_need_dom_redaction, redact_text_cow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::io::{BufWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Canonical `summary` payload emitted at the end of bounded `maint.stream.v1` pages.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamPageSummary<'a> {
    pub ok: bool,
    pub emitted: usize,
    pub has_more: bool,
    pub next_cursor: Option<&'a str>,
}

/// Sink trait allowing scanners and pipelines to stream incremental events without transport coupling.
pub trait StreamSink {
    /// Operation identifier correlated across all frames emitted by this pipeline run.
    fn op_id(&self) -> &str;

    /// Allocate the next strictly monotonic 1-based sequence number.
    fn next_seq(&mut self) -> u64;

    /// Emit a single frame payload. Implementations should fail gracefully or flush periodically.
    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()>;

    /// Return `true` when the sink can directly consume serialized JSON slices without intermediate [`Value`] DOM.
    #[inline]
    fn supports_raw_json(&self) -> bool {
        false
    }

    /// Emit a pre-serialized UTF-8 JSON payload directly without forcing intermediate [`Value`] allocation.
    fn emit_raw_json_slice(&mut self, kind: StreamFrameKind, raw_json: &[u8]) -> Result<()> {
        let val: Value = crate::from_json_bytes(raw_json)?;
        self.emit_frame_value(kind, &val)
    }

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
    if sink.supports_raw_json() {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        serde_json::to_writer(&mut *buf, payload)?;
        return sink.emit_raw_json_slice(kind, &buf);
    }
    let val = crate::to_json_value(payload)?;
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

struct RedactedJsonValue<'a>(&'a Value);

impl Serialize for RedactedJsonValue<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            Value::String(s) => match redact_text_cow(s) {
                Cow::Borrowed(b) => serializer.serialize_str(b),
                Cow::Owned(o) => serializer.serialize_str(&o),
            },
            Value::Array(arr) => {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for item in arr {
                    seq.serialize_element(&RedactedJsonValue(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                use serde::ser::SerializeMap;
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    if is_sensitive_json_key(k)
                        && let Value::String(s) = v
                        && !s.is_empty()
                    {
                        m.serialize_entry(k, "***")?;
                        continue;
                    }
                    m.serialize_entry(k, &RedactedJsonValue(v))?;
                }
                m.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Serialize a JSON page with exactly the same redaction as individual NDJSON
/// frames. Only one temporary item is materialized at a time.
pub fn serialize_redacted_items<S: serde::Serializer, T: Serialize>(
    items: &[T],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(items.len()))?;
    let mut scratch = crate::pool::global_io_buffer_pool().acquire();
    for item in items {
        scratch.clear();
        serde_json::to_writer(&mut *scratch, item).map_err(serde::ser::Error::custom)?;
        if !json_bytes_need_dom_redaction(&scratch)
            && let Ok(raw_val) = crate::from_json_bytes::<&serde_json::value::RawValue>(&scratch)
        {
            seq.serialize_element(raw_val)?;
            continue;
        }
        let value: Value = crate::from_json_bytes(&scratch).map_err(serde::ser::Error::custom)?;
        seq.serialize_element(&RedactedJsonValue(&value))?;
    }
    seq.end()
}

/// Format a [`StreamFrameKind`] + JSON payload into a single redacted `maint.stream.v1` NDJSON line (trailing `\n`).
pub fn format_ndjson_frame_redacted(
    kind: StreamFrameKind,
    seq: u64,
    op_id: &str,
    payload: &Value,
    redact: bool,
) -> Result<String> {
    let mut ts_buf = [0u8; 20];
    let ts = crate::now_iso_utc_stack(&mut ts_buf);
    let mut line = if redact || kind == StreamFrameKind::Error {
        serde_json::to_string(&NdjsonFrameV1 {
            schema: STREAM_SCHEMA_V1,
            frame: kind,
            seq,
            ts,
            op_id,
            payload: &RedactedJsonValue(payload),
        })?
    } else {
        serde_json::to_string(&NdjsonFrameV1 {
            schema: STREAM_SCHEMA_V1,
            frame: kind,
            seq,
            ts,
            op_id,
            payload,
        })?
    };
    line.push('\n');
    Ok(line)
}

/// Streaming NDJSON writer backed by a [`BufWriter`] with throttled flush and optional secret redaction.
pub struct NdjsonWriterSink<W: Write> {
    writer: BufWriter<W>,
    scratch: Vec<u8>,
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
            writer: BufWriter::with_capacity(
                crate::config::catalog::DEFAULT_STREAM_BUF_BYTES,
                inner,
            ),
            scratch: Vec::with_capacity(512),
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

    /// Configure whether non-error payloads pass through streaming secret redaction before serialization.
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

impl<W: Write> NdjsonWriterSink<W> {
    fn maybe_flush(&mut self, kind: StreamFrameKind, seq: u64) -> Result<()> {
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
}

impl<W: Write> StreamSink for NdjsonWriterSink<W> {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    #[inline]
    fn supports_raw_json(&self) -> bool {
        true
    }

    fn emit_raw_json_slice(&mut self, kind: StreamFrameKind, raw_json: &[u8]) -> Result<()> {
        let need_dom = (self.redact_payloads || kind == StreamFrameKind::Error)
            && json_bytes_need_dom_redaction(raw_json);
        if !need_dom
            && let Ok(raw_str) = std::str::from_utf8(raw_json)
            && let Ok(raw_val) =
                crate::from_json_bytes::<&serde_json::value::RawValue>(raw_str.as_bytes())
        {
            let seq = self.next_seq();
            let mut ts_buf = [0u8; 20];
            let ts = crate::now_iso_utc_stack(&mut ts_buf);
            let frame = NdjsonFrameV1 {
                schema: STREAM_SCHEMA_V1,
                frame: kind,
                seq,
                ts,
                op_id: &self.op_id,
                payload: raw_val,
            };
            self.scratch.clear();
            serde_json::to_writer(&mut self.scratch, &frame)?;
            self.scratch.push(b'\n');
            self.writer.write_all(&self.scratch)?;
            return self.maybe_flush(kind, seq);
        }
        let val: Value = crate::from_json_bytes(raw_json)?;
        self.emit_frame_value(kind, &val)
    }

    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()> {
        let seq = self.next_seq();
        let mut ts_buf = [0u8; 20];
        let ts = crate::now_iso_utc_stack(&mut ts_buf);
        self.scratch.clear();
        if self.redact_payloads || kind == StreamFrameKind::Error {
            let frame = NdjsonFrameV1 {
                schema: STREAM_SCHEMA_V1,
                frame: kind,
                seq,
                ts,
                op_id: &self.op_id,
                payload: &RedactedJsonValue(payload),
            };
            serde_json::to_writer(&mut self.scratch, &frame)?;
        } else {
            let frame = NdjsonFrameV1 {
                schema: STREAM_SCHEMA_V1,
                frame: kind,
                seq,
                ts,
                op_id: &self.op_id,
                payload,
            };
            serde_json::to_writer(&mut self.scratch, &frame)?;
        }
        self.scratch.push(b'\n');
        self.writer.write_all(&self.scratch)?;
        self.maybe_flush(kind, seq)
    }

    fn should_cancel(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }
}
