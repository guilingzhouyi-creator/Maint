//! Transport-neutral execution context carrying causal `traceId`/`opId`, cooperative
//! cancellation, exposure policy gates, and dynamic-dispatched streaming progress sinks.

use crate::error::{MaintError, Result};
use crate::logging::{new_op_id, TraceScope};
use crate::stream::{emit_stream_error, StreamFrameKind, StreamSink};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Exposure tier shared across CLI, Stdio MCP, Open Bus HTTP/MCP, and Named Pipe transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExposureTier {
    /// Strict T0 read-only (e.g., Open Bus HTTP REST / `POST /mcp`, or read-only Named Pipe).
    T0ReadOnly,
    /// T1 reversible mutations (requires explicit `approve = true` for disk/registry changes).
    T1Reversible,
    /// T2 elevated/control-plane operations (requires High-IL / UAC plan or elevated CLI/Stdio MCP).
    T2Elevated,
}

/// Transport exposure & feature-gating policy bound into an [`ExecutionContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExposurePolicy {
    pub tier: ExposureTier,
    pub dry_run: bool,
    pub approve: bool,
    pub telemetry_enabled: bool,
    pub schema_discovery_enabled: bool,
}

impl Default for ExposurePolicy {
    fn default() -> Self {
        Self {
            tier: ExposureTier::T0ReadOnly,
            dry_run: true,
            approve: false,
            telemetry_enabled: true,
            schema_discovery_enabled: true,
        }
    }
}

impl ExposurePolicy {
    /// Enforce that the active execution context permits the requested tier.
    pub fn require_tier(&self, required: ExposureTier, op_name: &str) -> Result<()> {
        if self.tier < required {
            return Err(MaintError::InvalidConfig(format!(
                "operation `{op_name}` requires tier {:?} (active exposure is {:?})",
                required, self.tier
            )));
        }
        Ok(())
    }
}

/// Non-generic runtime execution context flowing from upper protocol adapters into kernel services.
/// Uses dynamic dispatch for [`StreamSink`] to avoid cross-crate monomorphization bloat.
pub struct ExecutionContext<'a> {
    pub op_id: String,
    pub trace_id: String,
    pub cancel: Arc<AtomicBool>,
    pub exposure: ExposurePolicy,
    sink: Option<&'a mut dyn StreamSink>,
    _trace_scope: Option<TraceScope>,
}

impl<'a> ExecutionContext<'a> {
    /// Create a root execution context and push a causal [`TraceScope`] onto the current thread.
    #[must_use]
    pub fn enter(
        trace_id: Option<&str>,
        op_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
        exposure: ExposurePolicy,
        sink: Option<&'a mut dyn StreamSink>,
    ) -> Self {
        let resolved_op = op_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| new_op_id("op"), ToOwned::to_owned);
        let resolved_trace = trace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| resolved_op.clone(), ToOwned::to_owned);
        let scope = TraceScope::enter(&resolved_trace, Some(&resolved_op));
        Self {
            op_id: resolved_op,
            trace_id: resolved_trace,
            cancel: cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
            exposure,
            sink,
            _trace_scope: Some(scope),
        }
    }

    /// Create a non-streaming read-only batch context bound to an ad-hoc `op_id` / `trace_id`.
    #[must_use]
    pub fn batch_readonly(trace_id: Option<&str>, op_id: Option<&str>) -> Self {
        Self::enter(trace_id, op_id, None, ExposurePolicy::default(), None)
    }

    /// Inspect cooperative cancellation from either the shared flag or the attached stream sink.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
            || self.sink.as_deref().is_some_and(StreamSink::should_cancel)
    }

    /// Abort with typed [`MaintError::Cancelled`] if cancellation has been requested.
    pub fn check_cancelled(&self, reason: &str) -> Result<()> {
        if self.is_cancelled() {
            return Err(MaintError::Cancelled {
                op_id: self.op_id.clone(),
                reason: reason.to_owned(),
            });
        }
        Ok(())
    }

    /// True if an incremental streaming sink is attached.
    #[must_use]
    pub fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// Borrow mutable sink reference for kernel pipelines taking `&mut dyn StreamSink`.
    pub fn sink_mut(&mut self) -> Option<&mut dyn StreamSink> {
        match self.sink.as_mut() {
            Some(s) => {
                let ptr: &mut dyn StreamSink = &mut **s;
                Some(ptr)
            }
            None => None,
        }
    }

    /// Emit a frame payload through the attached [`StreamSink`] (no-op when unattached).
    pub fn emit_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()> {
        if let Some(sink) = self.sink.as_deref_mut() {
            sink.emit_frame_value(kind, payload)?;
        }
        Ok(())
    }

    /// Emit a canonical progress update frame.
    pub fn emit_progress(&mut self, progress: u64, total: u64, message: &str) -> Result<()> {
        self.emit_value(
            StreamFrameKind::Progress,
            &json!({
                "progress": progress,
                "total": total,
                "message": message,
                "traceId": self.trace_id,
            }),
        )
    }

    /// Emit a typed error envelope onto the stream sink if attached.
    pub fn emit_error(&mut self, err: &MaintError) -> Result<()> {
        if let Some(sink) = self.sink.as_deref_mut() {
            emit_stream_error(sink, err)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::current_trace_context;
    use crate::stream::VecStreamSink;

    #[test]
    fn execution_context_enters_trace_scope_and_propagates_cancel() {
        let mut sink = VecStreamSink::new("op-ctx-1");
        let cancel = Arc::new(AtomicBool::new(false));
        let mut ctx = ExecutionContext::enter(
            Some("trace-abc"),
            Some("op-ctx-1"),
            Some(Arc::clone(&cancel)),
            ExposurePolicy::default(),
            Some(&mut sink),
        );
        let tc = current_trace_context();
        assert_eq!(tc.trace_id.as_deref(), Some("trace-abc"));
        assert!(ctx.check_cancelled("pre-step").is_ok());
        assert!(ctx.emit_progress(1, 4, "scanning").is_ok());
        cancel.store(true, Ordering::Release);
        let err = ctx.check_cancelled("mid-scan");
        assert!(matches!(err, Err(MaintError::Cancelled { .. })));
        if let Err(e) = &err {
            assert_eq!(e.error_code(), "E_CANCELLED");
            assert_eq!(e.exit_code(), 130);
        }
        drop(ctx);
        assert_eq!(sink.frames.len(), 1);
    }
}
