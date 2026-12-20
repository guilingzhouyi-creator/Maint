//! Causal trace context stack, log severity levels, and component origin helpers.

use crate::config::catalog;
use crate::redaction::{redact_secrets_with_custom, redact_text_cow, redact_user_paths_cow};
use crate::utc_time::UtcTimestamp;
use serde::Serialize;
use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

/// Process-local runtime telemetry snapshot for logging self-observability.
#[derive(Debug, Clone, Copy, Default, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LogRuntimeSnapshot {
    pub written: u64,
    #[serde(rename = "componentWrites")]
    pub component_writes: u64,
    #[serde(rename = "suppressedStorm")]
    pub suppressed_storm: u64,
    #[serde(rename = "droppedLockTimeout")]
    pub dropped_lock_timeout: u64,
    #[serde(rename = "ioErrors")]
    pub io_errors: u64,
    #[serde(rename = "asyncRingDropped")]
    pub async_ring_dropped: u64,
    pub rotations: u64,
    #[serde(rename = "compressionErrors")]
    pub compression_errors: u64,
    #[serde(rename = "redactedHits")]
    pub redacted_hits: u64,
    #[serde(rename = "winEventWrites")]
    pub win_event_writes: u64,
}

impl LogRuntimeSnapshot {
    /// Accumulate counters from another process snapshot (e.g. resident daemon heartbeat state).
    pub fn merge_add(&mut self, other: &Self) {
        self.written = self.written.saturating_add(other.written);
        self.component_writes = self.component_writes.saturating_add(other.component_writes);
        self.suppressed_storm = self.suppressed_storm.saturating_add(other.suppressed_storm);
        self.dropped_lock_timeout = self
            .dropped_lock_timeout
            .saturating_add(other.dropped_lock_timeout);
        self.io_errors = self.io_errors.saturating_add(other.io_errors);
        self.async_ring_dropped = self
            .async_ring_dropped
            .saturating_add(other.async_ring_dropped);
        self.rotations = self.rotations.saturating_add(other.rotations);
        self.compression_errors = self
            .compression_errors
            .saturating_add(other.compression_errors);
        self.redacted_hits = self.redacted_hits.saturating_add(other.redacted_hits);
        self.win_event_writes = self.win_event_writes.saturating_add(other.win_event_writes);
    }
}

#[must_use]
pub fn log_metrics_snapshot() -> LogRuntimeSnapshot {
    LogRuntimeSnapshot {
        written: super::LOG_WRITTEN.load(Ordering::Relaxed),
        component_writes: super::LOG_COMPONENT_WRITES.load(Ordering::Relaxed),
        suppressed_storm: super::LOG_SUPPRESSED_STORM.load(Ordering::Relaxed),
        dropped_lock_timeout: super::LOG_DROPPED_LOCK_TIMEOUT.load(Ordering::Relaxed),
        io_errors: super::LOG_IO_ERRORS.load(Ordering::Relaxed),
        async_ring_dropped: super::LOG_ASYNC_RING_DROPPED.load(Ordering::Relaxed),
        rotations: super::LOG_ROTATIONS.load(Ordering::Relaxed),
        compression_errors: super::LOG_COMPRESSION_ERRORS.load(Ordering::Relaxed),
        redacted_hits: super::LOG_REDACTED_HITS.load(Ordering::Relaxed),
        win_event_writes: super::LOG_WIN_EVENT_WRITES.load(Ordering::Relaxed),
    }
}

/// Record a Windows Event Log forward counter from `maint-win32`.
pub fn record_win_event_write() {
    super::LOG_WIN_EVENT_WRITES.fetch_add(1, Ordering::Relaxed);
}

/// Canonical filename-safe UTC ISO-8601 basic timestamp (`YYYYMMDDTHHMMSSZ`), immune to local timezone/DST shifts.
pub const UTC_COMPACT_ISO_FMT: &str = "%Y%m%dT%H%M%SZ";

/// Format an explicit UTC timestamp in canonical compact ISO-8601 filename form (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_utc_compact_iso(dt: UtcTimestamp) -> String {
    dt.to_compact_iso()
}

/// Return current UTC timestamp in canonical compact ISO-8601 filename form (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn utc_compact_iso_stamp() -> String {
    UtcTimestamp::now().to_compact_iso()
}

/// Generate a monotonic-stamped operation identifier (`<prefix>-YYYYMMDDTHHMMSSZ-<4hex>`).
#[must_use]
pub fn new_op_id(prefix: &str) -> String {
    let now = UtcTimestamp::now();
    let nanos = now.timestamp_subsec_nanos();
    let pid = std::process::id();
    let mix = ((nanos >> 4) ^ (pid.wrapping_mul(2654435761))) & 0xFFFF;
    format!("{prefix}-{}-{mix:04x}", format_utc_compact_iso(now))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TraceContext {
    pub trace_id: Option<String>,
    pub parent_op_id: Option<String>,
}

thread_local! {
    // ALLOW_REASON: RefCell thread_local initializer workaround required on MSRV 1.89 clippy lint.
    #[allow(clippy::missing_const_for_thread_local)]
    static TRACE_STACK: RefCell<Vec<TraceContext>> = const { RefCell::new(Vec::new()) };
}

fn env_trace_fallback(key: &str) -> Option<&'static str> {
    if key == catalog::ENV_MAINT_TRACE_ID {
        static TRACE_ENV: OnceLock<Option<String>> = OnceLock::new();
        TRACE_ENV
            .get_or_init(|| {
                std::env::var(catalog::ENV_MAINT_TRACE_ID)
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .as_deref()
    } else {
        static PARENT_ENV: OnceLock<Option<String>> = OnceLock::new();
        PARENT_ENV
            .get_or_init(|| {
                std::env::var(catalog::ENV_MAINT_PARENT_OP_ID)
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .as_deref()
    }
}

/// Read the active causal trace context from the thread-local stack or process `MAINT_TRACE_ID` env fallback.
#[must_use]
pub fn current_trace_context() -> TraceContext {
    let tl = TRACE_STACK.with(|st| st.borrow().last().cloned());
    let mut ctx = tl.unwrap_or_default();
    if ctx.trace_id.is_none()
        && let Some(v) = env_trace_fallback(catalog::ENV_MAINT_TRACE_ID)
    {
        ctx.trace_id = Some(v.to_owned());
    }
    if ctx.parent_op_id.is_none()
        && let Some(v) = env_trace_fallback(catalog::ENV_MAINT_PARENT_OP_ID)
    {
        ctx.parent_op_id = Some(v.to_owned());
    }
    ctx
}

/// RAII scope pushing causal `traceId` / `parentOpId` onto the current thread's logging context.
pub struct TraceScope {
    active: bool,
}

impl TraceScope {
    #[must_use]
    pub fn enter(trace_id: impl Into<String>, parent_op_id: Option<&str>) -> Self {
        let tid = trace_id.into();
        let pid = parent_op_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        TRACE_STACK.with(|st| {
            st.borrow_mut().push(TraceContext {
                trace_id: (!tid.trim().is_empty()).then_some(tid),
                parent_op_id: pid,
            });
        });
        Self { active: true }
    }
}

impl Drop for TraceScope {
    fn drop(&mut self) {
        if self.active {
            TRACE_STACK.with(|st| {
                let _ = st.borrow_mut().pop();
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }

    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 2,
            Self::Info => 3,
            Self::Warn => 4,
            Self::Error => 5,
            Self::Fatal => 6,
        }
    }

    /// Map to canonical OpenTelemetry `SeverityNumber`.
    #[must_use]
    pub fn otel_severity_number(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
            Self::Fatal => 21,
        }
    }

    #[must_use]
    pub fn parse_strict(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("TRACE") {
            Some(Self::Trace)
        } else if t.eq_ignore_ascii_case("DEBUG") {
            Some(Self::Debug)
        } else if t.eq_ignore_ascii_case("INFO") {
            Some(Self::Info)
        } else if t.eq_ignore_ascii_case("WARN") || t.eq_ignore_ascii_case("WARNING") {
            Some(Self::Warn)
        } else if t.eq_ignore_ascii_case("ERROR") || t.eq_ignore_ascii_case("ERR") {
            Some(Self::Error)
        } else if t.eq_ignore_ascii_case("FATAL") || t.eq_ignore_ascii_case("CRITICAL") {
            Some(Self::Fatal)
        } else {
            None
        }
    }

    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        Self::parse_strict(raw).unwrap_or(Self::Info)
    }
}

/// Return `true` when `component` identifies a hosted third-party app, companion, or user extension task.
#[must_use]
pub fn is_third_party_component(component: &str) -> bool {
    let low = component.trim().to_ascii_lowercase();
    low.starts_with("companion:")
        || low.starts_with("ext-task:")
        || low.starts_with("ext:")
        || low.starts_with("third-party:")
        || low.starts_with("third_party:")
}

/// Classify a log event's origin tier as `"third_party"` vs `"core"`.
#[must_use]
pub fn component_source_scope(component: &str, domain: Option<&str>) -> &'static str {
    if is_third_party_component(component)
        || domain.is_some_and(|d| d.trim().eq_ignore_ascii_case("EXT"))
    {
        "third_party"
    } else {
        "core"
    }
}

pub fn clean_log_message<'a>(raw: &'a str, redact_user_paths: bool) -> Cow<'a, str> {
    clean_log_message_with_custom(raw, redact_user_paths, &[])
}

pub fn clean_log_message_with_custom<'a>(
    raw: &'a str,
    redact_user_paths: bool,
    custom_prefixes: &[String],
) -> Cow<'a, str> {
    let red = if custom_prefixes.is_empty() {
        redact_text_cow(raw)
    } else {
        redact_secrets_with_custom(raw, custom_prefixes)
    };
    if matches!(&red, Cow::Owned(_)) {
        super::LOG_REDACTED_HITS.fetch_add(1, Ordering::Relaxed);
    }
    if !redact_user_paths {
        return red;
    }
    match redact_user_paths_cow(red.as_ref()) {
        Cow::Borrowed(_) => red,
        Cow::Owned(next) => {
            super::LOG_REDACTED_HITS.fetch_add(1, Ordering::Relaxed);
            Cow::Owned(next)
        }
    }
}
