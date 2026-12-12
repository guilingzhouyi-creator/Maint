use crate::config::catalog;
use crate::error::{MaintError, Result};
use crate::pal::LockPort;
use crate::redaction::{
    anomaly_domain, anomaly_domain_with_rules, domain_hint_cmd, event_sig_id, event_signature,
    redact_json_value, redact_secrets_with_custom, redact_text_cow, redact_user_paths_cow,
    sha1_hex8,
};
use crate::sync::named_mutex_key;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

pub mod async_sink;
mod reader;
mod rotation;
mod storm_guard;

pub use reader::*;
use rotation::compress_pending_shard_best_effort;
pub use rotation::*;

pub use async_sink::{
    enable_async_log_sink, enable_async_log_sink_with_policy, flush_async_log_sink,
    shutdown_async_log_sink,
};

/// Canonical filename-safe UTC ISO-8601 basic timestamp (`YYYYMMDDTHHMMSSZ`), immune to local timezone/DST shifts.
pub const UTC_COMPACT_ISO_FMT: &str = "%Y%m%dT%H%M%SZ";

static LOG_WRITTEN: AtomicU64 = AtomicU64::new(0);
static LOG_COMPONENT_WRITES: AtomicU64 = AtomicU64::new(0);
static LOG_SUPPRESSED_STORM: AtomicU64 = AtomicU64::new(0);
static LOG_DROPPED_LOCK_TIMEOUT: AtomicU64 = AtomicU64::new(0);
static LOG_IO_ERRORS: AtomicU64 = AtomicU64::new(0);
static LOG_ASYNC_RING_DROPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_ROTATIONS: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_COMPRESSION_ERRORS: AtomicU64 = AtomicU64::new(0);
static LOG_REDACTED_HITS: AtomicU64 = AtomicU64::new(0);
static LOG_WIN_EVENT_WRITES: AtomicU64 = AtomicU64::new(0);

/// Process-local runtime telemetry snapshot for logging self-observability.
#[derive(Debug, Clone, Copy, Default, Serialize)]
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

#[must_use]
pub fn log_metrics_snapshot() -> LogRuntimeSnapshot {
    LogRuntimeSnapshot {
        written: LOG_WRITTEN.load(Ordering::Relaxed),
        component_writes: LOG_COMPONENT_WRITES.load(Ordering::Relaxed),
        suppressed_storm: LOG_SUPPRESSED_STORM.load(Ordering::Relaxed),
        dropped_lock_timeout: LOG_DROPPED_LOCK_TIMEOUT.load(Ordering::Relaxed),
        io_errors: LOG_IO_ERRORS.load(Ordering::Relaxed),
        async_ring_dropped: LOG_ASYNC_RING_DROPPED.load(Ordering::Relaxed),
        rotations: LOG_ROTATIONS.load(Ordering::Relaxed),
        compression_errors: LOG_COMPRESSION_ERRORS.load(Ordering::Relaxed),
        redacted_hits: LOG_REDACTED_HITS.load(Ordering::Relaxed),
        win_event_writes: LOG_WIN_EVENT_WRITES.load(Ordering::Relaxed),
    }
}

/// Record a Windows Event Log forward counter from `maint-win32`.
pub fn record_win_event_write() {
    LOG_WIN_EVENT_WRITES.fetch_add(1, Ordering::Relaxed);
}

/// Format an explicit UTC `DateTime` in canonical compact ISO-8601 filename form (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_utc_compact_iso(dt: DateTime<Utc>) -> String {
    dt.format(UTC_COMPACT_ISO_FMT).to_string()
}

/// Return current UTC timestamp in canonical compact ISO-8601 filename form (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn utc_compact_iso_stamp() -> String {
    format_utc_compact_iso(Utc::now())
}

/// Generate a monotonic-stamped operation identifier (`<prefix>-YYYYMMDDTHHMMSSZ-<4hex>`).
#[must_use]
pub fn new_op_id(prefix: &str) -> String {
    let now = Utc::now();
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
    if ctx.trace_id.is_none() {
        if let Some(v) = env_trace_fallback(catalog::ENV_MAINT_TRACE_ID) {
            ctx.trace_id = Some(v.to_owned());
        }
    }
    if ctx.parent_op_id.is_none() {
        if let Some(v) = env_trace_fallback(catalog::ENV_MAINT_PARENT_OP_ID) {
            ctx.parent_op_id = Some(v.to_owned());
        }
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

#[derive(Serialize)]
struct MaintEventRecord<'a> {
    ts: &'a str,
    level: &'static str,
    sev: u8,
    component: &'a str,
    event: &'a str,
    #[serde(rename = "opId")]
    op_id: &'a str,
    #[serde(rename = "traceId", skip_serializing_if = "Option::is_none")]
    trace_id: Option<&'a str>,
    #[serde(rename = "parentOpId", skip_serializing_if = "Option::is_none")]
    parent_op_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<&'a str>,
    #[serde(rename = "sourceScope", skip_serializing_if = "Option::is_none")]
    source_scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'a str>,
    #[serde(rename = "durationMs", skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(rename = "sigId", skip_serializing_if = "Option::is_none")]
    sig_id: Option<&'a str>,
    #[serde(rename = "hintCmd", skip_serializing_if = "Option::is_none")]
    hint_cmd: Option<&'a str>,
    #[serde(rename = "suppressedCount", skip_serializing_if = "Option::is_none")]
    suppressed_count: Option<u64>,
    pid: u32,
    elevated: bool,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a Value>,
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

/// Parameters packed cleanly for `write_maint_event`.
#[derive(Debug, Clone, Copy)]
pub struct MaintEvent<'a> {
    pub out_dir: Option<&'a Path>,
    pub main_dir: &'a Path,
    pub component: &'a str,
    pub event: &'a str,
    pub message: &'a str,
    pub level: LogLevel,
    pub op_id: &'a str,
    pub data: Option<&'a Value>,
}

/// Optional causal/semantic enrichment for [`write_maint_event_meta_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MaintEventMeta<'a> {
    pub trace_id: Option<&'a str>,
    pub parent_op_id: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub outcome: Option<&'a str>,
    pub duration_ms: Option<u64>,
    pub bypass_storm_dedup: bool,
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
        LOG_REDACTED_HITS.fetch_add(1, Ordering::Relaxed);
    }
    if !redact_user_paths {
        return red;
    }
    match redact_user_paths_cow(red.as_ref()) {
        Cow::Borrowed(_) => red,
        Cow::Owned(next) => {
            LOG_REDACTED_HITS.fetch_add(1, Ordering::Relaxed);
            Cow::Owned(next)
        }
    }
}

/// Append a structured JSONL + aligned text event into `logs\{maintenance.jsonl,maintenance.log}` under injected [`LockPort`].
pub fn write_maint_event_with(
    ev: MaintEvent<'_>,
    lock: &dyn LockPort,
    elevated: bool,
) -> Result<()> {
    write_maint_event_meta_with(ev, MaintEventMeta::default(), lock, elevated)
}

/// Append an Agent-first enriched structured JSONL + aligned text event with non-blocking rotation compression.
pub fn write_maint_event_meta_with(
    ev: MaintEvent<'_>,
    meta: MaintEventMeta<'_>,
    lock: &dyn LockPort,
    elevated: bool,
) -> Result<()> {
    let cfg = crate::cached_logging_policy(ev.main_dir);
    write_maint_event_meta_with_cfg(ev, meta, &cfg, lock, elevated)
}

/// Same as [`write_maint_event_meta_with`], reusing a pre-resolved [`LoggingPolicy`](crate::config::LoggingPolicy)
/// so callers avoid redundant config `stat` syscalls.
pub fn write_maint_event_meta_with_cfg(
    ev: MaintEvent<'_>,
    meta: MaintEventMeta<'_>,
    cfg: &crate::config::LoggingPolicy,
    lock: &dyn LockPort,
    elevated: bool,
) -> Result<()> {
    if ev.level.rank() < cfg.resolved_min_level(ev.component).rank() {
        return Ok(());
    }

    let log_dir = match ev.out_dir {
        Some(d) => d.join(catalog::DIR_LOGS),
        None => {
            crate::discovery::resolve_out_dir_from_home(ev.main_dir, None).join(catalog::DIR_LOGS)
        }
    };

    let clean_msg = clean_log_message_with_custom(
        ev.message,
        cfg.redact_user_paths,
        &cfg.custom_secret_prefixes,
    );
    let clean_data = ev.data.cloned().map(|mut val| {
        redact_json_value(&mut val);
        val
    });

    let active_ctx = current_trace_context();
    let eff_trace_id = meta
        .trace_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(active_ctx.trace_id);
    let eff_parent_op_id = meta
        .parent_op_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(active_ctx.parent_op_id)
        .filter(|p| p != ev.op_id);

    let dom_owned: String;
    let dom = match meta.domain.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => d,
        None if cfg.domain_classifier_overrides.is_empty() => {
            anomaly_domain(ev.component, clean_msg.as_ref())
        }
        None => {
            dom_owned = anomaly_domain_with_rules(
                ev.component,
                clean_msg.as_ref(),
                &cfg.domain_classifier_overrides,
            );
            dom_owned.as_str()
        }
    };
    let is_warn_plus = ev.level.rank() >= LogLevel::Warn.rank();
    let sig_id_opt = if is_warn_plus {
        Some(event_sig_id(
            ev.component,
            ev.event,
            dom,
            clean_msg.as_ref(),
        ))
    } else {
        None
    };
    let hint_cmd_opt = if is_warn_plus {
        Some(domain_hint_cmd(dom))
    } else {
        None
    };

    let suppressed_count = if cfg.storm_dedup_secs > 0 && !meta.bypass_storm_dedup {
        let sig_hash = sha1_hex8(&event_signature(ev.component, ev.event, clean_msg.as_ref()));
        let storm_key = format!(
            "{}|{}|{}|{}|{}",
            log_dir.to_string_lossy(),
            ev.level.as_str(),
            ev.component,
            ev.event,
            sig_hash
        );
        let (allow, prev_sup) = storm_guard::check_storm_dedup(
            storm_key,
            cfg.storm_dedup_secs,
            cfg.storm_burst_cache_size,
        );
        if !allow {
            LOG_SUPPRESSED_STORM.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        prev_sup
    } else {
        None
    };

    let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let rec = MaintEventRecord {
        ts: &now_iso,
        level: ev.level.as_str(),
        sev: ev.level.otel_severity_number(),
        component: ev.component,
        event: ev.event,
        op_id: ev.op_id,
        trace_id: eff_trace_id.as_deref(),
        parent_op_id: eff_parent_op_id.as_deref(),
        domain: Some(dom),
        source_scope: Some(component_source_scope(ev.component, Some(dom))),
        outcome: meta.outcome.map(str::trim).filter(|s| !s.is_empty()),
        duration_ms: meta.duration_ms,
        sig_id: sig_id_opt.as_deref(),
        hint_cmd: hint_cmd_opt.as_deref(),
        suppressed_count,
        pid: std::process::id(),
        elevated,
        message: clean_msg.as_ref(),
        data: clean_data.as_ref(),
    };
    let mut json_line = serde_json::to_string(&rec)?;
    json_line.push('\n');
    let text_line = if let Some(sup) = suppressed_count {
        format!(
            "{now_iso} [{:<5}] [{}] [{}] [suppressed={sup}] {clean_msg}\n",
            ev.level.as_str(),
            ev.component,
            ev.op_id
        )
    } else {
        format!(
            "{now_iso} [{:<5}] [{}] [{}] {clean_msg}\n",
            ev.level.as_str(),
            ev.component,
            ev.op_id
        )
    };

    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let text_path = log_dir.join(&cfg.central_text);

    let (json_bytes, text_bytes) = if async_sink::is_enabled() {
        match async_sink::try_enqueue(async_sink::AsyncLogItem::Central {
            jsonl_path: jsonl_path.clone(),
            text_path: text_path.clone(),
            json_line: json_line.into_bytes(),
            text_line: text_line.into_bytes(),
            max_bytes: cfg.max_file_bytes,
            keep_archives: cfg.keep_archives,
        }) {
            async_sink::EnqueueOutcome::Enqueued => return Ok(()),
            async_sink::EnqueueOutcome::Full(_) if !is_warn_plus => return Ok(()),
            async_sink::EnqueueOutcome::NotEnabled(item)
            | async_sink::EnqueueOutcome::Full(item) => match item {
                async_sink::AsyncLogItem::Central {
                    json_line,
                    text_line,
                    ..
                } => (json_line, text_line),
                async_sink::AsyncLogItem::Component { .. }
                | async_sink::AsyncLogItem::FlushFence(_) => return Ok(()),
            },
        }
    } else {
        (json_line.into_bytes(), text_line.into_bytes())
    };
    let mtx_name = named_mutex_key(catalog::IPC_MUTEX_CENTRAL_LOG);

    let mut pending_jsonl: Option<PathBuf> = None;
    let mut pending_text: Option<PathBuf> = None;
    let lock_wait_ms = u32::try_from(cfg.resolved_lock_wait_ms()).unwrap_or(u32::MAX);
    let lock_res = lock.with_lock(&mtx_name, lock_wait_ms, &mut || {
        pending_jsonl =
            rotate_log_file_defer_compress(&jsonl_path, cfg.max_file_bytes, cfg.keep_archives)
                .ok()
                .flatten();
        pending_text =
            rotate_log_file_defer_compress(&text_path, cfg.max_file_bytes, cfg.keep_archives)
                .ok()
                .flatten();
        append_raw(&jsonl_path, &json_bytes)?;
        append_raw(&text_path, &text_bytes)?;
        Ok(())
    });
    if let Err(err) = lock_res {
        if matches!(err, MaintError::LockTimeout { .. }) {
            LOG_DROPPED_LOCK_TIMEOUT.fetch_add(1, Ordering::Relaxed);
        } else {
            LOG_IO_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        return Err(err);
    }
    LOG_WRITTEN.fetch_add(1, Ordering::Relaxed);

    if let Some(p) = pending_jsonl {
        let _ = compress_pending_shard_best_effort(&p);
    }
    if let Some(p) = pending_text {
        let _ = compress_pending_shard_best_effort(&p);
    }
    Ok(())
}

/// Options for guarded component text log writes (`append_rotating_component_lines_with`).
pub struct AppendComponentLogOpts<'a, I> {
    pub main_dir: &'a Path,
    pub out_dir: Option<&'a Path>,
    pub log_path: &'a Path,
    pub component: &'a str,
    pub level: &'a str,
    pub msgs: I,
    pub elevated: bool,
}

/// Write redacted, level-gated, mutex-protected component log lines with non-blocking rotation and optional `WARN+` central mirroring.
pub fn append_rotating_component_lines_with<'a, I>(
    opts: AppendComponentLogOpts<'a, I>,
    lock: &dyn LockPort,
) where
    I: IntoIterator<Item = &'a str>,
{
    let cfg = crate::cached_logging_policy(opts.main_dir);
    append_rotating_component_lines_with_cfg(opts, &cfg, lock);
}

/// Same as [`append_rotating_component_lines_with`], reusing a pre-resolved [`LoggingPolicy`](crate::config::LoggingPolicy).
pub fn append_rotating_component_lines_with_cfg<'a, I>(
    opts: AppendComponentLogOpts<'a, I>,
    cfg: &crate::config::LoggingPolicy,
    lock: &dyn LockPort,
) where
    I: IntoIterator<Item = &'a str>,
{
    let parsed_lvl = LogLevel::parse_lossy(opts.level);
    if parsed_lvl.rank() < cfg.resolved_min_level(opts.component).rank() {
        return;
    }
    append_component_lines_inner(
        opts,
        ComponentLogPolicy {
            parsed_lvl,
            cfg,
            lock,
            max_bytes: cfg.component_rotation.max_file_bytes.max(4096),
            keep: cfg.component_rotation.keep_archives.max(1),
            mirror_warn_err: cfg.component_rotation.mirror_warn_error_to_central,
            redact_lines: cfg.component_rotation.redact_lines,
            redact_user_paths: cfg.redact_user_paths,
        },
    );
}

fn append_third_party_component_lines_inner<'a, I>(
    opts: AppendComponentLogOpts<'a, I>,
    cfg: &crate::config::LoggingPolicy,
    lock: &dyn LockPort,
    allow_central_mirror: bool,
) where
    I: IntoIterator<Item = &'a str>,
{
    if !cfg.third_party.enabled {
        return;
    }
    let parsed_lvl = LogLevel::parse_lossy(opts.level);
    if parsed_lvl.rank() < cfg.resolved_min_level(opts.component).rank() {
        return;
    }
    append_component_lines_inner(
        opts,
        ComponentLogPolicy {
            parsed_lvl,
            cfg,
            lock,
            max_bytes: cfg.third_party.max_file_bytes.max(4096),
            keep: cfg.third_party.keep_archives.max(1),
            mirror_warn_err: allow_central_mirror && cfg.third_party.mirror_warn_error_to_central,
            redact_lines: cfg.third_party.redact_lines,
            redact_user_paths: cfg.redact_user_paths,
        },
    );
}

/// Parameters for [`append_third_party_component_log`].
pub struct ThirdPartyComponentLog<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub stem: &'a str,
    pub component: &'a str,
    pub level: &'a str,
    pub msg: &'a str,
    pub lock: &'a dyn LockPort,
    pub elevated: bool,
    pub mirror_central: bool,
}

/// Resolve third-party log target inside `<out_dir>\logs\<separate_dir>\<stem>.log` and append one redacted line.
pub fn append_third_party_component_log(req: ThirdPartyComponentLog<'_>) {
    let cfg = crate::cached_logging_policy(req.main_dir);
    let sep = cfg.third_party.separate_dir.trim();
    let dir_name = if sep.is_empty() || sep.contains("..") || sep.contains(['/', '\\']) {
        catalog::DIR_COMPANIONS
    } else {
        sep
    };
    let safe_stem: String = req
        .stem
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let clean_stem = safe_stem.trim_matches(['.', '_']);
    let leaf = if clean_stem.is_empty() {
        "companion"
    } else {
        clean_stem
    };
    let log_path = crate::OutPaths::new(req.out_dir)
        .logs_dir()
        .join(dir_name)
        .join(format!("{leaf}.log"));
    append_third_party_component_lines_inner(
        AppendComponentLogOpts {
            main_dir: req.main_dir,
            out_dir: Some(req.out_dir),
            log_path: &log_path,
            component: req.component,
            level: req.level,
            msgs: std::iter::once(req.msg),
            elevated: req.elevated,
        },
        &cfg,
        req.lock,
        req.mirror_central,
    );
}

struct ComponentLogPolicy<'a> {
    parsed_lvl: LogLevel,
    cfg: &'a crate::config::LoggingPolicy,
    lock: &'a dyn LockPort,
    max_bytes: u64,
    keep: usize,
    mirror_warn_err: bool,
    redact_lines: bool,
    redact_user_paths: bool,
}

fn append_component_lines_inner<'a, I>(
    opts: AppendComponentLogOpts<'a, I>,
    policy: ComponentLogPolicy<'_>,
) where
    I: IntoIterator<Item = &'a str>,
{
    let ComponentLogPolicy {
        parsed_lvl,
        cfg,
        lock,
        max_bytes,
        keep,
        mirror_warn_err,
        redact_lines,
        redact_user_paths,
    } = policy;
    use std::fmt::Write;
    let ts = Utc::now().format("%Y-%m-%d %H:%M:%SZ");
    let pid = std::process::id();
    let mirror_needed = mirror_warn_err && parsed_lvl.rank() >= LogLevel::Warn.rank();
    let mut buf = String::new();
    let mut cleaned_msgs: Vec<String> = Vec::new();
    for raw in opts.msgs {
        let cleaned = if redact_lines {
            clean_log_message_with_custom(raw, redact_user_paths, &cfg.custom_secret_prefixes)
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let _ = writeln!(
            buf,
            "{ts} [{:<5}] [{}] [{pid}] {}",
            parsed_lvl.as_str(),
            opts.component,
            cleaned.as_ref()
        );
        if mirror_needed {
            cleaned_msgs.push(cleaned.into_owned());
        }
    }
    if buf.is_empty() {
        return;
    }

    let async_queued = async_sink::is_enabled()
        && matches!(
            async_sink::try_enqueue(async_sink::AsyncLogItem::Component {
                log_path: opts.log_path.to_path_buf(),
                bytes: buf.as_bytes().to_vec(),
                max_bytes,
                keep_archives: keep,
            }),
            async_sink::EnqueueOutcome::Enqueued
        );

    if !async_queued {
        let leaf = opts
            .log_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("component");
        let mtx_name = named_mutex_key(&format!(
            "{}_{}",
            catalog::IPC_MUTEX_COMPONENT_LOG,
            sha1_hex8(leaf)
        ));
        let mut pending: Option<PathBuf> = None;
        let lock_wait_ms = u32::try_from(cfg.resolved_lock_wait_ms()).unwrap_or(u32::MAX);
        let lock_res = lock.with_lock(&mtx_name, lock_wait_ms, &mut || {
            pending = rotate_log_file_defer_compress(opts.log_path, max_bytes, keep)
                .ok()
                .flatten();
            append_raw(opts.log_path, buf.as_bytes())
        });
        if let Err(err) = lock_res {
            if matches!(err, MaintError::LockTimeout { .. }) {
                LOG_DROPPED_LOCK_TIMEOUT.fetch_add(1, Ordering::Relaxed);
            } else {
                LOG_IO_ERRORS.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        LOG_COMPONENT_WRITES.fetch_add(1, Ordering::Relaxed);
        if let Some(p) = pending {
            let _ = compress_pending_shard_best_effort(&p);
        }
    }

    if !cleaned_msgs.is_empty() {
        let op_id = new_op_id("comp");
        let joined = if cleaned_msgs.len() == 1 {
            cleaned_msgs.remove(0)
        } else {
            cleaned_msgs.join(" | ")
        };
        let _ = write_maint_event_meta_with_cfg(
            MaintEvent {
                out_dir: opts.out_dir,
                main_dir: opts.main_dir,
                component: opts.component,
                event: "component_alert",
                message: &joined,
                level: parsed_lvl,
                op_id: &op_id,
                data: None,
            },
            MaintEventMeta::default(),
            cfg,
            lock,
            opts.elevated,
        );
    }
}

fn write_locked_component_buffer(
    log_path: &Path,
    buf: &[u8],
    rotate_bytes: u64,
    keep_files: usize,
    lock: &dyn LockPort,
) {
    if async_sink::is_enabled()
        && matches!(
            async_sink::try_enqueue(async_sink::AsyncLogItem::Component {
                log_path: log_path.to_path_buf(),
                bytes: buf.to_vec(),
                max_bytes: rotate_bytes,
                keep_archives: keep_files,
            }),
            async_sink::EnqueueOutcome::Enqueued
        )
    {
        return;
    }

    let leaf = log_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("component");
    let mtx_name = named_mutex_key(&format!(
        "{}_{}",
        catalog::IPC_MUTEX_COMPONENT_LOG,
        sha1_hex8(leaf)
    ));
    let mut pending: Option<PathBuf> = None;
    let lock_res = lock.with_lock(&mtx_name, 1000, &mut || {
        pending = rotate_log_file_defer_compress(log_path, rotate_bytes, keep_files)
            .ok()
            .flatten();
        append_raw(log_path, buf)
    });
    if let Err(err) = lock_res {
        if matches!(err, MaintError::LockTimeout { .. }) {
            LOG_DROPPED_LOCK_TIMEOUT.fetch_add(1, Ordering::Relaxed);
        } else {
            LOG_IO_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    LOG_COMPONENT_WRITES.fetch_add(1, Ordering::Relaxed);
    if let Some(p) = pending {
        let _ = compress_pending_shard_best_effort(&p);
    }
}

/// Write mutex-protected redacted component log lines with explicit rotation policy.
pub fn append_rotating_component_lines_locked<'a, I>(
    log_path: &Path,
    component: &str,
    level: &str,
    msgs: I,
    rotate_bytes: u64,
    keep_files: usize,
    lock: &dyn LockPort,
) where
    I: IntoIterator<Item = &'a str>,
{
    use std::fmt::Write;
    let ts = Utc::now().format("%Y-%m-%d %H:%M:%SZ");
    let pid = std::process::id();
    let mut buf = String::new();
    for raw in msgs {
        let cleaned = clean_log_message(raw, false);
        let _ = writeln!(buf, "{ts} [{level:<5}] [{component}] [{pid}] {cleaned}");
    }
    if buf.is_empty() {
        return;
    }
    write_locked_component_buffer(
        log_path,
        buf.as_bytes(),
        rotate_bytes.max(4096),
        keep_files.max(1),
        lock,
    );
}

/// Append a batch of formatted redacted component daemon log lines using an in-process mutex guard.
pub fn append_rotating_component_lines<'a, I>(
    log_path: &Path,
    component: &str,
    level: &str,
    msgs: I,
    rotate_bytes: u64,
    keep_files: usize,
) where
    I: IntoIterator<Item = &'a str>,
{
    static INPROC_LOG_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    let guard = INPROC_LOG_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock();
    let noop = crate::pal::NoopLockPort;
    append_rotating_component_lines_locked(
        log_path,
        component,
        level,
        msgs,
        rotate_bytes,
        keep_files,
        &noop,
    );
    drop(guard);
}

pub fn append_raw(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
    f.write_all(bytes).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pal::NoopLockPort;

    #[test]
    fn write_maint_event_with_redacts_secrets_and_writes_dual_logs() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let payload = serde_json::json!({ "apiKey": "secret_123456" });
            let ev = MaintEvent {
                out_dir: Some(dir.path()),
                main_dir: dir.path(),
                component: "core-test",
                event: "unit",
                message: "Bearer tok_secret_999",
                level: LogLevel::Info,
                op_id: "op-1",
                data: Some(&payload),
            };
            assert!(write_maint_event_with(ev, &NoopLockPort, false).is_ok());
            let jsonl = std::fs::read_to_string(dir.path().join("logs").join("maintenance.jsonl"))
                .unwrap_or_default();
            assert!(!jsonl.contains("tok_secret_999"));
            assert!(!jsonl.contains("secret_123456"));
            assert!(jsonl.contains("Bearer ***"));
        }
    }

    #[test]
    fn utc_compact_iso_helpers_and_op_id_emit_canonical_z_format() {
        let stamp = utc_compact_iso_stamp();
        assert_eq!(stamp.len(), 16);
        assert_eq!(&stamp[8..9], "T");
        assert!(stamp.ends_with('Z'));
        let oid = new_op_id("audit");
        assert!(oid.starts_with("audit-"));
        assert!(oid.contains("T"));
        assert!(oid.contains("Z-"));
    }

    #[test]
    fn logging_policy_v3_backcompat_and_level_validation() {
        use crate::config::LoggingPolicy;
        let v3_json = r#"{"schema":3,"centralJsonl":"maintenance.jsonl","maxFileBytes":1048576}"#;
        let parsed: std::result::Result<LoggingPolicy, _> = serde_json::from_str(v3_json);
        assert!(parsed.is_ok());
        if let Ok(pol) = parsed {
            assert_eq!(pol.resolved_min_level("audit"), LogLevel::Info);
            assert!(pol.validate().is_ok());
        }
        let bad = LoggingPolicy {
            min_level: "LOUD".to_owned(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn agent_fields_trace_scope_storm_dedup_and_deferred_rotation_work() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        let Some(dir) = td else { return };
        let cfg_dir = dir.path().join("config");
        let _ = std::fs::create_dir_all(&cfg_dir);
        let pol_json = serde_json::json!({
            "schema": 4,
            "maxFileBytes": 240,
            "keepArchives": 3,
            "stormDedupSecs": 60,
            "minLevel": "INFO",
            "componentLevels": { "verbose_mod": "DEBUG" }
        });
        let _ = std::fs::write(cfg_dir.join("logging-policy.json"), pol_json.to_string());
        crate::pool::global_logging_policy_cache().invalidate(dir.path());

        let _scope = TraceScope::enter("0123456789abcdef0123456789abcdef", Some("parent-op-1"));
        // Debug filtered out for normal component under INFO policy:
        assert!(write_maint_event_with(
            MaintEvent {
                out_dir: Some(dir.path()),
                main_dir: dir.path(),
                component: "audit",
                event: "trace_skip",
                message: "should drop debug",
                level: LogLevel::Debug,
                op_id: "op-dbg",
                data: None,
            },
            &NoopLockPort,
            false
        )
        .is_ok());

        // Identical WARN bursts collapse after 1st occurrence within stormDedupSecs:
        for idx in 0..3 {
            let oid = format!("op-net-{idx}");
            assert!(write_maint_event_with(
                MaintEvent {
                    out_dir: Some(dir.path()),
                    main_dir: dir.path(),
                    component: "maintd-user",
                    event: "tz_flap",
                    message: "CON-PORT warning exit=1",
                    level: LogLevel::Warn,
                    op_id: &oid,
                    data: None,
                },
                &NoopLockPort,
                false
            )
            .is_ok());
        }
        let jsonl = std::fs::read_to_string(dir.path().join("logs").join("maintenance.jsonl"))
            .unwrap_or_default();
        let rows: Vec<Value> = jsonl
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sev"], 13);
        assert_eq!(rows[0]["traceId"], "0123456789abcdef0123456789abcdef");
        assert_eq!(rows[0]["parentOpId"], "parent-op-1");
        assert_eq!(rows[0]["domain"], "NET");
        assert!(rows[0]["sigId"]
            .as_str()
            .is_some_and(|s| s.starts_with("NET-")));
        assert!(rows[0]["hintCmd"].as_str().is_some());

        // Trigger O(1) pending rename & out-of-lock flush -> .gz:
        let comp_log = dir.path().join("logs").join("maintd-sys.log");
        append_rotating_component_lines_with(
            AppendComponentLogOpts {
                main_dir: dir.path(),
                out_dir: Some(dir.path()),
                log_path: &comp_log,
                component: "maintd-sys",
                level: "ERROR",
                msgs: ["Bearer tok_comp_leak failure"].into_iter(),
                elevated: true,
            },
            &NoopLockPort,
        );
        let comp_txt = std::fs::read_to_string(&comp_log).unwrap_or_default();
        assert!(!comp_txt.contains("tok_comp_leak"));
        assert!(comp_txt.contains("Bearer ***"));

        let logs_dir = dir.path().join("logs");
        let seed_pending = logs_dir.join("maintenance.20261208T010203Z.jsonl.pending");
        let _ = std::fs::write(&seed_pending, "{\"ts\":\"2026-12-08T01:02:03Z\"}\n");
        let flushed = flush_pending_rotated_archives(&logs_dir);
        assert!(flushed >= 1);
        assert!(!seed_pending.exists());
        assert!(logs_dir
            .join("maintenance.20261208T010203Z.jsonl.gz")
            .is_file());
    }
}
