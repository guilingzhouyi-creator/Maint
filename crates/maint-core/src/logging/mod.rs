use crate::config::catalog;
use crate::error::{MaintError, Result};
use crate::pal::LockPort;
use crate::redaction::{
    anomaly_domain, domain_hint_cmd, event_sig_id, event_signature, redact_json_value,
    redact_text_cow, redact_user_paths_cow, sha1_hex8,
};
use crate::sync::named_mutex_key;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

pub mod async_sink;
mod storm_guard;

pub use async_sink::{enable_async_log_sink, flush_async_log_sink, shutdown_async_log_sink};

/// Canonical filename-safe UTC ISO-8601 basic timestamp (`YYYYMMDDTHHMMSSZ`), immune to local timezone/DST shifts.
pub const UTC_COMPACT_ISO_FMT: &str = "%Y%m%dT%H%M%SZ";

static LOG_WRITTEN: AtomicU64 = AtomicU64::new(0);
static LOG_COMPONENT_WRITES: AtomicU64 = AtomicU64::new(0);
static LOG_SUPPRESSED_STORM: AtomicU64 = AtomicU64::new(0);
static LOG_DROPPED_LOCK_TIMEOUT: AtomicU64 = AtomicU64::new(0);
static LOG_IO_ERRORS: AtomicU64 = AtomicU64::new(0);
static LOG_ASYNC_RING_DROPPED: AtomicU64 = AtomicU64::new(0);
static LOG_ROTATIONS: AtomicU64 = AtomicU64::new(0);
static LOG_COMPRESSION_ERRORS: AtomicU64 = AtomicU64::new(0);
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
        match raw.trim().to_ascii_uppercase().as_str() {
            "TRACE" => Some(Self::Trace),
            "DEBUG" => Some(Self::Debug),
            "INFO" => Some(Self::Info),
            "WARN" | "WARNING" => Some(Self::Warn),
            "ERROR" | "ERR" => Some(Self::Error),
            "FATAL" | "CRITICAL" => Some(Self::Fatal),
            _ => None,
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
    let red = redact_text_cow(raw);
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

    let clean_msg = clean_log_message(ev.message, cfg.redact_user_paths);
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

    let dom = meta
        .domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| anomaly_domain(ev.component, clean_msg.as_ref()));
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
    let lock_res = lock.with_lock(&mtx_name, 1500, &mut || {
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
    let mut buf = String::new();
    let mut cleaned_msgs: Vec<String> = Vec::new();
    for raw in opts.msgs {
        let cleaned = if redact_lines {
            clean_log_message(raw, redact_user_paths).into_owned()
        } else {
            raw.to_owned()
        };
        let _ = writeln!(
            buf,
            "{ts} [{:<5}] [{}] [{pid}] {cleaned}",
            parsed_lvl.as_str(),
            opts.component
        );
        if mirror_warn_err && parsed_lvl.rank() >= LogLevel::Warn.rank() {
            cleaned_msgs.push(cleaned);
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
        let lock_res = lock.with_lock(&mtx_name, 1000, &mut || {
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

/// Compress a file to `.gz` via staging `.tmp` rename and return saved byte count.
pub fn compress_file_to_gz(path: &Path, delete_source: bool) -> Result<Option<(PathBuf, u64)>> {
    compress_file_to_gz_dest(path, None, delete_source)
}

fn compress_file_to_gz_dest(
    path: &Path,
    explicit_stem_path: Option<&Path>,
    delete_source: bool,
) -> Result<Option<(PathBuf, u64)>> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || path.extension().is_some_and(|e| e == "gz") {
        return Ok(None);
    }
    let orig_len = meta.len();
    let mtime = meta.modified().ok();
    let base_for_name = explicit_stem_path.unwrap_or(path);
    let mut gz_path = PathBuf::from(format!("{}.gz", base_for_name.display()));
    if gz_path.exists() {
        let stamp =
            format_utc_compact_iso(mtime.map(DateTime::<Utc>::from).unwrap_or_else(Utc::now));
        gz_path = PathBuf::from(format!("{}.{stamp}.gz", base_for_name.display()));
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", gz_path.display()));
    {
        let src = File::open(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let mut src_reader = BufReader::with_capacity(65_536, src);
        let out_file = File::create(&tmp_path).map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
        let out_writer = BufWriter::with_capacity(65_536, out_file);
        let mut enc = GzEncoder::new(out_writer, Compression::fast());
        std::io::copy(&mut src_reader, &mut enc)?;
        let _out_writer = enc.finish()?;
    }
    let tmp_len = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
    if tmp_len == 0 {
        let _ = std::fs::remove_file(&tmp_path);
        return Ok(None);
    }
    std::fs::rename(&tmp_path, &gz_path).map_err(|source| MaintError::IoPath {
        path: gz_path.clone(),
        source,
    })?;
    if let Some(mt) = mtime {
        if let Ok(f) = OpenOptions::new().write(true).open(&gz_path) {
            let _ = f.set_modified(mt);
        }
    }
    if delete_source {
        let _ = std::fs::remove_file(path);
    }
    Ok(Some((gz_path, orig_len.saturating_sub(tmp_len))))
}

fn compress_pending_shard_best_effort(pending: &Path) -> Result<Option<(PathBuf, u64)>> {
    let target_stem = pending
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_suffix(".pending"))
        .and_then(|s| pending.parent().map(|p| p.join(s)));
    match compress_file_to_gz_dest(pending, target_stem.as_deref(), true) {
        Ok(res) => Ok(res),
        Err(err) => {
            LOG_COMPRESSION_ERRORS.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

/// Sweep and gzip-compress any `.pending` rotated shards left behind in `dir` after lock release or crash.
pub fn flush_pending_rotated_archives(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut done = 0usize;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file()
            && p.extension().is_some_and(|e| e == "pending")
            && compress_pending_shard_best_effort(&p).is_ok_and(|o| o.is_some())
        {
            done += 1;
        }
    }
    done
}

/// Perform an O(1) atomic rename rotation to `<stem>.<stamp><ext>.pending` inside lock without compressing inline.
pub fn rotate_log_file_defer_compress(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
) -> Result<Option<PathBuf>> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return Ok(None);
    }
    let Some(dir) = path.parent() else {
        return Ok(None);
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "log".to_owned());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let stamp = utc_compact_iso_stamp();

    let mut dest = dir.join(format!("{stem}.{stamp}{ext}.pending"));
    let mut suffix = 1usize;
    while dest.exists()
        || dir
            .join(format!("{stem}.{stamp}-{suffix}{ext}.gz"))
            .exists()
        || (suffix == 1 && dir.join(format!("{stem}.{stamp}{ext}.gz")).exists())
    {
        dest = dir.join(format!("{stem}.{stamp}-{suffix}{ext}.pending"));
        suffix += 1;
    }
    if std::fs::rename(path, &dest).is_err() {
        return Ok(None);
    }
    LOG_ROTATIONS.fetch_add(1, Ordering::Relaxed);

    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut matched: Vec<(std::time::SystemTime, PathBuf)> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_string_lossy();
                if matches_rotated_archive_name(&name, &stem, &ext, true) {
                    let m = e
                        .metadata()
                        .ok()
                        .and_then(|md| md.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    Some((m, p))
                } else {
                    None
                }
            })
            .collect();
        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, p) in matched.into_iter().skip(keep_archives) {
            let _ = std::fs::remove_file(p);
        }
    }
    Ok(Some(dest))
}

/// Rotate file if length exceeds `max_bytes`; gzip-compress rotated shard and prune beyond `keep_archives`.
pub fn rotate_log_file(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
    use_proxy_stamp_fmt: bool,
) -> Result<bool> {
    let _ = use_proxy_stamp_fmt;
    match rotate_log_file_defer_compress(path, max_bytes, keep_archives)? {
        Some(pending) => {
            let _ = compress_pending_shard_best_effort(&pending);
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Stream lines using `memchr::memchr` over a reusable scratch buffer with zero per-line `String` allocation.
pub fn for_each_line_memchr<R: Read, F>(mut reader: R, mut cb: F) -> Result<()>
where
    F: FnMut(usize, &[u8]),
{
    let mut chunk = crate::pool::global_io_buffer_pool().acquire();
    let mut carry: Vec<u8> = Vec::with_capacity(4096);
    let mut line_idx = 0usize;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            if !carry.is_empty() {
                if carry.last() == Some(&b'\r') {
                    carry.pop();
                }
                let slice = if line_idx == 0 && carry.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    &carry[3..]
                } else {
                    &carry[..]
                };
                cb(line_idx, slice);
            }
            break;
        }
        let data = &chunk[..n];
        let mut start = 0usize;
        while let Some(rel) = memchr::memchr(b'\n', &data[start..]) {
            let nl = start + rel;
            let raw_part = &data[start..nl];
            let part = raw_part.strip_suffix(b"\r").unwrap_or(raw_part);
            if carry.is_empty() {
                let slice = if line_idx == 0 && part.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    &part[3..]
                } else {
                    part
                };
                cb(line_idx, slice);
            } else {
                carry.extend_from_slice(raw_part);
                if carry.last() == Some(&b'\r') {
                    carry.pop();
                }
                let slice = if line_idx == 0 && carry.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    &carry[3..]
                } else {
                    &carry[..]
                };
                cb(line_idx, slice);
                carry.clear();
            }
            line_idx += 1;
            start = nl + 1;
        }
        if start < data.len() {
            carry.extend_from_slice(&data[start..]);
        }
    }
    Ok(())
}

/// Stream lines pre-filtered with `memchr::memmem::Finder` so non-matching lines bypass downstream decoding.
pub fn for_each_matching_line_memchr<R: Read, F>(reader: R, needle: &[u8], mut cb: F) -> Result<()>
where
    F: FnMut(usize, &[u8]),
{
    if needle.is_empty() {
        return for_each_line_memchr(reader, cb);
    }
    let finder = memchr::memmem::Finder::new(needle);
    for_each_line_memchr(reader, |idx, line| {
        if finder.find(line).is_some() {
            cb(idx, line);
        }
    })
}

/// Stream lines transparently from plain UTF-8 or `.gz` file using a reusable 64 KiB buffer (zero `Vec<String>`).
pub fn for_each_any_log_line<F>(path: &Path, mut cb: F) -> Result<()>
where
    F: FnMut(&str),
{
    if !path.is_file() {
        return Ok(());
    }
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    fn stream_buf<R: BufRead>(mut reader: R, cb: &mut impl FnMut(&str)) {
        let mut raw = Vec::with_capacity(512);
        let mut idx = 0usize;
        loop {
            raw.clear();
            let Ok(n) = reader.read_until(b'\n', &mut raw) else {
                break;
            };
            if n == 0 {
                break;
            }
            let trimmed = raw
                .strip_suffix(b"\n")
                .unwrap_or(&raw)
                .strip_suffix(b"\r")
                .unwrap_or_else(|| raw.strip_suffix(b"\n").unwrap_or(&raw));
            let clean = if idx == 0 && trimmed.starts_with(&[0xEF, 0xBB, 0xBF]) {
                &trimmed[3..]
            } else {
                trimmed
            };
            idx += 1;
            let text = String::from_utf8_lossy(clean);
            cb(&text);
        }
    }
    if path.extension().is_some_and(|e| e == "gz") {
        let reader = BufReader::with_capacity(65_536, GzDecoder::new(f));
        stream_buf(reader, &mut cb);
    } else {
        let reader = BufReader::with_capacity(65_536, f);
        stream_buf(reader, &mut cb);
    }
    Ok(())
}

/// Read lines transparently from plain UTF-8 or `.gz` file, stripping optional UTF-8 BOM on line 1.
pub fn read_any_log_lines(path: &Path) -> Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let mut lines = Vec::new();
    if path.extension().is_some_and(|e| e == "gz") {
        let dec = GzDecoder::new(BufReader::with_capacity(65_536, f));
        let reader = BufReader::with_capacity(65_536, dec);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                ln = crate::sync::strip_utf8_bom(&ln).to_owned();
            }
            lines.push(ln);
        }
    } else {
        let reader = BufReader::with_capacity(65_536, f);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                ln = crate::sync::strip_utf8_bom(&ln).to_owned();
            }
            lines.push(ln);
        }
    }
    Ok(lines)
}

/// Match rotated shard filenames (`<stem>.YYYYMMDD[-T]HHMMSS(-N)?Z?<ext>(.gz|.pending)?` or `-stamp` form).
#[must_use]
pub fn matches_rotated_archive_name(
    name: &str,
    stem: &str,
    ext: &str,
    allow_pending: bool,
) -> bool {
    let Some(mut rest) = name.strip_prefix(stem) else {
        return false;
    };
    let dash_mode = if let Some(r) = rest.strip_prefix('.') {
        rest = r;
        false
    } else if !allow_pending && rest.starts_with('-') {
        rest = &rest[1..];
        true
    } else {
        return false;
    };
    let rb = rest.as_bytes();
    if rb.len() < 15
        || !rb[..8].iter().all(u8::is_ascii_digit)
        || !matches!(rb[8], b'-' | b'T')
        || !rb[9..15].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mut i = 15;
    if rb.get(i) == Some(&b'-') {
        let j = i + 1;
        let mut k = j;
        while k < rb.len() && rb[k].is_ascii_digit() {
            k += 1;
        }
        if k == j {
            return false;
        }
        i = k;
    }
    if rb.get(i) == Some(&b'Z') {
        i += 1;
    }
    let tail = &rest[i..];
    let after_ext = if dash_mode {
        tail.strip_prefix(".log").or_else(|| tail.strip_prefix(ext))
    } else {
        tail.strip_prefix(ext)
    };
    let Some(suffix) = after_ext else {
        return false;
    };
    if allow_pending {
        suffix.is_empty() || suffix == ".gz" || suffix == ".pending"
    } else {
        suffix == ".gz"
    }
}

/// Parse UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) fast in pure bytes without chrono format strings.
#[must_use]
pub fn parse_iso_utc_z_fast(s: &str) -> Option<DateTime<Utc>> {
    let bs = s.trim().as_bytes();
    if bs.len() < 19
        || !bs[..4].iter().all(u8::is_ascii_digit)
        || bs[4] != b'-'
        || !bs[5..7].iter().all(u8::is_ascii_digit)
        || bs[7] != b'-'
        || !bs[8..10].iter().all(u8::is_ascii_digit)
        || !matches!(bs[10], b'T' | b' ')
        || !bs[11..13].iter().all(u8::is_ascii_digit)
        || bs[13] != b':'
        || !bs[14..16].iter().all(u8::is_ascii_digit)
        || bs[16] != b':'
        || !bs[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let d2 = |off: usize| -> Option<u32> {
        Some(u32::from(bs[off] - b'0') * 10 + u32::from(bs[off + 1] - b'0'))
    };
    let y: i32 = std::str::from_utf8(&bs[..4]).ok()?.parse().ok()?;
    let m = d2(5)?;
    let d = d2(8)?;
    let hh = d2(11)?;
    let mm = d2(14)?;
    let ss = d2(17)?;
    let mut p = 19;
    let mut nanos = 0u32;
    if bs.get(p) == Some(&b'.') {
        p += 1;
        let fstart = p;
        let mut pow = 100_000_000u32;
        while p < bs.len() && bs[p].is_ascii_digit() {
            if pow > 0 {
                nanos += u32::from(bs[p] - b'0') * pow;
                pow /= 10;
            }
            p += 1;
        }
        if p == fstart {
            return None;
        }
    }
    if p < bs.len() {
        if bs[p] == b'Z' && p + 1 == bs.len() {
            // UTC Z
        } else {
            return None;
        }
    }
    let naive = chrono::NaiveDate::from_ymd_opt(y, m, d)?.and_hms_nano_opt(hh, mm, ss, nanos)?;
    Some(Utc.from_utc_datetime(&naive))
}

/// Parse UTC ISO-8601 or `YYYY-MM-DD HH:MM:SS` timestamps strictly to `DateTime<Utc>`.
#[must_use]
pub fn parse_utc_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(dt) = parse_iso_utc_z_fast(s) {
        return Some(dt);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.fZ",
        "%Y-%m-%d %H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

/// Extract UTC timestamp from JSON/text log line, falling back to `fallback`.
#[must_use]
pub fn get_line_utc(line: &str, fallback: DateTime<Utc>) -> DateTime<Utc> {
    let bs = line.as_bytes();
    if let Some(ts_idx) = bs.windows(4).position(|w| w == br#""ts""#) {
        let mut p = ts_idx + 4;
        while p < bs.len() && bs[p].is_ascii_whitespace() {
            p += 1;
        }
        if bs.get(p) == Some(&b':') {
            p += 1;
            while p < bs.len() && bs[p].is_ascii_whitespace() {
                p += 1;
            }
            if bs.get(p) == Some(&b'"') {
                let s_start = p + 1;
                if let Some(end_rel) = bs[s_start..].iter().position(|&b| b == b'"') {
                    if let Some(dt) = parse_utc_datetime(&line[s_start..s_start + end_rel]) {
                        return dt;
                    }
                }
            }
        }
    }
    let mut i = 0usize;
    while i + 19 <= bs.len() {
        if bs[i].is_ascii_digit()
            && bs[i..i + 4].iter().all(u8::is_ascii_digit)
            && bs[i + 4] == b'-'
            && bs[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && bs[i + 7] == b'-'
            && bs[i + 8..i + 10].iter().all(u8::is_ascii_digit)
            && matches!(bs[i + 10], b'T' | b' ')
            && bs[i + 11..i + 13].iter().all(u8::is_ascii_digit)
            && bs[i + 13] == b':'
            && bs[i + 14..i + 16].iter().all(u8::is_ascii_digit)
            && bs[i + 16] == b':'
            && bs[i + 17..i + 19].iter().all(u8::is_ascii_digit)
        {
            let mut end = i + 19;
            if bs.get(end) == Some(&b'.') {
                let mut f = end + 1;
                while f < bs.len() && bs[f].is_ascii_digit() {
                    f += 1;
                }
                if f > end + 1 {
                    end = f;
                }
            }
            if bs.get(end) == Some(&b'Z') {
                end += 1;
            } else if matches!(bs.get(end), Some(b'+' | b'-'))
                && bs
                    .get(end + 1..end + 3)
                    .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
                && bs.get(end + 3) == Some(&b':')
                && bs
                    .get(end + 4..end + 6)
                    .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
            {
                end += 6;
            }
            if let Some(dt) = parse_utc_datetime(&line[i..end]) {
                return dt;
            }
        }
        i += 1;
    }
    fallback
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
