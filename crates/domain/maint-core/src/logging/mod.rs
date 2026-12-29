use crate::config::catalog;
use crate::error::{MaintError, Result};
use crate::pal::LockPort;
use crate::redaction::{
    anomaly_domain, anomaly_domain_with_rules, domain_hint_cmd, event_sig_id, event_signature,
    redact_json_value, sha1_hex8,
};
use crate::sync::named_mutex_key;
use crate::utc_time::UtcTimestamp;
use serde::Serialize;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod async_sink;
mod component;
mod reader;
mod rotation;
pub mod storm_guard;
mod trace_level;

pub use async_sink::{
    enable_async_log_sink, enable_async_log_sink_with_policy, flush_async_log_sink,
    shutdown_async_log_sink,
};
pub use component::{
    AppendComponentLogOpts, ThirdPartyComponentLog, append_rotating_component_lines,
    append_rotating_component_lines_locked, append_rotating_component_lines_with,
    append_rotating_component_lines_with_cfg, append_third_party_component_log,
};
pub use reader::*;
use rotation::compress_pending_shard_best_effort;
pub use rotation::*;
pub use trace_level::{
    LogLevel, LogRuntimeSnapshot, TraceContext, TraceScope, UTC_COMPACT_ISO_FMT, clean_log_message,
    clean_log_message_with_custom, component_source_scope, current_trace_context,
    format_utc_compact_iso, is_third_party_component, log_metrics_snapshot, new_op_id,
    record_win_event_write, utc_compact_iso_stamp,
};

pub(super) static LOG_WRITTEN: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_COMPONENT_WRITES: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_SUPPRESSED_STORM: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_DROPPED_LOCK_TIMEOUT: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_IO_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_ASYNC_RING_DROPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_ROTATIONS: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_COMPRESSION_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_REDACTED_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static LOG_WIN_EVENT_WRITES: AtomicU64 = AtomicU64::new(0);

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

    let captured_at = UtcTimestamp::now();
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
        let dir_str = log_dir.to_string_lossy();
        let storm_key = storm_guard::storm_key_hash(&[
            dir_str.as_ref(),
            ev.level.as_str(),
            ev.component,
            ev.event,
            sig_hash.as_str(),
        ]);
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

    let mut timestamp = [0; 30];
    let now_iso = captured_at.format_iso_nanos_z_stack(&mut timestamp);
    let rec = MaintEventRecord {
        ts: now_iso,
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
    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let text_path = log_dir.join(&cfg.central_text);

    thread_local! {
        static LOG_JSON_SCRATCH: std::cell::RefCell<Vec<u8>> =
            std::cell::RefCell::new(Vec::with_capacity(512));
        static LOG_TEXT_SCRATCH: std::cell::RefCell<String> =
            std::cell::RefCell::new(String::with_capacity(256));
    }

    let (json_bytes, text_bytes) = LOG_JSON_SCRATCH.with(|j_cell| {
        LOG_TEXT_SCRATCH.with(|t_cell| -> Result<(Vec<u8>, Vec<u8>)> {
            use std::fmt::Write as _;
            let mut j_buf = j_cell.borrow_mut();
            let mut t_buf = t_cell.borrow_mut();
            j_buf.clear();
            t_buf.clear();
            serde_json::to_writer(&mut *j_buf, &rec)?;
            j_buf.push(b'\n');
            if let Some(sup) = suppressed_count {
                let _ = writeln!(
                    &mut *t_buf,
                    "{now_iso} [{:<5}] [{}] [{}] [suppressed={sup}] {clean_msg}",
                    ev.level.as_str(),
                    ev.component,
                    ev.op_id
                );
            } else {
                let _ = writeln!(
                    &mut *t_buf,
                    "{now_iso} [{:<5}] [{}] [{}] {clean_msg}",
                    ev.level.as_str(),
                    ev.component,
                    ev.op_id
                );
            }
            if j_buf.capacity() > 64 * 1024 {
                j_buf.shrink_to(1024);
            }
            if t_buf.capacity() > 32 * 1024 {
                t_buf.shrink_to(512);
            }
            Ok((j_buf.clone(), t_buf.as_bytes().to_vec()))
        })
    })?;

    let (json_bytes, text_bytes) = if async_sink::is_enabled() {
        match async_sink::try_enqueue(async_sink::AsyncLogItem::Central {
            jsonl_path: jsonl_path.clone(),
            text_path: text_path.clone(),
            json_line: json_bytes,
            text_line: text_bytes,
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
        (json_bytes, text_bytes)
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

/// Append a redacted JSONL + aligned text event guarded by the active platform's [`LockPort`].
pub fn write_maint_event(ev: MaintEvent<'_>) -> Result<()> {
    write_maint_event_meta(ev, MaintEventMeta::default())
}

/// Append a causal-enriched structured JSONL + aligned text event and opt-in OS event log mirror
/// routed purely through [`crate::pal::platform_ports()`].
pub fn write_maint_event_meta(ev: MaintEvent<'_>, meta: MaintEventMeta<'_>) -> Result<()> {
    let cfg = crate::cached_logging_policy(ev.main_dir);
    let ports = crate::pal::platform_ports();
    write_maint_event_meta_with_cfg(ev, meta, &cfg, ports.lock, ports.privilege.is_elevated())?;
    if cfg.win_event_log.enabled {
        ports.profile.mirror_os_event_log(&cfg.win_event_log, &ev);
    }
    Ok(())
}

pub fn append_raw(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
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
