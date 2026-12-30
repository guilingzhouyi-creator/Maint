//! Rotating component and third-party text log writers.

use super::rotation::{compress_pending_shard_best_effort, rotate_log_file_defer_compress};
use super::{
    LOG_COMPONENT_WRITES, LOG_DROPPED_LOCK_TIMEOUT, LOG_IO_ERRORS, LogLevel, MaintEvent,
    MaintEventMeta, append_raw, async_sink, clean_log_message, clean_log_message_with_custom,
    new_op_id, write_maint_event_meta_with_cfg,
};
use crate::config::catalog;
use crate::error::MaintError;
use crate::pal::LockPort;
use crate::redaction::sha1_hex8;
use crate::sync::named_mutex_key;
use crate::utc_time::UtcTimestamp;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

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
    let mut timestamp = [0; 30];
    let ts = UtcTimestamp::now().format_iso_nanos_z_stack(&mut timestamp);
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
    let mut timestamp = [0; 30];
    let ts = UtcTimestamp::now().format_iso_nanos_z_stack(&mut timestamp);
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
