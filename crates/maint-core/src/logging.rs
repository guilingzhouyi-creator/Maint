use crate::config::expand_env_vars;
use crate::error::{MaintError, Result};
use crate::pal::LockPort;
use crate::redaction::{redact_json_value, redact_text};
use crate::sync::named_mutex_key;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

/// Canonical filename-safe UTC ISO-8601 basic timestamp (`YYYYMMDDTHHMMSSZ`), immune to local timezone/DST shifts.
pub const UTC_COMPACT_ISO_FMT: &str = "%Y%m%dT%H%M%SZ";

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

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Serialize)]
struct MaintEventRecord<'a> {
    ts: &'a str,
    level: &'static str,
    component: &'a str,
    event: &'a str,
    #[serde(rename = "opId")]
    op_id: &'a str,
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

/// Append a structured JSONL + aligned text event into `logs\{maintenance.jsonl,maintenance.log}` under injected [`LockPort`].
pub fn write_maint_event_with(
    ev: MaintEvent<'_>,
    lock: &dyn LockPort,
    elevated: bool,
) -> Result<()> {
    let cfg = crate::cached_logging_policy(ev.main_dir);
    let log_dir = match ev.out_dir {
        Some(d) => d.join(crate::config::catalog::DIR_LOGS),
        None => PathBuf::from(expand_env_vars(&cfg.log_dir)),
    };
    if !log_dir.exists() {
        std::fs::create_dir_all(&log_dir).map_err(|source| MaintError::IoPath {
            path: log_dir.clone(),
            source,
        })?;
    }

    let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let clean_msg = redact_text(ev.message);
    let clean_data = ev.data.cloned().map(|mut val| {
        redact_json_value(&mut val);
        val
    });
    let rec = MaintEventRecord {
        ts: &now_iso,
        level: ev.level.as_str(),
        component: ev.component,
        event: ev.event,
        op_id: ev.op_id,
        pid: std::process::id(),
        elevated,
        message: &clean_msg,
        data: clean_data.as_ref(),
    };
    let mut json_line = serde_json::to_string(&rec)?;
    json_line.push('\n');
    let text_line = format!(
        "{now_iso} [{:<5}] [{}] [{}] {clean_msg}\n",
        ev.level.as_str(),
        ev.component,
        ev.op_id
    );

    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let text_path = log_dir.join(&cfg.central_text);
    let mtx_name = named_mutex_key(crate::config::catalog::IPC_MUTEX_CENTRAL_LOG);

    lock.with_lock(&mtx_name, 1500, &mut || {
        let _ = rotate_log_file(&jsonl_path, cfg.max_file_bytes, cfg.keep_archives, false);
        let _ = rotate_log_file(&text_path, cfg.max_file_bytes, cfg.keep_archives, false);
        append_raw(&jsonl_path, json_line.as_bytes())?;
        append_raw(&text_path, text_line.as_bytes())?;
        Ok(())
    })
}

/// Append a batch of formatted component daemon log lines in a single rotation check + file append.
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
    use std::fmt::Write;
    let ts = Utc::now().format("%Y-%m-%d %H:%M:%SZ");
    let pid = std::process::id();
    let mut buf = String::new();
    for msg in msgs {
        let _ = writeln!(buf, "{ts} [{level:<5}] [{component}] [{pid}] {msg}");
    }
    if buf.is_empty() {
        return;
    }
    let _ = rotate_log_file(log_path, rotate_bytes.max(4096), keep_files.max(1), true);
    let _ = append_raw(log_path, buf.as_bytes());
}

/// Append a formatted component daemon log line with bounded size rotation (`rotate_log_file`).
pub fn append_rotating_component_log(
    log_path: &Path,
    component: &str,
    level: &str,
    msg: &str,
    rotate_bytes: u64,
    keep_files: usize,
) {
    append_rotating_component_lines(
        log_path,
        component,
        level,
        std::iter::once(msg),
        rotate_bytes,
        keep_files,
    );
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
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || path.extension().is_some_and(|e| e == "gz") {
        return Ok(None);
    }
    let orig_len = meta.len();
    let mtime = meta.modified().ok();
    let mut gz_path = PathBuf::from(format!("{}.gz", path.display()));
    if gz_path.exists() {
        let stamp =
            format_utc_compact_iso(mtime.map(DateTime::<Utc>::from).unwrap_or_else(Utc::now));
        gz_path = PathBuf::from(format!("{}.{stamp}.gz", path.display()));
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", gz_path.display()));
    {
        let mut src = File::open(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let out_file = File::create(&tmp_path).map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
        let mut enc = GzEncoder::new(out_file, Compression::best());
        std::io::copy(&mut src, &mut enc)?;
        let out_file = enc.finish()?;
        out_file.sync_all()?;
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

/// Rotate file if length exceeds `max_bytes`; gzip-compress rotated shard and prune beyond `keep_archives`.
pub fn rotate_log_file(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
    use_proxy_stamp_fmt: bool,
) -> Result<bool> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(false);
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return Ok(false);
    }
    let Some(dir) = path.parent() else {
        return Ok(false);
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "log".to_owned());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let _ = use_proxy_stamp_fmt;
    let stamp = utc_compact_iso_stamp();

    let mut dest = dir.join(format!("{stem}.{stamp}{ext}"));
    let mut suffix = 1usize;
    while dest.exists() || PathBuf::from(format!("{}.gz", dest.display())).exists() {
        dest = dir.join(format!("{stem}.{stamp}-{suffix}{ext}"));
        suffix += 1;
    }
    if std::fs::rename(path, &dest).is_err() {
        return Ok(false);
    }
    let _ = compress_file_to_gz(&dest, true);

    let arch_rx_str = format!(
        r"^{}\.\d{{8}}[-T]\d{{6}}(?:-\d+)?Z?{}(?:\.gz)?$",
        regex::escape(&stem),
        regex::escape(&ext)
    );
    if let Ok(rx) = crate::global_regex_pool().get_or_compile(&arch_rx_str) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut matched: Vec<(std::time::SystemTime, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    if rx.is_match(&name) {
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
    }
    Ok(true)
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
        let dec = GzDecoder::new(f);
        let reader = BufReader::new(dec);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                ln = crate::sync::strip_utf8_bom(&ln).to_owned();
            }
            lines.push(ln);
        }
    } else {
        let reader = BufReader::new(f);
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

/// Parse UTC ISO-8601 or `YYYY-MM-DD HH:MM:SS` timestamps strictly to `DateTime<Utc>`.
#[must_use]
pub fn parse_utc_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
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
    // Support `.NET DateTime` strings whose fractional second tail exceeds 9 digits before `Z`.
    if let Some(stripped) = s.strip_suffix('Z') {
        if let Some((head, frac)) = stripped.split_once('.') {
            let truncated: String = frac.chars().take(9).collect();
            let cand = format!("{head}.{truncated}");
            if let Ok(naive) = NaiveDateTime::parse_from_str(&cand, "%Y-%m-%dT%H:%M:%S%.f") {
                return Some(Utc.from_utc_datetime(&naive));
            }
        }
    }
    None
}

/// Extract UTC timestamp from JSON/text log line, falling back to `fallback`.
#[must_use]
pub fn get_line_utc(line: &str, fallback: DateTime<Utc>) -> DateTime<Utc> {
    let json_ts = crate::static_regex!(
        r#""ts"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))""#
    );
    let any_ts = crate::static_regex!(
        r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:\d{2})?"
    );
    if let Some(caps) = json_ts.captures(line) {
        if let Some(m) = caps.get(1) {
            if let Some(dt) = parse_utc_datetime(m.as_str()) {
                return dt;
            }
        }
    }
    if let Some(caps) = any_ts.captures(line) {
        if let Some(base) = caps.get(1) {
            let candidate = match caps.get(2) {
                Some(tz) => format!("{}{}", base.as_str(), tz.as_str()),
                None => base.as_str().to_owned(),
            };
            if let Some(dt) = parse_utc_datetime(&candidate) {
                return dt;
            }
        }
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
}
