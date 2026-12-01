use super::types::SpikeRow;
use crate::charts::{parse_utc_flex, val_str};
use chrono::Utc;
use maint_core::config::{expand_env_vars, LoggingPolicy};
use maint_core::logging::{get_line_utc, read_any_log_lines};
use maint_win32::os_env::decode_win_cli_bytes;
use regex::Regex;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub(super) fn trim_char_limit(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

pub(super) fn read_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    if !path.is_file() || max_lines == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return Vec::new();
    }
    // Bound tail seek to 512KB so huge logs never blow memory.
    let seek_back = len.min(524_288);
    if len > seek_back && f.seek(SeekFrom::End(-(seek_back as i64))).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(seek_back as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = decode_win_cli_bytes(&buf);
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let mut lines: Vec<String> = if len > seek_back {
        // Drop potentially partial first line after mid-file seek
        trimmed
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        trimmed
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    lines
}

pub(super) fn read_first_lines(path: &Path, count: usize) -> String {
    let Ok(f) = File::open(path) else {
        return String::new();
    };
    let reader = BufReader::new(f);
    let mut parts = Vec::with_capacity(count);
    for l in reader.lines().take(count).flatten() {
        parts.push(l);
    }
    parts.join("\n")
}

pub(super) fn noise_context_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| {
        Regex::new(
            r#"(?:SyncFiles OK:|UAC_START |UAC_DONE |M1_POST_UAC=|GitCommit \(0\)|Starting elevated batch|"event":"uac_step")"#,
        )
        .expect("static regex")
    })
}

pub(super) fn junk_legacy_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| {
        Regex::new(r"^(junk-latest\.json|manual-log-fragment\.txt|scan\.log)$")
            .expect("static regex")
    })
}

pub(super) fn resolve_log_dirs(
    out_dir: Option<&Path>,
    cfg: &LoggingPolicy,
) -> (PathBuf, PathBuf, PathBuf) {
    match out_dir {
        Some(base) => (
            base.join("logs"),
            base.join("reports"),
            base.join("logs").join("incidents"),
        ),
        None => (
            PathBuf::from(expand_env_vars(&cfg.log_dir)),
            PathBuf::from(expand_env_vars(&cfg.report_dir)),
            PathBuf::from(expand_env_vars(&cfg.incident_dir)),
        ),
    }
}

pub(super) fn compile_opt_regex(raw: &str) -> Option<Regex> {
    if raw.trim().is_empty() {
        None
    } else {
        Regex::new(raw).ok()
    }
}

pub(super) fn sanitize_origin(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(super) fn load_spike_rows(log_dir: &Path) -> Vec<SpikeRow> {
    let sp_path = log_dir.join("resource-spikes.jsonl");
    let Ok(lines) = read_any_log_lines(&sp_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ln in lines {
        if ln.trim().is_empty() {
            continue;
        }
        let Ok(mut val) = serde_json::from_str::<Value>(&ln) else {
            continue;
        };
        let Some(ts_raw) = val_str(&val, "ts") else {
            continue;
        };
        let su = parse_utc_flex(&ts_raw).unwrap_or_else(|| {
            let probe = format!(r#""ts":"{ts_raw}""#);
            get_line_utc(&probe, Utc::now())
        });
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "ts".to_owned(),
                Value::String(su.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            );
        }
        out.push(SpikeRow { utc: su, obj: val });
    }
    out
}
