use super::types::{SpikePayload, SpikeRow};
use chrono::Utc;
use maint_core::config::{expand_env_vars, LoggingPolicy};
use maint_core::logging::{get_line_utc, parse_utc_datetime as parse_utc_flex, read_any_log_lines};
use maint_win32::os_env::decode_win_cli_bytes;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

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
    // Drop potentially partial first line after mid-file seek; otherwise strip leading UTF-8 BOM.
    let mut slice = buf.as_slice();
    if len > seek_back {
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[pos + 1..];
        } else {
            return Vec::new();
        }
    } else if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        slice = &slice[3..];
    }
    let mut rev_lines: Vec<String> = Vec::with_capacity(max_lines.min(256));
    let mut cursor = slice.len();
    while cursor > 0 && rev_lines.len() < max_lines {
        let (line_start, next_cursor) = match slice[..cursor].iter().rposition(|&b| b == b'\n') {
            Some(nl) => (nl + 1, nl),
            None => (0, 0),
        };
        let raw_line = slice[line_start..cursor]
            .strip_suffix(b"\r")
            .unwrap_or(&slice[line_start..cursor]);
        cursor = next_cursor;
        if raw_line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let decoded = decode_win_cli_bytes(raw_line);
        if !decoded.trim().is_empty() {
            rev_lines.push(decoded);
        }
    }
    rev_lines.reverse();
    rev_lines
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

pub(super) fn noise_context_rx() -> &'static maint_core::AcPatternMatcher<()> {
    static AC: std::sync::OnceLock<maint_core::AcPatternMatcher<()>> = std::sync::OnceLock::new();
    // ALLOW_REASON: static `noise_context_rx` Aho-Corasick patterns built once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        maint_core::AcPatternMatcher::build_exact(
            [
                "SyncFiles OK:",
                "UAC_START ",
                "UAC_DONE ",
                "M1_POST_UAC=",
                "GitCommit (0)",
                "Starting elevated batch",
                r#""event":"uac_step""#,
            ]
            .into_iter()
            .map(|p| (p, ())),
        )
        .expect("static noise_context_ac")
    })
}

pub(super) fn resolve_log_dirs(
    out_dir: Option<&Path>,
    _cfg: &LoggingPolicy,
) -> (PathBuf, PathBuf, PathBuf) {
    let base = out_dir.map_or_else(
        || {
            PathBuf::from(expand_env_vars(
                maint_core::config::catalog::DEFAULT_OUT_DIR,
            ))
        },
        Path::to_path_buf,
    );
    let op = maint_core::OutPaths::new(&base);
    (op.logs_dir(), op.reports_dir(), op.incidents_dir())
}

pub(super) fn compile_opt_regex(raw: &str) -> Option<maint_core::CompiledRegex> {
    if raw.trim().is_empty() {
        None
    } else {
        maint_core::global_regex_pool().get_or_compile(raw).ok()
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
    let sp_path = log_dir.join(maint_core::config::catalog::FILE_RESOURCE_SPIKES_JSONL);
    let Ok(lines) = read_any_log_lines(&sp_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ln in lines {
        if ln.trim().is_empty() {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<SpikePayload>(&ln) else {
            continue;
        };
        if payload.ts.trim().is_empty() {
            continue;
        }
        let su = parse_utc_flex(&payload.ts).unwrap_or_else(|| {
            let probe = format!(r#""ts":"{}""#, payload.ts);
            get_line_utc(&probe, Utc::now())
        });
        let ts_iso = su.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        out.push(SpikeRow {
            utc: su,
            ts_iso,
            data: payload,
        });
    }
    out
}
