use crate::charts::val_str;
use crate::sessions_core::parse_ts_flex;
use regex::Regex;
use ruzstd::decoding::StreamingDecoder;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::OnceLock;

/// Stream UTF-8 lines cleanly with a single reusable line buffer (handles plain text and `.zst`/`.zstd`).
pub(super) fn for_each_session_line<F>(path: &Path, is_zst: bool, mut on_line: F)
where
    F: FnMut(&str),
{
    let Ok(f) = File::open(path) else {
        return;
    };
    if is_zst {
        let Ok(dec) = StreamingDecoder::new(f) else {
            return;
        };
        let mut rdr = BufReader::with_capacity(64 * 1024, dec);
        let mut buf = Vec::with_capacity(4096);
        while let Ok(n) = rdr.read_until(b'\n', &mut buf) {
            if n == 0 {
                break;
            }
            let s = String::from_utf8_lossy(&buf);
            on_line(s.trim_end_matches(['\r', '\n']));
            buf.clear();
        }
    } else {
        let mut rdr = BufReader::with_capacity(64 * 1024, f);
        let mut buf = Vec::with_capacity(4096);
        while let Ok(n) = rdr.read_until(b'\n', &mut buf) {
            if n == 0 {
                break;
            }
            let s = String::from_utf8_lossy(&buf);
            on_line(s.trim_end_matches(['\r', '\n']));
            buf.clear();
        }
    }
}

pub(super) fn decompress_zst_utf8_lines(path: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    for_each_session_line(path, true, |ln| lines.push(ln.to_owned()));
    lines
}

pub(super) fn read_utf8_lines(path: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    for_each_session_line(path, false, |ln| lines.push(ln.to_owned()));
    lines
}

pub(super) fn extract_content_text(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    parts.push(s.to_owned());
                } else if item.is_object() {
                    let t = val_str(item, "text")
                        .or_else(|| val_str(item, "content"))
                        .or_else(|| val_str(item, "output"))
                        .unwrap_or_default();
                    if !t.is_empty() {
                        parts.push(t);
                    }
                }
            }
            parts.join("\n")
        }
        Value::Object(_) => val_str(val, "text")
            .or_else(|| val_str(val, "content"))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub(super) fn sql_val_to_f64(v: &rusqlite::types::Value) -> f64 {
    match v {
        rusqlite::types::Value::Integer(i) => parse_ts_flex(Some(&Value::Number((*i).into()))),
        rusqlite::types::Value::Real(f) => {
            if *f > 1e12 {
                f / 1000.0
            } else {
                *f
            }
        }
        rusqlite::types::Value::Text(s) => parse_ts_flex(Some(&Value::String(s.clone()))),
        _ => 0.0,
    }
}

pub(super) fn safe_session_filename(sid: &str) -> String {
    sid.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(super) fn extract_uuid_from_filename(name: &str) -> Option<String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let rx = RX.get_or_init(|| {
        Regex::new(r"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\.jsonl(?:\.zst)?)?$")
            .expect("static regex")
    });
    rx.captures(name)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
}
