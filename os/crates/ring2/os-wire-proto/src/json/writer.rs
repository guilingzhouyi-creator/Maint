//! Strict JSON serializer with duplicate-key and non-finite rejection plus depth guard.

use alloc::collections::BTreeSet;
use alloc::string::String;
use core::fmt::Write as _;

use os_abi::ascii_fmt::{hex_nibble_lower, write_u64_dec_slice};

use super::value::{JsonNumber, JsonValue};
use crate::error::ProtoError;
use crate::limits::MAX_JSON_DEPTH;

/// Serialize a [`JsonValue`] to compact strict JSON (zero temp `format!` allocs for scalars/strings).
pub fn to_json_string_strict(value: &JsonValue) -> Result<String, ProtoError> {
    let mut out = String::with_capacity(64);
    write_value(value, &mut out, 0)?;
    Ok(out)
}

#[inline]
fn write_u64_fast(v: u64, out: &mut String) {
    let mut buf = [0u8; 20];
    let n = write_u64_dec_slice(v, &mut buf);
    if let Ok(s) = core::str::from_utf8(&buf[..n]) {
        out.push_str(s);
    }
}

#[inline]
fn write_i64_fast(v: i64, out: &mut String) {
    if v < 0 {
        out.push('-');
    }
    write_u64_fast(v.unsigned_abs(), out);
}

fn write_value(value: &JsonValue, out: &mut String, depth: usize) -> Result<(), ProtoError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProtoError::JsonDepthExceeded);
    }
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(JsonNumber::I64(v)) => write_i64_fast(*v, out),
        JsonValue::Number(JsonNumber::U64(v)) => write_u64_fast(*v, out),
        JsonValue::Number(JsonNumber::F64(v)) => {
            if !v.is_finite() {
                return Err(ProtoError::JsonNonFinite);
            }
            let _ = write!(out, "{v}");
        }
        JsonValue::String(s) => write_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        JsonValue::Object(pairs) => {
            out.push('{');
            let mut seen: Option<BTreeSet<&str>> = if pairs.len() > 16 {
                Some(BTreeSet::new())
            } else {
                None
            };
            for (idx, (key, val)) in pairs.iter().enumerate() {
                if let Some(set) = seen.as_mut() {
                    if !set.insert(key.as_str()) {
                        return Err(ProtoError::JsonDuplicateKey);
                    }
                } else if pairs[..idx].iter().any(|(existing, _)| existing == key) {
                    return Err(ProtoError::JsonDuplicateKey);
                }
                if idx > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(value: &str, out: &mut String) {
    out.push('"');
    let bytes = value.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x20 && b != b'"' && b != b'\\' {
            i += 1;
            continue;
        }
        if i > start {
            out.push_str(&value[start..i]);
        }
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0C => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c => {
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex_nibble_lower(c >> 4),
                    hex_nibble_lower(c),
                ];
                if let Ok(s) = core::str::from_utf8(&esc) {
                    out.push_str(s);
                }
            }
        }
        i += 1;
        start = i;
    }
    if start < bytes.len() {
        out.push_str(&value[start..]);
    }
    out.push('"');
}
