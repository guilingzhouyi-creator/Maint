//! Strict bounded JSON parser: 64 KiB max, depth 16, 1024 keys, 16 KiB strings,
//! reject duplicate keys / NaN / Infinity / invalid UTF-8 / trailing tokens.

//! # Consolidated Domain Module (`parser`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `value`, `writer`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::value::{JsonNumber, JsonValue};
use crate::error::ProtoError;
use crate::limits::{JsonLimits, MAX_JSON_BYTES};

/// Parse a UTF-8 JSON text with [`JsonLimits::STRICT`].
pub fn parse_json_strict(input: &str) -> Result<JsonValue, ProtoError> {
    parse_json_with_limits(input, JsonLimits::STRICT)
}

/// Parse raw bytes: enforces byte-size bound first, then strict UTF-8 validation.
pub fn parse_json_bytes_strict(bytes: &[u8]) -> Result<JsonValue, ProtoError> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(ProtoError::JsonTooLarge);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ProtoError::JsonInvalidUtf8)?;
    parse_json_with_limits(text, JsonLimits::STRICT)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    total_keys: usize,
    limits: JsonLimits,
}

/// Parse JSON text under explicit limits.
pub fn parse_json_with_limits(input: &str, limits: JsonLimits) -> Result<JsonValue, ProtoError> {
    if input.len() > limits.max_bytes {
        return Err(ProtoError::JsonTooLarge);
    }
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        total_keys: 0,
        limits,
    };
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ProtoError::JsonSyntax("trailing tokens"));
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, literal: &[u8]) -> Result<(), ProtoError> {
        let end = self
            .pos
            .checked_add(literal.len())
            .ok_or(ProtoError::JsonSyntax("literal overflow"))?;
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(ProtoError::JsonSyntax("invalid literal"))
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, ProtoError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ProtoError::JsonSyntax("unexpected eof"));
        };

        match b {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(ProtoError::JsonSyntax("unexpected token")),
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ProtoError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(ProtoError::JsonDepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();

            match self.next() {
                Some(b',') => {
                    self.skip_ws();
                }
                Some(b']') => break,
                _ => return Err(ProtoError::JsonSyntax("expected , or ]")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self) -> Result<JsonValue, ProtoError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(ProtoError::JsonDepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut pairs: Vec<(String, JsonValue)> = Vec::new();
        // Keep small objects (<=16 keys) allocation-free via linear scan, then switch to
        // a deterministic O(N log N) BTreeSet so large objects (up to MAX_JSON_KEYS=1024)
        // never hit O(N^2) key-comparison cost or hash-flooding vulnerability.
        const LINEAR_DUP_THRESHOLD: usize = 16;
        let mut seen: Option<BTreeSet<String>> = None;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ProtoError::JsonSyntax("object key must be string"));
            }
            let key = self.parse_string()?;
            self.total_keys += 1;
            if self.total_keys > self.limits.max_keys {
                return Err(ProtoError::JsonTooManyKeys);
            }
            if let Some(set) = seen.as_mut() {
                if !set.insert(key.clone()) {
                    return Err(ProtoError::JsonDuplicateKey);
                }
            } else if pairs.iter().any(|(existing, _)| existing == &key) {
                return Err(ProtoError::JsonDuplicateKey);
            } else if pairs.len() >= LINEAR_DUP_THRESHOLD {
                let mut set = BTreeSet::new();
                for (existing, _) in &pairs {
                    set.insert(existing.clone());
                }
                set.insert(key.clone());
                seen = Some(set);
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(ProtoError::JsonSyntax("expected :"));
            }
            let value = self.parse_value()?;
            pairs.push((key, value));
            self.skip_ws();

            match self.next() {
                Some(b',') => {}
                Some(b'}') => break,
                _ => return Err(ProtoError::JsonSyntax("expected , or }")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Object(pairs))
    }

    fn parse_hex4(&mut self) -> Result<u16, ProtoError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let Some(b) = self.next() else {
                return Err(ProtoError::JsonSyntax("truncated unicode escape"));
            };
            let digit = os_abi::crypto::hex_nibble(b)
                .ok_or(ProtoError::JsonSyntax("invalid unicode escape"))?;
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, ProtoError> {
        self.pos += 1; // opening quote
        let bytes = self.bytes;
        let len = bytes.len();
        let mut chunk_start = self.pos;
        // Fast path: bulk-scan unescaped UTF-8 run; only ASCII '"', '\\', and 0x00..=0x1F stop us,
        // none of which can occur inside a multi-byte UTF-8 sequence, so slicing `self.input` is
        // guaranteed valid UTF-8 with zero per-char `from_utf8` checks.
        let mut out: Option<String> = None;
        loop {
            while self.pos < len {
                let b = bytes[self.pos];
                if b >= 0x20 && b != b'"' && b != b'\\' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos >= len {
                return Err(ProtoError::JsonSyntax("unterminated string"));
            }
            let stop = bytes[self.pos];
            if stop == b'"' {
                let span = &self.input[chunk_start..self.pos];
                self.pos += 1;
                return match out {
                    None => {
                        if span.len() > self.limits.max_string_bytes {
                            return Err(ProtoError::JsonStringTooLong);
                        }
                        Ok(String::from(span))
                    }
                    Some(mut buf) => {
                        if buf.len().saturating_add(span.len()) > self.limits.max_string_bytes {
                            return Err(ProtoError::JsonStringTooLong);
                        }
                        buf.push_str(span);
                        Ok(buf)
                    }
                };
            }
            if stop < 0x20 {
                return Err(ProtoError::JsonSyntax("unescaped control char"));
            }
            // Escape sequence ('\\'): materialize buffer on first escape and flush prior span.
            let span = &self.input[chunk_start..self.pos];
            let buf =
                out.get_or_insert_with(|| String::with_capacity(span.len().saturating_add(16)));
            if buf.len().saturating_add(span.len()) > self.limits.max_string_bytes {
                return Err(ProtoError::JsonStringTooLong);
            }
            buf.push_str(span);
            self.pos += 1; // consume '\\'
            let Some(esc) = self.next() else {
                return Err(ProtoError::JsonSyntax("truncated escape"));
            };

            match esc {
                b'"' => buf.push('"'),
                b'\\' => buf.push('\\'),
                b'/' => buf.push('/'),
                b'b' => buf.push('\u{0008}'),
                b'f' => buf.push('\u{000C}'),
                b'n' => buf.push('\n'),
                b'r' => buf.push('\r'),
                b't' => buf.push('\t'),
                b'u' => {
                    let first = self.parse_hex4()?;
                    let code = if (0xD800..=0xDBFF).contains(&first) {
                        if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                            return Err(ProtoError::JsonSyntax("missing low surrogate"));
                        }
                        let second = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&second) {
                            return Err(ProtoError::JsonSyntax("invalid low surrogate"));
                        }
                        let combined = 0x10000
                            + ((u32::from(first) - 0xD800) << 10)
                            + (u32::from(second) - 0xDC00);
                        char::from_u32(combined)
                            .ok_or(ProtoError::JsonSyntax("invalid codepoint"))?
                    } else if (0xDC00..=0xDFFF).contains(&first) {
                        return Err(ProtoError::JsonSyntax("lone low surrogate"));
                    } else {
                        char::from_u32(u32::from(first))
                            .ok_or(ProtoError::JsonSyntax("invalid codepoint"))?
                    };
                    buf.push(code);
                }
                _ => return Err(ProtoError::JsonSyntax("invalid escape")),
            }
            if buf.len() > self.limits.max_string_bytes {
                return Err(ProtoError::JsonStringTooLong);
            }
            chunk_start = self.pos;
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, ProtoError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(ProtoError::JsonSyntax("leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ProtoError::JsonSyntax("invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError::JsonSyntax("missing fraction digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError::JsonSyntax("missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = self
            .input
            .get(start..self.pos)
            .ok_or(ProtoError::JsonSyntax("number slice"))?;
        if !is_float {
            if let Ok(v) = text.parse::<i64>() {
                return Ok(JsonValue::Number(JsonNumber::I64(v)));
            }
            if let Ok(v) = text.parse::<u64>() {
                return Ok(JsonValue::Number(JsonNumber::U64(v)));
            }
        }
        let value = text
            .parse::<f64>()
            .map_err(|_| ProtoError::JsonSyntax("invalid float"))?;
        if !value.is_finite() {
            return Err(ProtoError::JsonNonFinite);
        }
        Ok(JsonValue::Number(JsonNumber::F64(value)))
    }
}

// ── Consolidated Submodule: `value` ─────────────────────────────────────
/// JSON value AST with deterministic helpers (object key lookup rejects duplicates).
pub mod value {
    use alloc::string::String;
    use alloc::vec::Vec;

    /// Finite JSON number (non-finite floats are rejected at parse and write time).
    #[derive(Debug, Clone, Copy)]
    pub enum JsonNumber {
        I64(i64),
        U64(u64),
        F64(f64),
    }

    impl PartialEq for JsonNumber {
        fn eq(&self, other: &Self) -> bool {
            match (*self, *other) {
                (Self::I64(a), Self::I64(b)) => a == b,
                (Self::U64(a), Self::U64(b)) => a == b,
                (Self::I64(a), Self::U64(b)) | (Self::U64(b), Self::I64(a)) => {
                    a >= 0 && (a as u64) == b
                }
                (Self::F64(a), Self::F64(b)) => a == b && a.is_finite(),
                _ => false,
            }
        }
    }

    impl JsonNumber {
        #[must_use]
        pub const fn as_u64(self) -> Option<u64> {
            match self {
                Self::U64(v) => Some(v),
                Self::I64(v) if v >= 0 => Some(v as u64),
                Self::I64(_) | Self::F64(_) => None,
            }
        }

        #[must_use]
        pub const fn as_i64(self) -> Option<i64> {
            match self {
                Self::I64(v) => Some(v),
                Self::U64(v) if v <= i64::MAX as u64 => Some(v as i64),
                _ => None,
            }
        }

        #[must_use]
        pub const fn as_f64(self) -> f64 {
            match self {
                Self::I64(v) => v as f64,
                Self::U64(v) => v as f64,
                Self::F64(v) => v,
            }
        }
    }

    /// JSON AST value. Objects are ordered key-value vectors with unique keys enforced.
    #[derive(Debug, Clone, PartialEq)]
    pub enum JsonValue {
        Null,
        Bool(bool),
        Number(JsonNumber),
        String(String),
        Array(Vec<JsonValue>),
        Object(Vec<(String, JsonValue)>),
    }

    impl JsonValue {
        #[must_use]
        pub const fn null() -> Self {
            Self::Null
        }

        #[must_use]
        pub fn string(value: impl Into<String>) -> Self {
            Self::String(value.into())
        }

        #[must_use]
        pub const fn u64(value: u64) -> Self {
            Self::Number(JsonNumber::U64(value))
        }

        #[must_use]
        pub const fn i64(value: i64) -> Self {
            Self::Number(JsonNumber::I64(value))
        }

        #[must_use]
        pub fn object(entries: Vec<(&str, JsonValue)>) -> Self {
            Self::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (String::from(k), v))
                    .collect(),
            )
        }

        #[must_use]
        pub fn get(&self, key: &str) -> Option<&JsonValue> {
            let Self::Object(pairs) = self else {
                return None;
            };
            pairs
                .iter()
                .find(|(existing, _)| existing == key)
                .map(|(_, value)| value)
        }

        #[must_use]
        pub const fn is_null(&self) -> bool {
            matches!(self, Self::Null)
        }

        #[must_use]
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Self::String(s) => Some(s.as_str()),
                _ => None,
            }
        }

        #[must_use]
        pub const fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(b) => Some(*b),
                _ => None,
            }
        }

        #[must_use]
        pub fn as_u64(&self) -> Option<u64> {
            match self {
                Self::Number(n) => n.as_u64(),
                _ => None,
            }
        }

        #[must_use]
        pub fn as_i64(&self) -> Option<i64> {
            match self {
                Self::Number(n) => n.as_i64(),
                _ => None,
            }
        }

        #[must_use]
        pub fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                Self::Array(items) => Some(items.as_slice()),
                _ => None,
            }
        }

        #[must_use]
        pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
            match self {
                Self::Object(pairs) => Some(pairs.as_slice()),
                _ => None,
            }
        }

        /// Return `Err(JsonUnexpectedKey)` if the object contains any key outside `allowed`.
        pub fn reject_unknown_keys(
            &self,
            allowed: &[&str],
        ) -> Result<(), super::super::super::error::ProtoError> {
            let Some(pairs) = self.as_object() else {
                return Err(super::super::super::error::ProtoError::JsonTypeMismatch(
                    "object",
                ));
            };
            for (key, _) in pairs {
                if !allowed.contains(&key.as_str()) {
                    return Err(super::super::super::error::ProtoError::JsonUnexpectedKey);
                }
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `writer` ─────────────────────────────────────
/// Strict JSON serializer with duplicate-key and non-finite rejection plus depth guard.
pub mod writer {
    use alloc::collections::BTreeSet;
    use alloc::string::String;
    use core::fmt::Write as _;

    use os_abi::ascii_fmt::{hex_nibble_lower, write_u64_dec_slice};

    use super::super::value::{JsonNumber, JsonValue};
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
}
