use super::secret_scan::{
    auth_header_ac, is_tok_ch, kv_secret_ac, left_wb, mask_bearer, mask_kv_or_header,
    mask_pem_private_key, mask_prefixed_secrets, mask_url_creds, redact_ac, replace_with, right_wb,
};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Deserialize)]
pub(super) struct SigJsonHead<'a> {
    #[serde(borrow)]
    pub(super) component: Option<&'a str>,
    #[serde(borrow)]
    pub(super) event: Option<&'a str>,
    #[serde(borrow)]
    pub(super) message: Option<&'a str>,
}

/// Sanitize `raw` into a single-line bounded secret-redacted string safe for terminal/log output.
#[must_use]
pub fn sanitize_for_stderr_line(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text_cow(raw);
    let mut out = String::with_capacity(redacted.len().min(max_bytes));
    crate::strings::push_bounded_single_line(&redacted, &mut out, max_bytes);
    out
}

/// Write a secret-redacted, control-char-flattened line to `stderr` via byte `Write` (zero panic).
pub fn write_sanitized_stderr_line(prefix: &str, raw: &str) {
    use std::io::Write as _;
    let sanitized =
        sanitize_for_stderr_line(raw, crate::config::catalog::DEFAULT_STDERR_LINE_MAX_BYTES);
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(prefix.as_bytes());
    let _ = lock.write_all(sanitized.as_bytes());
    let _ = lock.write_all(b"\n");
}

/// Exact parity with `ConvertTo-MaintRedactedText`, unified with API token patterns.
#[must_use]
pub fn redact_text(text: &str) -> String {
    redact_text_cow(text).into_owned()
}

/// Mask secret tokens/credentials in `input` while borrowing cleanly when no secret pattern hits.
#[must_use]
pub fn redact_text_cow(input: &str) -> Cow<'_, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }
    let Some(ac) = redact_ac() else {
        return Cow::Borrowed(input);
    };
    let mut mask = 0u32;
    for mat in ac.find_iter(input.as_bytes()) {
        let bit = match mat.pattern().as_usize() {
            0 => 1 << 0,
            1 => 1 << 1,
            2..=5 => 1 << 2,
            6 => 1 << 3,
            7 => 1 << 4,
            8..=12 => 1 << 5,
            13 => 1 << 6,
            14..=15 => 1 << 7,
            _ => 1 << 8,
        };
        mask |= bit;
        if mask == 0b1_1111_1111 {
            break;
        }
    }
    if mask == 0 {
        return Cow::Borrowed(input);
    }
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    if (mask & (1 << 8)) != 0
        && let Cow::Owned(next) = mask_pem_private_key(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (mask & (1 << 0)) != 0
        && memchr::memchr(b'@', cur.as_bytes()).is_some()
        && let Cow::Owned(next) = mask_url_creds(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (mask & (1 << 1)) != 0
        && let Cow::Owned(next) = mask_bearer(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (mask & ((1 << 2) | (1 << 7))) != 0
        && let Some(ac) = auth_header_ac()
        && let Cow::Owned(next) = mask_kv_or_header(&cur, ac, true)
    {
        cur = Cow::Owned(next);
    }
    if (mask & (1 << 2)) != 0
        && let Some(ac) = kv_secret_ac()
        && let Cow::Owned(next) = mask_kv_or_header(&cur, ac, true)
    {
        cur = Cow::Owned(next);
    }
    if (mask & ((1 << 3) | (1 << 4) | (1 << 5) | (1 << 6))) != 0
        && let Cow::Owned(next) = mask_prefixed_secrets(&cur, mask)
    {
        cur = Cow::Owned(next);
    }
    cur
}

/// Redact built-in secrets plus caller-supplied custom token prefixes (`LoggingPolicy.custom_secret_prefixes`).
#[must_use]
pub fn redact_secrets_with_custom<'a>(input: &'a str, custom_prefixes: &[String]) -> Cow<'a, str> {
    let mut cur = redact_text_cow(input);
    for raw_pref in custom_prefixes {
        let pref = raw_pref.trim();
        if pref.is_empty() || !cur.contains(pref) {
            continue;
        }
        let s = cur.as_ref();
        let bs = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        let mut changed = false;
        while let Some(rel) = s[pos..].find(pref) {
            let start = pos + rel;
            let mut end = start + pref.len();
            while end < bs.len() && is_tok_ch(bs[end]) {
                end += 1;
            }
            if end > start + pref.len() && left_wb(bs, start) && right_wb(bs, end) {
                out.push_str(&s[pos..start]);
                out.push_str(pref);
                out.push_str("***");
                pos = end;
                changed = true;
            } else {
                out.push_str(&s[pos..start + pref.len()]);
                pos = start + pref.len();
            }
        }
        if changed {
            out.push_str(&s[pos..]);
            cur = Cow::Owned(out);
        }
    }
    cur
}

/// Mask Windows local user profile segments (`C:\Users\<name>\` -> `C:\Users\***\`) when exporting diagnostics.
#[must_use]
pub fn redact_user_paths_cow(input: &str) -> Cow<'_, str> {
    if input.len() < 10 || !(input.contains("Users") || input.contains("users")) {
        return Cow::Borrowed(input);
    }
    replace_with(input, |bs, from| {
        let mut cur = from;
        while cur + 9 < bs.len() {
            let Some(pos) = bs[cur..]
                .windows(2)
                .position(|w| w[0].is_ascii_alphabetic() && w[1] == b':')
                .map(|r| cur + r)
            else {
                break;
            };
            let mut p = pos + 2;
            let s1 = p;
            while p < bs.len() && matches!(bs[p], b'\\' | b'/') {
                p += 1;
            }
            if p > s1
                && bs
                    .get(p..p + 5)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"users"))
            {
                p += 5;
                let s2 = p;
                while p < bs.len() && matches!(bs[p], b'\\' | b'/') {
                    p += 1;
                }
                if p > s2 {
                    let seg_start = p;
                    while p < bs.len()
                        && !matches!(
                            bs[p],
                            b'\\' | b'/' | b'\r' | b'\n' | b'"' | b'\'' | b' ' | b',' | b';'
                        )
                    {
                        p += 1;
                    }
                    if p > seg_start {
                        return Some((seg_start, p, "***"));
                    }
                }
            }
            cur = pos + 2;
        }
        None
    })
}

const SENSITIVE_KEY_NEEDLES: [&str; 13] = [
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "privatekey",
    "jwt",
    "x-api-key",
];

#[inline]
fn bytes_eq_ascii_icase_tail(hay: &[u8], tail: &[u8]) -> bool {
    hay.len() >= tail.len() && hay[hay.len() - tail.len()..].eq_ignore_ascii_case(tail)
}

#[must_use]
pub(crate) fn is_sensitive_json_key(key: &str) -> bool {
    let has_match = SENSITIVE_KEY_NEEDLES
        .iter()
        .any(|n| crate::sync::contains_ignore_ascii_case(key, n));
    if !has_match {
        return false;
    }
    !bytes_eq_ascii_icase_tail(key.as_bytes(), b"tokens")
        && !bytes_eq_ascii_icase_tail(key.as_bytes(), b"_tokens")
        && !crate::sync::contains_ignore_ascii_case(key, "tokenbudget")
        && !crate::sync::contains_ignore_ascii_case(key, "token_budget")
}

/// Fast zero-allocation precheck on serialized JSON bytes: returns `true` only if secret patterns or sensitive keys may exist.
#[must_use]
pub(crate) fn json_bytes_need_dom_redaction(raw_json: &[u8]) -> bool {
    if redact_ac().is_some_and(|ac| ac.find(raw_json).is_some()) {
        return true;
    }
    let Ok(text) = std::str::from_utf8(raw_json) else {
        return true;
    };
    SENSITIVE_KEY_NEEDLES
        .iter()
        .any(|n| crate::sync::contains_ignore_ascii_case(text, n))
}

/// Zero-allocation read-only check whether a [`Value`] contains any secret text or non-empty sensitive key field.
#[must_use]
pub fn value_needs_dom_redaction(v: &Value) -> bool {
    match v {
        Value::String(s) => {
            !s.is_empty() && redact_ac().is_some_and(|ac| ac.find(s.as_bytes()).is_some())
        }
        Value::Array(arr) => arr.iter().any(value_needs_dom_redaction),
        Value::Object(map) => map.iter().any(|(k, val)| {
            (is_sensitive_json_key(k) && matches!(val, Value::String(s) if !s.is_empty()))
                || value_needs_dom_redaction(val)
        }),
        _ => false,
    }
}

/// Recursively redact secrets in structured JSON values (strings and secret-key fields).
pub fn redact_json_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Cow::Owned(clean) = redact_text_cow(s) {
                *s = clean;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_sensitive_json_key(k)
                    && let Value::String(s) = val
                    && !s.is_empty()
                {
                    *s = "***".to_owned();
                    continue;
                }
                redact_json_value(val);
            }
        }
        _ => {}
    }
}
