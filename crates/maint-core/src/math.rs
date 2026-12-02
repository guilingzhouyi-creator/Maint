use chrono::{DateTime, Utc};

/// Format a UTC timestamp as compact ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[inline]
#[must_use]
pub fn format_utc_iso(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Return current UTC timestamp formatted as compact ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[inline]
#[must_use]
pub fn now_iso_utc() -> String {
    format_utc_iso(Utc::now())
}

/// Deterministic scalar rounding helper shared across all telemetry, chart, and ledger crates.
#[inline]
#[must_use]
pub fn round_n(val: f64, digits: i32) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let f = 10f64.powi(digits);
    (val * f).round() / f
}

/// Non-inlined unstable `f64::total_cmp` slice sorter eliminating DriftSort stable-sort monomorph bloat (~800 KiB).
#[inline(never)]
pub fn sort_f64_by_total(slice: &mut [f64], descending: bool) {
    if descending {
        slice.sort_unstable_by(|a, b| b.total_cmp(a));
    } else {
        slice.sort_unstable_by(f64::total_cmp);
    }
}

/// Non-inlined unstable key-based float sorter for audit/report structs.
#[inline(never)]
pub fn sort_by_f64_key<T>(slice: &mut [T], descending: bool, mut key: impl FnMut(&T) -> f64) {
    if descending {
        slice.sort_unstable_by(|a, b| key(b).total_cmp(&key(a)));
    } else {
        slice.sort_unstable_by(|a, b| key(a).total_cmp(&key(b)));
    }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lossy UTF-8 URL/URI percent-decoder shared between cleanup path normalization and session parsers.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_and_percent_decode_work() {
        assert_eq!(round_n(12.3456, 2), 12.35);
        assert_eq!(round_n(f64::NAN, 2), 0.0);
        assert_eq!(percent_decode("c%3A/dev%20repo"), "c:/dev repo");
        assert!(now_iso_utc().ends_with('Z'));
    }
}
