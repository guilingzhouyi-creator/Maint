//! POSIX `TZ` specification and `/etc/localtime` TZif footer UTC-bias parser.

/// Parse a POSIX TZ string (e.g. `CST-8`, `UTC0`, `EST5EDT`, `IST-5:30`) into UTC offset minutes
/// (positive east of UTC, matching `current_tz_utc_bias_minutes`).
#[must_use]
pub fn parse_posix_tz_offset_minutes(tz_spec: &str) -> Option<i32> {
    let s = tz_spec.trim().trim_start_matches(':');
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("UTC") || s.eq_ignore_ascii_case("GMT") || s == "Z" {
        return Some(0);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if bytes[0] == b'<' {
        i = bytes.iter().position(|&b| b == b'>')? + 1;
    } else {
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
    }
    if i >= bytes.len() {
        return None;
    }
    // POSIX TZ sign is inverted relative to ISO-8601 (`UTC+8` is written `CST-8`).
    let posix_sign = match bytes[i] {
        b'-' => {
            i += 1;
            -1i32
        }
        b'+' => {
            i += 1;
            1i32
        }
        _ => 1i32,
    };
    let rest = &s[i..];
    let num_end = rest
        .bytes()
        .position(|b| !b.is_ascii_digit() && b != b':')
        .unwrap_or(rest.len());
    let num_part = &rest[..num_end];
    if num_part.is_empty() {
        return None;
    }
    let mut parts = num_part.split(':');
    let hours: i32 = parts.next()?.parse().ok()?;
    let mins: i32 = parts.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    if !(0..=24).contains(&hours) || !(0..=59).contains(&mins) {
        return None;
    }
    // Invert POSIX sign to return standard UTC offset minutes (east positive).
    Some(-posix_sign * (hours * 60 + mins))
}

#[cfg(unix)]
pub(super) fn read_etc_localtime_posix_tz_footer() -> Option<String> {
    let raw = std::fs::read("/etc/localtime").ok()?;
    if raw.len() < 4 || &raw[..4] != b"TZif" {
        return None;
    }
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let nl = trimmed.iter().rposition(|&b| b == b'\n')?;
    std::str::from_utf8(&trimmed[nl + 1..])
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
