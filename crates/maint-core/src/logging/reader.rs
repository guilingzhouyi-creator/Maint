use crate::error::{MaintError, Result};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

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

/// Stream lines transparently from plain UTF-8 or `.gz` file using a reusable 64 KiB buffer (zero `Vec<String>`).
pub fn for_each_any_log_line<F>(path: &Path, mut cb: F) -> Result<()>
where
    F: FnMut(&str),
{
    if !path.is_file() {
        return Ok(());
    }
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    fn stream_buf<R: BufRead>(mut reader: R, cb: &mut impl FnMut(&str)) {
        let mut raw = Vec::with_capacity(512);
        let mut idx = 0usize;
        loop {
            raw.clear();
            let Ok(n) = reader.read_until(b'\n', &mut raw) else {
                break;
            };
            if n == 0 {
                break;
            }
            let trimmed = raw
                .strip_suffix(b"\n")
                .unwrap_or(&raw)
                .strip_suffix(b"\r")
                .unwrap_or_else(|| raw.strip_suffix(b"\n").unwrap_or(&raw));
            let clean = if idx == 0 && trimmed.starts_with(&[0xEF, 0xBB, 0xBF]) {
                &trimmed[3..]
            } else {
                trimmed
            };
            idx += 1;
            let text = String::from_utf8_lossy(clean);
            cb(&text);
        }
    }
    if path.extension().is_some_and(|e| e == "gz") {
        let reader = BufReader::with_capacity(65_536, GzDecoder::new(f));
        stream_buf(reader, &mut cb);
    } else {
        let reader = BufReader::with_capacity(65_536, f);
        stream_buf(reader, &mut cb);
    }
    Ok(())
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
        let dec = GzDecoder::new(BufReader::with_capacity(65_536, f));
        let reader = BufReader::with_capacity(65_536, dec);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                ln = crate::sync::strip_utf8_bom(&ln).to_owned();
            }
            lines.push(ln);
        }
    } else {
        let reader = BufReader::with_capacity(65_536, f);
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

/// Match rotated shard filenames (`<stem>.YYYYMMDD[-T]HHMMSS(-N)?Z?<ext>(.gz|.pending)?` or `-stamp` form).
#[must_use]
pub fn matches_rotated_archive_name(
    name: &str,
    stem: &str,
    ext: &str,
    allow_pending: bool,
) -> bool {
    let Some(mut rest) = name.strip_prefix(stem) else {
        return false;
    };
    let dash_mode = if let Some(r) = rest.strip_prefix('.') {
        rest = r;
        false
    } else if !allow_pending && rest.starts_with('-') {
        rest = &rest[1..];
        true
    } else {
        return false;
    };
    let rb = rest.as_bytes();
    if rb.len() < 15
        || !rb[..8].iter().all(u8::is_ascii_digit)
        || !matches!(rb[8], b'-' | b'T')
        || !rb[9..15].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mut i = 15;
    if rb.get(i) == Some(&b'-') {
        let j = i + 1;
        let mut k = j;
        while k < rb.len() && rb[k].is_ascii_digit() {
            k += 1;
        }
        if k == j {
            return false;
        }
        i = k;
    }
    if rb.get(i) == Some(&b'Z') {
        i += 1;
    }
    let tail = &rest[i..];
    let after_ext = if dash_mode {
        tail.strip_prefix(".log").or_else(|| tail.strip_prefix(ext))
    } else {
        tail.strip_prefix(ext)
    };
    let Some(suffix) = after_ext else {
        return false;
    };
    if allow_pending {
        suffix.is_empty() || suffix == ".gz" || suffix == ".pending"
    } else {
        suffix == ".gz"
    }
}

/// Parse UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) fast in pure bytes without chrono format strings.
#[must_use]
pub fn parse_iso_utc_z_fast(s: &str) -> Option<DateTime<Utc>> {
    let bs = s.trim().as_bytes();
    if bs.len() < 19
        || !bs[..4].iter().all(u8::is_ascii_digit)
        || bs[4] != b'-'
        || !bs[5..7].iter().all(u8::is_ascii_digit)
        || bs[7] != b'-'
        || !bs[8..10].iter().all(u8::is_ascii_digit)
        || !matches!(bs[10], b'T' | b' ')
        || !bs[11..13].iter().all(u8::is_ascii_digit)
        || bs[13] != b':'
        || !bs[14..16].iter().all(u8::is_ascii_digit)
        || bs[16] != b':'
        || !bs[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let d2 = |off: usize| -> Option<u32> {
        Some(u32::from(bs[off] - b'0') * 10 + u32::from(bs[off + 1] - b'0'))
    };
    let y: i32 = std::str::from_utf8(&bs[..4]).ok()?.parse().ok()?;
    let m = d2(5)?;
    let d = d2(8)?;
    let hh = d2(11)?;
    let mm = d2(14)?;
    let ss = d2(17)?;
    let mut p = 19;
    let mut nanos = 0u32;
    if bs.get(p) == Some(&b'.') {
        p += 1;
        let fstart = p;
        let mut pow = 100_000_000u32;
        while p < bs.len() && bs[p].is_ascii_digit() {
            if pow > 0 {
                nanos += u32::from(bs[p] - b'0') * pow;
                pow /= 10;
            }
            p += 1;
        }
        if p == fstart {
            return None;
        }
    }
    if p < bs.len() {
        if bs[p] == b'Z' && p + 1 == bs.len() {
            // UTC Z
        } else {
            return None;
        }
    }
    let naive = chrono::NaiveDate::from_ymd_opt(y, m, d)?.and_hms_nano_opt(hh, mm, ss, nanos)?;
    Some(Utc.from_utc_datetime(&naive))
}

/// Parse UTC ISO-8601 or `YYYY-MM-DD HH:MM:SS` timestamps strictly to `DateTime<Utc>`.
#[must_use]
pub fn parse_utc_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(dt) = parse_iso_utc_z_fast(s) {
        return Some(dt);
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
    None
}

/// Extract UTC timestamp from JSON/text log line, falling back to `fallback`.
#[must_use]
pub fn get_line_utc(line: &str, fallback: DateTime<Utc>) -> DateTime<Utc> {
    let bs = line.as_bytes();
    if let Some(ts_idx) = bs.windows(4).position(|w| w == br#""ts""#) {
        let mut p = ts_idx + 4;
        while p < bs.len() && bs[p].is_ascii_whitespace() {
            p += 1;
        }
        if bs.get(p) == Some(&b':') {
            p += 1;
            while p < bs.len() && bs[p].is_ascii_whitespace() {
                p += 1;
            }
            if bs.get(p) == Some(&b'"') {
                let s_start = p + 1;
                if let Some(end_rel) = bs[s_start..].iter().position(|&b| b == b'"') {
                    if let Some(dt) = parse_utc_datetime(&line[s_start..s_start + end_rel]) {
                        return dt;
                    }
                }
            }
        }
    }
    let mut i = 0usize;
    while i + 19 <= bs.len() {
        if bs[i].is_ascii_digit()
            && bs[i..i + 4].iter().all(u8::is_ascii_digit)
            && bs[i + 4] == b'-'
            && bs[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && bs[i + 7] == b'-'
            && bs[i + 8..i + 10].iter().all(u8::is_ascii_digit)
            && matches!(bs[i + 10], b'T' | b' ')
            && bs[i + 11..i + 13].iter().all(u8::is_ascii_digit)
            && bs[i + 13] == b':'
            && bs[i + 14..i + 16].iter().all(u8::is_ascii_digit)
            && bs[i + 16] == b':'
            && bs[i + 17..i + 19].iter().all(u8::is_ascii_digit)
        {
            let mut end = i + 19;
            if bs.get(end) == Some(&b'.') {
                let mut f = end + 1;
                while f < bs.len() && bs[f].is_ascii_digit() {
                    f += 1;
                }
                if f > end + 1 {
                    end = f;
                }
            }
            if bs.get(end) == Some(&b'Z') {
                end += 1;
            } else if matches!(bs.get(end), Some(b'+' | b'-'))
                && bs
                    .get(end + 1..end + 3)
                    .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
                && bs.get(end + 3) == Some(&b':')
                && bs
                    .get(end + 4..end + 6)
                    .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
            {
                end += 6;
            }
            if let Some(dt) = parse_utc_datetime(&line[i..end]) {
                return dt;
            }
        }
        i += 1;
    }
    fallback
}
