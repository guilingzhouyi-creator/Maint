use super::secret_scan::{
    find_bytes_from, left_wb, metric_kv_ac, replace_with, right_wb, scan_digits_end, skip_ws,
};
use std::borrow::Cow;

#[inline]
fn is_iso_ts_at(bs: &[u8], i: usize) -> Option<usize> {
    if i + 19 > bs.len()
        || !bs[i..i + 4].iter().all(u8::is_ascii_digit)
        || bs[i + 4] != b'-'
        || !bs[i + 5..i + 7].iter().all(u8::is_ascii_digit)
        || bs[i + 7] != b'-'
        || !bs[i + 8..i + 10].iter().all(u8::is_ascii_digit)
        || !matches!(bs[i + 10], b'T' | b' ')
        || !bs[i + 11..i + 13].iter().all(u8::is_ascii_digit)
        || bs[i + 13] != b':'
        || !bs[i + 14..i + 16].iter().all(u8::is_ascii_digit)
        || bs[i + 16] != b':'
        || !bs[i + 17..i + 19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut p = i + 19;
    if bs.get(p) == Some(&b'.') {
        let d_end = scan_digits_end(bs, p + 1);
        if d_end > p + 1 {
            p = d_end;
        }
    }
    if bs.get(p) == Some(&b'Z') {
        p += 1;
    } else if matches!(bs.get(p), Some(b'+' | b'-'))
        && bs
            .get(p + 1..p + 3)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    {
        let q = if bs.get(p + 3) == Some(&b':') {
            p + 4
        } else {
            p + 3
        };
        if bs
            .get(q..q + 2)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        {
            p = q + 2;
        }
    }
    Some(p)
}

pub(super) fn replace_ts_iso(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 19 <= bs.len() {
            if let Some(end) = is_iso_ts_at(bs, i) {
                return Some((i, end, "<TS>"));
            }
            i += 1;
        }
        None
    })
}

pub(super) fn replace_op_json(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, br#""opId""#, cur) {
            let mut p = skip_ws(bs, pos + 6);
            if bs.get(p) == Some(&b':') {
                p = skip_ws(bs, p + 1);
                if bs.get(p) == Some(&b'"') {
                    let vstart = p + 1;
                    if let Some(rel_end) = bs[vstart..].iter().position(|&b| b == b'"')
                        && rel_end > 0
                    {
                        return Some((pos, vstart + rel_end + 1, r#""opId":"<OP>""#));
                    }
                }
            }
            cur = pos + 6;
        }
        None
    })
}

pub(super) fn replace_op_tok(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 5 < bs.len() {
            let pfx_len = if bs[i..].starts_with(b"opId-") || bs[i..].starts_with(b"uac-") {
                if bs[i..].starts_with(b"opId-") { 5 } else { 4 }
            } else if bs[i..].starts_with(b"audit-") {
                6
            } else {
                0
            };
            if pfx_len > 0 && left_wb(bs, i) {
                let mut p = i + pfx_len;
                while p < bs.len() && (bs[p].is_ascii_alphanumeric() || bs[p] == b'-') {
                    p += 1;
                }
                if p > i + pfx_len {
                    return Some((i, p, "<OP>"));
                }
            }
            i += 1;
        }
        None
    })
}

pub(super) fn replace_hash_pid(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 1 < bs.len() {
            if bs[i] == b'#' && bs[i + 1].is_ascii_digit() {
                return Some((i, scan_digits_end(bs, i + 1), "#<PID>"));
            }
            i += 1;
        }
        None
    })
}

pub(super) fn replace_pid_json(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, br#""pid""#, cur) {
            let mut p = skip_ws(bs, pos + 5);
            if bs.get(p) == Some(&b':') {
                p = skip_ws(bs, p + 1);
                let end = scan_digits_end(bs, p);
                if end > p {
                    return Some((pos, end, r#""pid":<PID>"#));
                }
            }
            cur = pos + 5;
        }
        None
    })
}

pub(super) fn replace_pid_kv(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"pid", cur) {
            if left_wb(bs, pos) && matches!(bs.get(pos + 3), Some(b'=' | b':')) {
                let p = skip_ws(bs, pos + 4);
                let end = scan_digits_end(bs, p);
                if end > p {
                    return Some((pos, end, "pid=<PID>"));
                }
            }
            cur = pos + 3;
        }
        None
    })
}

pub(super) fn replace_metric_kv(s: &str) -> Cow<'_, str> {
    let bs = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let Some(ac) = metric_kv_ac() else {
        return Cow::Borrowed(s);
    };
    for mat in ac.find_iter(bs) {
        let idx = mat.start();
        if idx < last || !left_wb(bs, idx) || bs.get(mat.end()) != Some(&b'=') {
            continue;
        }
        let mut p = mat.end() + 1;
        let v_start = p;
        while p < bs.len() && !bs[p].is_ascii_whitespace() {
            p += 1;
        }
        if p == v_start {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(s.len()));
        buf.push_str(&s[last..idx]);
        buf.push_str("<KV>");
        last = p;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&s[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

pub(super) fn replace_bracket_arr<'a>(s: &'a str, key: &[u8], rep: &'a str) -> Cow<'a, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, key, cur) {
            if left_wb(bs, pos) {
                let mut p = pos + key.len();
                while p < bs.len() && bs[p] != b']' {
                    p += 1;
                }
                if bs.get(p) == Some(&b']') {
                    return Some((pos, p + 1, rep));
                }
            }
            cur = pos + key.len();
        }
        None
    })
}

pub(super) fn replace_hits_kv(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"hit", cur) {
            if left_wb(bs, pos) {
                let mut p = pos + 3;
                if bs.get(p) == Some(&b's') {
                    p += 1;
                }
                if bs.get(p) == Some(&b'=') {
                    let d1 = scan_digits_end(bs, p + 1);
                    if d1 > p + 1 {
                        let mut end = d1;
                        if bs.get(d1) == Some(&b'/') {
                            let d2 = scan_digits_end(bs, d1 + 1);
                            if d2 > d1 + 1 {
                                end = d2;
                            }
                        }
                        return Some((pos, end, "hits=<N>"));
                    }
                }
            }
            cur = pos + 3;
        }
        None
    })
}

pub(super) fn replace_misses_kv(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"misses=", cur) {
            if left_wb(bs, pos) {
                let end = scan_digits_end(bs, pos + 7);
                if end > pos + 7 {
                    return Some((pos, end, "misses=<N>"));
                }
            }
            cur = pos + 7;
        }
        None
    })
}

pub(super) fn replace_target_kv(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"target=", cur) {
            if left_wb(bs, pos) {
                let mut p = pos + 7;
                while p < bs.len()
                    && (bs[p].is_ascii_alphanumeric() || matches!(bs[p], b',' | b'/' | b'_' | b'-'))
                {
                    p += 1;
                }
                if p > pos + 7 {
                    return Some((pos, p, "target=<TGT>"));
                }
            }
            cur = pos + 7;
        }
        None
    })
}

pub(super) fn replace_pid_ft_pair(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i < bs.len() {
            if bs[i].is_ascii_digit() && left_wb(bs, i) {
                let d1 = scan_digits_end(bs, i);
                if bs.get(d1) == Some(&b':') {
                    let d2 = scan_digits_end(bs, d1 + 1);
                    if d2 > d1 + 1 && bs.get(d2) == Some(&b'|') {
                        let d3 = scan_digits_end(bs, d2 + 1);
                        if d3 - (d2 + 1) >= 12 && bs.get(d3) == Some(&b'|') {
                            let n_start = d3 + 1;
                            let mut n_end = n_start;
                            while n_end < bs.len()
                                && (bs[n_end].is_ascii_alphanumeric()
                                    || matches!(bs[n_end], b'_' | b'.' | b'-'))
                            {
                                n_end += 1;
                            }
                            if n_end > n_start {
                                // Keep `<name>` after `|`, replacing `<pid>:<x>|<ft>|` -> `<SRC>|`.
                                return Some((i, n_start, "<SRC>|"));
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        None
    })
}

pub(super) fn replace_num_units(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i < bs.len() {
            let mut num_start = i;
            let has_signed_ws = bs[i].is_ascii_whitespace()
                && matches!(bs.get(i + 1), Some(b'+' | b'-'))
                && bs.get(i + 2).is_some_and(u8::is_ascii_digit);
            if has_signed_ws {
                num_start = i + 2;
            } else if !bs[i].is_ascii_digit() || !left_wb(bs, i) {
                i += 1;
                continue;
            }
            let mut d_end = scan_digits_end(bs, num_start);
            if bs.get(d_end) == Some(&b'.') {
                let f_end = scan_digits_end(bs, d_end + 1);
                if f_end > d_end + 1 {
                    d_end = f_end;
                }
            }
            let tail = &bs[d_end..];
            let long_unit = tail.starts_with(b"GB")
                || tail.starts_with(b"MB")
                || tail.starts_with(b"KB")
                || tail.starts_with(b"ms")
                || tail.starts_with(b"%")
                || (tail.starts_with(b"x") && right_wb(bs, d_end + 1));
            let short_unit = !has_signed_ws
                && matches!(tail.first(), Some(b'G' | b'M' | b'K'))
                && right_wb(bs, d_end + 1);
            if long_unit || short_unit {
                let rep_start = if has_signed_ws { i + 1 } else { num_start };
                return Some((rep_start, d_end, "<N>"));
            }
            i = d_end.max(i + 1);
        }
        None
    })
}

fn parse_ipv4_end(bs: &[u8], i: usize) -> Option<usize> {
    if !left_wb(bs, i) {
        return None;
    }
    let mut p = i;
    for oct in 0..4 {
        let d_end = scan_digits_end(bs, p);
        let d_len = d_end - p;
        if !(1..=3).contains(&d_len) {
            return None;
        }
        let val: u16 = std::str::from_utf8(&bs[p..d_end]).ok()?.parse().ok()?;
        if val > 255 {
            return None;
        }
        p = d_end;
        if oct < 3 {
            if bs.get(p) != Some(&b'.') {
                return None;
            }
            p += 1;
        }
    }
    right_wb(bs, p).then_some(p)
}

pub(super) fn replace_ipv4_non_loopback(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 7 <= bs.len() {
            if bs[i].is_ascii_digit()
                && let Some(end) = parse_ipv4_end(bs, i)
            {
                if !bs[i..end].starts_with(b"127.") {
                    return Some((i, end, "<IP>"));
                }
                i = end;
                continue;
            }
            i += 1;
        }
        None
    })
}
