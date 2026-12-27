use super::secret_scan::{has_ascii_digit, scan_digits_end, sig_ac, skip_ws};
use super::signature::{
    replace_bracket_arr, replace_hash_pid, replace_hits_kv, replace_ipv4_non_loopback,
    replace_metric_kv, replace_misses_kv, replace_num_units, replace_op_json, replace_op_tok,
    replace_pid_ft_pair, replace_pid_json, replace_pid_kv, replace_target_kv, replace_ts_iso,
};
use super::text_json::{SigJsonHead, redact_text_cow};
use serde_json::Value;
use std::borrow::Cow;

fn parse_text_log_prefix(line: &str) -> Option<(&str, &str)> {
    let bs = line.as_bytes();
    if bs.len() < 28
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
    let mut p = 19;
    if bs.get(p) == Some(&b'.') {
        let d_end = scan_digits_end(bs, p + 1);
        if d_end == p + 1 {
            return None;
        }
        p = d_end;
    }
    if bs.get(p) == Some(&b'Z') {
        p += 1;
    }
    let ws1 = p;
    p = skip_ws(bs, p);
    if p == ws1 || bs.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let lvl_ok = ["INFO", "WARN", "ERROR"].iter().any(|lvl| {
        bs.get(p..p + lvl.len()) == Some(lvl.as_bytes()) && {
            let q = skip_ws(bs, p + lvl.len());
            bs.get(q) == Some(&b']') && {
                p = q + 1;
                true
            }
        }
    });
    if !lvl_ok {
        return None;
    }
    let ws2 = p;
    p = skip_ws(bs, p);
    if p == ws2 || bs.get(p) != Some(&b'[') {
        return None;
    }
    let comp_start = p + 1;
    let comp_end = comp_start + bs[comp_start..].iter().position(|&b| b == b']')?;
    p = skip_ws(bs, comp_end + 1);
    if p == comp_end + 1 || bs.get(p) != Some(&b'[') {
        return None;
    }
    let b2_rel = bs[p + 1..].iter().position(|&b| b == b']')?;
    p = p + 1 + b2_rel + 1;
    let ws3 = p;
    p = skip_ws(bs, p);
    if p == ws3 {
        return None;
    }
    Some((line[comp_start..comp_end].trim(), &line[p..]))
}

/// Exact parity with `Get-MaintAnomalySignature`.
#[must_use]
pub fn anomaly_signature(line: &str) -> String {
    if line.is_empty() {
        return String::new();
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(head) = crate::from_json_bytes::<SigJsonHead<'_>>(trimmed.as_bytes()) {
            if let Some(msg) = head.message {
                let cp = head.component.filter(|s| !s.is_empty()).unwrap_or("log");
                let ev = head.event.filter(|s| !s.is_empty()).unwrap_or("evt");
                return event_signature(cp, ev, msg);
            }
        } else if let Ok(Value::Object(map)) = crate::from_json_bytes::<Value>(trimmed.as_bytes())
            && let Some(msg_val) = map.get("message")
        {
            let cp = map
                .get("component")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("log");
            let ev = map
                .get("event")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("evt");
            let msg = msg_val.as_str().unwrap_or("");
            return event_signature(cp, ev, msg);
        }
        return normalize_signature_core(line, memchr::memchr(b'|', line.as_bytes()).is_some());
    }
    if let Some((comp, msg)) = parse_text_log_prefix(line) {
        return event_signature(comp, "text", msg);
    }
    normalize_signature_core(line, memchr::memchr(b'|', line.as_bytes()).is_some())
}

/// Compute normalized signature directly from structured event fields (`component`, `event`, `msg`).
#[must_use]
pub fn event_signature(component: &str, event: &str, msg: &str) -> String {
    let cp = if component.is_empty() {
        "log"
    } else {
        component
    };
    let ev = if event.is_empty() { "evt" } else { event };
    let msg_has_pipe = memchr::memchr(b'|', msg.as_bytes()).is_some();
    let total_len = cp.len() + ev.len() + msg.len() + 2;
    let mut stack = [0u8; 512];
    if total_len <= stack.len() {
        let mut p = 0usize;
        stack[p..p + cp.len()].copy_from_slice(cp.as_bytes());
        p += cp.len();
        stack[p] = b'|';
        p += 1;
        stack[p..p + ev.len()].copy_from_slice(ev.as_bytes());
        p += ev.len();
        stack[p] = b'|';
        p += 1;
        stack[p..p + msg.len()].copy_from_slice(msg.as_bytes());
        if let Ok(core) = std::str::from_utf8(&stack[..total_len]) {
            return normalize_signature_core(core, msg_has_pipe);
        }
    }
    let mut core = String::with_capacity(total_len);
    core.push_str(cp);
    core.push('|');
    core.push_str(ev);
    core.push('|');
    core.push_str(msg);
    normalize_signature_core(&core, msg_has_pipe)
}

/// Deterministic `<DOMAIN>-<8hex>` signature ID shared by write-time pre-tagging and read-time clustering.
#[must_use]
pub fn event_sig_id(component: &str, event: &str, domain: &str, msg: &str) -> String {
    let sig = event_signature(component, event, msg);
    format!("{domain}-{}", sha1_hex8(&sig))
}

fn normalize_signature_core(core: &str, allow_pid_ft_pair: bool) -> String {
    let mut cur: Cow<'_, str> = redact_text_cow(core);
    let sb = cur.as_bytes();
    let has_digit = has_ascii_digit(sb);
    let has_hash = memchr::memchr(b'#', sb).is_some();
    let has_eq = memchr::memchr(b'=', sb).is_some();
    let has_ts_sep =
        has_digit && memchr::memchr(b'-', sb).is_some() && memchr::memchr(b':', sb).is_some();

    let mut ac_mask = 0u16;
    if let Some(ac) = sig_ac() {
        for mat in ac.find_iter(sb) {
            ac_mask |= 1u16 << mat.pattern().as_usize();
        }
    }

    if has_ts_sep && let Cow::Owned(next) = replace_ts_iso(&cur) {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 0)) != 0
        && let Cow::Owned(next) = replace_op_json(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & 0b111) != 0
        && let Cow::Owned(next) = replace_op_tok(&cur)
    {
        cur = Cow::Owned(next);
    }
    if has_hash
        && has_digit
        && let Cow::Owned(next) = replace_hash_pid(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 3)) != 0 && has_digit {
        if let Cow::Owned(next) = replace_pid_json(&cur) {
            cur = Cow::Owned(next);
        }
        if let Cow::Owned(next) = replace_pid_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if has_eq && let Cow::Owned(next) = replace_metric_kv(&cur) {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 4)) != 0
        && let Cow::Owned(next) = replace_bracket_arr(&cur, b"top=[", "top=[<TOP>]")
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 5)) != 0
        && let Cow::Owned(next) = replace_bracket_arr(&cur, b"Ghosts=[", "Ghosts=[<G>]")
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 6)) != 0
        && let Cow::Owned(next) = replace_bracket_arr(&cur, b"DupSev=[", "DupSev=[<D>]")
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 7)) != 0
        && has_digit
        && let Cow::Owned(next) = replace_hits_kv(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 8)) != 0
        && has_digit
        && let Cow::Owned(next) = replace_misses_kv(&cur)
    {
        cur = Cow::Owned(next);
    }
    if (ac_mask & (1 << 9)) != 0
        && let Cow::Owned(next) = replace_target_kv(&cur)
    {
        cur = Cow::Owned(next);
    }
    if has_digit {
        if allow_pid_ft_pair && let Cow::Owned(next) = replace_pid_ft_pair(&cur) {
            cur = Cow::Owned(next);
        }
        if let Cow::Owned(next) = replace_num_units(&cur) {
            cur = Cow::Owned(next);
        }
        if memchr::memchr(b'.', cur.as_bytes()).is_some()
            && let Cow::Owned(next) = replace_ipv4_non_loopback(&cur)
        {
            cur = Cow::Owned(next);
        }
    }
    let s = cur.trim();
    if s.chars().count() > 200 {
        let mut out: String = s.chars().take(197).collect();
        out.push_str("...");
        out
    } else if s.len() == cur.len() {
        match cur {
            Cow::Owned(owned) => owned,
            Cow::Borrowed(b) => b.to_owned(),
        }
    } else {
        s.to_owned()
    }
}

/// Compute raw RFC 3174 SHA-1 5-word `[u32; 5]` digest without allocating a hex `String`.
#[must_use]
pub fn sha1_words(input: &str) -> [u32; 5] {
    let bytes = input.as_bytes();
    let bit_len = (bytes.len() as u64).saturating_mul(8);
    let pad_chunks_len = (bytes.len() + 9).div_ceil(64) * 64;
    let mut stack_buf = [0u8; 256];
    let mut heap_buf: Vec<u8>;
    let padded: &[u8] = if pad_chunks_len <= stack_buf.len() {
        stack_buf[..bytes.len()].copy_from_slice(bytes);
        stack_buf[bytes.len()] = 0x80;
        stack_buf[pad_chunks_len - 8..pad_chunks_len].copy_from_slice(&bit_len.to_be_bytes());
        &stack_buf[..pad_chunks_len]
    } else {
        heap_buf = Vec::with_capacity(pad_chunks_len);
        heap_buf.extend_from_slice(bytes);
        heap_buf.push(0x80);
        heap_buf.resize(pad_chunks_len - 8, 0);
        heap_buf.extend_from_slice(&bit_len.to_be_bytes());
        &heap_buf
    };

    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let b = &chunk[i * 4..i * 4 + 4];
            *slot = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h
}

#[must_use]
fn sha1_hex_full(input: &str) -> String {
    let h = sha1_words(input);
    let mut out = String::with_capacity(40);
    for word in h {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{word:08x}"));
    }
    out
}

/// Minimal deterministic RFC 3174 SHA-1 full 40-char lowercase hex (non-cryptographic).
#[must_use]
pub fn sha1_hex(input: &str) -> String {
    sha1_hex_full(input)
}

/// Minimal deterministic RFC 3174 SHA-1 8-char prefix matching `MaintenanceLogger.ps1` `sigId`.
#[must_use]
pub fn sha1_hex8(input: &str) -> String {
    format!("{:08x}", sha1_words(input)[0])
}
