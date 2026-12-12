use aho_corasick::AhoCorasick;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::OnceLock;

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn left_wb(bs: &[u8], i: usize) -> bool {
    i == 0 || !is_word_byte(bs[i - 1])
}

#[inline]
fn right_wb(bs: &[u8], j: usize) -> bool {
    j >= bs.len() || !is_word_byte(bs[j])
}

#[inline]
fn skip_ws(bs: &[u8], mut i: usize) -> usize {
    while i < bs.len() && bs[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

#[inline]
fn scan_digits_end(bs: &[u8], mut i: usize) -> usize {
    while i < bs.len() && bs[i].is_ascii_digit() {
        i += 1;
    }
    i
}

#[inline]
fn find_bytes_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(hay.get(from..)?, needle).map(|p| from + p)
}

fn replace_with<'a>(
    s: &'a str,
    mut find_next: impl FnMut(&[u8], usize) -> Option<(usize, usize, &'a str)>,
) -> Cow<'a, str> {
    let bs = s.as_bytes();
    let mut i = 0usize;
    let mut out: Option<String> = None;
    let mut last = 0usize;
    while i < bs.len() {
        if let Some((start, end, rep)) = find_next(bs, i) {
            let buf = out.get_or_insert_with(|| String::with_capacity(s.len()));
            buf.push_str(&s[last..start]);
            buf.push_str(rep);
            last = end;
            i = end.max(i + 1);
        } else {
            break;
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&s[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

fn mask_pem_private_key(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(beg) = find_bytes_from(bs, b"-----BEGIN ", cur) {
            let mut p = beg + 11;
            while p < bs.len()
                && (bs[p].is_ascii_uppercase() || bs[p].is_ascii_digit() || bs[p] == b' ')
            {
                p += 1;
            }
            if bs[..p].ends_with(b"PRIVATE KEY") && bs.get(p..p + 5) == Some(b"-----") {
                let body_start = p + 5;
                let limit = (body_start + 4120).min(bs.len());
                let mut e_cur = body_start;
                while let Some(end_off) = find_bytes_from(&bs[..limit], b"-----END ", e_cur) {
                    let mut ep = end_off + 9;
                    while ep < bs.len()
                        && (bs[ep].is_ascii_uppercase()
                            || bs[ep].is_ascii_digit()
                            || bs[ep] == b' ')
                    {
                        ep += 1;
                    }
                    if bs[..ep].ends_with(b"PRIVATE KEY") && bs.get(ep..ep + 5) == Some(b"-----") {
                        return Some((beg, ep + 5, "[REDACTED_PRIVATE_KEY]"));
                    }
                    e_cur = end_off + 9;
                }
            }
            cur = beg + 11;
        }
        None
    })
}

fn mask_url_creds(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"://", cur) {
            let mut p = pos + 3;
            while p < bs.len() && !matches!(bs[p], b'/' | b'@') && !bs[p].is_ascii_whitespace() {
                p += 1;
            }
            if p > pos + 3 && bs.get(p) == Some(&b'@') {
                return Some((pos, p + 1, "://***@"));
            }
            cur = pos + 3;
        }
        None
    })
}

fn mask_kv_or_header<'a>(s: &'a str, ac: &AhoCorasick, eq_or_colon: bool) -> Cow<'a, str> {
    let bs = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for mat in ac.find_iter(bs) {
        let start = mat.start();
        if start < last {
            continue;
        }
        let mut p = skip_ws(bs, mat.end());
        if p >= bs.len() || !(bs[p] == b'=' || (eq_or_colon && bs[p] == b':')) {
            continue;
        }
        p = skip_ws(bs, p + 1);
        let val_start = p;
        while p < bs.len() && !bs[p].is_ascii_whitespace() {
            p += 1;
        }
        if p == val_start {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(s.len()));
        buf.push_str(&s[last..val_start]);
        buf.push_str("***");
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

fn mask_bearer(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while cur + 7 < bs.len() {
            let Some(rel) = bs[cur..]
                .windows(6)
                .position(|w| w.eq_ignore_ascii_case(b"bearer"))
            else {
                break;
            };
            let start = cur + rel;
            let ws_start = start + 6;
            let mut p = skip_ws(bs, ws_start);
            if p > ws_start {
                let tok_start = p;
                while p < bs.len()
                    && (bs[p].is_ascii_alphanumeric() || matches!(bs[p], b'.' | b'_' | b'-'))
                {
                    p += 1;
                }
                if p > tok_start {
                    return Some((tok_start, p, "***"));
                }
            }
            cur = ws_start;
        }
        None
    })
}

#[inline]
fn is_tok_ch(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn mask_prefixed_secrets(s: &str, mask: u32) -> Cow<'_, str> {
    let bs = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for mat in prefixed_secret_ac().find_iter(bs) {
        let idx = mat.start();
        if idx < last || !left_wb(bs, idx) {
            continue;
        }
        let (rep, end) = match mat.pattern().as_usize() {
            0 if (mask & (1 << 3)) != 0 => {
                let mut p = idx + 3;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < idx + 19 || !right_wb(bs, p) {
                    continue;
                }
                ("sk-***", p)
            }
            1 if (mask & (1 << 4)) != 0 => {
                let mut p = idx + 4;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < idx + 24 || !right_wb(bs, p) {
                    continue;
                }
                ("AIza***", p)
            }
            2..=6 if (mask & (1 << 5)) != 0 => {
                let mut p = idx + 4;
                while p < bs.len() && is_word_byte(bs[p]) {
                    p += 1;
                }
                if p < idx + 24 || !right_wb(bs, p) {
                    continue;
                }
                ("gh_***", p)
            }
            7 if (mask & (1 << 6)) != 0 => {
                let mut p = idx + 3;
                let s1 = p;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < s1 + 8 || bs.get(p) != Some(&b'.') {
                    continue;
                }
                p += 1;
                let s2 = p;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < s2 + 8 || bs.get(p) != Some(&b'.') {
                    continue;
                }
                p += 1;
                let s3 = p;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < s3 + 8 || !right_wb(bs, p) {
                    continue;
                }
                ("eyJ***", p)
            }
            _ => continue,
        };
        let buf = out.get_or_insert_with(|| String::with_capacity(s.len()));
        buf.push_str(&s[last..idx]);
        buf.push_str(rep);
        last = end;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&s[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

fn auth_header_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `auth_header_ac` Aho-Corasick automaton initialized once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build([
                "proxy-authorization",
                "authorization",
                "set-cookie",
                "cookie",
                "x-api-key",
            ])
            .expect("static auth headers")
    })
}

fn kv_secret_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `kv_secret_ac` Aho-Corasick automaton initialized once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build([
                "api_key", "api-key", "apikey", "token", "secret", "password",
            ])
            .expect("static kv secrets")
    })
}

fn prefixed_secret_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `prefixed_secret_ac` Aho-Corasick automaton initialized once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        AhoCorasick::new(["sk-", "AIza", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "eyJ"])
            .expect("static secret prefixes")
    })
}

const METRIC_KEYS: &[&str] = &[
    "infPid",
    "pid",
    "privMb",
    "priv",
    "wsMb",
    "vramAllocMb",
    "vramAlloc",
    "vramResMb",
    "vramPeakResMb",
    "vramPeakRes",
    "vramPreRes",
    "vramAfterRes",
    "peakResMb",
    "usedGb",
    "used",
    "freeGb",
    "commitPct",
    "commit",
    "standbyGb",
    "standby",
    "nonPaged",
    "coreBoot",
    "freeZeroGb",
    "pagesInSec",
    "copyHitPct",
    "dPriv",
    "win",
    "pfUsedMb",
    "compMb",
    "msMpPrivMb",
    "dur",
    "maxTokens",
    "items",
    "exit_ip",
    "ip",
    "gen",
    "port",
    "bridge_port",
    "upstream_port",
    "oldPort",
    "cooldown_remaining_sec",
    "remaining_sec",
    "rem",
    "uptime_min",
    "gov_iv_sec",
    "constraints",
    "exec",
    "errs",
    "reclaimed",
    "cleanable",
    "score",
];

fn metric_kv_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `metric_kv_ac` Aho-Corasick automaton initialized once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(METRIC_KEYS)
            .expect("static metric keys")
    })
}

const REDACT_CUES: &[&str] = &[
    "://",      // 0: url_creds
    "bearer",   // 1: bearer
    "key",      // 2: kv_secret
    "token",    // 3: kv_secret
    "secret",   // 4: kv_secret
    "password", // 5: kv_secret
    "sk-",      // 6: sk_key
    "aiza",     // 7: aiza_key
    "ghp_",     // 8..12: gh_token
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "eyj",           // 13: jwt_token
    "authorization", // 14: auth_header
    "cookie",        // 15: auth_header
    "private key",   // 16: pem_private_key
];

const SIG_CUES: &[&str] = &[
    "opId",     // 0: op_json / op_tok
    "audit-",   // 1: op_tok
    "uac-",     // 2: op_tok
    "pid",      // 3: pid_json / pid_kv / metric_kv
    "top=[",    // 4: top_arr
    "Ghosts=[", // 5: ghosts_arr
    "DupSev=[", // 6: dups_arr
    "hit",      // 7: hits_kv (`hit=` / `hits=`)
    "misses=",  // 8: misses_kv
    "target=",  // 9: target_kv
];

fn redact_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `REDACT_CUES` automaton built once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(REDACT_CUES)
            .expect("static redaction cues")
    })
}

fn sig_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    // ALLOW_REASON: static `SIG_CUES` automaton built once in `OnceLock`.
    #[allow(clippy::expect_used)]
    AC.get_or_init(|| AhoCorasick::new(SIG_CUES).expect("static signature cues"))
}

#[inline]
fn has_ascii_digit(bytes: &[u8]) -> bool {
    bytes.iter().any(u8::is_ascii_digit)
}

#[derive(Deserialize)]
struct SigJsonHead<'a> {
    #[serde(borrow)]
    component: Option<&'a str>,
    #[serde(borrow)]
    event: Option<&'a str>,
    #[serde(borrow)]
    message: Option<&'a str>,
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
    let mut mask = 0u32;
    for mat in redact_ac().find_iter(input.as_bytes()) {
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
    if (mask & (1 << 8)) != 0 {
        if let Cow::Owned(next) = mask_pem_private_key(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 0)) != 0 && memchr::memchr(b'@', cur.as_bytes()).is_some() {
        if let Cow::Owned(next) = mask_url_creds(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 1)) != 0 {
        if let Cow::Owned(next) = mask_bearer(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (mask & ((1 << 2) | (1 << 7))) != 0 {
        if let Cow::Owned(next) = mask_kv_or_header(&cur, auth_header_ac(), true) {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 2)) != 0 {
        if let Cow::Owned(next) = mask_kv_or_header(&cur, kv_secret_ac(), true) {
            cur = Cow::Owned(next);
        }
    }
    if (mask & ((1 << 3) | (1 << 4) | (1 << 5) | (1 << 6))) != 0 {
        if let Cow::Owned(next) = mask_prefixed_secrets(&cur, mask) {
            cur = Cow::Owned(next);
        }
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

fn is_sensitive_json_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    contains_any(
        &k,
        &[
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
        ],
    ) && !k.ends_with("tokens")
        && !k.ends_with("_tokens")
        && !k.contains("tokenbudget")
        && !k.contains("token_budget")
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
                if is_sensitive_json_key(k) {
                    if let Value::String(s) = val {
                        if !s.is_empty() {
                            *s = "***".to_owned();
                            continue;
                        }
                    }
                }
                redact_json_value(val);
            }
        }
        _ => {}
    }
}

struct AnomalyDomainMatchers {
    comp_ac: Option<AhoCorasick>,
    msg_ac: Option<AhoCorasick>,
}

const COMP_DOMAIN_SPECS: &[(&str, u8)] = &[
    ("distill", 0),
    ("agent", 0),
    ("mem", 1),
    ("boot", 1),
    ("cpu", 2),
    ("gpu", 3),
    ("disk", 4),
    ("clean", 4),
    ("gc", 4),
    ("net", 5),
    ("proxy", 5),
    ("dns", 5),
    ("doh", 5),
    ("tz", 5),
    ("uac", 6),
    ("elev", 6),
    ("audit", 8),
];

const MSG_DOMAIN_SPECS: &[(&str, u8)] = &[
    ("inference_server", 0),
    ("CON-MEM", 1),
    ("Ghost", 1),
    ("NonPaged", 1),
    ("coreBoot", 1),
    ("DupSev", 1),
    ("privMb", 1),
    ("dPriv=", 1),
    ("monotonic growth", 1),
    ("standbyGb", 1),
    ("msMpPrivMb", 1),
    ("vramResMb", 1),
    ("runtime_mem_spike", 1),
    ("proc_leak_suspect", 1),
    ("standby_cache_thrash", 1),
    ("msmpeng_high_mem", 1),
    ("CON-CPU", 2),
    ("dpcStorm", 2),
    ("throttled", 2),
    ("CON-GPU", 3),
    ("VRAM", 3),
    ("SharedSpill", 3),
    ("CON-DISK", 4),
    ("vhdx", 4),
    ("CON-PORT", 5),
    ("CASCADE", 5),
    ("curlrc", 5),
    ("TZ_FLAP", 5),
    ("TOOLCHAIN_TZ", 5),
    ("SYS_TZ_SYNC", 5),
    ("TZ_BASELINE", 5),
    ("tz_", 5),
    ("proxy_runtime", 5),
    ("GeoIP", 5),
    ("timezone", 5),
    ("portproxy", 5),
    ("CON-ELEV", 6),
    ("UAC_", 6),
    ("companion=", 7),
    ("ext-task:", 7),
    ("third_party", 7),
];

fn anomaly_matchers() -> &'static AnomalyDomainMatchers {
    static MATCHERS: OnceLock<AnomalyDomainMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let comp_pats: Vec<&str> = COMP_DOMAIN_SPECS.iter().map(|&(p, _)| p).collect();
        let msg_pats: Vec<&str> = MSG_DOMAIN_SPECS.iter().map(|&(p, _)| p).collect();
        AnomalyDomainMatchers {
            comp_ac: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&comp_pats)
                .ok(),
            msg_ac: AhoCorasick::builder().build(&msg_pats).ok(),
        }
    })
}

/// Exact parity with `Get-MaintAnomalyDomain` using zero-allocation static Aho-Corasick bitmask scan.
#[must_use]
pub fn anomaly_domain(component: &str, message: &str) -> &'static str {
    let m = anomaly_matchers();
    let mut comp_mask = 0u16;
    if let Some(ref ac) = m.comp_ac {
        for mat in ac.find_iter(component) {
            comp_mask |= 1u16 << COMP_DOMAIN_SPECS[mat.pattern().as_usize()].1;
        }
    }
    let mut msg_mask = 0u16;
    if let Some(ref ac) = m.msg_ac {
        for mat in ac.find_iter(message) {
            msg_mask |= 1u16 << MSG_DOMAIN_SPECS[mat.pattern().as_usize()].1;
        }
    }
    let combined = comp_mask | msg_mask;
    if (combined & (1 << 0)) != 0 {
        return "AGENT";
    }
    if (combined & (1 << 1)) != 0 {
        return "MEM";
    }
    if (combined & (1 << 2)) != 0 {
        return "CPU";
    }
    if (combined & (1 << 3)) != 0 {
        return "GPU";
    }
    if (combined & (1 << 4)) != 0 {
        return "DISK";
    }
    if (combined & (1 << 5)) != 0 {
        return "NET";
    }
    if (combined & (1 << 6)) != 0 {
        return "UAC";
    }
    if (combined & (1 << 7)) != 0 || crate::logging::is_third_party_component(component) {
        return "EXT";
    }
    if (combined & (1 << 8)) != 0 {
        return "AUDIT";
    }
    "OTHER"
}

/// Classify anomaly domain while checking policy-configured `domain_classifier_overrides` first.
#[must_use]
pub fn anomaly_domain_with_rules(
    component: &str,
    message: &str,
    overrides: &[crate::config::DomainClassifierRuleSpec],
) -> String {
    if overrides.is_empty() {
        return anomaly_domain(component, message).to_owned();
    }
    let comp_low = component.to_ascii_lowercase();
    let msg_low = message.to_ascii_lowercase();
    for rule in overrides {
        let pat_raw = rule.pattern.trim();
        let dom = rule.domain.trim();
        if pat_raw.is_empty() || dom.is_empty() {
            continue;
        }
        let pat = pat_raw.to_ascii_lowercase();
        let scope = rule.scope.trim();
        let matched = if scope.eq_ignore_ascii_case("component") {
            comp_low.contains(&pat)
        } else if scope.eq_ignore_ascii_case("message") {
            msg_low.contains(&pat)
        } else {
            comp_low.contains(&pat) || msg_low.contains(&pat)
        };
        if matched {
            return dom.to_ascii_uppercase();
        }
    }
    anomaly_domain(component, message).to_owned()
}

#[inline]
fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

#[must_use]
pub fn domain_hint_cmd(domain: &str) -> String {
    let exe = crate::discovery::maint_exe_display();
    let suffix = match domain {
        "MEM" => "report logs --domain MEM --agent-summary",
        "CPU" | "GPU" => "audit --scope Quick --no-wsl --agent-summary",
        "DISK" => "audit --scope Full --agent-summary",
        "NET" => "audit --scope Network --agent-summary",
        "UAC" => "audit --scope Security --no-wsl --agent-summary",
        "AGENT" => "report logs --domain AGENT --agent-summary",
        "EXT" => "report logs --scope third_party --agent-summary",
        _ => "report logs --hours 24 --agent-summary",
    };
    format!("\"{exe}\" {suffix}")
}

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

fn replace_ts_iso(s: &str) -> Cow<'_, str> {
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

fn replace_op_json(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, br#""opId""#, cur) {
            let mut p = skip_ws(bs, pos + 6);
            if bs.get(p) == Some(&b':') {
                p = skip_ws(bs, p + 1);
                if bs.get(p) == Some(&b'"') {
                    let vstart = p + 1;
                    if let Some(rel_end) = bs[vstart..].iter().position(|&b| b == b'"') {
                        if rel_end > 0 {
                            return Some((pos, vstart + rel_end + 1, r#""opId":"<OP>""#));
                        }
                    }
                }
            }
            cur = pos + 6;
        }
        None
    })
}

fn replace_op_tok(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 5 < bs.len() {
            let pfx_len = if bs[i..].starts_with(b"opId-") || bs[i..].starts_with(b"uac-") {
                if bs[i..].starts_with(b"opId-") {
                    5
                } else {
                    4
                }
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

fn replace_hash_pid(s: &str) -> Cow<'_, str> {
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

fn replace_pid_json(s: &str) -> Cow<'_, str> {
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

fn replace_pid_kv(s: &str) -> Cow<'_, str> {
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

fn replace_metric_kv(s: &str) -> Cow<'_, str> {
    let bs = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for mat in metric_kv_ac().find_iter(bs) {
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

fn replace_bracket_arr<'a>(s: &'a str, key: &[u8], rep: &'a str) -> Cow<'a, str> {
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

fn replace_hits_kv(s: &str) -> Cow<'_, str> {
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

fn replace_misses_kv(s: &str) -> Cow<'_, str> {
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

fn replace_target_kv(s: &str) -> Cow<'_, str> {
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

fn replace_pid_ft_pair(s: &str) -> Cow<'_, str> {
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

fn replace_num_units(s: &str) -> Cow<'_, str> {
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

fn replace_ipv4_non_loopback(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, mut i| {
        while i + 7 <= bs.len() {
            if bs[i].is_ascii_digit() {
                if let Some(end) = parse_ipv4_end(bs, i) {
                    if !bs[i..end].starts_with(b"127.") {
                        return Some((i, end, "<IP>"));
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
        None
    })
}

/// Exact parity with `Get-MaintAnomalySignature`.
#[must_use]
pub fn anomaly_signature(line: &str) -> String {
    if line.is_empty() {
        return String::new();
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(head) = serde_json::from_str::<SigJsonHead<'_>>(trimmed) {
            if let Some(msg) = head.message {
                let cp = head.component.filter(|s| !s.is_empty()).unwrap_or("log");
                let ev = head.event.filter(|s| !s.is_empty()).unwrap_or("evt");
                return event_signature(cp, ev, msg);
            }
        } else if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            if let Some(msg_val) = map.get("message") {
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
    let mut core = String::with_capacity(cp.len() + ev.len() + msg.len() + 2);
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
    for mat in sig_ac().find_iter(sb) {
        ac_mask |= 1u16 << mat.pattern().as_usize();
    }

    if has_ts_sep {
        if let Cow::Owned(next) = replace_ts_iso(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 0)) != 0 {
        if let Cow::Owned(next) = replace_op_json(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & 0b111) != 0 {
        if let Cow::Owned(next) = replace_op_tok(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if has_hash && has_digit {
        if let Cow::Owned(next) = replace_hash_pid(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 3)) != 0 && has_digit {
        if let Cow::Owned(next) = replace_pid_json(&cur) {
            cur = Cow::Owned(next);
        }
        if let Cow::Owned(next) = replace_pid_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if has_eq {
        if let Cow::Owned(next) = replace_metric_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 4)) != 0 {
        if let Cow::Owned(next) = replace_bracket_arr(&cur, b"top=[", "top=[<TOP>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 5)) != 0 {
        if let Cow::Owned(next) = replace_bracket_arr(&cur, b"Ghosts=[", "Ghosts=[<G>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 6)) != 0 {
        if let Cow::Owned(next) = replace_bracket_arr(&cur, b"DupSev=[", "DupSev=[<D>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 7)) != 0 && has_digit {
        if let Cow::Owned(next) = replace_hits_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 8)) != 0 && has_digit {
        if let Cow::Owned(next) = replace_misses_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 9)) != 0 {
        if let Cow::Owned(next) = replace_target_kv(&cur) {
            cur = Cow::Owned(next);
        }
    }
    if has_digit {
        if allow_pid_ft_pair {
            if let Cow::Owned(next) = replace_pid_ft_pair(&cur) {
                cur = Cow::Owned(next);
            }
        }
        if let Cow::Owned(next) = replace_num_units(&cur) {
            cur = Cow::Owned(next);
        }
        if memchr::memchr(b'.', cur.as_bytes()).is_some() {
            if let Cow::Owned(next) = replace_ipv4_non_loopback(&cur) {
                cur = Cow::Owned(next);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_domain_and_signature_collapse_dynamic_ips_and_cooldowns() {
        assert_eq!(
            anomaly_domain(
                "maintd-user",
                "[TZ_FLAP_CIRCUIT_OPEN] target=Asia/Tokyo cooldown_remaining_sec=112"
            ),
            "NET"
        );
        assert_eq!(
            anomaly_domain(
                "maintd-sys",
                "[SYS_TZ_SYNC] target=Tokyo Standard Time iana=Asia/Tokyo"
            ),
            "NET"
        );

        let a = r#"{"component":"maintd-user","event":"tz_stabilize","message":"exit ip=198.51.100.12 target=America/New_York hit=1/2 rem=12s"}"#;
        let b = r#"{"component":"maintd-user","event":"tz_stabilize","message":"exit ip=203.0.113.99 target=Europe/London hit=2/2 rem=0s"}"#;
        assert_eq!(anomaly_signature(a), anomaly_signature(b));

        // Loopback 127.0.0.1 remains visible while exit IPv4 collapses cleanly.
        let loop_line = r#"{"component":"maintd-user","event":"proxy","message":"listen 127.0.0.1 exit 198.51.100.44"}"#;
        let sig = anomaly_signature(loop_line);
        assert!(sig.contains("127.0.0.1"));
        assert!(sig.contains("<IP>"));
        assert!(!sig.contains("198.51.100.44"));

        // Different constraint pass ratios & PID_GROWTH deltas collapse into one cluster each, keeping proc family.
        let ad1 = r#"{"component":"audit","event":"audit_done","message":"scope=Full verdict=ATTENTION constraints=17/20 cFree=164.1GB"}"#;
        let ad2 = r#"{"component":"audit","event":"audit_done","message":"scope=Full verdict=ATTENTION constraints=19/20 cFree=166.08GB"}"#;
        assert_eq!(anomaly_signature(ad1), anomaly_signature(ad2));

        let sp1 = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:34656|134409182518835824|Antigravity +574.4MB)] commit=46.7% used=17.12G standby=13.72G regime=HEALTHY_WARM"}"#;
        let sp2 = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:41020|134409999999999999|Antigravity +719.1MB)] commit=52.1% used=18.2G standby=11.0G regime=HEALTHY_WARM"}"#;
        let sp_other = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:6248|134409955512785026|MsMpEng +308.1MB)] commit=50% used=16.91G standby=14.33G regime=HEALTHY_WARM"}"#;
        let sig_sp1 = anomaly_signature(sp1);
        assert_eq!(sig_sp1, anomaly_signature(sp2));
        assert!(sig_sp1.contains("Antigravity"));
        assert_ne!(sig_sp1, anomaly_signature(sp_other));
    }

    #[test]
    fn expanded_redaction_covers_jwt_headers_pem_and_user_paths() {
        let jwt = "Authorization: Bearer tok_1 token=abc eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let red_jwt = redact_text(jwt);
        assert!(!red_jwt.contains("eyJhbGci"));
        assert!(red_jwt.contains("eyJ***"));
        assert!(red_jwt.contains("Authorization: ***"));

        let cookie = "cookie=session_secret_value; x-api-key: raw_key_xyz";
        let red_hdr = redact_text(cookie);
        assert!(!red_hdr.contains("session_secret_value"));
        assert!(!red_hdr.contains("raw_key_xyz"));

        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let red_pem = redact_text(pem);
        assert_eq!(red_pem, "[REDACTED_PRIVATE_KEY]");

        let up = redact_user_paths_cow(r"C:\Users\alice\AppData\Local\Maint\logs");
        assert_eq!(up.as_ref(), r"C:\Users\***\AppData\Local\Maint\logs");
    }
}
