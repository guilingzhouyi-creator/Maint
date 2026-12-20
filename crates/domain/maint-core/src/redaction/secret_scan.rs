use aho_corasick::AhoCorasick;
use std::borrow::Cow;
use std::sync::OnceLock;

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
pub(super) fn left_wb(bs: &[u8], i: usize) -> bool {
    i == 0 || !is_word_byte(bs[i - 1])
}

#[inline]
pub(super) fn right_wb(bs: &[u8], j: usize) -> bool {
    j >= bs.len() || !is_word_byte(bs[j])
}

#[inline]
pub(super) fn skip_ws(bs: &[u8], mut i: usize) -> usize {
    while i < bs.len() && bs[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

#[inline]
pub(super) fn scan_digits_end(bs: &[u8], mut i: usize) -> usize {
    while i < bs.len() && bs[i].is_ascii_digit() {
        i += 1;
    }
    i
}

#[inline]
pub(super) fn find_bytes_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(hay.get(from..)?, needle).map(|p| from + p)
}

pub(super) fn replace_with<'a>(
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

pub(super) fn mask_pem_private_key(s: &str) -> Cow<'_, str> {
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
                        return Some((beg, ep + 5, crate::strings::REDACTED_PRIVATE_KEY));
                    }
                    e_cur = end_off + 9;
                }
            }
            cur = beg + 11;
        }
        None
    })
}

pub(super) fn mask_url_creds(s: &str) -> Cow<'_, str> {
    replace_with(s, |bs, from| {
        let mut cur = from;
        while let Some(pos) = find_bytes_from(bs, b"://", cur) {
            let mut p = pos + 3;
            while p < bs.len() && !matches!(bs[p], b'/' | b'@') && !bs[p].is_ascii_whitespace() {
                p += 1;
            }
            if p > pos + 3 && bs.get(p) == Some(&b'@') {
                return Some((pos, p + 1, crate::strings::REDACTED_URL_CREDS));
            }
            cur = pos + 3;
        }
        None
    })
}

pub(super) fn mask_kv_or_header<'a>(
    s: &'a str,
    ac: &AhoCorasick,
    eq_or_colon: bool,
) -> Cow<'a, str> {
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
        buf.push_str(crate::strings::REDACTED_MASK);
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

pub(super) fn mask_bearer(s: &str) -> Cow<'_, str> {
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
                    return Some((tok_start, p, crate::strings::REDACTED_MASK));
                }
            }
            cur = ws_start;
        }
        None
    })
}

#[inline]
pub(super) fn is_tok_ch(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

pub(super) fn mask_prefixed_secrets(s: &str, mask: u32) -> Cow<'_, str> {
    let bs = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let Some(ac) = prefixed_secret_ac() else {
        return Cow::Borrowed(s);
    };
    for mat in ac.find_iter(bs) {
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
                (crate::strings::REDACTED_SK_PREFIX, p)
            }
            1 if (mask & (1 << 4)) != 0 => {
                let mut p = idx + 4;
                while p < bs.len() && is_tok_ch(bs[p]) {
                    p += 1;
                }
                if p < idx + 24 || !right_wb(bs, p) {
                    continue;
                }
                (crate::strings::REDACTED_AIZA_PREFIX, p)
            }
            2..=6 if (mask & (1 << 5)) != 0 => {
                let mut p = idx + 4;
                while p < bs.len() && is_word_byte(bs[p]) {
                    p += 1;
                }
                if p < idx + 24 || !right_wb(bs, p) {
                    continue;
                }
                (crate::strings::REDACTED_GH_PREFIX, p)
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
                (crate::strings::REDACTED_JWT_PREFIX, p)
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

pub(super) fn auth_header_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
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
            .ok()
    })
    .as_ref()
}

pub(super) fn kv_secret_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build([
                "api_key", "api-key", "apikey", "token", "secret", "password",
            ])
            .ok()
    })
    .as_ref()
}

pub(super) fn prefixed_secret_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::new(["sk-", "AIza", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "eyJ"]).ok()
    })
    .as_ref()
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

pub(super) fn metric_kv_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(METRIC_KEYS)
            .ok()
    })
    .as_ref()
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

pub(super) fn redact_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(REDACT_CUES)
            .ok()
    })
    .as_ref()
}

pub(super) fn sig_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| AhoCorasick::new(SIG_CUES).ok()).as_ref()
}

#[inline]
pub(super) fn has_ascii_digit(bytes: &[u8]) -> bool {
    bytes.iter().any(u8::is_ascii_digit)
}
