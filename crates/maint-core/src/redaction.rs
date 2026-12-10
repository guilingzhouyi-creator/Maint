use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::OnceLock;

struct RedactPatterns {
    url_creds: Regex,
    bearer: Regex,
    kv_secret: Regex,
    sk_key: Regex,
    aiza_key: Regex,
    gh_token: Regex,
    text_prefix: Regex,
    ts_iso: Regex,
    op_json: Regex,
    op_tok: Regex,
    hash_pid: Regex,
    pid_json: Regex,
    pid_kv: Regex,
    metric_kv: Regex,
    top_arr: Regex,
    ghosts_arr: Regex,
    dups_arr: Regex,
    hits_kv: Regex,
    misses_kv: Regex,
    target_kv: Regex,
    pid_ft_pair: Regex,
    num_unit_long: Regex,
    num_unit_short: Regex,
    ipv4_non_loopback: Regex,
    jwt_token: Regex,
    auth_header: Regex,
    pem_private_key: Regex,
    user_profile_path: Regex,
}

fn patterns() -> &'static RedactPatterns {
    static PATS: OnceLock<RedactPatterns> = OnceLock::new();
    // ALLOW_REASON: compile-time constant regex table initialized once in `OnceLock` and covered by unit tests.
    #[allow(clippy::expect_used)]
    PATS.get_or_init(|| {
        // Every regex below is a static constant verified by unit tests.
        RedactPatterns {
            url_creds: Regex::new(r"://[^/@\s]+@").expect("static regex"),
            bearer: Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+").expect("static regex"),
            kv_secret: Regex::new(r"(?i)((?:api[_-]?key|token|secret|password)\s*[=:]\s*)\S+")
                .expect("static regex"),
            sk_key: Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").expect("static regex"),
            aiza_key: Regex::new(r"\bAIza[0-9A-Za-z_-]{20,}\b").expect("static regex"),
            gh_token: Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b").expect("static regex"),
            text_prefix: Regex::new(
                r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+\[(?:INFO|WARN|ERROR)\s*\]\s+\[([^\]]+)\]\s+\[[^\]]*\]\s+(.*)$",
            )
            .expect("static regex"),
            ts_iso: Regex::new(
                r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
            )
            .expect("static regex"),
            op_json: Regex::new(r#""opId"\s*:\s*"[^"]+""#).expect("static regex"),
            op_tok: Regex::new(r"\b(?:opId|audit|uac)-[A-Za-z0-9\-Z]+").expect("static regex"),
            hash_pid: Regex::new(r"#\d+").expect("static regex"),
            pid_json: Regex::new(r#""pid"\s*:\s*\d+"#).expect("static regex"),
            pid_kv: Regex::new(r"\bpid[=:]\s*\d+").expect("static regex"),
            metric_kv: Regex::new(
                r"\b(?:infPid|pid|privMb|priv|wsMb|vramAllocMb|vramAlloc|vramResMb|vramPeakResMb|vramPeakRes|vramPreRes|vramAfterRes|peakResMb|usedGb|used|freeGb|commitPct|commit|standbyGb|standby|nonPaged|coreBoot|freeZeroGb|pagesInSec|copyHitPct|dPriv|win|pfUsedMb|compMb|msMpPrivMb|dur|maxTokens|items|exit_ip|ip|gen|port|bridge_port|upstream_port|oldPort|cooldown_remaining_sec|remaining_sec|rem|uptime_min|gov_iv_sec|constraints|exec|errs|reclaimed|cleanable|score)=\S+",
            )
            .expect("static regex"),
            top_arr: Regex::new(r"\btop=\[[^\]]*\]").expect("static regex"),
            ghosts_arr: Regex::new(r"\bGhosts=\[[^\]]*\]").expect("static regex"),
            dups_arr: Regex::new(r"\bDupSev=\[[^\]]*\]").expect("static regex"),
            hits_kv: Regex::new(r"\bhit(?:s)?=\d+(?:/\d+)?").expect("static regex"),
            misses_kv: Regex::new(r"\bmisses=\d+").expect("static regex"),
            target_kv: Regex::new(r"\btarget=[A-Za-z0-9,/_-]+").expect("static regex"),
            pid_ft_pair: Regex::new(r"\b\d+:\d+\|\d{12,}\|([A-Za-z0-9_.-]+)")
                .expect("static regex"),
            // Exact replacements for lookaheads `(?=(?:GB|MB|KB|ms|%|x\b))` and `(?=[GMK]\b)`, including signed deltas (`+574.4MB`).
            num_unit_long: Regex::new(r"(?:(\s)[+-]|\b)\d+(?:\.\d+)?(GB|MB|KB|ms|%|x\b)")
                .expect("static regex"),
            num_unit_short: Regex::new(r"\b\d+(?:\.\d+)?([GMK]\b)").expect("static regex"),
            ipv4_non_loopback: Regex::new(
                r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
            )
            .expect("static regex"),
            jwt_token: Regex::new(
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            )
            .expect("static regex"),
            auth_header: Regex::new(
                r"(?i)((?:authorization|proxy-authorization|set-cookie|cookie|x-api-key)\s*[:=]\s*)\S+",
            )
            .expect("static regex"),
            pem_private_key: Regex::new(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .expect("static regex"),
            user_profile_path: Regex::new(
                r#"(?i)([A-Za-z]:[\\/]+Users[\\/]+)([^\\/\r\n"' ,;]+)"#,
            )
            .expect("static regex"),
        }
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
    let p = patterns();
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    if (mask & (1 << 8)) != 0 {
        if let Cow::Owned(next) = p
            .pem_private_key
            .replace_all(&cur, "[REDACTED_PRIVATE_KEY]")
        {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 0)) != 0 && memchr::memchr(b'@', cur.as_bytes()).is_some() {
        if let Cow::Owned(next) = p.url_creds.replace_all(&cur, "://***@") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 1)) != 0 {
        if let Cow::Owned(next) = p.bearer.replace_all(&cur, "${1}***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & ((1 << 2) | (1 << 7))) != 0 {
        if let Cow::Owned(next) = p.auth_header.replace_all(&cur, "${1}***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 2)) != 0 {
        if let Cow::Owned(next) = p.kv_secret.replace_all(&cur, "${1}***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 3)) != 0 {
        if let Cow::Owned(next) = p.sk_key.replace_all(&cur, "sk-***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 4)) != 0 {
        if let Cow::Owned(next) = p.aiza_key.replace_all(&cur, "AIza***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 5)) != 0 {
        if let Cow::Owned(next) = p.gh_token.replace_all(&cur, "gh_***") {
            cur = Cow::Owned(next);
        }
    }
    if (mask & (1 << 6)) != 0 {
        if let Cow::Owned(next) = p.jwt_token.replace_all(&cur, "eyJ***") {
            cur = Cow::Owned(next);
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
    patterns().user_profile_path.replace_all(input, "${1}***")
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
    ("devmem", 0),
    ("agent", 0),
    ("dev-memory", 0),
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
    ("clash", 5),
    ("doh", 5),
    ("tz", 5),
    ("uac", 6),
    ("elev", 6),
    ("audit", 8),
];

const MSG_DOMAIN_SPECS: &[(&str, u8)] = &[
    ("dev-memory", 0),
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
    ("WinDivert", 5),
    ("ProxyBridge", 5),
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

/// Exact parity with `Get-MaintAnomalySignature`.
#[must_use]
pub fn anomaly_signature(line: &str) -> String {
    if line.is_empty() {
        return String::new();
    }
    let p = patterns();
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
    if let Some(caps) = p.text_prefix.captures(line) {
        let comp = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let msg = caps.get(2).map(|m| m.as_str()).unwrap_or("");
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
    let p = patterns();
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
        if let Cow::Owned(next) = p.ts_iso.replace_all(&cur, "<TS>") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 0)) != 0 {
        if let Cow::Owned(next) = p.op_json.replace_all(&cur, r#""opId":"<OP>""#) {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & 0b111) != 0 {
        if let Cow::Owned(next) = p.op_tok.replace_all(&cur, "<OP>") {
            cur = Cow::Owned(next);
        }
    }
    if has_hash && has_digit {
        if let Cow::Owned(next) = p.hash_pid.replace_all(&cur, "#<PID>") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 3)) != 0 && has_digit {
        if let Cow::Owned(next) = p.pid_json.replace_all(&cur, r#""pid":<PID>"#) {
            cur = Cow::Owned(next);
        }
        if let Cow::Owned(next) = p.pid_kv.replace_all(&cur, "pid=<PID>") {
            cur = Cow::Owned(next);
        }
    }
    if has_eq {
        if let Cow::Owned(next) = p.metric_kv.replace_all(&cur, "<KV>") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 4)) != 0 {
        if let Cow::Owned(next) = p.top_arr.replace_all(&cur, "top=[<TOP>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 5)) != 0 {
        if let Cow::Owned(next) = p.ghosts_arr.replace_all(&cur, "Ghosts=[<G>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 6)) != 0 {
        if let Cow::Owned(next) = p.dups_arr.replace_all(&cur, "DupSev=[<D>]") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 7)) != 0 && has_digit {
        if let Cow::Owned(next) = p.hits_kv.replace_all(&cur, "hits=<N>") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 8)) != 0 && has_digit {
        if let Cow::Owned(next) = p.misses_kv.replace_all(&cur, "misses=<N>") {
            cur = Cow::Owned(next);
        }
    }
    if (ac_mask & (1 << 9)) != 0 {
        if let Cow::Owned(next) = p.target_kv.replace_all(&cur, "target=<TGT>") {
            cur = Cow::Owned(next);
        }
    }
    if has_digit {
        if allow_pid_ft_pair {
            if let Cow::Owned(next) = p.pid_ft_pair.replace_all(&cur, "<SRC>|$1") {
                cur = Cow::Owned(next);
            }
        }
        if let Cow::Owned(next) = p.num_unit_long.replace_all(&cur, "${1}<N>${2}") {
            cur = Cow::Owned(next);
        }
        if let Cow::Owned(next) = p.num_unit_short.replace_all(&cur, "<N>${1}") {
            cur = Cow::Owned(next);
        }
        if memchr::memchr(b'.', cur.as_bytes()).is_some() {
            if let Cow::Owned(next) =
                p.ipv4_non_loopback
                    .replace_all(&cur, |caps: &regex::Captures<'_>| {
                        let matched = caps.get(0).map_or("", |m| m.as_str());
                        if matched.starts_with("127.") {
                            matched.to_owned()
                        } else {
                            "<IP>".to_owned()
                        }
                    })
            {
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
