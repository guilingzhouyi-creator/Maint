use regex::Regex;
use serde_json::Value;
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
    num_unit_long: Regex,
    num_unit_short: Regex,
}

fn patterns() -> &'static RedactPatterns {
    static PATS: OnceLock<RedactPatterns> = OnceLock::new();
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
                r"\b(?:infPid|pid|privMb|priv|wsMb|vramAllocMb|vramAlloc|vramResMb|vramPeakResMb|vramPeakRes|vramPreRes|vramAfterRes|peakResMb|usedGb|used|freeGb|commitPct|commit|standbyGb|standby|nonPaged|coreBoot|freeZeroGb|pagesInSec|copyHitPct|dPriv|win|pfUsedMb|compMb|msMpPrivMb|dur|maxTokens|items)=\S+",
            )
            .expect("static regex"),
            top_arr: Regex::new(r"\btop=\[[^\]]*\]").expect("static regex"),
            ghosts_arr: Regex::new(r"\bGhosts=\[[^\]]*\]").expect("static regex"),
            dups_arr: Regex::new(r"\bDupSev=\[[^\]]*\]").expect("static regex"),
            hits_kv: Regex::new(r"\bhits=\d+").expect("static regex"),
            misses_kv: Regex::new(r"\bmisses=\d+").expect("static regex"),
            target_kv: Regex::new(r"\btarget=[A-Za-z0-9,_-]+").expect("static regex"),
            // Exact replacements for lookaheads `(?=(?:GB|MB|KB|ms|%|x\b))` and `(?=[GMK]\b)`
            num_unit_long: Regex::new(r"\b\d+(?:\.\d+)?(GB|MB|KB|ms|%|x\b)").expect("static regex"),
            num_unit_short: Regex::new(r"\b\d+(?:\.\d+)?([GMK]\b)").expect("static regex"),
        }
    })
}

/// Exact parity with `ConvertTo-MaintRedactedText`, unified with API token patterns.
#[must_use]
pub fn redact_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let p = patterns();
    let s1 = p.url_creds.replace_all(text, "://***@");
    let s2 = p.bearer.replace_all(&s1, "${1}***");
    let s3 = p.kv_secret.replace_all(&s2, "${1}***");
    let s4 = p.sk_key.replace_all(&s3, "sk-***");
    let s5 = p.aiza_key.replace_all(&s4, "AIza***");
    p.gh_token.replace_all(&s5, "gh_***").into_owned()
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
            *s = redact_text(s);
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

/// Exact parity with `Get-MaintAnomalyDomain`.
#[must_use]
pub fn anomaly_domain(component: &str, message: &str) -> &'static str {
    let c = component.to_ascii_lowercase();
    if contains_any(&c, &["distill", "devmem", "agent", "dev-memory"])
        || contains_any(message, &["dev-memory", "inference_server"])
    {
        return "AGENT";
    }
    if contains_any(&c, &["mem", "boot"])
        || contains_any(
            message,
            &[
                "CON-MEM",
                "Ghost",
                "NonPaged",
                "coreBoot",
                "DupSev",
                "privMb",
                "dPriv=",
                "monotonic growth",
                "standbyGb",
                "msMpPrivMb",
                "vramResMb",
                "runtime_mem_spike",
                "proc_leak_suspect",
                "standby_cache_thrash",
                "msmpeng_high_mem",
            ],
        )
    {
        return "MEM";
    }
    if c.contains("cpu") || contains_any(message, &["CON-CPU", "dpcStorm", "throttled"]) {
        return "CPU";
    }
    if c.contains("gpu") || contains_any(message, &["CON-GPU", "VRAM", "SharedSpill"]) {
        return "GPU";
    }
    if contains_any(&c, &["disk", "clean", "gc"]) || contains_any(message, &["CON-DISK", "vhdx"]) {
        return "DISK";
    }
    if contains_any(&c, &["net", "proxy", "dns", "clash"])
        || contains_any(message, &["CON-PORT", "WinDivert", "ProxyBridge"])
    {
        return "NET";
    }
    if contains_any(&c, &["uac", "elev"]) || contains_any(message, &["CON-ELEV", "UAC_"]) {
        return "UAC";
    }
    if c.contains("audit") {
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
        "NET" => "audit --scope Network",
        "UAC" => "audit --scope Security --no-wsl",
        "AGENT" => "report logs --domain AGENT --agent-summary",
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
    let core: String = if trimmed.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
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
                format!("{cp}|{ev}|{msg}")
            } else {
                line.to_owned()
            }
        } else {
            line.to_owned()
        }
    } else if let Some(caps) = p.text_prefix.captures(line) {
        let comp = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let msg = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        format!("{comp}|text|{msg}")
    } else {
        line.to_owned()
    };

    let s = redact_text(&core);
    let s = p.ts_iso.replace_all(&s, "<TS>");
    let s = p.op_json.replace_all(&s, r#""opId":"<OP>""#);
    let s = p.op_tok.replace_all(&s, "<OP>");
    let s = p.hash_pid.replace_all(&s, "#<PID>");
    let s = p.pid_json.replace_all(&s, r#""pid":<PID>"#);
    let s = p.pid_kv.replace_all(&s, "pid=<PID>");
    let s = p.metric_kv.replace_all(&s, "<KV>");
    let s = p.top_arr.replace_all(&s, "top=[<TOP>]");
    let s = p.ghosts_arr.replace_all(&s, "Ghosts=[<G>]");
    let s = p.dups_arr.replace_all(&s, "DupSev=[<D>]");
    let s = p.hits_kv.replace_all(&s, "hits=<N>");
    let s = p.misses_kv.replace_all(&s, "misses=<N>");
    let s = p.target_kv.replace_all(&s, "target=<TGT>");
    let s = p.num_unit_long.replace_all(&s, "<N>${1}");
    let s = p.num_unit_short.replace_all(&s, "<N>${1}");
    let s = s.trim();

    if s.chars().count() > 200 {
        let mut out: String = s.chars().take(197).collect();
        out.push_str("...");
        out
    } else {
        s.to_owned()
    }
}

#[must_use]
fn sha1_hex_full(input: &str) -> String {
    let mut msg = input.as_bytes().to_vec();
    let bit_len = (msg.len() as u64).saturating_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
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
    let full = sha1_hex_full(input);
    full.chars().take(8).collect()
}
