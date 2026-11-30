use crate::charts::parse_utc_flex;
use flate2::write::GzEncoder;
use flate2::Compression;
use maint_core::error::Result;
pub use maint_core::redaction::sha1_hex;
use maint_core::redaction::sha1_hex8;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

pub const DISTILL_SCHEMA_VERSION: u32 = 3;

const CANON_WORKSPACES: &[(&str, &str)] = &[
    (
        "c:/code_game-development/vscode-extensions/webgames",
        "R:/CODE/vscode-extensions/WebGames",
    ),
    (
        "r:/code/vscode-extensions/webgames",
        "R:/CODE/vscode-extensions/WebGames",
    ),
    (
        "c:/code_game-development/vscode-extensions",
        "R:/CODE/vscode-extensions",
    ),
    ("r:/code/vscode-extensions", "R:/CODE/vscode-extensions"),
    (
        "c:/code_game-development/auto-refactor",
        "R:/CODE/vscode-extensions",
    ),
    ("c:/code_game-development/praxis", "R:/CODE/praxis"),
    ("r:/code/praxis", "R:/CODE/praxis"),
    ("c:/code_game-development/portal", "R:/CODE/portal"),
    ("r:/code/portal", "R:/CODE/portal"),
];

const KNOWN_EXTRA_ROOTS: &[&str] = &[
    "c:/maintenance",
    "c:/users/guiling/appdata/local/antigravityproxypair/setup",
    "c:/users/guiling/appdata/local/pc-maintenance",
];

struct ExtractRegexes {
    kv_secret: Regex,
    sk: Regex,
    aiza: Regex,
    gh: Regex,
    query_secret: Regex,
    ws: Regex,
    data_img: Regex,
    data_uri: Regex,
    media_tag: Regex,
    img_self: Regex,
    user_req: Regex,
    xml_block: Regex,
    blank_runs: Regex,
    ws_path: Regex,
    rel_file: Regex,
    symbol_err: Regex,
    heading: Regex,
}

fn rxs() -> &'static ExtractRegexes {
    static RX: OnceLock<ExtractRegexes> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| ExtractRegexes {
        kv_secret: Regex::new(
            r#"(?i)(token|secret|password|apikey|api_key|authorization|bearer|cookie|session_key)\s*[:=]\s*['"]?([A-Za-z0-9._\-+/=]{8,})['"]?"#,
        )
        .expect("static regex"),
        sk: Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").expect("static regex"),
        aiza: Regex::new(r"\bAIza[0-9A-Za-z_-]{20,}\b").expect("static regex"),
        gh: Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b").expect("static regex"),
        query_secret: Regex::new(r#"(?i)([?&](?:token|key|secret|auth|sig|password)=)[^&\s'"]+"#)
            .expect("static regex"),
        ws: Regex::new(r"\s+").expect("static regex"),
        data_img: Regex::new(r"(?i)!\[[^\]]*\]\(data:image/[^)]+\)").expect("static regex"),
        data_uri: Regex::new(
            r"(?i)data:(?:image|video|audio|application/octet-stream)/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=]{32,}",
        )
        .expect("static regex"),
        media_tag: Regex::new(
            r"(?is)<(?:image|img|thumbnail|attachment_image|inline_media)\b[^>]*>.*?</(?:image|img|thumbnail|attachment_image|inline_media)>",
        )
        .expect("static regex"),
        img_self: Regex::new(r"(?is)<img\b[^>]*>").expect("static regex"),
        user_req: Regex::new(r"(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>").expect("static regex"),
        xml_block: Regex::new(r"(?s)<[A-Za-z0-9_.-]{1,48}>.*?</[A-Za-z0-9_.-]{1,48}>")
            .expect("static regex"),
        blank_runs: Regex::new(r"\n{3,}").expect("static regex"),
        ws_path: Regex::new(r#"(?i)(?:file:///)?([A-Za-z]:[/\\][^\s"'<>|`\]\)]+)"#)
            .expect("static regex"),
        rel_file: Regex::new(
            r"\b([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:rs|ts|tsx|js|jsx|py|ps1|psm1|sh|gd|json|toml|md|yml|yaml|cmd|vbs))\b",
        )
        .expect("static regex"),
        symbol_err: Regex::new(
            r"\b(?:CON-[A-Z]+-\d+|GUARD-[A-Z]+-\d+|FGT-[A-Z]+-\d+|ARCH-[A-Z]+-\d+|ADV-[A-Z]+-\d+|ERR_[A-Z0-9_]+|BLOCK_[A-Z0-9_]+|E\d{4}|CS\d{4}|TS\d{4}|[A-Z][A-Za-z0-9]+(?:Service|Manager|Engine|Bridge|Gate|Guard|Probe|Adapter|Store|Cache)|[A-Za-z]+-[A-Za-z0-9-]+\.(?:ps1|py|sh))\b",
        )
        .expect("static regex"),
        heading: Regex::new(r"(?m)^(#{2,4})\s+(.+?)\s*$").expect("static regex"),
    })
}

fn truncate_chars(s: &str, limit: usize) -> String {
    if limit == 0 || s.chars().count() <= limit {
        return s.to_owned();
    }
    let keep = limit.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

#[must_use]
pub fn redact_secret_text(s: &str, limit: usize, collapse_ws: bool) -> String {
    if s.is_empty() {
        return String::new();
    }
    let rx = rxs();
    let s1 = rx.kv_secret.replace_all(s, "${1}=[REDACTED]");
    let s2 = rx.sk.replace_all(&s1, "sk-[REDACTED]");
    let s3 = rx.aiza.replace_all(&s2, "AIza[REDACTED]");
    let s4 = rx.gh.replace_all(&s3, "gh_[REDACTED]");
    let s5 = rx.query_secret.replace_all(&s4, "${1}[REDACTED]");
    let norm = if collapse_ws {
        rx.ws.replace_all(&s5, " ").trim().to_owned()
    } else {
        s5.trim().to_owned()
    };
    truncate_chars(&norm, limit)
}

#[must_use]
pub fn strip_media_bloat(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let rx = rxs();
    let s1 = rx.data_img.replace_all(s, "[image-omitted]");
    let s2 = rx.data_uri.replace_all(&s1, "[base64-media-omitted]");
    let s3 = rx.media_tag.replace_all(&s2, "[image-omitted]");
    rx.img_self.replace_all(&s3, "[image-omitted]").into_owned()
}

const BOILERPLATE_TAGS: &[&str] = &[
    "ADDITIONAL_METADATA",
    "system-reminder",
    "file_folder_and_symbol_links",
    "multi_agent_role",
    "multi_agent_mode",
    "vscode.agentHost",
    "vscode.clientSkills",
    "environment_context",
    "instructions",
    "EXTREMELY_IMPORTANT",
    "CRITICAL_NOTICE",
    "mode_notice",
    "user_rules",
    "skills",
    "featured_plugins",
    "user_information",
    "mcp_servers",
    "subagents",
    "slash_commands",
    "messaging",
    "artifacts",
    "conversation_transcript",
    "guidelines",
    "work_efficiently",
    "communication_style",
    "SYSTEM_MESSAGE",
    "CONTEXT_SUMMARY",
];

fn strip_boilerplate_tags(input: &str) -> String {
    let mut out = input.to_owned();
    for tag in BOILERPLATE_TAGS {
        let open_pfx = format!("<{tag}");
        let close_tok = format!("</{tag}>");
        loop {
            let low = out.to_ascii_lowercase();
            let Some(start) = low.find(&open_pfx.to_ascii_lowercase()) else {
                break;
            };
            let rest = &out[start + open_pfx.len()..];
            let valid_tag_boundary = rest
                .chars()
                .next()
                .is_none_or(|c| c == '>' || c.is_whitespace());
            if !valid_tag_boundary {
                break;
            }
            if let Some(end_rel) = low[start..].find(&close_tok.to_ascii_lowercase()) {
                let end = start + end_rel + close_tok.len();
                out.replace_range(start..end, " ");
            } else {
                break;
            }
        }
    }
    out
}

#[must_use]
pub fn strip_boilerplate(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let rx = rxs();
    let media_clean = strip_media_bloat(s);
    let tag_clean = strip_boilerplate_tags(&media_clean);
    if tag_clean
        .trim_start()
        .starts_with("# AGENTS.md instructions for ")
    {
        return String::new();
    }
    let body = if let Some(c) = rx.user_req.captures(&tag_clean) {
        c[1].to_owned()
    } else {
        rx.xml_block.replace_all(&tag_clean, " ").into_owned()
    };
    rx.blank_runs.replace_all(&body, "\n\n").trim().to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallSummary {
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

#[must_use]
pub fn summarize_tool_call(
    name: &str,
    args_val: Option<&Value>,
    status: &str,
    error_text: &str,
) -> ToolCallSummary {
    let t_name = redact_secret_text(if name.is_empty() { "tool" } else { name }, 48, true);
    let mut target: Option<String> = None;
    if let Some(val) = args_val {
        if let Some(obj) = val.as_object() {
            for k in [
                "CommandLine",
                "command",
                "Path",
                "AbsolutePath",
                "TargetFile",
                "SearchPath",
                "path",
                "file",
                "Query",
                "query",
                "pattern",
                "Description",
                "Role",
            ] {
                if let Some(v) = obj.get(k) {
                    let s = match v {
                        Value::String(st) => st.clone(),
                        _ => v.to_string(),
                    };
                    if !s.is_empty() && s != "null" {
                        target = Some(redact_secret_text(&s, 120, true));
                        break;
                    }
                }
            }
            if target.is_none() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "CodeContent"
                            | "Replacement"
                            | "Target"
                            | "Content"
                            | "content"
                            | "OldString"
                            | "NewString"
                            | "Script"
                            | "diff"
                            | "patch"
                    ) {
                        continue;
                    }
                    let s = match v {
                        Value::String(st) => st.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    };
                    if !s.is_empty() {
                        target = Some(format!("{k}={}", redact_secret_text(&s, 90, true)));
                        break;
                    }
                }
            }
        } else if let Some(s) = val.as_str() {
            if !s.is_empty() {
                target = Some(redact_secret_text(s, 120, true));
            }
        }
    }
    let st_opt = if status.is_empty() {
        None
    } else {
        Some(status.chars().take(24).collect())
    };
    let err_opt = if error_text.is_empty() {
        None
    } else {
        Some(redact_secret_text(
            &strip_media_bloat(error_text),
            160,
            true,
        ))
    };
    ToolCallSummary {
        tool: t_name,
        target,
        status: st_opt,
        err: err_opt,
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawTurn {
    pub role: String,
    pub ts: String,
    pub model: String,
    pub text: String,
    pub tools: Vec<ToolCallSummary>,
    pub has_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactTurn {
    pub i: usize,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tools: Vec<ToolCallSummary>,
    #[serde(
        rename = "hasError",
        skip_serializing_if = "std::ops::Not::not",
        default
    )]
    pub has_error: bool,
}

/// Deduplicate prompt preambles, keep head + mid errors + tail within bounds (`compact_dialogue_turns`).
#[must_use]
pub fn compact_dialogue_turns(
    raw_turns: &[RawTurn],
    max_turns: usize,
    max_total_chars: usize,
) -> Vec<CompactTurn> {
    if raw_turns.is_empty() {
        return Vec::new();
    }
    let mut seen_hashes: HashSet<String> = HashSet::new();
    let mut cleaned: Vec<CompactTurn> = Vec::new();
    for t in raw_turns {
        let role = if t.role.is_empty() {
            "agent".to_owned()
        } else {
            t.role.clone()
        };
        let mut txt = redact_secret_text(&strip_boilerplate(&t.text), 1400, false);
        let tools: Vec<ToolCallSummary> = t.tools.iter().take(6).cloned().collect();
        if txt.is_empty() && tools.is_empty() {
            continue;
        }
        if txt.chars().count() > 120 {
            let pfx: String = txt.chars().take(320).collect();
            let sig = format!("{role}:{}", sha1_hex(&pfx));
            if !seen_hashes.insert(sig) {
                let head: String = txt.chars().take(140).collect();
                txt = format!("{head} [dedup-preamble]");
            }
        }
        cleaned.push(CompactTurn {
            i: cleaned.len(),
            role,
            ts: if t.ts.is_empty() {
                None
            } else {
                Some(t.ts.chars().take(25).collect())
            },
            model: if t.model.is_empty() {
                None
            } else {
                Some(t.model.chars().take(48).collect())
            },
            text: if txt.is_empty() { None } else { Some(txt) },
            tools,
            has_error: t.has_error,
        });
    }

    let mut kept = if cleaned.len() <= max_turns {
        cleaned
    } else {
        let head_n = 10.min(cleaned.len());
        let tail_n = max_turns.saturating_sub(head_n);
        let mid_end = cleaned.len().saturating_sub(tail_n);
        let mid_errs: Vec<CompactTurn> = cleaned[head_n..mid_end]
            .iter()
            .filter(|c| c.has_error)
            .take(6)
            .cloned()
            .collect();
        let tail_budget = tail_n.saturating_sub(mid_errs.len()).max(8);
        let tail_start = cleaned.len().saturating_sub(tail_budget).max(head_n);
        let mut combined = Vec::with_capacity(max_turns);
        combined.extend_from_slice(&cleaned[..head_n]);
        combined.extend(mid_errs);
        combined.extend_from_slice(&cleaned[tail_start..]);
        combined
    };

    let mut total_c: usize = kept
        .iter()
        .map(|k| k.text.as_deref().map_or(0, str::len))
        .sum();
    while kept.len() > 4 && total_c > max_total_chars {
        let mid_range = 1..kept.len() - 1;
        let Some(mid_idx) =
            mid_range.max_by_key(|&idx| kept[idx].text.as_deref().map_or(0, str::len))
        else {
            break;
        };
        let old_len = kept[mid_idx].text.as_deref().map_or(0, str::len);
        if kept[mid_idx]
            .text
            .as_deref()
            .is_none_or(|t| t.chars().count() <= 180)
        {
            kept.remove(mid_idx);
            total_c = total_c.saturating_sub(old_len);
        } else if let Some(ref mut t) = kept[mid_idx].text {
            let mut new_t: String = t.chars().take(157).collect();
            new_t.push_str("...");
            let new_len = new_t.len();
            *t = new_t;
            total_c = total_c.saturating_sub(old_len.saturating_sub(new_len));
        }
    }
    kept
}

#[must_use]
pub fn parse_ts_flex(raw_opt: Option<&Value>) -> f64 {
    let Some(v) = raw_opt else { return 0.0 };
    if let Some(n) = v.as_f64() {
        return if n > 1e12 { n / 1000.0 } else { n };
    }
    let Some(s) = v.as_str() else { return 0.0 };
    let st = s.trim();
    if st.is_empty() || st.starts_with("0001-01-01") {
        return 0.0;
    }
    if let Ok(num) = st.parse::<f64>() {
        return if num > 1e12 { num / 1000.0 } else { num };
    }
    parse_utc_flex(st)
        .map(|d| d.timestamp() as f64 + (d.timestamp_subsec_nanos() as f64 / 1e9))
        .unwrap_or(0.0)
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[must_use]
pub fn decode_uri_or_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut u = raw.trim().trim_matches('"').trim_matches('\'').to_owned();
    if let Some(stripped) = u.strip_prefix(r"\\?\") {
        u = stripped.to_owned();
    }
    if u.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:///"))
    {
        u = percent_decode_path(&u[8..]);
    }
    u = u.replace('/', "\\").trim_end_matches('\\').to_owned();
    let bytes = u.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let lower_drv = (bytes[0] as char).to_ascii_lowercase();
        u = format!("{lower_drv}{}", &u[1..]);
    }
    u
}

#[must_use]
pub fn normalize_to_repo_root(path_str: &str) -> String {
    let p = decode_uri_or_path(path_str);
    if p.is_empty() {
        return String::new();
    }
    let low = p.replace('\\', "/").to_ascii_lowercase();
    if low.contains("/.gemini/antigravity/worktrees/") {
        return r"r:\CODE\vscode-extensions".to_owned();
    }
    for (prefix, target) in CANON_WORKSPACES {
        if low == *prefix || low.starts_with(&format!("{prefix}/")) {
            return decode_uri_or_path(target);
        }
    }
    for &kroot in KNOWN_EXTRA_ROOTS {
        if low == kroot || low.starts_with(&format!("{kroot}/")) {
            return decode_uri_or_path(kroot);
        }
    }
    for cont in ["c:/code_game-development/", "r:/code/", "c:/code/"] {
        if let Some(rest) = low.strip_prefix(cont) {
            let trimmed = rest.trim_start_matches('/');
            let seg = trimmed.split('/').next().unwrap_or("");
            if !seg.is_empty() && !seg.starts_with('.') {
                let base = format!("{cont}{seg}").replace('/', "\\");
                return base;
            }
        }
    }
    p
}

#[must_use]
pub fn infer_workspace_from_texts(texts: &[String], explicit: &[String]) -> (String, Vec<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut all_raw: Vec<String> = Vec::new();
    for e in explicit {
        let d = decode_uri_or_path(e);
        if !d.is_empty() {
            all_raw.push(d.clone());
            let r = normalize_to_repo_root(&d);
            if !r.is_empty() {
                *counts.entry(r).or_insert(0) += 10;
            }
        }
    }
    let rx = rxs();
    let joined = texts
        .iter()
        .take(40)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    for cap in rx.ws_path.captures_iter(&joined) {
        let cand = decode_uri_or_path(&cap[1]);
        let low = cand.to_ascii_lowercase();
        if [
            r"\code_game-development\",
            r"r:\code\",
            r"c:\maintenance",
            r"\antigravityproxypair\setup",
            r"\pc-maintenance",
        ]
        .iter()
        .any(|seg| low.contains(seg))
        {
            let r = normalize_to_repo_root(&cand);
            if !r.is_empty() {
                *counts.entry(r).or_insert(0) += 1;
            }
        }
    }
    let best = counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
        .map(|(k, _)| k)
        .unwrap_or_else(|| "(no-workspace)".to_owned());
    (best, all_raw)
}

#[derive(Debug, Clone)]
pub struct EngineeringArtifacts {
    pub headings: Vec<String>,
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    pub kind_hint: String,
    pub signal_score: u32,
    pub conclusions: Vec<String>,
    pub errors_count: usize,
    pub errors_sample: Vec<String>,
}

/// Extract headings, workspace-relative paths, domain symbols, signal score (0..100) and conclusions.
#[must_use]
pub fn extract_engineering_artifacts(
    user_msgs: &[String],
    assistant_msgs: &[String],
    commands: &[String],
    raw_paths: &[String],
    workspace: &str,
    title: &str,
    errors: &[String],
) -> EngineeringArtifacts {
    let mut all_parts: Vec<&str> = Vec::with_capacity(2 + user_msgs.len() + 6 + commands.len());
    all_parts.push(title);
    for u in user_msgs {
        all_parts.push(u);
    }
    let a_tail = assistant_msgs.len().saturating_sub(6);
    for a in &assistant_msgs[a_tail..] {
        all_parts.push(a);
    }
    for c in commands {
        all_parts.push(c);
    }
    let all_text = all_parts.join("\n");
    let rx = rxs();

    // Headings
    let mut headings = Vec::new();
    let mut seen_h: HashSet<String> = HashSet::new();
    let h_start = assistant_msgs.len().saturating_sub(8);
    for am in &assistant_msgs[h_start..] {
        for cap in rx.heading.captures_iter(am) {
            let h = redact_secret_text(&cap[2], 100, true);
            if !h.is_empty() && seen_h.insert(h.to_ascii_lowercase()) && headings.len() < 12 {
                headings.push(h);
            }
        }
    }

    // Relative paths
    let mut fp_counts: HashMap<String, usize> = HashMap::new();
    let ws_low = workspace.replace('\\', "/").to_ascii_lowercase();
    let ws_trim = ws_low.trim_end_matches('/').to_owned();
    let mut strip_prefixes: Vec<String> = if !ws_trim.is_empty() && ws_trim != "(no-workspace)" {
        vec![ws_trim.clone()]
    } else {
        Vec::new()
    };
    for (src_pfx, dst_pfx) in CANON_WORKSPACES {
        if dst_pfx.eq_ignore_ascii_case(&ws_trim) {
            strip_prefixes.push((*src_pfx).to_owned());
        }
    }
    strip_prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));

    for rp in raw_paths {
        let mut n = decode_uri_or_path(rp).replace('\\', "/");
        let low_n = n.to_ascii_lowercase();
        if n.is_empty()
            || n.len() > 180
            || low_n.contains(".system_generated")
            || low_n.contains("/temp/")
            || low_n.ends_with("/brain")
        {
            continue;
        }
        for spfx in &strip_prefixes {
            if low_n == *spfx {
                n.clear();
                break;
            }
            if low_n.starts_with(&format!("{spfx}/")) {
                n = n[spfx.len() + 1..].to_owned();
                break;
            }
        }
        if !n.is_empty() && (n.contains('/') || n.contains('.')) {
            *fp_counts.entry(n).or_insert(0) += 1;
        }
    }
    for cap in rx.rel_file.captures_iter(&all_text) {
        let fp = &cap[1];
        if !fp.starts_with("http") && !fp.to_ascii_lowercase().contains("brain/") {
            *fp_counts.entry(fp.to_owned()).or_insert(0) += 1;
        }
    }
    let mut fp_list: Vec<(String, usize)> = fp_counts.into_iter().collect();
    fp_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let file_paths: Vec<String> = fp_list.into_iter().take(12).map(|(k, _)| k).collect();

    // Symbols
    let mut sym_counts: HashMap<String, usize> = HashMap::new();
    for m in rx.symbol_err.find_iter(&all_text) {
        *sym_counts.entry(m.as_str().to_owned()).or_insert(0) += 1;
    }
    let mut sym_list: Vec<(String, usize)> = sym_counts.into_iter().collect();
    sym_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let symbols: Vec<String> = sym_list.into_iter().take(12).map(|(k, _)| k).collect();

    // Kind classification
    let mut hdr_parts = vec![title.to_owned()];
    hdr_parts.extend(headings.iter().take(6).cloned());
    hdr_parts.extend(user_msgs.iter().take(2).cloned());
    let header_blob = hdr_parts.join("\n").to_ascii_lowercase();
    let low_blob = all_text.to_ascii_lowercase();
    let contains_any = |hay: &str, needles: &[&str]| needles.iter().any(|k| hay.contains(k));

    let kind_hint = if contains_any(
        &header_blob,
        &[
            "重构",
            "架构",
            "拆解",
            "管线",
            "设计",
            "schema",
            "architecture",
            "pipeline",
            "topology",
            "design",
        ],
    ) {
        "architecture"
    } else if contains_any(
        &header_blob,
        &[
            "规范",
            "契约",
            "红线",
            "治理",
            "convention",
            "contract",
            "governance",
            "rule",
        ],
    ) {
        "convention"
    } else if contains_any(
        &header_blob,
        &[
            "陷阱",
            "误报",
            "绕过",
            "pitfall",
            "trap",
            "workaround",
            "防",
        ],
    ) {
        "pitfall"
    } else if contains_any(
        &header_blob,
        &[
            "fix",
            "bug",
            "error",
            "traceback",
            "failed",
            "修复",
            "报错",
            "排查",
            "故障",
            "卡死",
        ],
    ) {
        "build_fix"
    } else if contains_any(
        &header_blob,
        &["方案", "选型", "决策", "plan", "decision", "strategy"],
    ) {
        "decision"
    } else if contains_any(&low_blob, &["build", "cargo", "npm test", "traceback"])
        && contains_any(&low_blob, &["fix", "修复", "resolved"])
    {
        "build_fix"
    } else {
        "note"
    }
    .to_owned();

    // Conclusions
    let mut conclusions: Vec<String> = Vec::new();
    let c_start = assistant_msgs.len().saturating_sub(5);
    let mut used_chars = 0usize;
    for am in assistant_msgs[c_start..].iter().rev() {
        let cleaned = redact_secret_text(am, 1400, false);
        let clen = cleaned.chars().count();
        if clen < 40 {
            continue;
        }
        if used_chars + clen > 2400 && !conclusions.is_empty() {
            break;
        }
        used_chars += clen;
        conclusions.push(cleaned);
    }
    conclusions.reverse();

    // Signal score 0..100
    let mut score: i32 = 0;
    let ws_low_s = workspace.to_ascii_lowercase();
    let has_code_ws = !workspace.is_empty()
        && workspace != "(no-workspace)"
        && [
            "code",
            "maintenance",
            "proxypair",
            "dev-memory",
            "webgames",
            "fractal-git",
        ]
        .iter()
        .any(|k| ws_low_s.contains(k));
    if has_code_ws {
        score += 25;
    }
    if user_msgs.len() >= 3 {
        score += 10;
    } else if !user_msgs.is_empty() {
        score += 5;
    }
    if used_chars >= 600 {
        score += 20;
    } else if used_chars >= 220 {
        score += 12;
    }
    let repo_files_cnt = file_paths
        .iter()
        .filter(|f| !f.to_ascii_lowercase().starts_with("users/"))
        .count();
    if repo_files_cnt >= 3 {
        score += 20;
    } else if repo_files_cnt >= 1 {
        score += 10;
    }
    if symbols.len() >= 2 {
        score += 15;
    } else if !symbols.is_empty() || commands.len() >= 2 {
        score += 8;
    }
    if headings.len() >= 2 {
        score += 10;
    } else if !headings.is_empty() {
        score += 5;
    }
    if [
        "超星",
        "学习通",
        "chaoxing.com",
        "student(sno",
        "期末作业",
        "adb操作手机",
        "discord plugins",
    ]
    .iter()
    .any(|k| low_blob.contains(k))
    {
        score = (score - 60).max(0);
    }

    EngineeringArtifacts {
        headings,
        file_paths,
        symbols,
        commands: commands
            .iter()
            .take(8)
            .map(|c| redact_secret_text(c, 160, true))
            .collect(),
        kind_hint,
        signal_score: score.min(100) as u32,
        conclusions,
        errors_count: errors.len(),
        errors_sample: errors
            .iter()
            .take(3)
            .map(|e| redact_secret_text(e, 200, true))
            .collect(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DistilledTokens {
    #[serde(rename = "in")]
    pub in_tok: i64,
    #[serde(rename = "out")]
    pub out_tok: i64,
    pub cache: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DistilledDigest {
    pub schema: u32,
    pub agent: String,
    pub id: String,
    pub title: String,
    pub role: String,
    #[serde(rename = "parentId")]
    pub parent_id: String,
    pub workspace: String,
    #[serde(rename = "lastModifiedTs")]
    pub last_modified_ts: f64,
    #[serde(rename = "stepCount")]
    pub step_count: usize,
    #[serde(rename = "transcriptLines")]
    pub transcript_lines: usize,
    pub requests: i64,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub models: Vec<String>,
    pub tokens: DistilledTokens,
    #[serde(
        rename = "topTools",
        skip_serializing_if = "BTreeMap::is_empty",
        default
    )]
    pub top_tools: BTreeMap<String, usize>,
    pub headings: Vec<String>,
    #[serde(rename = "filePaths")]
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    #[serde(rename = "kindHint")]
    pub kind_hint: String,
    #[serde(rename = "signalScore")]
    pub signal_score: u32,
    #[serde(rename = "userHead")]
    pub user_head: Vec<String>,
    pub conclusions: Vec<String>,
    pub dialogue: Vec<CompactTurn>,
    #[serde(rename = "errorsCount")]
    pub errors_count: usize,
    #[serde(rename = "errorsSample")]
    pub errors_sample: Vec<String>,
}

/// Write compacted V3 dialogue digest atomically as `<out>.json.gz`.
pub fn write_distilled_gz(digest: &DistilledDigest, out_gz: &Path) -> Result<()> {
    if let Some(parent) = out_gz.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = out_gz.with_extension("tmp");
    let raw_json = serde_json::to_vec(digest)?;
    {
        let f = File::create(&tmp_path)?;
        let mut gz = GzEncoder::new(f, Compression::new(6));
        gz.write_all(&raw_json)?;
        let f = gz.finish()?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, out_gz)?;
    Ok(())
}

#[inline]
#[must_use]
pub fn sha1_hex_pub(s: &str) -> String {
    sha1_hex(s)
}

#[inline]
#[must_use]
pub fn sha1_hex8_pub(s: &str) -> String {
    sha1_hex8(s)
}
