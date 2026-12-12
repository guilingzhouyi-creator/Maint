use maint_core::FastHashSet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

pub const DISTILL_SCHEMA_VERSION: u32 = 3;

pub(super) struct ExtractRegexes {
    query_secret: Regex,
    ws: Regex,
    data_img: Regex,
    data_uri: Regex,
    media_tag: Regex,
    img_self: Regex,
    user_req: Regex,
    xml_block: Regex,
    blank_runs: Regex,
    pub(super) ws_path: Regex,
    pub(super) rel_file: Regex,
    pub(super) symbol_err: Regex,
    pub(super) heading: Regex,
}

pub(super) fn rxs() -> &'static ExtractRegexes {
    static RX: OnceLock<ExtractRegexes> = OnceLock::new();
    // ALLOW_REASON: static session redaction regex table initialized once in `OnceLock`.
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| ExtractRegexes {
        query_secret: Regex::new(r#"([?&](?i-u:token|key|secret|auth|sig|password)=)[^&\s'"]+"#)
            .expect("static regex"),
        ws: Regex::new(r"\s+").expect("static regex"),
        data_img: Regex::new(r"!\[[^\]]*\]\((?i-u:data:image/)[^)]+\)").expect("static regex"),
        data_uri: Regex::new(
            r"(?i-u:data:(?:image|video|audio|application/octet-stream)/)[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=]{32,}",
        )
        .expect("static regex"),
        media_tag: Regex::new(
            r"(?s)<(?i-u:image|img|thumbnail|attachment_image|inline_media)\b[^>]*>.*?</(?i-u:image|img|thumbnail|attachment_image|inline_media)>",
        )
        .expect("static regex"),
        img_self: Regex::new(r"(?s)<(?i-u:img)\b[^>]*>").expect("static regex"),
        user_req: Regex::new(r"(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>").expect("static regex"),
        xml_block: Regex::new(r"(?s)<[A-Za-z0-9_.-]{1,48}>.*?</[A-Za-z0-9_.-]{1,48}>")
            .expect("static regex"),
        blank_runs: Regex::new(r"\n{3,}").expect("static regex"),
        ws_path: Regex::new(r#"(?:(?i-u:file:///))?([A-Za-z]:[/\\][^\s"'<>|`\]\)]+)"#)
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

#[must_use]
pub fn redact_secret_text(s: &str, limit: usize, collapse_ws: bool) -> String {
    if s.is_empty() {
        return String::new();
    }
    let redacted = maint_core::redaction::redact_text_cow(s);
    let rx = rxs();
    let q_clean = rx
        .query_secret
        .replace_all(redacted.as_ref(), "${1}[REDACTED]");
    let norm = if collapse_ws {
        rx.ws.replace_all(&q_clean, " ").trim().to_owned()
    } else {
        q_clean.trim().to_owned()
    };
    maint_core::truncate_chars_ellipsis(&norm, limit)
}

#[must_use]
pub fn strip_media_bloat(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let bytes = s.as_bytes();
    let has_data = memchr::memmem::find(bytes, b"data:").is_some();
    let has_lt = memchr::memchr(b'<', bytes).is_some();
    if !has_data && !has_lt {
        return s.to_owned();
    }
    let rx = rxs();
    let mut cur = std::borrow::Cow::Borrowed(s);
    if has_data {
        cur = std::borrow::Cow::Owned(
            rx.data_img
                .replace_all(&cur, "[image-omitted]")
                .into_owned(),
        );
        if memchr::memmem::find(cur.as_bytes(), b"data:").is_some() {
            cur = std::borrow::Cow::Owned(
                rx.data_uri
                    .replace_all(&cur, "[base64-media-omitted]")
                    .into_owned(),
            );
        }
    }
    if has_lt {
        cur = std::borrow::Cow::Owned(
            rx.media_tag
                .replace_all(&cur, "[image-omitted]")
                .into_owned(),
        );
        cur = std::borrow::Cow::Owned(
            rx.img_self
                .replace_all(&cur, "[image-omitted]")
                .into_owned(),
        );
    }
    cur.into_owned()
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

fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
    }
    None
}

fn boilerplate_open_ac() -> &'static maint_core::AcPatternMatcher<usize> {
    static AC: OnceLock<maint_core::AcPatternMatcher<usize>> = OnceLock::new();
    AC.get_or_init(|| {
        let mut needles: Vec<(String, usize)> = Vec::with_capacity(BOILERPLATE_TAGS.len());
        for (idx, tag) in BOILERPLATE_TAGS.iter().enumerate() {
            needles.push((format!("<{tag}"), idx));
        }
        // ALLOW_REASON: static boilerplate HTML/XML tag automaton initialized once in `OnceLock`.
        #[allow(clippy::expect_used)]
        maint_core::AcPatternMatcher::build_ascii_ci(needles.iter().map(|(s, i)| (s.as_str(), *i)))
            .expect("static boilerplate tag AC")
    })
}

fn strip_boilerplate_tags(input: &str) -> String {
    if memchr::memchr(b'<', input.as_bytes()).is_none() {
        return input.to_owned();
    }
    let ac = boilerplate_open_ac();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut copy_from = 0usize;
    let mut scan_from = 0usize;
    let mut close_buf = [0u8; 48];

    while let Some((start, open_end, tag_idx)) = ac.find_first_from(bytes, scan_from) {
        let rest = &input[open_end..];
        let valid_tag_boundary = rest
            .chars()
            .next()
            .is_none_or(|c| c == '>' || c.is_whitespace());
        if !valid_tag_boundary {
            scan_from = start + 1;
            continue;
        }
        let tb = BOILERPLATE_TAGS[tag_idx].as_bytes();
        if tb.len() + 3 > close_buf.len() {
            scan_from = open_end;
            continue;
        }
        close_buf[0] = b'<';
        close_buf[1] = b'/';
        close_buf[2..2 + tb.len()].copy_from_slice(tb);
        close_buf[2 + tb.len()] = b'>';
        let close_tok = &close_buf[..3 + tb.len()];

        if let Some(end_rel) = find_ascii_ci(&bytes[open_end..], close_tok) {
            out.push_str(&input[copy_from..start]);
            out.push(' ');
            let end = open_end + end_rel + close_tok.len();
            copy_from = end;
            scan_from = end;
        } else {
            scan_from = open_end;
        }
    }
    if copy_from == 0 {
        return input.to_owned();
    }
    out.push_str(&input[copy_from..]);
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
            if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
                // INTEROP_EXTERNAL: external agent tool arguments vary between `path` and `Path`.
                let first_p = edits
                    .first()
                    .and_then(|e| e.get("path").or_else(|| e.get("Path")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_p.is_empty() {
                    format!("{} edit(s)", edits.len())
                } else {
                    format!("{} edit(s): {first_p}", edits.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            // INTEROP_EXTERNAL: external command runner tool args accept `{command}` object or string entry.
            } else if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
                let first_c = cmds
                    .first()
                    .and_then(|c| c.get("command").or_else(|| c.as_str().map(|_| c)))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_c.is_empty() {
                    format!("{} cmd(s)", cmds.len())
                } else {
                    format!("{} cmd(s): {first_c}", cmds.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            } else if let Some(qs) = obj.get("queries").and_then(Value::as_array) {
                let first_q = qs
                    .first()
                    .and_then(|q| q.get("pattern"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_q.is_empty() {
                    format!("{} query(ies)", qs.len())
                } else {
                    format!("{} query(ies): {first_q}", qs.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            // INTEROP_EXTERNAL: external batch file-tool logs accept `paths`, `outlines`, or `lineRanges`.
            } else if let Some(ps) = obj
                .get("paths")
                .or_else(|| obj.get("outlines"))
                .or_else(|| obj.get("lineRanges"))
                .and_then(Value::as_array)
            {
                let first_p = ps.first().and_then(Value::as_str).unwrap_or("");
                let s = if first_p.is_empty() {
                    format!("{} path(s)", ps.len())
                } else {
                    format!("{} path(s): {first_p}", ps.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            }
            if target.is_none() {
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
    let mut seen_hashes: FastHashSet<(u8, [u32; 5])> = FastHashSet::default();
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
            let pfx_end = txt
                .char_indices()
                .nth(320)
                .map_or(txt.len(), |(idx, _)| idx);
            let role_tag = role.as_bytes().first().copied().unwrap_or(0);
            let words = maint_core::redaction::sha1_words(&txt[..pfx_end]);
            if !seen_hashes.insert((role_tag, words)) {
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

    let mut char_lens: Vec<usize> = kept
        .iter()
        .map(|k| k.text.as_deref().map_or(0, |t| t.chars().count()))
        .collect();
    let mut total_c: usize = char_lens.iter().sum();
    let mut dropped: Vec<bool> = vec![false; kept.len()];
    // Single-pass budget enforcement using Unicode character counts (CJK-safe, avoids O(N^2) Vec::remove).
    let mut alive_cnt = kept.len();
    while alive_cnt > 4 && total_c > max_total_chars {
        let mid_end = kept.len().saturating_sub(1);
        let Some(mid_idx) = (1..mid_end)
            .filter(|&i| !dropped[i] && char_lens[i] > 0)
            .max_by_key(|&i| char_lens[i])
        else {
            break;
        };
        let old_chars = char_lens[mid_idx];
        if old_chars <= 180 {
            dropped[mid_idx] = true;
            char_lens[mid_idx] = 0;
            total_c = total_c.saturating_sub(old_chars);
            alive_cnt -= 1;
        } else if let Some(ref mut t) = kept[mid_idx].text {
            let mut new_t: String = t.chars().take(157).collect();
            new_t.push_str("...");
            let new_chars = 160;
            *t = new_t;
            char_lens[mid_idx] = new_chars;
            total_c = total_c.saturating_sub(old_chars.saturating_sub(new_chars));
        }
    }
    if dropped.iter().any(|&d| d) {
        let mut idx = 0usize;
        kept.retain(|_| {
            let keep = !dropped[idx];
            idx += 1;
            keep
        });
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_dialogue_counts_unicode_chars_not_utf8_bytes() {
        // 200 CJK chars = 600 UTF-8 bytes each; 10 distinct turns = 2,000 chars (< max_total_chars = 2500).
        // Under the legacy byte counter, 10 * 600 = 6000 > 2500 would over-prune CJK turns.
        let tail: String = std::iter::repeat_n('测', 199).collect();
        let distinct_prefix = ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十'];
        let raw: Vec<RawTurn> = (0..10)
            .map(|i| RawTurn {
                role: if i % 2 == 0 { "user" } else { "agent" }.to_owned(),
                text: format!("{}{tail}", distinct_prefix[i]),
                ..Default::default()
            })
            .collect();
        let out = compact_dialogue_turns(&raw, 48, 2500);
        assert_eq!(out.len(), 10);
        assert!(out
            .iter()
            .all(|t| t.text.as_deref().map_or(0, |s| s.chars().count()) == 200));
    }
}
