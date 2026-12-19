//! Header, encoding, jargon, and trailer rule helpers shared by commit/PR/tag validators.

use super::{CommitSpecReport, MAX_HEADER_CHARS, MIN_SUBJECT_CHARS, VALID_COMMIT_TYPES};
use crate::changelog_core::scan_internal_jargon_violations;

const VAGUE_SUBJECTS: &[&str] = &[
    "update", "updates", "fix", "fixes", "wip", "temp", "misc", "changes", "stuff", "cleanup",
];

/// Parse a Conventional Commit header into `(type, scope, breaking, description)`.
#[must_use]
pub fn split_conventional_header(subject: &str) -> Option<(&str, Option<&str>, bool, &str)> {
    let colon_idx = subject.find(':')?;
    let head = subject[..colon_idx].trim_end();
    let desc = subject[colon_idx + 1..].trim();
    if desc.is_empty() {
        return None;
    }
    let (head_no_bang, breaking) = match head.strip_suffix('!') {
        Some(h) => (h, true),
        None => (head, false),
    };
    let (kind, scope) = if let Some(open_p) = head_no_bang.find('(') {
        if !head_no_bang.ends_with(')') {
            return None;
        }
        let k = head_no_bang[..open_p].trim();
        let s = head_no_bang[open_p + 1..head_no_bang.len() - 1].trim();
        if s.is_empty() {
            return None;
        }
        (k, Some(s))
    } else {
        (head_no_bang.trim(), None)
    };
    if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some((kind, scope, breaking, desc))
}

pub(crate) fn check_encoding_and_uris(raw: &str, rep: &mut CommitSpecReport) {
    if raw.contains('\u{feff}') {
        rep.push(
            "CS012",
            1,
            "disallowed UTF-8 BOM (U+FEFF) detected",
            "Save message as clean UTF-8 without BOM.",
        );
    }
    if let Some((idx, _)) = raw.lines().enumerate().find(|(_, l)| l.ends_with('\r')) {
        rep.push(
            "CS012",
            idx + 1,
            "disallowed CRLF line ending detected",
            "Normalize commit/PR/tag text to LF (`\\n`) line endings.",
        );
    } else if raw.contains('\r') {
        rep.push(
            "CS012",
            1,
            "disallowed CR (\\r) line ending detected",
            "Normalize commit/PR/tag text to LF (`\\n`) line endings.",
        );
    }
    for (idx, line) in raw.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let has_local_file_uri = lower.contains("](file:///")
            || lower.contains("file:///users/")
            || lower.contains("file:///home/")
            || lower.contains("file:///root/")
            || lower.contains("file:///mnt/")
            || lower.contains("file:///wsl")
            || has_windows_file_uri(&lower);
        if has_local_file_uri {
            rep.push(
                "CS012",
                idx + 1,
                "disallowed local `file:///` URI detected",
                "Use repository-relative paths instead of local machine URIs.",
            );
            break;
        }
    }
}

fn has_windows_file_uri(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = b"file:///";
    let mut i = 0usize;
    while i + needle.len() + 2 <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle
            && bytes[i + needle.len()].is_ascii_alphabetic()
            && bytes[i + needle.len() + 1] == b':'
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn check_jargon(text: &str, rep: &mut CommitSpecReport) {
    for v in scan_internal_jargon_violations(text) {
        rep.push(
            "CS011",
            v.line,
            format!(
                "disallowed internal phase/stage or jargon term `{}` ({})",
                v.matched, v.rule
            ),
            "Rewrite using clear, neutral, user-facing engineering terms.",
        );
    }
}

pub(crate) fn has_verification_status(line: &str) -> bool {
    let up = line.to_ascii_uppercase();
    up.contains("PASS")
        || up.contains("FAIL")
        || up.contains("SKIPPED")
        || up.contains("BLOCKED")
        || up.contains("NOT RUN")
        || up.contains("NOT_RUN")
}

pub(crate) fn validate_header(header: &str, line_no: usize, rep: &mut CommitSpecReport) {
    rep.header = Some(header.to_owned());
    let Some((kind, scope_opt, bang, desc)) = split_conventional_header(header) else {
        rep.push(
            "CS002",
            line_no,
            format!("invalid header `{header}`: expected `<type>(<scope>): <subject>`"),
            "Format as `<type>(<scope>): <subject>` (example: `feat(cli): add route check`).",
        );
        return;
    };
    rep.type_name = Some(kind.to_owned());
    rep.scope = scope_opt.map(str::to_owned);
    rep.breaking = bang;

    if !VALID_COMMIT_TYPES.contains(&kind) {
        let hint = if kind == "sec" {
            "Use `security` instead of legacy `sec` alias.".to_owned()
        } else {
            format!("Use one of: {}.", VALID_COMMIT_TYPES.join(", "))
        };
        rep.push(
            "CS003",
            line_no,
            format!("unknown commit type `{kind}` in header `{header}`"),
            hint,
        );
    }

    match scope_opt {
        None => {
            rep.push(
                "CS004",
                line_no,
                format!("missing required scope in header `{header}`"),
                "Specify a concrete module/area scope, e.g. `fix(win32): ...` or `ci(workflows): ...`.",
            );
        }
        Some(scope) => {
            let valid = !scope.is_empty()
                && scope.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b',' | b'/' | b' ')
                });
            if !valid {
                rep.push(
                    "CS004",
                    line_no,
                    format!("invalid characters in scope `({scope})`"),
                    "Use only ASCII letters, digits, `-`, `_`, `.`, `,`, `/`, or space in scope.",
                );
            }
        }
    }

    let hdr_chars = header.chars().count();
    if hdr_chars > MAX_HEADER_CHARS {
        rep.push(
            "CS005",
            line_no,
            format!("header exceeds {MAX_HEADER_CHARS} chars (got {hdr_chars})"),
            "Keep the summary line concise and move details into the body.",
        );
    }
    let desc_chars = desc.chars().count();
    if desc_chars < MIN_SUBJECT_CHARS {
        rep.push(
            "CS005",
            line_no,
            format!("subject `{desc}` is too short (min {MIN_SUBJECT_CHARS} chars)"),
            "Describe the concrete change clearly.",
        );
    }
    if desc.ends_with('.') {
        rep.push(
            "CS005",
            line_no,
            format!("subject `{desc}` must not end with a trailing period"),
            "Remove the trailing `.` from the header line.",
        );
    }
    let desc_low = desc.to_ascii_lowercase();
    if VAGUE_SUBJECTS.contains(&desc_low.as_str()) {
        rep.push(
            "CS005",
            line_no,
            format!("subject `{desc}` is too vague"),
            "State what behavior, module, or defect changed.",
        );
    }
}

pub(crate) fn inspect_trailer_line(
    line: &str,
    line_no: usize,
    rep: &mut CommitSpecReport,
) -> (bool, bool) {
    let low = line.to_ascii_lowercase();
    for prefix in ["breaking change:", "breaking-change:"] {
        if let Some(rest) = low.strip_prefix(prefix) {
            rep.trailers.push(line.to_owned());
            if rest.trim().chars().count() < MIN_SUBJECT_CHARS {
                rep.push(
                    "CS009",
                    line_no,
                    "`BREAKING CHANGE:` trailer requires a concrete migration description",
                    "Write `BREAKING CHANGE: <what broke and how to migrate>`.",
                );
            }
            return (true, true);
        }
    }
    for prefix in ["fixes ", "closes ", "refs "] {
        if let Some(rest) = low.strip_prefix(prefix) {
            rep.trailers.push(line.to_owned());
            let arg = rest.trim();
            let valid = arg.strip_prefix('#').is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            });
            if !valid {
                rep.push(
                    "CS010",
                    line_no,
                    format!("invalid issue reference trailer `{line}`"),
                    "Format as `Fixes #123`, `Closes #123`, or `Refs #123`.",
                );
            }
            return (true, false);
        }
    }
    for prefix in [
        "signed-off-by:",
        "co-authored-by:",
        "reviewed-by:",
        "acked-by:",
    ] {
        if let Some(rest) = low.strip_prefix(prefix) {
            rep.trailers.push(line.to_owned());
            let ok = rest.contains('<') && rest.contains('>') && rest.contains('@');
            if !ok {
                rep.push(
                    "CS010",
                    line_no,
                    format!("invalid identity trailer `{line}`"),
                    "Format as `<Key>: Full Name <email@example.com>`.",
                );
            }
            return (true, false);
        }
    }
    (false, false)
}
