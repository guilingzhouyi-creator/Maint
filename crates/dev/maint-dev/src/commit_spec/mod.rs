//! Unified commit, squash-merge, PR body, and release-tag specification validator (`CS001`–`CS012`).
//!
//! Single source of truth shared by `.githooks/commit-msg`, `.githooks/pre-push`,
//! `maint-dev git integrate`, `maint-dev release cut-tag`, and GitHub Actions CI.

pub mod pr_and_tag;
pub mod rules;

pub use pr_and_tag::{validate_pr_body, validate_pr_body_for_track, validate_release_tag_message};
pub use rules::split_conventional_header;
pub(crate) use rules::{
    check_encoding_and_uris, check_jargon, has_verification_status, inspect_trailer_line,
    validate_header,
};

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Allowed Conventional Commit types (strict; legacy `sec` alias removed).
pub const VALID_COMMIT_TYPES: &[&str] = &[
    "feat", "fix", "perf", "security", "refactor", "docs", "style", "test", "build", "ci", "chore",
];

/// Maximum character length allowed for commit/PR header lines.
pub const MAX_HEADER_CHARS: usize = 88;

/// Minimum character length allowed for `<subject>` after `<type>(<scope>): `.
pub const MIN_SUBJECT_CHARS: usize = 6;

/// Validation target mode for the unified commit specification engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommitSpecMode {
    Commit,
    SquashMerge,
    PrBody,
    ReleaseTag,
}

impl CommitSpecMode {
    /// Parse a CLI `--mode` flag strictly with zero aliases.
    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim() {
            "commit" => Some(Self::Commit),
            "squash" | "squash-merge" => Some(Self::SquashMerge),
            "pr-body" => Some(Self::PrBody),
            "release-tag" => Some(Self::ReleaseTag),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::SquashMerge => "squash-merge",
            Self::PrBody => "pr-body",
            Self::ReleaseTag => "release-tag",
        }
    }
}

/// Structured violation emitted with rule code (`CS001`–`CS012`) and actionable fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSpecViolation {
    pub code: &'static str,
    pub line: usize,
    pub message: String,
    pub remediation: String,
}

/// Machine- and human-readable validation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSpecReport {
    pub ok: bool,
    pub mode: CommitSpecMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub breaking: bool,
    pub bullets_count: usize,
    pub has_verification: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<CommitSpecViolation>,
}

impl CommitSpecReport {
    pub(crate) fn empty(mode: CommitSpecMode) -> Self {
        Self {
            ok: true,
            mode,
            header: None,
            type_name: None,
            scope: None,
            breaking: false,
            bullets_count: 0,
            has_verification: false,
            trailers: Vec::new(),
            violations: Vec::new(),
        }
    }

    pub(crate) fn push(
        &mut self,
        code: &'static str,
        line: usize,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) {
        self.ok = false;
        self.violations.push(CommitSpecViolation {
            code,
            line,
            message: message.into(),
            remediation: remediation.into(),
        });
    }
}

/// Strictly validate a commit or squash-merge message against `CS001`–`CS012`.
#[must_use]
pub fn validate_commit_message_strict(raw_msg: &str, mode: CommitSpecMode) -> CommitSpecReport {
    let mut rep = CommitSpecReport::empty(mode);
    check_encoding_and_uris(raw_msg, &mut rep);

    let all_lines: Vec<&str> = raw_msg.lines().collect();
    let Some((hdr_idx, raw_hdr)) = all_lines.iter().enumerate().find(|(_, l)| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    }) else {
        rep.push(
            "CS001",
            1,
            "empty commit message: missing Conventional Commit header",
            "Provide `<type>(<scope>): <subject>`, blank line, structured body, and `Verification:` line.",
        );
        return rep;
    };

    let header = raw_hdr.trim();
    if header.starts_with("Merge ") || header.starts_with("Revert ") {
        rep.header = Some(header.to_owned());
        return rep;
    }

    validate_header(header, hdr_idx + 1, &mut rep);

    let after_hdr = &all_lines[hdr_idx + 1..];
    match after_hdr.first().map(|l| l.trim()) {
        None => {
            rep.push(
                "CS006",
                hdr_idx + 2,
                "missing blank line and structured body after commit header",
                "Add a blank line after the header followed by concise change details and `Verification:`.",
            );
        }
        Some(second) if !second.is_empty() && !second.starts_with('#') => {
            rep.push(
                "CS006",
                hdr_idx + 2,
                "missing blank line between commit header and body",
                "Insert exactly one blank line after the header line.",
            );
        }
        _ => {}
    }

    let mut non_comment_body = Vec::new();
    let mut substantive_lines = 0usize;
    let mut has_breaking_trailer = false;
    let mut has_verif = false;
    let header_desc = split_conventional_header(header)
        .map(|(_, _, _, d)| d)
        .unwrap_or("");

    for (offset, raw_line) in after_hdr.iter().enumerate() {
        let line_no = hdr_idx + 2 + offset;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        non_comment_body.push(trimmed);
        let (is_trailer, is_breaking) = inspect_trailer_line(trimmed, line_no, &mut rep);
        if is_breaking {
            has_breaking_trailer = true;
        }
        if is_trailer {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("verification:") {
            has_verif = has_verification_status(trimmed);
            if !has_verif {
                rep.push(
                    "CS008",
                    line_no,
                    "`Verification:` line must include an observed result (`PASS`, `FAIL`, `SKIPPED`, `BLOCKED`, or `NOT RUN`)",
                    "Example: `Verification: cargo test -p maint-dev commit_spec (PASS)`.",
                );
            }
            continue;
        }
        let bullet_text = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .unwrap_or(trimmed)
            .trim();
        if bullet_text.starts_with("Changes:")
            || bullet_text.starts_with("Impact:")
            || bullet_text.is_empty()
        {
            if let Some(rest) = bullet_text
                .strip_prefix("Impact:")
                .or_else(|| bullet_text.strip_prefix("Changes:"))
                && !rest.trim().is_empty()
            {
                substantive_lines += 1;
            }
            continue;
        }
        if !bullet_text.eq_ignore_ascii_case(header_desc)
            && !bullet_text.eq_ignore_ascii_case(header)
        {
            substantive_lines += 1;
        }
    }

    rep.bullets_count = substantive_lines;
    rep.has_verification = has_verif;

    let is_relaxed_release =
        rep.type_name.as_deref() == Some("chore") && rep.scope.as_deref() == Some("release");
    let total_body_score = substantive_lines + usize::from(has_verif);
    if substantive_lines < 1 || (!is_relaxed_release && total_body_score < 2) {
        rep.push(
            "CS007",
            hdr_idx + 2,
            format!(
                "commit body lacks structured explanation (found {substantive_lines} substantive line(s); need change details plus `Verification:`)"
            ),
            "Add `- <concrete change>` lines (and `Impact:`) plus `Verification: <cmd> (PASS)`.",
        );
    }
    if !has_verif {
        rep.push(
            "CS008",
            hdr_idx + 2,
            "missing required `Verification:` line with result status",
            "Add e.g. `Verification: cargo test -p maint-dev (PASS)` or `Verification: docs-only (SKIPPED)`.",
        );
    }
    if rep.breaking != has_breaking_trailer {
        if rep.breaking {
            rep.push(
                "CS009",
                hdr_idx + 1,
                "header contains `!` breaking marker without `BREAKING CHANGE:` trailer",
                "Add `BREAKING CHANGE: <impact and migration steps>` or remove `!`.",
            );
        } else {
            rep.push(
                "CS009",
                hdr_idx + 1,
                "`BREAKING CHANGE:` trailer present without `!` marker in header",
                "Add `!` before `:` in the header (e.g. `feat(api)!: ...`).",
            );
        }
    }

    let mut clean_for_jargon = String::with_capacity(header.len() + raw_msg.len());
    let _ = writeln!(clean_for_jargon, "{header}");
    for l in non_comment_body {
        let _ = writeln!(clean_for_jargon, "{l}");
    }
    check_jargon(&clean_for_jargon, &mut rep);

    rep
}

/// Format violations into a compact, actionable multi-line diagnostic string.
#[must_use]
pub fn format_violations_summary(report: &CommitSpecReport) -> String {
    let mut out = String::new();
    for v in &report.violations {
        let _ = writeln!(
            out,
            "[{}] line {}: {} — fix: {}",
            v.code, v.line, v.message, v.remediation
        );
    }
    out.trim_end().to_owned()
}
