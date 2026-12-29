//! Zone-aware PR track classification, strict per-track CI check matrices,
//! structured AI-Agent merge blockers, and SHA-locked Review Receipt generation.

use crate::review::PathRiskSignals;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Stable schema identifier for automated PR review receipts (`maint.review_receipt.v1`).
pub const REVIEW_RECEIPT_SCHEMA: &str = "maint.review_receipt.v1";

/// HTML marker embedded in Review Receipt PR comments.
pub const REVIEW_RECEIPT_MARKER: &str = "<!-- maint-review-receipt:v1";

/// Label permitting a single PR to span both `os/` and host `crates/`.
pub const LABEL_ALLOW_CROSS_ZONE: &str = "allow-cross-zone";

/// Canonical PR track label constants aligned with `.github/labels.yml`.
pub const TRACK_HOST: &str = "track: host";
pub const TRACK_OS: &str = "track: os";
pub const TRACK_GOV: &str = "track: gov";
pub const TRACK_MIXED: &str = "track: mixed";

/// Machine-readable blocker emitted by `maint-dev git merge-pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeBlocker {
    pub code: String,
    pub detail: String,
    pub next_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

impl MergeBlocker {
    #[must_use]
    pub fn new(
        code: &str,
        detail: impl Into<String>,
        next_action: &str,
        command: Option<String>,
    ) -> Self {
        Self {
            code: code.to_owned(),
            detail: detail.into(),
            next_action: next_action.to_owned(),
            command,
        }
    }
}

/// Structured SHA-locked Review Receipt payload (`maint.review_receipt.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewReceipt {
    pub schema: String,
    pub pr: u64,
    pub head_sha: String,
    pub track: String,
    pub is_cross_zone: bool,
    pub actor: String,
    pub verified_checks: Vec<String>,
    pub unresolved_threads: usize,
    pub harm_cleared: bool,
    pub issue_refs: Vec<u64>,
    pub generated_utc: String,
}

/// Classify a PR into one of the four canonical track labels.
#[must_use]
pub fn classify_pr_track(signals: &PathRiskSignals, has_breaking: bool) -> &'static str {
    if signals.is_cross_zone {
        TRACK_MIXED
    } else if signals.touches_os {
        TRACK_OS
    } else if signals.touches_governance_kernel
        || signals.security_boundary
        || signals.ssot
        || signals.governance_tooling
        || signals.baseline_json
        || signals.cargo_lock
        || has_breaking
    {
        TRACK_GOV
    } else {
        TRACK_HOST
    }
}

/// Return whether a Review Receipt (`--auto-receipt` or `--review-note`) is mandatory for merge.
#[must_use]
pub fn is_receipt_required(track: &str, signals: &PathRiskSignals) -> bool {
    matches!(track, TRACK_GOV | TRACK_MIXED)
        || signals.security_boundary
        || signals.governance_tooling
        || signals.touches_governance_kernel
}

/// Return the exact GitHub check-run names that must complete with `SUCCESS`
/// (`SKIPPED` is never accepted as passing for required zone checks).
#[must_use]
pub fn required_checks_for_track(track: &str, signals: &PathRiskSignals) -> Vec<String> {
    let mut checks = BTreeSet::new();
    checks.insert("Conventional PR Title Gate".to_owned());
    checks.insert("Repo Neutrality, UTF-8 & Commit Lint".to_owned());

    match track {
        TRACK_OS => {
            checks.insert("Bare-Metal Targets, Clippy, Tests & os-gates".to_owned());
        }
        TRACK_HOST => {
            checks.insert("Format, Multi-Feature Clippy & Tests".to_owned());
            checks.insert("Analyze Rust Workspace".to_owned());
            checks.insert("Compat & Architecture Isolation SARIF Review".to_owned());
        }
        TRACK_GOV => {
            checks.insert("Format, Multi-Feature Clippy & Tests".to_owned());
            checks.insert("Analyze Rust Workspace".to_owned());
            checks.insert("Compat & Architecture Isolation SARIF Review".to_owned());
            checks.insert("Trusted Base-Branch Gate & Semantic Anti-Gaming Audit".to_owned());
            checks.insert("GitHub Actions Security Lint (zizmor)".to_owned());
            checks.insert("Fast Format, Machete, Typos & Actionlint".to_owned());
        }
        TRACK_MIXED => {
            checks.insert("Format, Multi-Feature Clippy & Tests".to_owned());
            checks.insert("Analyze Rust Workspace".to_owned());
            checks.insert("Compat & Architecture Isolation SARIF Review".to_owned());
            checks.insert("Trusted Base-Branch Gate & Semantic Anti-Gaming Audit".to_owned());
            checks.insert("GitHub Actions Security Lint (zizmor)".to_owned());
            checks.insert("Fast Format, Machete, Typos & Actionlint".to_owned());
            checks.insert("Bare-Metal Targets, Clippy, Tests & os-gates".to_owned());
        }
        _ => {}
    }

    if signals.cargo_lock {
        checks.insert("Cargo.lock Advisory Audit".to_owned());
        checks.insert("Dependency Licenses, Bans & Sources".to_owned());
    }

    checks.into_iter().collect()
}

/// Detect dominant natural language (`lang: zh-CN` vs `lang: en`) from prose
/// after stripping fenced code blocks, inline code spans, and URLs.
#[must_use]
pub fn detect_prose_language(title: &str, body: &str) -> Option<&'static str> {
    let mut stripped = String::with_capacity(title.len() + body.len());
    let mut in_fence = false;
    for line in title
        .lines()
        .chain(std::iter::once("\n"))
        .chain(body.lines())
    {
        let t = line.trim_start();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || t.starts_with("<!--") {
            continue;
        }
        let mut in_code = false;
        for ch in line.chars() {
            if ch == '`' {
                in_code = !in_code;
                continue;
            }
            if !in_code {
                stripped.push(ch);
            }
        }
        stripped.push(' ');
    }

    let mut cjk = 0usize;
    let mut latin_words = 0usize;
    for tok in stripped.split_whitespace() {
        if tok.starts_with("http://") || tok.starts_with("https://") {
            continue;
        }
        let mut has_latin = false;
        for ch in tok.chars() {
            if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
                cjk += 1;
            } else if ch.is_ascii_alphabetic() {
                has_latin = true;
            }
        }
        if has_latin {
            latin_words += 1;
        }
    }

    if cjk >= 4 || (cjk > 0 && cjk.saturating_mul(3) >= latin_words) {
        Some("lang: zh-CN")
    } else if latin_words >= 3 {
        Some("lang: en")
    } else {
        None
    }
}

/// Extract referenced issue numbers from `CS010` trailers (`Fixes #N` / `Closes #N` / `Refs #N`).
#[must_use]
pub fn extract_cs010_issue_refs(text: &str, self_pr: u64) -> Vec<u64> {
    let mut out = BTreeSet::new();
    let lower = text.to_ascii_lowercase();
    for verb in ["fixes #", "closes #", "refs #"] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(verb) {
            let after = &rest[pos + verb.len()..];
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(num) = digits.parse::<u64>()
                && num > 0
                && num != self_pr
            {
                out.insert(num);
            }
            rest = after;
        }
    }
    out.into_iter().collect()
}

/// Check whether a cross-zone exempted PR body carries a non-empty `Cross-Zone Justification:`.
#[must_use]
pub fn has_cross_zone_justification(body: &str) -> bool {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<!--") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Cross-Zone Justification:") {
            let val = rest.trim();
            if val.len() >= 10 && !val.starts_with('<') {
                return true;
            }
        }
    }
    false
}

/// Render a human-readable + machine-parseable Review Receipt Markdown comment.
#[must_use]
pub fn render_review_receipt_markdown(receipt: &ReviewReceipt) -> String {
    let mut out = String::new();
    let short_sha = &receipt.head_sha[..receipt.head_sha.len().min(8)];
    let _ = writeln!(out, "{REVIEW_RECEIPT_MARKER}");
    let _ = writeln!(
        out,
        "{}",
        maint_core::to_pretty_json(receipt).unwrap_or_default()
    );
    let _ = writeln!(out, "-->");
    let _ = writeln!(
        out,
        "### Review Receipt (`{}` · `{short_sha}`)",
        receipt.track
    );
    let _ = writeln!(
        out,
        "- **Actor**: `{}` | **Verified**: `{}` | **Unresolved Threads**: `{}` | **Harm Cleared**: `{}`",
        receipt.actor, receipt.generated_utc, receipt.unresolved_threads, receipt.harm_cleared
    );
    if !receipt.issue_refs.is_empty() {
        let refs = receipt
            .issue_refs
            .iter()
            .map(|n| format!("#{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "- **Linked Issues**: {refs}");
    }
    let _ = writeln!(
        out,
        "- **Checks Verified (`SUCCESS`)**: {}",
        receipt.verified_checks.len()
    );
    for c in &receipt.verified_checks {
        let _ = writeln!(out, "  - `{c}`");
    }
    out
}
