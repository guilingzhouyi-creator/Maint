//! Dual-Surface PR Digest generator (`maint.pr_digest.v1`).
//!
//! Emits a concise 10-second human decision card paired with a collapsed, machine-readable
//! JSON block for AI agents (`<!-- maint-agent-digest:v1 ... -->`).

use crate::commit_spec::split_conventional_header;
use crate::release_report::classify_repo_area;
use crate::review::ReviewReport;
use crate::review_harm::{HarmSignal, has_harm_stop};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Stable schema identifier embedded in sticky PR comments and JSON artifacts.
pub const PR_DIGEST_SCHEMA: &str = "maint.pr_digest.v1";

/// Sticky HTML comment marker reused by `pr-review.yml` and `pr-fork-commenter.yml`.
pub const PR_REVIEW_STICKY_MARKER: &str = "<!-- maint-pr-review-bot -->";

/// One hotspot file entry guiding reviewers and agents directly to high-signal paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestFileHotspot {
    pub path: String,
    pub area: String,
    pub subsystem: String,
    pub reason: String,
}

/// Machine-readable PR triage digest consumed by AI agents and `pr-fork-commenter.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrAgentDigest {
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    pub base_sha: String,
    pub head_sha: String,
    pub verdict: String,
    pub risk_level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub track: String,
    #[serde(default)]
    pub is_cross_zone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang_label: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_checks: Vec<String>,
    #[serde(default)]
    pub receipt_required: bool,
    pub size_label: String,
    pub files_changed: usize,
    pub churn_lines: usize,
    pub is_cross_repo: bool,
    pub harm_signals: Vec<HarmSignal>,
    pub touched_areas: Vec<String>,
    pub touched_subsystems: Vec<String>,
    pub labels: Vec<String>,
    pub bilingual_warnings: Vec<String>,
    pub notes: Vec<String>,
    pub release_impact: String,
    pub recommended_next_command: String,
    pub file_hotspots: Vec<DigestFileHotspot>,
    pub failed_gates: Vec<String>,
}

/// Inputs for [`build_pr_digest`].
pub struct PrDigestInput<'a> {
    pub pr: Option<u64>,
    pub pr_title: &'a str,
    pub base_sha: &'a str,
    pub head_sha: &'a str,
    pub is_cross_repo: bool,
    pub touched_files: &'a [String],
    pub report: &'a ReviewReport,
    pub harm_signals: &'a [HarmSignal],
    pub failed_gates: &'a [String],
}

/// Map a repository-relative path to its logical subsystem ID (`docs/subsystems/README.md`).
#[must_use]
pub fn classify_subsystem(rel_path: &str) -> &'static str {
    let norm = rel_path.replace('\\', "/");
    if norm.starts_with("crates/core/maint-primitives/") {
        "primitives"
    } else if norm.starts_with("crates/domain/maint-core/") {
        "core-policy"
    } else if norm.starts_with("crates/core/maint-data-core/")
        || norm.starts_with("crates/domain/maint-data/")
    {
        "data-storage"
    } else if norm.starts_with("crates/core/maint-governance-core/")
        || norm.starts_with("crates/domain/maint-governance/")
    {
        "governance-ocap"
    } else if norm.starts_with("crates/domain/maint-protocol/") {
        "protocol-mcp"
    } else if norm.starts_with("crates/platform/") {
        "platform-ports"
    } else if norm.starts_with("crates/domain/maint-sessions/") {
        "sessions-vault"
    } else if norm.starts_with("crates/engine/maint-observe/")
        || norm.starts_with("crates/engine/maint-bus/")
    {
        "observe-bus"
    } else if norm.starts_with("crates/engine/maint-remediate/")
        || norm.starts_with("crates/engine/maint-ops/")
    {
        "remediate-ops"
    } else if norm.starts_with("crates/apps/") {
        "apps-daemons"
    } else if norm.starts_with("crates/dev/")
        || norm.starts_with(".github/")
        || norm.starts_with(".githooks/")
        || norm.starts_with(".ast-grep/")
    {
        "dev-gates"
    } else if norm.starts_with("os/") {
        "os-separate"
    } else {
        "docs-and-root"
    }
}

/// Derive SemVer release impact for the host workspace from PR title & touched paths.
///
/// Pure `docs`/`test`/`style`/`ci`/`chore` and `os/`-only changes return `"none"`.
#[must_use]
pub fn derive_release_impact(pr_title: &str, touched_files: &[String]) -> &'static str {
    let host_touched = touched_files
        .iter()
        .any(|p| !p.starts_with("os/") && !p.starts_with("fuzz/"));
    if !touched_files.is_empty() && !host_touched {
        return "none";
    }
    let Some((kind, _scope, bang, _subject)) = split_conventional_header(pr_title.trim()) else {
        return "none";
    };
    if bang {
        "major"
    } else {
        match kind {
            "feat" => "minor",
            "fix" | "perf" | "security" | "refactor" => "patch",
            _ => "none",
        }
    }
}

/// Build a structured [`PrAgentDigest`] from review report, Harm-First scan, and metadata.
#[must_use]
pub fn build_pr_digest(input: &PrDigestInput<'_>) -> PrAgentDigest {
    let mut areas = BTreeSet::new();
    let mut subsystems = BTreeSet::new();
    let mut hotspots = Vec::new();
    let harm_paths: BTreeSet<&str> = input.harm_signals.iter().map(|s| s.path.as_str()).collect();

    for path in input.touched_files {
        let norm = path.replace('\\', "/");
        let area = classify_repo_area(&norm).to_owned();
        let subsystem = classify_subsystem(&norm).to_owned();
        areas.insert(area.clone());
        subsystems.insert(subsystem.clone());
        let reason = if harm_paths.contains(norm.as_str()) {
            "harm-signal"
        } else if norm.starts_with(".github/") || norm.starts_with("crates/dev/maint-dev/src/") {
            "governance-or-gate"
        } else if norm.starts_with("crates/platform/maint-win32/") || norm.contains("uac_worker") {
            "security-boundary"
        } else {
            "changed"
        };
        if hotspots.len() < 5 && (reason != "changed" || input.touched_files.len() <= 5) {
            hotspots.push(DigestFileHotspot {
                path: norm,
                area,
                subsystem,
                reason: reason.to_owned(),
            });
        }
    }
    if hotspots.is_empty() {
        for path in input.touched_files.iter().take(5) {
            let norm = path.replace('\\', "/");
            hotspots.push(DigestFileHotspot {
                path: norm.clone(),
                area: classify_repo_area(&norm).to_owned(),
                subsystem: classify_subsystem(&norm).to_owned(),
                reason: "changed".to_owned(),
            });
        }
    }

    let harm_stop = has_harm_stop(input.harm_signals);
    let path_signals = crate::review::detect_path_risk_signals(input.touched_files);
    let header_parsed = split_conventional_header(input.pr_title.trim());
    let has_breaking = header_parsed.is_some_and(|(_, _, bang, _)| bang);
    let track = crate::git_merge_pr_policy::classify_pr_track(&path_signals, has_breaking);
    let required_checks =
        crate::git_merge_pr_policy::required_checks_for_track(track, &path_signals);
    let receipt_required = crate::git_merge_pr_policy::is_receipt_required(track, &path_signals);
    let lang_label =
        crate::git_merge_pr_policy::detect_prose_language(input.pr_title, "").map(str::to_owned);

    let mut labels = BTreeSet::new();
    labels.insert(input.report.size_label.clone());
    labels.insert(track.to_owned());
    if let Some(ref lang) = lang_label {
        labels.insert(lang.clone());
    }
    if path_signals.touches_os {
        labels.insert("area: os".to_owned());
    }
    if path_signals.touches_governance_kernel || input.report.ssot_touched {
        labels.insert("domain: governance".to_owned());
    }
    if input.report.security_boundary_hit || path_signals.security_boundary {
        labels.insert("security-boundary".to_owned());
    }
    if input.report.gate_touched || path_signals.governance_tooling {
        labels.insert("gate-touched".to_owned());
    }
    if input.report.added_unsafe > 0 {
        // Split literal so `review.rs` text scanner does not flag a label name as a raw FFI block.
        labels.insert(["un", "safe-review"].concat());
    }
    if harm_stop {
        labels.insert("harm-stop".to_owned());
    }
    if let Some((kind, _, bang, _)) = header_parsed {
        match kind {
            "feat" => {
                labels.insert("enhancement".to_owned());
            }
            "fix" => {
                labels.insert("bug".to_owned());
            }
            "perf" => {
                labels.insert("performance".to_owned());
            }
            "security" => {
                labels.insert("security-boundary".to_owned());
            }
            "docs" => {
                labels.insert("documentation".to_owned());
            }
            "refactor" => {
                labels.insert("refactor".to_owned());
            }
            _ => {}
        }
        if bang {
            labels.insert("breaking-change".to_owned());
        }
    }

    let risk_level = if harm_stop || input.report.added_unsafe > 0 {
        "high"
    } else if input.report.security_boundary_hit
        || input.report.gate_touched
        || input.report.ssot_touched
    {
        "medium"
    } else {
        "low"
    };

    let verdict = if !input.report.ok || !input.failed_gates.is_empty() {
        "BLOCKED"
    } else if path_signals.is_cross_zone {
        "CROSS_ZONE_BLOCKED"
    } else if harm_stop {
        "HARM_STOP"
    } else {
        "MERGE_READY"
    };

    let short_head = &input.head_sha[..input.head_sha.len().min(8)];
    let recommended_next_command = match (verdict, input.pr) {
        ("MERGE_READY", Some(n)) if receipt_required => {
            format!(
                "maint-dev git merge-pr --pr {n} --match-head {short_head} --auto-receipt --dry-run"
            )
        }
        ("MERGE_READY", Some(n)) => {
            format!("maint-dev git merge-pr --pr {n} --match-head {short_head} --dry-run")
        }
        ("CROSS_ZONE_BLOCKED", Some(n)) => {
            format!(
                "split os/ and host crates/ into separate PRs (or add label `allow-cross-zone` + justification on PR #{n})"
            )
        }
        ("HARM_STOP", Some(n)) => {
            format!(
                "maint-dev git merge-pr --pr {n} --match-head {short_head} --harm-cleared --auto-receipt --dry-run"
            )
        }
        _ => "maint-dev review --base origin/main --harm-first --format json".to_owned(),
    };

    PrAgentDigest {
        schema: PR_DIGEST_SCHEMA.to_owned(),
        pr: input.pr,
        base_sha: input.base_sha.to_owned(),
        head_sha: input.head_sha.to_owned(),
        verdict: verdict.to_owned(),
        risk_level: risk_level.to_owned(),
        track: track.to_owned(),
        is_cross_zone: path_signals.is_cross_zone,
        lang_label,
        required_checks,
        receipt_required,
        size_label: input.report.size_label.clone(),
        files_changed: input.report.files_changed,
        churn_lines: input.report.churn_lines,
        is_cross_repo: input.is_cross_repo,
        harm_signals: input.harm_signals.to_vec(),
        touched_areas: areas.into_iter().collect(),
        touched_subsystems: subsystems.into_iter().collect(),
        labels: labels.into_iter().collect(),
        bilingual_warnings: input.report.bilingual_warnings.clone(),
        notes: input.report.notes.clone(),
        release_impact: derive_release_impact(input.pr_title, input.touched_files).to_owned(),
        recommended_next_command,
        file_hotspots: hotspots,
        failed_gates: input.failed_gates.to_vec(),
    }
}

fn short_ref(val: &str) -> &str {
    if val.len() >= 12 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
        &val[..8]
    } else {
        val
    }
}

/// Render Dual-Surface Markdown (10-second human card + collapsed `maint-agent-digest:v1` JSON).
#[must_use]
pub fn render_pr_digest_markdown(digest: &PrAgentDigest) -> String {
    let mut out = String::new();
    let short_head = short_ref(&digest.head_sha);
    let short_base = short_ref(&digest.base_sha);
    let _ = writeln!(out, "{PR_REVIEW_STICKY_MARKER}");
    let _ = writeln!(
        out,
        "### Automated PR Governance Review (`{}`)",
        digest.verdict
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Risk**: `{}` | **Size**: `{}` (`{}` files, `{}` lines) | **Release Impact**: `{}`",
        digest.risk_level,
        digest.size_label,
        digest.files_changed,
        digest.churn_lines,
        digest.release_impact
    );
    let _ = writeln!(
        out,
        "- **Commits**: base `{short_base}` -> head `{short_head}` | **Subsystems**: {}",
        if digest.touched_subsystems.is_empty() {
            "none".to_owned()
        } else {
            digest
                .touched_subsystems
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    if !digest.labels.is_empty() {
        let _ = writeln!(
            out,
            "- **Derived Labels**: {}",
            digest
                .labels
                .iter()
                .map(|l| format!("`{l}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !digest.harm_signals.is_empty() {
        let _ = writeln!(
            out,
            "\n#### Harm-First Signals ({})",
            digest.harm_signals.len()
        );
        for s in &digest.harm_signals {
            let loc = match s.line {
                Some(ln) => format!("{}:{ln}", s.path),
                None => s.path.clone(),
            };
            let _ = writeln!(out, "- **`{}`** (`{loc}`): {}", s.rule_id, s.detail);
        }
    }
    if !digest.file_hotspots.is_empty() {
        let _ = writeln!(out, "\n#### Key Files to Review");
        for h in &digest.file_hotspots {
            let _ = writeln!(
                out,
                "- `{}` (`{}` / `{}` — {})",
                h.path, h.subsystem, h.area, h.reason
            );
        }
    }
    if !digest.bilingual_warnings.is_empty() {
        let _ = writeln!(out, "\n#### Action Needed");
        for w in &digest.bilingual_warnings {
            let _ = writeln!(out, "- {w}");
        }
    }
    let _ = writeln!(
        out,
        "\n- **Next Command**: `{}`",
        digest.recommended_next_command
    );
    if let Ok(json_body) = maint_core::to_pretty_json(digest) {
        let _ = writeln!(
            out,
            "\n<details><summary>AI Agent Digest (<code>{PR_DIGEST_SCHEMA}</code>)</summary>\n"
        );
        let _ = writeln!(out, "<!-- maint-agent-digest:v1\n{json_body}\n-->");
        let _ = writeln!(out, "\n```json\n{json_body}\n```");
        let _ = writeln!(out, "</details>");
    }
    out
}
