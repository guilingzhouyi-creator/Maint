//! Head-SHA-locked Pull Request merge helper (`maint-dev git merge-pr`).
//!
//! Enforces `--match-head-commit`, green required CI checks, non-draft state,
//! unified PR title/body specification, `Co-authored-by` email syntax, and optional
//! Review Receipt posting before executing a squash merge.

use crate::commit_spec::{format_violations_summary, validate_pr_body};
use crate::hidden_command;
use maint_core::error::MaintError;
use maint_ops::deploy::resolve_repo_root;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Options for [`run_git_merge_pr`].
pub struct MergePrOpts {
    pub pr_number: u64,
    pub match_head_sha: String,
    pub review_note_file: Option<std::path::PathBuf>,
    pub harm_cleared: bool,
    pub dry_run: bool,
    pub approve: bool,
}

/// Structured output emitted by `maint-dev git merge-pr`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergePrReport {
    pub ok: bool,
    pub dry_run: bool,
    pub merged: bool,
    pub pr_number: u64,
    pub head_sha: String,
    pub is_cross_repo: bool,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_pending: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
    pub detail: String,
}

/// Snapshot of a GitHub Pull Request used for pure verification tests.
#[derive(Debug, Clone)]
pub struct PrMergeSnapshot {
    pub state: String,
    pub is_draft: bool,
    pub is_cross_repo: bool,
    pub mergeable: String,
    pub title: String,
    pub body: String,
    pub head_sha: String,
    pub commit_messages: Vec<String>,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_pending: usize,
    pub checks_cancelled: usize,
    pub has_harm_stop_label: bool,
}

/// Validate `Co-authored-by:` trailers include a valid `<email@domain>` token.
#[must_use]
pub fn validate_co_authored_trailers(messages: &[String]) -> Vec<String> {
    let mut errs = Vec::new();
    for msg in messages {
        for line in msg.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("Co-authored-by:") {
                let has_email = rest
                    .find('<')
                    .and_then(|s| rest[s + 1..].find('>').map(|e| &rest[s + 1..s + 1 + e]))
                    .is_some_and(|addr| {
                        let mut parts = addr.split('@');
                        let local = parts.next().unwrap_or("");
                        let domain = parts.next().unwrap_or("");
                        !local.is_empty() && domain.contains('.') && parts.next().is_none()
                    });
                if !has_email {
                    errs.push(format!(
                        "invalid `Co-authored-by:` trailer missing `<email@domain>`: `{t}`"
                    ));
                }
            }
        }
    }
    errs
}

/// Evaluate whether a PR snapshot satisfies all merge-lock invariants.
#[must_use]
pub fn evaluate_merge_pr_snapshot(
    snap: &PrMergeSnapshot,
    expected_head_prefix: &str,
    harm_cleared: bool,
) -> Vec<String> {
    let mut blockers = Vec::new();
    if snap.state != "OPEN" {
        blockers.push(format!("PR state is `{}` (must be `OPEN`)", snap.state));
    }
    if snap.is_draft {
        blockers.push("PR is still a Draft; mark Ready for review before merging".to_owned());
    }
    let exp = expected_head_prefix.trim().to_ascii_lowercase();
    let got = snap.head_sha.trim().to_ascii_lowercase();
    if exp.len() < 7 || !got.starts_with(&exp) {
        blockers.push(format!(
            "head SHA mismatch: expected prefix `{exp}`, remote head is `{got}`"
        ));
    }
    if snap.mergeable != "MERGEABLE" {
        blockers.push(format!(
            "PR mergeable status is `{}` (must be `MERGEABLE`)",
            snap.mergeable
        ));
    }
    if snap.checks_failed > 0 {
        blockers.push(format!("{} CI check(s) failed", snap.checks_failed));
    }
    if snap.checks_pending > 0 {
        blockers.push(format!("{} CI check(s) still pending", snap.checks_pending));
    }
    if snap.checks_cancelled > 0 {
        blockers.push(format!(
            "{} CI check(s) cancelled (cancelled is not green)",
            snap.checks_cancelled
        ));
    }
    if snap.checks_passed == 0 {
        blockers.push("no passing CI checks recorded on current head".to_owned());
    }
    if snap.has_harm_stop_label && !harm_cleared {
        blockers.push(
            "PR carries `harm-stop` label; pass `--harm-cleared` only after maintainer review"
                .to_owned(),
        );
    }
    let spec_rep = validate_pr_body(&snap.title, &snap.body);
    if !spec_rep.ok {
        blockers.push(format!(
            "PR title/body failed commit-spec: {}",
            format_violations_summary(&spec_rep)
                .lines()
                .next()
                .unwrap_or("spec violation")
        ));
    }
    blockers.extend(validate_co_authored_trailers(&snap.commit_messages));
    blockers
}

fn fetch_pr_snapshot(repo_root: &Path, pr_number: u64) -> anyhow::Result<PrMergeSnapshot> {
    let out = hidden_command("gh")
        .current_dir(repo_root)
        .args([
            "pr",
            "view",
            &pr_number.to_string(),
            "--json",
            "state,isDraft,isCrossRepository,mergeable,title,body,headRefOid,labels,commits,statusCheckRollup",
        ])
        .output()?;
    if !out.status.success() {
        return Err(MaintError::InvalidConfig(format!(
            "gh pr view {pr_number} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
        .into());
    }
    let v: Value = serde_json::from_slice(&out.stdout)?;
    let commit_messages = v
        .get("commits")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("messageBody").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let has_harm_stop_label = v
        .get("labels")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|l| l.get("name").and_then(Value::as_str) == Some("harm-stop"))
        });

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut pending = 0usize;
    let mut cancelled = 0usize;
    if let Some(checks) = v.get("statusCheckRollup").and_then(Value::as_array) {
        for c in checks {
            let status = c.get("status").and_then(Value::as_str).unwrap_or("");
            let conc = c.get("conclusion").and_then(Value::as_str).unwrap_or("");
            if !status.is_empty() && status != "COMPLETED" {
                pending += 1;
            } else if conc == "SUCCESS" || conc == "NEUTRAL" || conc == "SKIPPED" {
                passed += 1;
            } else if conc == "CANCELLED" {
                cancelled += 1;
            } else if !conc.is_empty() {
                failed += 1;
            }
        }
    }

    Ok(PrMergeSnapshot {
        state: v
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        is_draft: v.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
        is_cross_repo: v
            .get("isCrossRepository")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        mergeable: v
            .get("mergeable")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned(),
        title: v
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        body: v
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        head_sha: v
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        commit_messages,
        checks_passed: passed,
        checks_failed: failed,
        checks_pending: pending,
        checks_cancelled: cancelled,
        has_harm_stop_label,
    })
}

/// Validate PR state, optionally post a Review Receipt comment, and squash-merge locked to `match_head_sha`.
pub fn run_git_merge_pr(opts: &MergePrOpts) -> anyhow::Result<MergePrReport> {
    let root = resolve_repo_root()?;
    let snap = fetch_pr_snapshot(&root, opts.pr_number)?;
    let blockers = evaluate_merge_pr_snapshot(&snap, &opts.match_head_sha, opts.harm_cleared);
    let eff_dry = opts.dry_run || !opts.approve;

    if !blockers.is_empty() {
        return Ok(MergePrReport {
            ok: false,
            dry_run: eff_dry,
            merged: false,
            pr_number: opts.pr_number,
            head_sha: snap.head_sha,
            is_cross_repo: snap.is_cross_repo,
            checks_passed: snap.checks_passed,
            checks_failed: snap.checks_failed,
            checks_pending: snap.checks_pending,
            detail: format!("merge blocked: {}", blockers.join("; ")),
            blockers,
        });
    }

    if eff_dry {
        return Ok(MergePrReport {
            ok: true,
            dry_run: true,
            merged: false,
            pr_number: opts.pr_number,
            head_sha: snap.head_sha,
            is_cross_repo: snap.is_cross_repo,
            checks_passed: snap.checks_passed,
            checks_failed: snap.checks_failed,
            checks_pending: snap.checks_pending,
            blockers: Vec::new(),
            detail: "dry-run passed (pass --approve to post review receipt and squash-merge with --match-head-commit)".to_owned(),
        });
    }

    if let Some(ref note_path) = opts.review_note_file {
        let out = hidden_command("gh")
            .current_dir(&root)
            .args([
                "pr",
                "comment",
                &opts.pr_number.to_string(),
                "--body-file",
                &note_path.display().to_string(),
            ])
            .output()?;
        if !out.status.success() {
            return Err(MaintError::InvalidConfig(format!(
                "failed to post review receipt on PR #{}: {}",
                opts.pr_number,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
            .into());
        }
    }

    let mut args = vec![
        "pr".to_owned(),
        "merge".to_owned(),
        opts.pr_number.to_string(),
        "--squash".to_owned(),
        "--match-head-commit".to_owned(),
        snap.head_sha.clone(),
    ];
    if !snap.is_cross_repo {
        args.push("--delete-branch".to_owned());
    }
    let out = hidden_command("gh")
        .current_dir(&root)
        .args(&args)
        .output()?;
    if !out.status.success() {
        return Err(MaintError::InvalidConfig(format!(
            "gh pr merge #{} failed: {}",
            opts.pr_number,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
        .into());
    }

    Ok(MergePrReport {
        ok: true,
        dry_run: false,
        merged: true,
        pr_number: opts.pr_number,
        head_sha: snap.head_sha,
        is_cross_repo: snap.is_cross_repo,
        checks_passed: snap.checks_passed,
        checks_failed: snap.checks_failed,
        checks_pending: snap.checks_pending,
        blockers: Vec::new(),
        detail: "squash-merged PR locked to reviewed head SHA".to_owned(),
    })
}
