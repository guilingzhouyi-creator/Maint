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
use std::collections::BTreeMap;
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

/// Aggregated latest-per-check counts derived from GitHub `statusCheckRollup`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatusCheckSummary {
    pub passed: usize,
    pub failed: usize,
    pub pending: usize,
    pub cancelled: usize,
}

#[derive(Debug, Clone, Copy)]
struct CheckCandidate<'a> {
    idx: usize,
    run_id: u64,
    job_id: u64,
    started_at: &'a str,
    completed_at: &'a str,
    status: &'a str,
    conclusion: &'a str,
    state: &'a str,
}

fn parse_github_ids_from_url(url: &str) -> (u64, u64) {
    let mut run_id = 0u64;
    let mut job_id = 0u64;
    let segs: Vec<&str> = url
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .split('/')
        .collect();
    for win in segs.windows(2) {
        match win[0] {
            "runs" => {
                if let Ok(id) = win[1].parse::<u64>() {
                    if segs.contains(&"actions") {
                        run_id = id;
                    } else {
                        job_id = id;
                    }
                }
            }
            "job" => {
                if let Ok(id) = win[1].parse::<u64>() {
                    job_id = id;
                }
            }
            _ => {}
        }
    }
    (run_id, job_id)
}

fn is_newer_check(cand: &CheckCandidate<'_>, cur: &CheckCandidate<'_>) -> bool {
    if cand.run_id > 0 && cur.run_id > 0 && cand.run_id != cur.run_id {
        return cand.run_id > cur.run_id;
    }
    if cand.job_id > 0 && cur.job_id > 0 && cand.job_id != cur.job_id {
        return cand.job_id > cur.job_id;
    }
    (cand.started_at, cand.completed_at, cand.idx) > (cur.started_at, cur.completed_at, cur.idx)
}

/// Deduplicate GitHub `statusCheckRollup` entries by `(workflowName, name|context)` and
/// tally only the newest attempt per check so superseded cancelled runs do not block merges.
#[must_use]
pub fn summarize_status_check_rollup(checks: &[Value]) -> StatusCheckSummary {
    let mut latest: BTreeMap<(String, String), CheckCandidate<'_>> = BTreeMap::new();
    let mut anon: Vec<CheckCandidate<'_>> = Vec::new();

    for (idx, c) in checks.iter().enumerate() {
        let workflow = c.get("workflowName").and_then(Value::as_str).unwrap_or("");
        // INTEROP_EXTERNAL: GitHub GraphQL statusCheckRollup union emits CheckRun.name or StatusContext.context.
        let name = c
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| c.get("context").and_then(Value::as_str))
            .unwrap_or("");
        let details_url = c.get("detailsUrl").and_then(Value::as_str).unwrap_or("");
        let (run_id, job_id) = parse_github_ids_from_url(details_url);
        let cand = CheckCandidate {
            idx,
            run_id,
            job_id,
            started_at: c.get("startedAt").and_then(Value::as_str).unwrap_or(""),
            completed_at: c.get("completedAt").and_then(Value::as_str).unwrap_or(""),
            status: c.get("status").and_then(Value::as_str).unwrap_or(""),
            conclusion: c.get("conclusion").and_then(Value::as_str).unwrap_or(""),
            state: c.get("state").and_then(Value::as_str).unwrap_or(""),
        };

        if name.is_empty() {
            anon.push(cand);
            continue;
        }
        let key = (workflow.to_owned(), name.to_owned());
        match latest.get(&key) {
            Some(cur) if !is_newer_check(&cand, cur) => {}
            _ => {
                latest.insert(key, cand);
            }
        }
    }

    let mut summary = StatusCheckSummary::default();
    for c in latest.into_values().chain(anon) {
        if !c.status.is_empty() || !c.conclusion.is_empty() {
            if !c.status.is_empty() && c.status != "COMPLETED" {
                summary.pending += 1;
            } else if c.conclusion == "SUCCESS"
                || c.conclusion == "NEUTRAL"
                || c.conclusion == "SKIPPED"
            {
                summary.passed += 1;
            } else if c.conclusion == "CANCELLED" {
                summary.cancelled += 1;
            } else if !c.conclusion.is_empty() {
                summary.failed += 1;
            } else {
                summary.pending += 1;
            }
        } else if !c.state.is_empty() {
            match c.state {
                "SUCCESS" => summary.passed += 1,
                "PENDING" | "EXPECTED" => summary.pending += 1,
                _ => summary.failed += 1,
            }
        }
    }
    summary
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

    let checks = v
        .get("statusCheckRollup")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let summary = summarize_status_check_rollup(checks);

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
        checks_passed: summary.passed,
        checks_failed: summary.failed,
        checks_pending: summary.pending,
        checks_cancelled: summary.cancelled,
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
