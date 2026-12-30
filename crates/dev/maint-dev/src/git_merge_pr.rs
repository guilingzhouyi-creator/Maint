//! Head-SHA-locked Pull Request merge helper (`maint-dev git merge-pr`).
//!
//! Enforces `--match-head-commit`, zone-aware required CI checks (`SUCCESS` only),
//! cross-zone quarantine (`os/` vs host `crates/` unless `allow-cross-zone`),
//! unresolved review thread checks, SHA-locked Review Receipts (`--auto-receipt` or
//! `--review-note`), unified PR title/body validation, and `Co-authored-by` syntax.

use crate::commit_spec::{format_violations_summary, validate_pr_body};
use crate::git_merge_pr_policy::{
    LABEL_ALLOW_CROSS_ZONE, MergeBlocker, REVIEW_RECEIPT_SCHEMA, ReviewReceipt, classify_pr_track,
    evaluate_merge_state_blocker, extract_cs010_issue_refs, has_cross_zone_justification,
    is_blocker_deferrable_for_auto_merge, is_receipt_required, render_review_receipt_markdown,
    required_checks_for_track, validate_base_sha_match,
};
use crate::hidden_command;
use crate::review::detect_path_risk_signals;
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
    pub match_base_sha: Option<String>,
    pub review_note_file: Option<std::path::PathBuf>,
    pub auto_receipt: bool,
    pub auto_merge: bool,
    pub agent_actor: Option<String>,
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
    #[serde(default)]
    pub auto_merge_queued: bool,
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub merge_state_status: String,
    pub is_cross_repo: bool,
    #[serde(default)]
    pub track: String,
    #[serde(default)]
    pub is_cross_zone: bool,
    #[serde(default)]
    pub unresolved_threads: usize,
    #[serde(default)]
    pub receipt_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_pending: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_checks_missing: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structured_blockers: Vec<MergeBlocker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_preview: Option<ReviewReceipt>,
    pub detail: String,
}

/// Snapshot of a GitHub Pull Request used for pure verification tests and live merges.
#[derive(Debug, Clone)]
pub struct PrMergeSnapshot {
    pub state: String,
    pub is_draft: bool,
    pub is_cross_repo: bool,
    pub mergeable: String,
    pub merge_state_status: String,
    pub base_sha: String,
    pub title: String,
    pub body: String,
    pub head_sha: String,
    pub commit_messages: Vec<String>,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_pending: usize,
    pub checks_cancelled: usize,
    pub has_harm_stop_label: bool,
    pub has_allow_cross_zone_label: bool,
    pub changed_files: Vec<String>,
    pub check_conclusions: BTreeMap<String, String>,
    pub unresolved_threads: usize,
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

/// Backward-compatible string blocker evaluator (delegates to [`evaluate_merge_pr_structured`]).
#[must_use]
pub fn evaluate_merge_pr_snapshot(
    snap: &PrMergeSnapshot,
    expected_head_prefix: &str,
    harm_cleared: bool,
) -> Vec<String> {
    evaluate_merge_pr_structured(snap, expected_head_prefix, harm_cleared, true)
        .0
        .into_iter()
        .map(|b| b.detail)
        .collect()
}

/// Evaluate all track, cross-zone, check-matrix, review-thread, and receipt merge invariants.
#[must_use]
pub fn evaluate_merge_pr_structured(
    snap: &PrMergeSnapshot,
    expected_head_prefix: &str,
    harm_cleared: bool,
    has_receipt: bool,
) -> (Vec<MergeBlocker>, String, bool, bool, Vec<String>) {
    let signals = detect_path_risk_signals(&snap.changed_files);
    let has_breaking = crate::commit_spec::split_conventional_header(snap.title.trim())
        .is_some_and(|(_, _, breaking, _)| breaking)
        || snap
            .body
            .lines()
            .any(|l| l.trim().starts_with("BREAKING CHANGE:"));
    let track = classify_pr_track(&signals, has_breaking).to_owned();
    let receipt_required = is_receipt_required(&track, &signals);
    let mut blockers = Vec::new();
    let mut missing_checks = Vec::new();

    if snap.state != "OPEN" {
        blockers.push(MergeBlocker::new(
            "E_PR_NOT_OPEN",
            format!("PR state is `{}` (must be `OPEN`)", snap.state),
            "abort",
            None,
        ));
    }
    if snap.is_draft {
        blockers.push(MergeBlocker::new(
            "E_PR_DRAFT",
            "PR is still a Draft; mark Ready for review before merging",
            "mark_ready",
            None,
        ));
    }
    let exp = expected_head_prefix.trim().to_ascii_lowercase();
    let got = snap.head_sha.trim().to_ascii_lowercase();
    if exp.len() < 7 || !got.starts_with(&exp) {
        blockers.push(MergeBlocker::new(
            "E_HEAD_MISMATCH",
            format!("head SHA mismatch: expected prefix `{exp}`, remote head is `{got}`"),
            "re_review",
            None,
        ));
    }
    if snap.mergeable != "MERGEABLE" {
        blockers.push(MergeBlocker::new(
            "E_NOT_MERGEABLE",
            format!(
                "PR mergeable status is `{}` (must be `MERGEABLE`)",
                snap.mergeable
            ),
            "rebase",
            None,
        ));
    }
    if signals.is_cross_zone {
        if !snap.has_allow_cross_zone_label {
            blockers.push(MergeBlocker::new(
                "E_CROSS_ZONE_MIX",
                format!(
                    "cross-zone PR modifies both `os/` and host `crates/`; split PRs or add `{LABEL_ALLOW_CROSS_ZONE}` label"
                ),
                "split_pr",
                None,
            ));
        } else if !has_cross_zone_justification(&snap.body) {
            blockers.push(MergeBlocker::new(
                "E_CROSS_ZONE_JUSTIFICATION",
                "PR carries `allow-cross-zone` but lacks `Cross-Zone Justification: <reason>` in PR body",
                "edit_pr_body",
                None,
            ));
        }
    }
    if snap.checks_failed > 0 {
        blockers.push(MergeBlocker::new(
            "E_CI_FAILED",
            format!("{} CI check(s) failed", snap.checks_failed),
            "fix_ci",
            None,
        ));
    }
    if snap.checks_pending > 0 {
        blockers.push(MergeBlocker::new(
            "E_CI_PENDING",
            format!("{} CI check(s) still pending", snap.checks_pending),
            "wait_ci",
            None,
        ));
    }
    if snap.checks_cancelled > 0 {
        blockers.push(MergeBlocker::new(
            "E_CI_CANCELLED",
            format!(
                "{} CI check(s) cancelled (cancelled is not green)",
                snap.checks_cancelled
            ),
            "rerun_ci",
            None,
        ));
    }
    if snap.checks_passed == 0 {
        blockers.push(MergeBlocker::new(
            "E_NO_CI_CHECKS",
            "no passing CI checks recorded on current head",
            "wait_ci",
            None,
        ));
    }
    // Enforce exact SUCCESS (not SKIPPED/missing) for every track-required check when check names are populated.
    if !snap.check_conclusions.is_empty() {
        for req in required_checks_for_track(&track, &signals) {
            let status = snap.check_conclusions.get(&req).map(String::as_str);
            if status != Some("SUCCESS") {
                missing_checks.push(format!("{} ({})", req, status.unwrap_or("MISSING")));
            }
        }
        if !missing_checks.is_empty() {
            blockers.push(MergeBlocker::new(
                "E_ZONE_CHECK_MISSING",
                format!(
                    "required check(s) for `{track}` not SUCCESS: {}",
                    missing_checks.join(", ")
                ),
                "wait_ci",
                None,
            ));
        }
    }
    if snap.unresolved_threads > 0 {
        blockers.push(MergeBlocker::new(
            "E_UNRESOLVED_THREAD",
            format!(
                "{} unresolved review thread(s) must be resolved before merge",
                snap.unresolved_threads
            ),
            "resolve_threads",
            None,
        ));
    }
    if snap.has_harm_stop_label && !harm_cleared {
        blockers.push(MergeBlocker::new(
            "E_HARM_STOP",
            "PR carries `harm-stop` label; pass `--harm-cleared` only after maintainer review",
            "harm_clear",
            None,
        ));
    }
    if receipt_required && !has_receipt {
        blockers.push(MergeBlocker::new(
            "E_RECEIPT_REQUIRED",
            format!(
                "`{track}` requires a SHA-locked Review Receipt (pass `--auto-receipt` or `--review-note <FILE>`)"
            ),
            "provide_receipt",
            None,
        ));
    }
    let spec_rep = validate_pr_body(&snap.title, &snap.body);
    if !spec_rep.ok {
        blockers.push(MergeBlocker::new(
            "E_SPEC_VIOLATION",
            format!(
                "PR title/body failed commit-spec: {}",
                format_violations_summary(&spec_rep)
                    .lines()
                    .next()
                    .unwrap_or("spec violation")
            ),
            "edit_pr_body",
            None,
        ));
    }
    for err in validate_co_authored_trailers(&snap.commit_messages) {
        blockers.push(MergeBlocker::new(
            "E_CO_AUTHOR_EMAIL",
            err,
            "amend_commit",
            None,
        ));
    }

    (
        blockers,
        track,
        signals.is_cross_zone,
        receipt_required,
        missing_checks,
    )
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
    name: &'a str,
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
/// return both aggregated counts and per-check latest conclusions.
#[must_use]
pub fn summarize_status_check_rollup_with_map(
    checks: &[Value],
) -> (StatusCheckSummary, BTreeMap<String, String>) {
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
            name,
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
    let mut conclusions = BTreeMap::new();
    for c in latest.into_values().chain(anon) {
        let verdict = if !c.status.is_empty() || !c.conclusion.is_empty() {
            if !c.status.is_empty() && c.status != "COMPLETED" {
                summary.pending += 1;
                "PENDING"
            } else if c.conclusion == "SUCCESS"
                || c.conclusion == "NEUTRAL"
                || c.conclusion == "SKIPPED"
            {
                summary.passed += 1;
                c.conclusion
            } else if c.conclusion == "CANCELLED" {
                summary.cancelled += 1;
                "CANCELLED"
            } else if !c.conclusion.is_empty() {
                summary.failed += 1;
                c.conclusion
            } else {
                summary.pending += 1;
                "PENDING"
            }
        } else if !c.state.is_empty() {
            match c.state {
                "SUCCESS" => {
                    summary.passed += 1;
                    "SUCCESS"
                }
                "PENDING" | "EXPECTED" => {
                    summary.pending += 1;
                    "PENDING"
                }
                other => {
                    summary.failed += 1;
                    other
                }
            }
        } else {
            "UNKNOWN"
        };
        if !c.name.is_empty() {
            conclusions.insert(c.name.to_owned(), verdict.to_owned());
        }
    }
    (summary, conclusions)
}

/// Backward-compatible check rollup summary.
#[must_use]
pub fn summarize_status_check_rollup(checks: &[Value]) -> StatusCheckSummary {
    summarize_status_check_rollup_with_map(checks).0
}

fn fetch_unresolved_threads(repo_root: &Path, pr_number: u64) -> anyhow::Result<usize> {
    let repo_out = hidden_command("gh")
        .current_dir(repo_root)
        .args(["repo", "view", "--json", "owner,name"])
        .output()?;
    if !repo_out.status.success() {
        return Err(MaintError::InvalidConfig(format!(
            "gh repo view failed while checking reviewThreads: {}",
            String::from_utf8_lossy(&repo_out.stderr).trim()
        ))
        .into());
    }
    let repo_val: Value = serde_json::from_slice(&repo_out.stdout)?;
    let owner = repo_val
        .get("owner")
        .and_then(|o| o.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let name = repo_val.get("name").and_then(Value::as_str).unwrap_or("");
    if owner.is_empty() || name.is_empty() {
        return Err(MaintError::InvalidConfig(
            "could not resolve owner/name from `gh repo view --json owner,name`".to_owned(),
        )
        .into());
    }

    let query = "query($owner:String!,$repo:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$repo){pullRequest(number:$pr){reviewThreads(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{isResolved isOutdated}}}}}";
    let mut unresolved = 0usize;
    let mut after: Option<String> = None;
    loop {
        let mut cmd = hidden_command("gh");
        cmd.current_dir(repo_root).args([
            "api",
            "graphql",
            "-f",
            &format!("query={query}"),
            "-f",
            &format!("owner={owner}"),
            "-f",
            &format!("repo={name}"),
            "-F",
            &format!("pr={pr_number}"),
        ]);
        if let Some(ref cursor) = after {
            cmd.args(["-f", &format!("after={cursor}")]);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            return Err(MaintError::InvalidConfig(format!(
                "gh api graphql reviewThreads query failed for PR #{pr_number}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
            .into());
        }
        let v: Value = serde_json::from_slice(&out.stdout)?;
        if let Some(errs) = v.get("errors").and_then(Value::as_array)
            && !errs.is_empty()
        {
            return Err(MaintError::InvalidConfig(format!(
                "GitHub GraphQL errors while checking reviewThreads for PR #{pr_number}: {errs:?}"
            ))
            .into());
        }
        let threads = &v["data"]["repository"]["pullRequest"]["reviewThreads"];
        if let Some(nodes) = threads.get("nodes").and_then(Value::as_array) {
            unresolved += nodes
                .iter()
                .filter(|n| {
                    n.get("isResolved").and_then(Value::as_bool) == Some(false)
                        && n.get("isOutdated").and_then(Value::as_bool) == Some(false)
                })
                .count();
        }
        let has_next = threads
            .get("pageInfo")
            .and_then(|p| p.get("hasNextPage"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_next {
            break;
        }
        match threads
            .get("pageInfo")
            .and_then(|p| p.get("endCursor"))
            .and_then(Value::as_str)
        {
            Some(c) if !c.is_empty() => after = Some(c.to_owned()),
            _ => {
                return Err(MaintError::InvalidConfig(format!(
                    "reviewThreads pagination missing endCursor for PR #{pr_number}"
                ))
                .into());
            }
        }
    }
    Ok(unresolved)
}

fn fetch_pr_snapshot(repo_root: &Path, pr_number: u64) -> anyhow::Result<PrMergeSnapshot> {
    let out = hidden_command("gh")
        .current_dir(repo_root)
        .args([
            "pr",
            "view",
            &pr_number.to_string(),
            "--json",
            "state,isDraft,isCrossRepository,mergeable,mergeStateStatus,baseRefOid,title,body,headRefOid,labels,files,commits,statusCheckRollup",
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
    let changed_files = v
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("path").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let label_has = |target: &str| {
        v.get("labels")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|l| l.get("name").and_then(Value::as_str) == Some(target))
            })
    };
    let checks = v
        .get("statusCheckRollup")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let (summary, check_conclusions) = summarize_status_check_rollup_with_map(checks);
    let unresolved_threads = fetch_unresolved_threads(repo_root, pr_number)?;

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
        merge_state_status: v
            .get("mergeStateStatus")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        base_sha: v
            .get("baseRefOid")
            .and_then(Value::as_str)
            .unwrap_or("")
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
        has_harm_stop_label: label_has("harm-stop"),
        has_allow_cross_zone_label: label_has(LABEL_ALLOW_CROSS_ZONE),
        changed_files,
        check_conclusions,
        unresolved_threads,
    })
}

/// Validate PR state, optionally generate/post a SHA-locked Review Receipt, and squash-merge locked to `match_head_sha`.
pub fn run_git_merge_pr(opts: &MergePrOpts) -> anyhow::Result<MergePrReport> {
    let root = resolve_repo_root()?;
    let snap = fetch_pr_snapshot(&root, opts.pr_number)?;
    let has_receipt = opts.review_note_file.is_some() || opts.auto_receipt;
    let (mut structured_blockers, track, is_cross_zone, receipt_required, required_checks_missing) =
        evaluate_merge_pr_structured(&snap, &opts.match_head_sha, opts.harm_cleared, has_receipt);
    if let Some(state_blk) = evaluate_merge_state_blocker(opts.pr_number, &snap.merge_state_status)
    {
        structured_blockers.push(state_blk);
    }
    if let Some(ref exp_base) = opts.match_base_sha
        && let Some(base_blk) = validate_base_sha_match(opts.pr_number, exp_base, &snap.base_sha)
    {
        structured_blockers.push(base_blk);
    }
    let blockers: Vec<String> = structured_blockers
        .iter()
        .map(|b| format!("[{}] {}", b.code, b.detail))
        .collect();
    let next_action = structured_blockers.first().map(|b| b.next_action.clone());
    let eff_dry = opts.dry_run || !opts.approve;
    let base_sha_opt = (!snap.base_sha.is_empty()).then(|| snap.base_sha.clone());
    let receipt_mode = if opts.review_note_file.is_some() {
        Some("file".to_owned())
    } else if opts.auto_receipt {
        Some("auto".to_owned())
    } else {
        None
    };

    let auto_receipt_obj = opts.auto_receipt.then(|| {
        let verified_checks: Vec<String> = snap
            .check_conclusions
            .iter()
            .filter(|(_, v)| v.as_str() == "SUCCESS")
            .map(|(k, _)| k.clone())
            .collect();
        let issue_refs =
            extract_cs010_issue_refs(&format!("{}\n{}", snap.title, snap.body), opts.pr_number);
        ReviewReceipt {
            schema: REVIEW_RECEIPT_SCHEMA.to_owned(),
            pr: opts.pr_number,
            head_sha: snap.head_sha.clone(),
            base_sha: base_sha_opt.clone(),
            track: track.clone(),
            is_cross_zone,
            actor: opts
                .agent_actor
                .clone()
                .unwrap_or_else(|| "ai-agent".to_owned()),
            verified_checks,
            unresolved_threads: snap.unresolved_threads,
            harm_cleared: opts.harm_cleared,
            issue_refs,
            generated_utc: maint_core::now_iso_utc(),
        }
    });

    let all_deferrable_for_auto = opts.auto_merge
        && !structured_blockers.is_empty()
        && structured_blockers
            .iter()
            .all(|b| is_blocker_deferrable_for_auto_merge(b, &required_checks_missing));
    let queue_auto_merge = opts.auto_merge && all_deferrable_for_auto;

    if !structured_blockers.is_empty() && !queue_auto_merge {
        return Ok(MergePrReport {
            ok: false,
            dry_run: eff_dry,
            merged: false,
            auto_merge_queued: false,
            pr_number: opts.pr_number,
            head_sha: snap.head_sha,
            base_sha: base_sha_opt,
            merge_state_status: snap.merge_state_status,
            is_cross_repo: snap.is_cross_repo,
            track,
            is_cross_zone,
            unresolved_threads: snap.unresolved_threads,
            receipt_required,
            receipt_mode,
            next_action,
            checks_passed: snap.checks_passed,
            checks_failed: snap.checks_failed,
            checks_pending: snap.checks_pending,
            required_checks_missing,
            detail: format!("merge blocked: {}", blockers.join("; ")),
            blockers,
            structured_blockers,
            receipt_preview: auto_receipt_obj,
        });
    }

    if eff_dry {
        let (next, detail) = if queue_auto_merge {
            (
                "approve_auto_merge",
                "dry-run passed for --auto (only pending checks remain; pass --approve to queue GitHub Auto-Merge locked to head SHA)",
            )
        } else {
            (
                "approve_merge",
                "dry-run passed (pass --approve to post review receipt and squash-merge with --match-head-commit)",
            )
        };
        return Ok(MergePrReport {
            ok: true,
            dry_run: true,
            merged: false,
            auto_merge_queued: false,
            pr_number: opts.pr_number,
            head_sha: snap.head_sha,
            base_sha: base_sha_opt,
            merge_state_status: snap.merge_state_status,
            is_cross_repo: snap.is_cross_repo,
            track,
            is_cross_zone,
            unresolved_threads: snap.unresolved_threads,
            receipt_required,
            receipt_mode,
            next_action: Some(next.to_owned()),
            checks_passed: snap.checks_passed,
            checks_failed: snap.checks_failed,
            checks_pending: snap.checks_pending,
            required_checks_missing,
            blockers: if queue_auto_merge {
                blockers
            } else {
                Vec::new()
            },
            structured_blockers: if queue_auto_merge {
                structured_blockers
            } else {
                Vec::new()
            },
            receipt_preview: auto_receipt_obj,
            detail: detail.to_owned(),
        });
    }

    // Do not post a receipt asserting SUCCESS checks while checks are still pending under --auto.
    if !queue_auto_merge && let Some(ref note_path) = opts.review_note_file {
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
    } else if !queue_auto_merge && let Some(ref receipt) = auto_receipt_obj {
        let md = render_review_receipt_markdown(receipt);
        let out = hidden_command("gh")
            .current_dir(&root)
            .args(["pr", "comment", &opts.pr_number.to_string(), "--body", &md])
            .output()?;
        if !out.status.success() {
            return Err(MaintError::InvalidConfig(format!(
                "failed to post auto review receipt on PR #{}: {}",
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
    if queue_auto_merge {
        args.push("--auto".to_owned());
    }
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
        merged: !queue_auto_merge,
        auto_merge_queued: queue_auto_merge,
        pr_number: opts.pr_number,
        head_sha: snap.head_sha,
        base_sha: base_sha_opt,
        merge_state_status: snap.merge_state_status,
        is_cross_repo: snap.is_cross_repo,
        track,
        is_cross_zone,
        unresolved_threads: snap.unresolved_threads,
        receipt_required,
        receipt_mode,
        next_action: Some(
            if queue_auto_merge {
                "wait_auto_merge"
            } else {
                "done"
            }
            .to_owned(),
        ),
        checks_passed: snap.checks_passed,
        checks_failed: snap.checks_failed,
        checks_pending: snap.checks_pending,
        required_checks_missing,
        blockers: if queue_auto_merge {
            blockers
        } else {
            Vec::new()
        },
        structured_blockers: if queue_auto_merge {
            structured_blockers
        } else {
            Vec::new()
        },
        receipt_preview: auto_receipt_obj,
        detail: if queue_auto_merge {
            "queued GitHub Auto-Merge locked to reviewed head SHA".to_owned()
        } else {
            "squash-merged PR locked to reviewed head SHA".to_owned()
        },
    })
}
