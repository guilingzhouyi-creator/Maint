//! Dual-track change routing (`local_main` vs `pull_request`) and atomic local-main squash integrator.

use crate::changelog::run_changelog_lint;
use crate::commit_spec::{
    CommitSpecMode, format_violations_summary, split_conventional_header,
    validate_commit_message_strict,
};
use crate::git::{GitPushOpts, run_git_preflight, run_git_push};
use crate::git_util::{git_stdout_trim_in, is_safe_git_ref, is_safe_git_ref_name};
use crate::hidden_command;
use crate::release_report::classify_repo_area;
use crate::review::{ReviewOpts, detect_path_risk_signals, run_review};
use maint_core::error::MaintError;
use maint_ops::deploy::resolve_repo_root;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Maximum changed files eligible for direct local `main` integration.
pub const MAX_LOCAL_FILES: usize = 5;

/// Maximum churn (`insertions + deletions`) eligible for direct local `main` integration.
pub const MAX_LOCAL_CHURN_LINES: usize = 250;

/// Maximum workspace crates eligible for direct local `main` integration.
pub const MAX_LOCAL_CRATES: usize = 2;

/// Quantitative routing verdict returned by `maint-dev git route`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteDecision {
    pub route: String,
    pub track: String,
    pub is_cross_zone: bool,
    pub required_checks: Vec<String>,
    pub receipt_required: bool,
    pub ok_for_local_main: bool,
    pub base_ref: String,
    pub head_ref: String,
    pub files_changed: usize,
    pub insertions: usize,
    pub deletions: usize,
    pub churn_lines: usize,
    pub touched_crates: Vec<String>,
    pub risk_triggers: Vec<String>,
    pub reasons: Vec<String>,
    pub suggested_command: String,
}

/// Options for `maint-dev git integrate`.
pub struct GitIntegrateOpts {
    pub from_branch: String,
    pub target_branch: String,
    pub message_file: PathBuf,
    pub push: bool,
    pub dry_run: bool,
    pub approve: bool,
    pub skip_preflight: bool,
    pub main_dir: PathBuf,
    pub out_dir: PathBuf,
}

/// Structured result emitted by `maint-dev git integrate`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrateReport {
    pub ok: bool,
    pub dry_run: bool,
    pub integrated: bool,
    pub pushed: bool,
    pub from_branch: String,
    pub target_branch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_target_oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_target_oid: Option<String>,
    pub route: RouteDecision,
    pub detail: String,
}

fn has_breaking_commit_in_range(repo_root: &Path, base_ref: &str, head_ref: &str) -> bool {
    let range = format!("{base_ref}..{head_ref}");
    let Ok(raw) = git_stdout_trim_in(
        repo_root,
        &["log", "--no-merges", "--format=%s%n%b%x1e", &range],
    ) else {
        return false;
    };
    for rec in raw.split('\x1e') {
        let mut lines = rec.lines().map(str::trim).filter(|l| !l.is_empty());
        if let Some(subj) = lines.next()
            && let Some((_, _, bang, _)) = split_conventional_header(subj)
            && bang
        {
            return true;
        }
        if lines.any(|l| l.starts_with("BREAKING CHANGE:") || l.starts_with("BREAKING-CHANGE:")) {
            return true;
        }
    }
    false
}

fn cargo_lock_has_dependency_change(repo_root: &Path, base_ref: &str, head_ref: &str) -> bool {
    let Ok(out) = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .env("LC_ALL", "C")
        .args(["diff", "-U0", base_ref, head_ref, "--", "Cargo.lock"])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_is_local = false;
    for line in text.lines() {
        if line.starts_with("@@") {
            current_is_local = false;
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("+name = \"")
            .or_else(|| line.strip_prefix("-name = \""))
        {
            let pkg = rest.trim_end_matches('"');
            if !pkg.starts_with("maint") {
                return true;
            }
            current_is_local = true;
            continue;
        }
        if (line.starts_with("+[[package]]") || line.starts_with("-[[package]]"))
            || ((line.starts_with("+version = ") || line.starts_with("-version = "))
                && !current_is_local)
            || line.starts_with("+checksum = ")
            || line.starts_with("-checksum = ")
        {
            return true;
        }
    }
    false
}

/// Classify a git diff into `local_main` (small, low-risk) or `pull_request` (large or high-risk).
pub fn classify_change_route(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
) -> anyhow::Result<RouteDecision> {
    let base = base_ref.trim();
    let head = head_ref.trim();
    if !is_safe_git_ref(base) || !is_safe_git_ref(head) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid git ref in route check: base=`{base}` head=`{head}`"
        ))
        .into());
    }

    // Use merge-base so stale local `main` / `origin/main` divergence does not inflate changed files.
    let diff_base = git_stdout_trim_in(repo_root, &["merge-base", base, head])
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| base.to_owned());
    let numstat = git_stdout_trim_in(repo_root, &["diff", "--numstat", &diff_base, head])?;
    let mut files: Vec<String> = Vec::new();
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut crate_set: BTreeSet<String> = BTreeSet::new();

    for line in numstat.lines() {
        let mut cols = line.split('\t');
        let add_s = cols.next().unwrap_or("0").trim();
        let del_s = cols.next().unwrap_or("0").trim();
        let path_s = cols.next().unwrap_or("").trim().replace('\\', "/");
        if path_s.is_empty() {
            continue;
        }
        insertions = insertions.saturating_add(add_s.parse::<usize>().unwrap_or(0));
        deletions = deletions.saturating_add(del_s.parse::<usize>().unwrap_or(0));
        let area = classify_repo_area(&path_s);
        if area != "docs" && area != "ci-and-config" {
            crate_set.insert(area.to_owned());
        }
        files.push(path_s);
    }

    let churn_lines = insertions.saturating_add(deletions);
    let signals = detect_path_risk_signals(&files);
    let mut risk_triggers = Vec::new();
    let mut reasons = Vec::new();

    if signals.security_boundary {
        risk_triggers.push("security_boundary".to_owned());
    }
    if signals.ssot {
        risk_triggers.push("ssot".to_owned());
    }
    if signals.governance_tooling {
        risk_triggers.push("gate-touched".to_owned());
    }
    if signals.baseline_json {
        risk_triggers.push("benches/baseline.json".to_owned());
    }
    let has_breaking = has_breaking_commit_in_range(repo_root, &diff_base, head);
    if signals.cargo_lock && cargo_lock_has_dependency_change(repo_root, &diff_base, head) {
        risk_triggers.push("cargo-lock-deps".to_owned());
    }
    if signals.os_or_fuzz {
        risk_triggers.push("os-or-fuzz".to_owned());
    }
    if signals.is_cross_zone {
        risk_triggers.push("cross-zone-mix".to_owned());
    }
    if signals.touches_governance_kernel {
        risk_triggers.push("governance-kernel".to_owned());
    }
    if has_breaking {
        risk_triggers.push("breaking".to_owned());
    }
    let track = crate::git_merge_pr_policy::classify_pr_track(&signals, has_breaking).to_owned();
    let required_checks = crate::git_merge_pr_policy::required_checks_for_track(&track, &signals);
    let receipt_required = crate::git_merge_pr_policy::is_receipt_required(&track, &signals);

    if files.len() > MAX_LOCAL_FILES {
        reasons.push(format!(
            "changed files {} exceeds local limit {MAX_LOCAL_FILES}",
            files.len()
        ));
    }
    if churn_lines > MAX_LOCAL_CHURN_LINES {
        reasons.push(format!(
            "churn lines {churn_lines} exceeds local limit {MAX_LOCAL_CHURN_LINES}"
        ));
    }
    if crate_set.len() > MAX_LOCAL_CRATES {
        reasons.push(format!(
            "touched crates {} exceeds local limit {MAX_LOCAL_CRATES}",
            crate_set.len()
        ));
    }
    if !risk_triggers.is_empty() {
        reasons.push(format!(
            "high-risk boundary hit: {}",
            risk_triggers.join(", ")
        ));
    }

    let ok_for_local_main = reasons.is_empty();
    let route = if ok_for_local_main {
        "local_main"
    } else {
        "pull_request"
    };
    let suggested_command = if ok_for_local_main {
        "maint-dev git integrate --from <BRANCH> --message-file <MSG_FILE> --dry-run".to_owned()
    } else {
        "gh pr create --base main --head <BRANCH> --title \"<type>(<scope>): <subject>\" --body-file <PR_BODY.md>".to_owned()
    };

    Ok(RouteDecision {
        route: route.to_owned(),
        track,
        is_cross_zone: signals.is_cross_zone,
        required_checks,
        receipt_required,
        ok_for_local_main,
        base_ref: base.to_owned(),
        head_ref: head.to_owned(),
        files_changed: files.len(),
        insertions,
        deletions,
        churn_lines,
        touched_crates: crate_set.into_iter().collect(),
        risk_triggers,
        reasons,
        suggested_command,
    })
}

fn aborted_integrate_report(
    opts: &GitIntegrateOpts,
    route: RouteDecision,
    detail: impl Into<String>,
) -> IntegrateReport {
    IntegrateReport {
        ok: false,
        dry_run: opts.dry_run || !opts.approve,
        integrated: false,
        pushed: false,
        from_branch: opts.from_branch.trim().to_owned(),
        target_branch: opts.target_branch.trim().to_owned(),
        prev_target_oid: None,
        new_target_oid: None,
        route,
        detail: detail.into(),
    }
}

/// Integrate a small, low-risk branch into local `main` via atomic squash merge.
pub fn run_git_integrate(opts: &GitIntegrateOpts) -> anyhow::Result<IntegrateReport> {
    let root = resolve_repo_root()?;
    let from = opts.from_branch.trim();
    let target = opts.target_branch.trim();
    if !is_safe_git_ref_name(from) || !is_safe_git_ref_name(target) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid branch name: from=`{from}` target=`{target}`"
        ))
        .into());
    }
    if from == target {
        return Err(MaintError::InvalidConfig(
            "source branch and target branch must differ".to_owned(),
        )
        .into());
    }

    let dirty = git_stdout_trim_in(&root, &["status", "--porcelain"])?;
    if !dirty.is_empty() {
        return Err(MaintError::InvalidConfig(
            "working tree must be clean before `git integrate`".to_owned(),
        )
        .into());
    }

    let msg_raw = std::fs::read_to_string(&opts.message_file)?;
    let msg_rep = validate_commit_message_strict(&msg_raw, CommitSpecMode::SquashMerge);
    if !msg_rep.ok {
        return Err(MaintError::InvalidConfig(format!(
            "squash-merge commit message failed unified specification:\n{}",
            format_violations_summary(&msg_rep)
        ))
        .into());
    }

    let route = classify_change_route(&root, target, from)?;
    if !route.ok_for_local_main {
        let detail = format!(
            "refused local integration; change requires Pull Request ({})",
            route.reasons.join("; ")
        );
        return Ok(aborted_integrate_report(opts, route, detail));
    }

    if !opts.skip_preflight {
        let pf = run_git_preflight(&opts.main_dir, &opts.out_dir, true, false, false)?;
        if !pf.ok {
            return Ok(aborted_integrate_report(
                opts,
                route,
                "aborted before integration because `git preflight --full` failed",
            ));
        }
        let rev = run_review(&ReviewOpts {
            repo_root: root.clone(),
            out_dir: opts.out_dir.clone(),
            base_ref: target.to_owned(),
            staged: false,
            with_mutants: false,
            with_coverage: false,
            sarif_out: None,
            md_out: None,
            harm_first: true,
            digest_out: None,
            digest_json_out: None,
            pr_number: None,
            pr_title: None,
            base_sha: None,
            head_sha: None,
            is_cross_repo: false,
        })?;
        if !rev.ok {
            return Ok(aborted_integrate_report(
                opts,
                route,
                "aborted before integration because automated diff review failed",
            ));
        }
        let cl = run_changelog_lint(&root, false)?;
        if !cl.ok {
            return Ok(aborted_integrate_report(
                opts,
                route,
                "aborted before integration because `changelog lint` failed",
            ));
        }
    }

    let eff_dry = opts.dry_run || !opts.approve;
    let prev_oid = git_stdout_trim_in(&root, &["rev-parse", target])?;
    if eff_dry {
        return Ok(IntegrateReport {
            ok: true,
            dry_run: true,
            integrated: false,
            pushed: false,
            from_branch: from.to_owned(),
            target_branch: target.to_owned(),
            prev_target_oid: Some(prev_oid),
            new_target_oid: None,
            route,
            detail: "dry-run passed (pass --approve to execute local squash integration)"
                .to_owned(),
        });
    }

    let orig_branch = git_stdout_trim_in(&root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let checkout_ok = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(&root)
        .args(["checkout", target])
        .output()?
        .status
        .success();
    if !checkout_ok {
        return Err(MaintError::InvalidConfig(format!("failed to checkout `{target}`")).into());
    }

    let rollback = |repo: &Path| {
        let _ = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(repo)
            .args(["reset", "--hard", &prev_oid])
            .output();
        if orig_branch != "HEAD" && orig_branch != target {
            let _ = hidden_command(maint_core::config::catalog::EXE_GIT)
                .current_dir(repo)
                .args(["checkout", &orig_branch])
                .output();
        }
    };

    let merge_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(&root)
        .args(["merge", "--squash", from])
        .output()?;
    if !merge_out.status.success() {
        rollback(&root);
        let stderr = String::from_utf8_lossy(&merge_out.stderr);
        return Err(MaintError::InvalidConfig(format!(
            "squash merge failed and target `{target}` was rolled back to `{prev_oid}`: {}",
            stderr.trim()
        ))
        .into());
    }

    let commit_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(&root)
        .args(["commit", "-F", &opts.message_file.display().to_string()])
        .output()?;
    if !commit_out.status.success() {
        rollback(&root);
        let stderr = String::from_utf8_lossy(&commit_out.stderr);
        return Err(MaintError::InvalidConfig(format!(
            "squash commit failed and target `{target}` was rolled back to `{prev_oid}`: {}",
            stderr.trim()
        ))
        .into());
    }

    let new_oid = git_stdout_trim_in(&root, &["rev-parse", target])?;
    let mut pushed = false;
    if opts.push {
        let push_rep = run_git_push(&GitPushOpts {
            remote: "origin".to_owned(),
            branch: Some(target.to_owned()),
            tag: None,
            follow_latest_tag: false,
            skip_preflight: true,
            full_preflight: true,
            dry_run: false,
            approve: true,
            main_dir: opts.main_dir.clone(),
            out_dir: opts.out_dir.clone(),
        })?;
        if !push_rep.ok {
            return Ok(IntegrateReport {
                ok: false,
                dry_run: false,
                integrated: true,
                pushed: false,
                from_branch: from.to_owned(),
                target_branch: target.to_owned(),
                prev_target_oid: Some(prev_oid),
                new_target_oid: Some(new_oid),
                route,
                detail: format!(
                    "local squash succeeded, but push failed: {}",
                    push_rep.detail
                ),
            });
        }
        pushed = true;
    }

    Ok(IntegrateReport {
        ok: true,
        dry_run: false,
        integrated: true,
        pushed,
        from_branch: from.to_owned(),
        target_branch: target.to_owned(),
        prev_target_oid: Some(prev_oid),
        new_target_oid: Some(new_oid),
        route,
        detail: if pushed {
            format!("integrated `{from}` into `{target}` and pushed to origin")
        } else {
            format!("integrated `{from}` into local `{target}` (pass --push --approve to publish)")
        },
    })
}
