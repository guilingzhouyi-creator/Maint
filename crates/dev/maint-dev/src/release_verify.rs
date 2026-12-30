//! Read-only live GitHub release verification (`maint-dev release verify-live`).
//!
//! Enforces Magpie's `Tag != Release` rule: checks annotated tag object, `origin/main`
//! ancestry, non-draft GitHub Release state, required asset count, and Highest-SemVer
//! `Latest` mark consistency.

use crate::git_util::git_stdout_trim_in;
use crate::hidden_command;
use maint_core::SemVer3;
use maint_ops::deploy::resolve_repo_root;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Minimum verified assets published by `.github/workflows/release.yml`.
pub const MIN_RELEASE_ASSETS: usize = 5;

/// Required GitHub Actions workflows that must complete green on `main` before tagging.
pub const REQUIRED_MAIN_WORKFLOWS: &[&str] =
    &["CI", "Benchmarks", "CodeQL SAST", "Security & Repo Hygiene"];

/// Result returned by `maint-dev release verify-live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseLiveReport {
    pub ok: bool,
    pub tag: String,
    pub is_annotated_tag: bool,
    pub ancestor_of_origin_main: bool,
    pub release_exists: bool,
    pub is_draft: bool,
    pub asset_count: usize,
    pub is_latest: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_semver_tag: Option<String>,
    pub latest_matches_highest: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
}

/// Evaluate whether `target_tag` is the highest stable `vX.Y.Z` tag among `published_tags`.
#[must_use]
pub fn pick_highest_semver_tag(published_tags: &[String]) -> Option<String> {
    let mut best: Option<(SemVer3, &str)> = None;
    for raw in published_tags {
        let Some(ver_str) = raw.strip_prefix('v') else {
            continue;
        };
        if ver_str.contains('-') || ver_str.contains('+') {
            continue;
        }
        let Ok(sv) = SemVer3::parse_cli(ver_str) else {
            continue;
        };
        match best {
            Some((cur, _)) if sv <= cur => {}
            _ => best = Some((sv, raw.as_str())),
        }
    }
    best.map(|(_, s)| s.to_owned())
}

/// Evaluate whether `main` workflow run rows satisfy all [`REQUIRED_MAIN_WORKFLOWS`].
///
/// Non-required workflows (such as `issues`-event triage runs cancelled by concurrency)
/// do not block release readiness.
#[must_use]
pub fn evaluate_required_main_runs(runs: &[Value]) -> String {
    if runs.is_empty() {
        return "missing".to_owned();
    }
    let mut pending = false;
    let mut failed = Vec::new();
    let mut green_names = std::collections::BTreeSet::new();
    for run in runs {
        let name = run.get("name").and_then(Value::as_str).unwrap_or("run");
        if !REQUIRED_MAIN_WORKFLOWS.contains(&name) {
            continue;
        }
        let status = run.get("status").and_then(Value::as_str).unwrap_or("");
        let conclusion = run.get("conclusion").and_then(Value::as_str).unwrap_or("");
        if status != "completed" {
            pending = true;
        } else if conclusion == "success" || conclusion == "neutral" || conclusion == "skipped" {
            green_names.insert(name);
        } else {
            failed.push(format!("{name}:{conclusion}"));
        }
    }
    if !failed.is_empty() {
        return format!("failed({})", failed.join(","));
    }
    if pending {
        return "in_progress".to_owned();
    }
    let missing: Vec<&str> = REQUIRED_MAIN_WORKFLOWS
        .iter()
        .copied()
        .filter(|req| !green_names.contains(req))
        .collect();
    if !missing.is_empty() {
        return format!("missing({})", missing.join(","));
    }
    "success".to_owned()
}

fn check_git_tag_and_ancestry(repo_root: &Path, tag: &str) -> (bool, bool) {
    let ref_name = format!("refs/tags/{tag}");
    let is_annotated =
        git_stdout_trim_in(repo_root, &["cat-file", "-t", &ref_name]).is_ok_and(|t| t == "tag");
    let commit = git_stdout_trim_in(repo_root, &["rev-parse", &format!("{ref_name}^{{commit}}")]);
    let ancestor = commit.is_ok_and(|sha| {
        hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(repo_root)
            .args([
                "merge-base",
                "--is-ancestor",
                &sha,
                "refs/remotes/origin/main",
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    });
    (is_annotated, ancestor)
}

/// Parse `gh release view --json tagName,isDraft,assets` output into `(is_draft, asset_count)`.
///
/// Deliberately excludes `isLatest`, which newer `gh` CLI versions removed from
/// `gh release view --json`; latest-release status is derived from `gh release list`.
#[must_use]
pub fn parse_release_view_json(bytes: &[u8]) -> Option<(bool, usize)> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let draft = v.get("isDraft").and_then(Value::as_bool).unwrap_or(true);
    let assets = v
        .get("assets")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    Some((draft, assets))
}

/// Format a diagnostic blocker message when `gh release view` exits non-zero.
#[must_use]
pub fn format_release_view_failure(tag: &str, stderr: &[u8]) -> String {
    let err = String::from_utf8_lossy(stderr);
    let trimmed = err.trim();
    if trimmed.is_empty() {
        format!("GitHub Release `{tag}` does not exist")
    } else {
        format!("GitHub Release `{tag}` query failed: {trimmed}")
    }
}

/// Verify a published GitHub Release for `tag` (`vX.Y.Z`) without mutating state.
pub fn run_release_verify_live(tag_input: &str) -> anyhow::Result<ReleaseLiveReport> {
    let root = resolve_repo_root()?;
    let tag = if tag_input.starts_with('v') {
        tag_input.trim().to_owned()
    } else {
        format!("v{}", tag_input.trim())
    };
    let mut blockers = Vec::new();
    let (is_annotated_tag, ancestor_of_origin_main) = check_git_tag_and_ancestry(&root, &tag);
    if !is_annotated_tag {
        blockers.push(format!("local tag `{tag}` is missing or not annotated"));
    }
    if !ancestor_of_origin_main {
        blockers.push(format!(
            "tag `{tag}` commit is not reachable from origin/main"
        ));
    }

    let view_out = hidden_command("gh")
        .current_dir(&root)
        .args(["release", "view", &tag, "--json", "tagName,isDraft,assets"])
        .output()?;
    let (release_exists, is_draft, asset_count) = if view_out.status.success() {
        if let Some((draft, assets)) = parse_release_view_json(&view_out.stdout) {
            (true, draft, assets)
        } else {
            blockers.push(format!(
                "GitHub Release `{tag}` returned malformed JSON payload"
            ));
            (false, true, 0)
        }
    } else {
        blockers.push(format_release_view_failure(&tag, &view_out.stderr));
        (false, true, 0)
    };

    if release_exists && is_draft {
        blockers.push(format!("GitHub Release `{tag}` is still a draft"));
    }
    if release_exists && asset_count < MIN_RELEASE_ASSETS {
        blockers.push(format!(
            "GitHub Release `{tag}` has only {asset_count} asset(s) (expected >= {MIN_RELEASE_ASSETS})"
        ));
    }

    let list_out = hidden_command("gh")
        .current_dir(&root)
        .args([
            "release",
            "list",
            "--limit",
            "100",
            "--exclude-drafts",
            "--exclude-pre-releases",
            "--json",
            "tagName,isLatest",
        ])
        .output()?;
    let mut published_tags = Vec::new();
    let mut actual_latest: Option<String> = None;
    if list_out.status.success()
        && let Ok(arr) = serde_json::from_slice::<Vec<Value>>(&list_out.stdout)
    {
        for item in arr {
            if let Some(name) = item.get("tagName").and_then(Value::as_str) {
                published_tags.push(name.to_owned());
                if item.get("isLatest").and_then(Value::as_bool) == Some(true) {
                    actual_latest = Some(name.to_owned());
                }
            }
        }
    }
    let is_latest = release_exists && actual_latest.as_deref() == Some(tag.as_str());
    let highest_semver_tag = pick_highest_semver_tag(&published_tags);
    let latest_matches_highest = highest_semver_tag.as_deref() == actual_latest.as_deref();
    if !latest_matches_highest {
        blockers.push(format!(
            "Latest release mark `{}` does not match highest SemVer `{}`",
            actual_latest.as_deref().unwrap_or("none"),
            highest_semver_tag.as_deref().unwrap_or("none")
        ));
    }

    Ok(ReleaseLiveReport {
        ok: blockers.is_empty(),
        tag,
        is_annotated_tag,
        ancestor_of_origin_main,
        release_exists,
        is_draft,
        asset_count,
        is_latest,
        highest_semver_tag,
        latest_matches_highest,
        blockers,
    })
}
