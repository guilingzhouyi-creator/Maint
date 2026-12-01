use maint_core::error::MaintError;
use maint_core::sync::{read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    compose_release_body, extract_unreleased_body, extract_version_section, find_repo_root_near,
    lint_changelog_text, parse_commits_for_changelog, parse_git_log_records,
    read_workspace_version, recommend_bump_from_commits, sync_unreleased_section,
    validate_commit_message, ChangelogLintReport, ParsedCommit, RecommendedBump, SemVer3,
};
use maint_win32::hidden_command;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChangelogPreviewReport {
    pub ok: bool,
    #[serde(rename = "repoRoot")]
    pub repo_root: String,
    #[serde(rename = "currentVersion")]
    pub current_version: String,
    #[serde(rename = "sinceTag")]
    pub since_tag: Option<String>,
    #[serde(rename = "toRef")]
    pub to_ref: String,
    #[serde(rename = "recommendedBump")]
    pub recommended_bump: RecommendedBump,
    #[serde(rename = "commitsCount")]
    pub commits_count: usize,
    pub commits: Vec<ParsedCommit>,
    #[serde(rename = "curatedUnreleased")]
    pub curated_unreleased: String,
    #[serde(rename = "renderedNotes")]
    pub rendered_notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChangelogSyncReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub updated: bool,
    #[serde(rename = "sinceTag")]
    pub since_tag: Option<String>,
    #[serde(rename = "commitsCount")]
    pub commits_count: usize,
    #[serde(rename = "renderedNotes")]
    pub rendered_notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChangelogNotesReport {
    pub ok: bool,
    pub version: String,
    pub notes: String,
    #[serde(rename = "outFile", skip_serializing_if = "Option::is_none")]
    pub out_file: Option<String>,
}

pub(crate) fn resolve_changelog_repo_root() -> anyhow::Result<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(r) = find_repo_root_near(&cwd) {
            return Ok(r);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(r) = find_repo_root_near(&exe) {
            return Ok(r);
        }
    }
    Err(
        MaintError::InvalidConfig("cannot locate workspace Cargo.toml repository root".to_owned())
            .into(),
    )
}

pub(crate) fn resolve_prev_release_tag(repo_root: &Path) -> Option<String> {
    let out = hidden_command("git.exe")
        .current_dir(repo_root)
        .args(["describe", "--tags", "--abbrev=0", "--match", "v*.*.*"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

pub(crate) fn collect_repo_commits(
    repo_root: &Path,
    since_tag: Option<&str>,
    to_ref: &str,
) -> anyhow::Result<Vec<ParsedCommit>> {
    let range = match since_tag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tag) => format!("{tag}..{to_ref}"),
        None => to_ref.to_owned(),
    };
    let out = hidden_command("git.exe")
        .current_dir(repo_root)
        .args([
            "log",
            "--no-merges",
            "--format=%H%x1f%h%x1f%s%x1f%b%x1f%ad%x1e",
            "--date=short",
            &range,
        ])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git log `{range}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let raw_inputs = parse_git_log_records(&text);
    Ok(parse_commits_for_changelog(&raw_inputs))
}

pub(crate) fn run_changelog_preview(
    repo_root: &Path,
    since_opt: Option<&str>,
    to_ref: &str,
) -> anyhow::Result<ChangelogPreviewReport> {
    let cur_ver = read_workspace_version(&repo_root.join("Cargo.toml"))?;
    let eff_since = since_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| resolve_prev_release_tag(repo_root));
    let commits = collect_repo_commits(repo_root, eff_since.as_deref(), to_ref)?;
    let rec = recommend_bump_from_commits(&commits);
    let changelog_path = repo_root.join("CHANGELOG.md");
    let cl_text = if changelog_path.is_file() {
        read_utf8_no_bom(&changelog_path)?
    } else {
        String::new()
    };
    let curated = extract_unreleased_body(&cl_text);
    let rendered = compose_release_body(&cl_text, &commits, true)?;
    Ok(ChangelogPreviewReport {
        ok: true,
        repo_root: repo_root.display().to_string(),
        current_version: cur_ver.to_string(),
        since_tag: eff_since,
        to_ref: to_ref.to_owned(),
        recommended_bump: rec,
        commits_count: commits.len(),
        commits,
        curated_unreleased: curated,
        rendered_notes: rendered,
    })
}

pub(crate) fn run_changelog_sync(
    repo_root: &Path,
    since_opt: Option<&str>,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<ChangelogSyncReport> {
    let eff_dry = dry_run || !approve;
    let prev = run_changelog_preview(repo_root, since_opt, "HEAD")?;
    let changelog_path = repo_root.join("CHANGELOG.md");
    if !changelog_path.is_file() {
        return Err(
            MaintError::InvalidConfig(format!("missing {}", changelog_path.display())).into(),
        );
    }
    let updated = if eff_dry {
        false
    } else {
        sync_unreleased_section(&changelog_path, &prev.commits)?
    };
    Ok(ChangelogSyncReport {
        ok: true,
        dry_run: eff_dry,
        updated,
        since_tag: prev.since_tag,
        commits_count: prev.commits_count,
        rendered_notes: prev.rendered_notes,
    })
}

pub(crate) fn run_changelog_lint(
    repo_root: &Path,
    strict_version: bool,
) -> anyhow::Result<ChangelogLintReport> {
    let changelog_path = repo_root.join("CHANGELOG.md");
    let text = read_utf8_no_bom(&changelog_path)?;
    let expected = if strict_version {
        Some(read_workspace_version(&repo_root.join("Cargo.toml"))?)
    } else {
        None
    };
    Ok(lint_changelog_text(&text, expected))
}

pub(crate) fn run_changelog_lint_commit(file: &Path) -> anyhow::Result<Value> {
    let msg = read_utf8_no_bom(file)?;
    validate_commit_message(&msg)?;
    Ok(json!({
        "ok": true,
        "file": file.display().to_string(),
    }))
}

pub(crate) fn run_changelog_notes(
    repo_root: &Path,
    ver_opt: Option<&str>,
    out_file: Option<&Path>,
) -> anyhow::Result<ChangelogNotesReport> {
    let ver = match ver_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => SemVer3::parse_cli(s)?,
        None => read_workspace_version(&repo_root.join("Cargo.toml"))?,
    };
    let text = read_utf8_no_bom(&repo_root.join("CHANGELOG.md"))?;
    let notes = extract_version_section(&text, ver).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "missing section `## [{ver}]` in {}",
            repo_root.join("CHANGELOG.md").display()
        ))
    })?;
    if let Some(out_p) = out_file {
        write_atomic_utf8(out_p, &format!("{notes}\n"))?;
    }
    Ok(ChangelogNotesReport {
        ok: true,
        version: ver.to_string(),
        notes,
        out_file: out_file.map(|p| p.display().to_string()),
    })
}
