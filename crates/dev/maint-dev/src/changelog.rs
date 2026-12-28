use crate::bench_baseline::{BaselineDoc, BenchGateReport};
use crate::changelog_core::{
    ChangelogLintReport, extract_version_section, lint_bilingual_changelogs, lint_changelog_text,
};
use crate::changelog_gen::{
    BumpClassificationReport, ChangelogCategoryBreakdown, ParsedCommit, RecommendedBump,
    classify_bump_from_commits_and_diff, compose_release_body_with_diff,
    compose_release_body_with_diff_localized, extract_unreleased_body, parse_commits_for_changelog,
    parse_git_log_records, summarize_commit_categories,
    sync_unreleased_section_with_diff_localized,
};
use crate::hidden_command;
use crate::release_report::{
    ArtifactDelta, BenchDeltaHighlight, CheckStatus, ReleaseBenchSummary, ReleaseChangeSummary,
    ReleaseDossier, VerificationGateEntry, compute_artifact_delta, parse_git_numstat,
    render_release_dossier_markdown,
};
use crate::version_bump::read_workspace_version;
use maint_core::SemVer3;
use maint_core::error::MaintError;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
#[cfg(windows)]
use maint_ops::deploy::detect_target_toolchain;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogPreviewReport {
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
    #[serde(rename = "bumpClassification")]
    pub bump_classification: BumpClassificationReport,
    #[serde(rename = "commitsCount")]
    pub commits_count: usize,
    #[serde(rename = "categoryCounts")]
    pub category_counts: ChangelogCategoryBreakdown,
    #[serde(rename = "changeSummary")]
    pub change_summary: ReleaseChangeSummary,
    pub commits: Vec<ParsedCommit>,
    #[serde(rename = "curatedUnreleased")]
    pub curated_unreleased: String,
    #[serde(rename = "renderedNotes")]
    pub rendered_notes: String,
    #[serde(rename = "renderedNotesZh")]
    pub rendered_notes_zh: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogSyncReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub updated: bool,
    #[serde(rename = "zhUpdated")]
    pub zh_updated: bool,
    #[serde(rename = "sinceTag")]
    pub since_tag: Option<String>,
    #[serde(rename = "commitsCount")]
    pub commits_count: usize,
    #[serde(rename = "renderedNotes")]
    pub rendered_notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogNotesReport {
    pub ok: bool,
    pub version: String,
    pub notes: String,
    #[serde(rename = "outFile", skip_serializing_if = "Option::is_none")]
    pub out_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogDossierReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub written: bool,
    pub version: String,
    #[serde(rename = "markdownPath")]
    pub markdown_path: String,
    #[serde(rename = "manifestPath")]
    pub manifest_path: String,
    pub dossier: ReleaseDossier,
    pub markdown: String,
}

pub fn list_semver_tags(repo_root: &Path) -> Vec<(SemVer3, String)> {
    let Ok(out) = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["tag", "-l", "v*.*.*"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut tags: Vec<(SemVer3, String)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|raw| {
            let t = raw.trim();
            SemVer3::parse_cli(t).ok().map(|v| (v, t.to_owned()))
        })
        .collect();
    tags.sort_by_key(|(v, _)| *v);
    tags
}

pub fn resolve_tag_window_for_version(
    repo_root: &Path,
    target_ver: SemVer3,
    since_opt: Option<&str>,
    to_opt: Option<&str>,
) -> (Option<String>, String) {
    let tags = list_semver_tags(repo_root);
    let to_ref = match to_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) if r != "auto" => r.to_owned(),
        _ => tags
            .iter()
            .find(|(v, _)| *v == target_ver)
            .map_or_else(|| "HEAD".to_owned(), |(_, t)| t.clone()),
    };
    let since_tag = match since_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(s.to_owned()),
        None => tags
            .iter()
            .rev()
            .find(|(v, _)| *v < target_ver)
            .map(|(_, t)| t.clone()),
    };
    (since_tag, to_ref)
}

pub fn collect_change_summary(
    repo_root: &Path,
    since_tag: Option<&str>,
    to_ref: &str,
    commit_count: usize,
) -> ReleaseChangeSummary {
    let Some(since) = since_tag.map(str::trim).filter(|s| !s.is_empty()) else {
        return ReleaseChangeSummary {
            since_tag: None,
            to_ref: to_ref.to_owned(),
            commit_count,
            ..Default::default()
        };
    };
    let range = format!("{since}..{to_ref}");
    let Ok(out) = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["diff", "--numstat", &range])
        .output()
    else {
        return ReleaseChangeSummary {
            since_tag: Some(since.to_owned()),
            to_ref: to_ref.to_owned(),
            commit_count,
            ..Default::default()
        };
    };
    if !out.status.success() {
        return ReleaseChangeSummary {
            since_tag: Some(since.to_owned()),
            to_ref: to_ref.to_owned(),
            commit_count,
            ..Default::default()
        };
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    parse_git_numstat(&raw, Some(since), to_ref, commit_count)
}

pub fn read_manifest_file_stats(manifest_path: &Path) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let Ok(v) = read_json_no_bom::<Value>(manifest_path) else {
        return out;
    };
    let Some(files) = v.get("files").and_then(Value::as_object) else {
        return out;
    };
    for (name, meta) in files {
        let bytes = meta.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let sha = meta
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if bytes > 0 {
            out.insert(name.clone(), (bytes, sha));
        }
    }
    out
}

pub fn resolve_prev_binary_refs(
    _dist_root: &Path,
    repo_root: &Path,
    prev_ver: Option<&str>,
) -> BTreeMap<String, (u64, String)> {
    let mut refs: BTreeMap<String, (u64, String)> = BTreeMap::new();
    if let Some(sv) = prev_ver.and_then(|pv| maint_core::SemVer3::parse_cli(pv).ok()) {
        let prev_manifest = maint_core::RepoPaths::new(repo_root)
            .dist_bundle_dir(sv)
            .join(maint_core::config::catalog::REL_BUILD_MANIFEST);
        if prev_manifest.is_file() {
            let label = format!("v{sv}");
            for (name, (bytes, _)) in read_manifest_file_stats(&prev_manifest) {
                refs.insert(name, (bytes, label.clone()));
            }
        }
    }
    let baseline_p = maint_core::RepoPaths::new(repo_root).baseline_json();
    if let Ok(base) = read_json_no_bom::<BaselineDoc>(&baseline_p) {
        for (name, val) in &base.binaries {
            if refs.contains_key(name) {
                continue;
            }
            if let Some(b) = val.get("baselineBytes").and_then(Value::as_u64)
                && b > 0
            {
                refs.insert(name.clone(), (b, "baseline.json".to_owned()));
            }
        }
    }
    refs
}

pub fn build_artifact_deltas_map(
    current_files: &BTreeMap<String, (u64, String)>,
    prev_refs: &BTreeMap<String, (u64, String)>,
) -> Vec<ArtifactDelta> {
    current_files
        .iter()
        .map(|(name, (bytes, sha))| {
            let prev = prev_refs.get(name);
            compute_artifact_delta(
                name,
                *bytes,
                sha,
                prev.map(|(b, _)| *b),
                prev.map(|(_, s)| s.as_str()),
            )
        })
        .collect()
}

pub fn extract_bench_highlights(bench: &BenchGateReport) -> ReleaseBenchSummary {
    const PINNED_CLI: &[&str] = &[
        "cli_capabilities_jsonl",
        "sandbox_init_discover",
        "sandbox_audit_quick",
        "sandbox_plan_clean",
    ];
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut highlights = Vec::new();
    for row in &bench.results {
        let interesting = row.layer == "Binary"
            || (row.layer == "SandboxCLI" && PINNED_CLI.contains(&row.metric.as_str()))
            || row.status != "PASS"
            || row.delta_pct <= -10.0;
        if interesting && seen.insert(format!("{}:{}", row.layer, row.metric)) {
            highlights.push(BenchDeltaHighlight {
                layer: row.layer.clone(),
                metric: row.metric.clone(),
                unit: row.unit.clone(),
                baseline: row.baseline,
                current: row.current,
                max_sla: row.max_sla,
                delta_pct: row.delta_pct,
                status: row.status.clone(),
            });
        }
    }
    ReleaseBenchSummary {
        executed: true,
        ok: Some(bench.ok),
        fail_count: bench.fail_count,
        warn_count: bench.warn_count,
        note: format!("mode={}, totalMetrics={}", bench.mode, bench.results.len()),
        highlights,
    }
}

pub fn write_dossier_files(
    dossier: &ReleaseDossier,
    md_path: &Path,
    json_path: &Path,
) -> anyhow::Result<String> {
    if let Some(parent) = md_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = json_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let markdown = render_release_dossier_markdown(dossier);
    write_atomic_utf8(md_path, &markdown)?;
    write_atomic_utf8(
        json_path,
        &format!("{}\n", maint_core::to_pretty_json(dossier)?),
    )?;
    Ok(markdown)
}

fn extract_heading_date(changelog_text: &str, version: SemVer3) -> Option<String> {
    let prefix = format!("## [{version}] - ");
    changelog_text.lines().find_map(|line| {
        line.trim()
            .strip_prefix(&prefix)
            .map(str::trim)
            .filter(|s| s.len() >= 10)
            .map(|s| s[..10].to_owned())
    })
}

pub fn run_changelog_report(
    repo_root: &Path,
    version_opt: Option<&str>,
    since_opt: Option<&str>,
    to_opt: Option<&str>,
    write: bool,
    dry_run: bool,
) -> anyhow::Result<ChangelogDossierReport> {
    let target_ver = match version_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => SemVer3::parse_cli(s)?,
        None => read_workspace_version(&maint_core::RepoPaths::new(repo_root).cargo_toml())?,
    };
    let (since_tag, to_ref) =
        resolve_tag_window_for_version(repo_root, target_ver, since_opt, to_opt);
    let commits = collect_repo_commits(repo_root, since_tag.as_deref(), &to_ref)?;
    let changes = collect_change_summary(repo_root, since_tag.as_deref(), &to_ref, commits.len());

    let rp = maint_core::RepoPaths::new(repo_root);
    let cl_path = rp.changelog();
    let cl_text = if cl_path.is_file() {
        read_utf8_no_bom(&cl_path)?
    } else {
        String::new()
    };
    let curated_summary = extract_version_section(&cl_text, target_ver)
        .map(|sec| {
            sec.lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| extract_unreleased_body(&cl_text));

    let release_date = extract_heading_date(&cl_text, target_ver)
        .unwrap_or_else(|| maint_core::UtcTimestamp::now().to_ymd());
    let prev_ver_str = since_tag.as_deref().map_or_else(
        || "initial".to_owned(),
        |t| t.trim_start_matches('v').to_owned(),
    );
    let source_range = match since_tag.as_deref() {
        Some(s) => format!("{s}..{to_ref}"),
        None => to_ref,
    };

    let dist_root = repo_root.join("dist");
    let manifest_p = dist_root
        .join(format!("maint-v{target_ver}-win64"))
        .join("bin")
        .join("maint-build-manifest.json");
    let cur_files = read_manifest_file_stats(&manifest_p);
    let prev_refs = resolve_prev_binary_refs(
        &dist_root,
        repo_root,
        (prev_ver_str != "initial").then_some(prev_ver_str.as_str()),
    );
    let artifacts = build_artifact_deltas_map(&cur_files, &prev_refs);
    let toolchain = read_json_no_bom::<Value>(&manifest_p)
        .ok()
        .and_then(|v| {
            v.get("toolchain")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| {
            #[cfg(windows)]
            {
                detect_target_toolchain().to_owned()
            }
            #[cfg(not(windows))]
            {
                "unknown".to_owned()
            }
        });

    let dossier = ReleaseDossier {
        schema: 1,
        version: target_ver.to_string(),
        previous_version: prev_ver_str,
        release_date,
        generated_at_utc: maint_core::now_iso_utc(),
        source_range,
        toolchain,
        zero_test: true,
        curated_summary,
        commits,
        changes,
        artifacts,
        benchmarks: ReleaseBenchSummary {
            executed: false,
            ok: None,
            fail_count: 0,
            warn_count: 0,
            note: "generated from git/manifest metadata without live `maint bench` invocation"
                .to_owned(),
            highlights: Vec::new(),
        },
        gates: vec![VerificationGateEntry {
            name: "retroactive check capture".to_owned(),
            command: "maint changelog report".to_owned(),
            status: CheckStatus::NotRun,
            summary:
                "retroactive dossier synthesis from git history and archived manifest; live fmt/clippy/test logs are captured during `maint release`"
                    .to_owned(),
            duration_ms: None,
        }],
    };

    let rp = maint_core::config::catalog::RepoPaths::new(repo_root);
    let md_path = rp.release_dossier_md(target_ver);
    let json_path = rp.release_dossier_manifest(target_ver);
    let mut markdown = render_release_dossier_markdown(&dossier);
    let eff_dry = dry_run || !write;
    let written = if !eff_dry {
        markdown = write_dossier_files(&dossier, &md_path, &json_path)?;
        true
    } else {
        false
    };

    Ok(ChangelogDossierReport {
        ok: true,
        dry_run: eff_dry,
        written,
        version: target_ver.to_string(),
        markdown_path: md_path.display().to_string(),
        manifest_path: json_path.display().to_string(),
        dossier,
        markdown,
    })
}

pub fn resolve_prev_release_tag(repo_root: &Path) -> Option<String> {
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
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

pub fn collect_repo_commits(
    repo_root: &Path,
    since_tag: Option<&str>,
    to_ref: &str,
) -> anyhow::Result<Vec<ParsedCommit>> {
    let range = match since_tag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tag) => format!("{tag}..{to_ref}"),
        None => to_ref.to_owned(),
    };
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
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

pub fn run_changelog_preview(
    repo_root: &Path,
    since_opt: Option<&str>,
    to_ref: &str,
) -> anyhow::Result<ChangelogPreviewReport> {
    let rp = maint_core::RepoPaths::new(repo_root);
    let cur_ver = read_workspace_version(&rp.cargo_toml())?;
    let eff_since = since_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| resolve_prev_release_tag(repo_root));
    let commits = collect_repo_commits(repo_root, eff_since.as_deref(), to_ref)?;
    let change_summary =
        collect_change_summary(repo_root, eff_since.as_deref(), to_ref, commits.len());
    let bump_classification = classify_bump_from_commits_and_diff(&commits, &change_summary);
    let rec = bump_classification.recommended;
    let changelog_path = rp.changelog();
    let cl_text = if changelog_path.is_file() {
        read_utf8_no_bom(&changelog_path)?
    } else {
        String::new()
    };
    let zh_path = rp.changelog_zh();
    let zh_text = if zh_path.is_file() {
        read_utf8_no_bom(&zh_path)?
    } else {
        String::new()
    };
    let curated = extract_unreleased_body(&cl_text);
    let rendered = compose_release_body_with_diff(&cl_text, &commits, Some(&change_summary), true)?;
    let rendered_zh = compose_release_body_with_diff_localized(
        &zh_text,
        &commits,
        Some(&change_summary),
        true,
        true,
    )?;
    let category_counts = summarize_commit_categories(&commits);
    Ok(ChangelogPreviewReport {
        ok: true,
        repo_root: repo_root.display().to_string(),
        current_version: cur_ver.to_string(),
        since_tag: eff_since,
        to_ref: to_ref.to_owned(),
        recommended_bump: rec,
        bump_classification,
        commits_count: commits.len(),
        category_counts,
        change_summary,
        commits,
        curated_unreleased: curated,
        rendered_notes: rendered,
        rendered_notes_zh: rendered_zh,
    })
}

pub fn run_changelog_sync(
    repo_root: &Path,
    since_opt: Option<&str>,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<ChangelogSyncReport> {
    let eff_dry = dry_run || !approve;
    let prev = run_changelog_preview(repo_root, since_opt, "HEAD")?;
    let rp = maint_core::RepoPaths::new(repo_root);
    let changelog_path = rp.changelog();
    let zh_path = rp.changelog_zh();
    if !changelog_path.is_file() {
        return Err(
            MaintError::InvalidConfig(format!("missing {}", changelog_path.display())).into(),
        );
    }
    let updated = if eff_dry {
        false
    } else {
        sync_unreleased_section_with_diff_localized(
            &changelog_path,
            &prev.commits,
            Some(&prev.change_summary),
            false,
        )?
    };
    let zh_updated = if eff_dry || !zh_path.is_file() {
        false
    } else {
        sync_unreleased_section_with_diff_localized(
            &zh_path,
            &prev.commits,
            Some(&prev.change_summary),
            true,
        )?
    };
    Ok(ChangelogSyncReport {
        ok: true,
        dry_run: eff_dry,
        updated,
        zh_updated,
        since_tag: prev.since_tag,
        commits_count: prev.commits_count,
        rendered_notes: prev.rendered_notes,
    })
}

pub fn run_changelog_lint(
    repo_root: &Path,
    strict_version: bool,
) -> anyhow::Result<ChangelogLintReport> {
    let rp = maint_core::RepoPaths::new(repo_root);
    let changelog_path = rp.changelog();
    let text = read_utf8_no_bom(&changelog_path)?;
    let expected = if strict_version {
        Some(read_workspace_version(&rp.cargo_toml())?)
    } else {
        None
    };
    let zh_path = rp.changelog_zh();
    if zh_path.is_file() {
        let zh_text = read_utf8_no_bom(&zh_path)?;
        return Ok(lint_bilingual_changelogs(&text, &zh_text, expected));
    }
    Ok(lint_changelog_text(&text, expected))
}

pub fn run_changelog_lint_commit(file: &Path) -> anyhow::Result<Value> {
    let rep =
        run_commit_spec_lint_file(file, crate::commit_spec::CommitSpecMode::Commit, None, None)?;
    if !rep.ok {
        return Err(MaintError::InvalidConfig(format!(
            "commit message failed unified specification:\n{}",
            crate::commit_spec::format_violations_summary(&rep)
        ))
        .into());
    }
    Ok(json!({
        "ok": true,
        "file": file.display().to_string(),
        "report": rep,
    }))
}

pub fn run_commit_spec_lint_file(
    file: &Path,
    mode: crate::commit_spec::CommitSpecMode,
    title_opt: Option<&str>,
    version_opt: Option<&str>,
) -> anyhow::Result<crate::commit_spec::CommitSpecReport> {
    let msg = std::fs::read_to_string(file)?;
    let rep = match mode {
        crate::commit_spec::CommitSpecMode::Commit
        | crate::commit_spec::CommitSpecMode::SquashMerge => {
            crate::commit_spec::validate_commit_message_strict(&msg, mode)
        }
        crate::commit_spec::CommitSpecMode::PrBody => {
            let title = title_opt.unwrap_or("").trim();
            crate::commit_spec::validate_pr_body(title, &msg)
        }
        crate::commit_spec::CommitSpecMode::ReleaseTag => {
            let ver = version_opt.ok_or_else(|| {
                MaintError::InvalidConfig(
                    "`--mode release-tag` requires `--version <X.Y.Z>`".to_owned(),
                )
            })?;
            crate::commit_spec::validate_release_tag_message(ver, &msg)
        }
    };
    Ok(rep)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRangeLintEntry {
    pub sha: String,
    pub report: crate::commit_spec::CommitSpecReport,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRangeLintReport {
    pub ok: bool,
    pub range: String,
    pub mode: crate::commit_spec::CommitSpecMode,
    pub checked_count: usize,
    pub failed_count: usize,
    pub commits: Vec<CommitRangeLintEntry>,
}

pub fn run_commit_spec_lint_range(
    repo_root: &Path,
    range: &str,
    mode: crate::commit_spec::CommitSpecMode,
) -> anyhow::Result<CommitRangeLintReport> {
    let trimmed = range.trim();
    let Some((base, head)) = trimmed.split_once("..") else {
        return Err(MaintError::InvalidConfig(format!(
            "invalid commit range `{range}`: expected `<BASE>..<HEAD>`"
        ))
        .into());
    };
    if !crate::git_util::is_safe_git_ref(base) || !crate::git_util::is_safe_git_ref(head) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid git ref in commit range `{range}`"
        ))
        .into());
    }
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .env("LC_ALL", "C")
        .args(["rev-list", "--no-merges", trimmed])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git rev-list `{trimmed}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut commits = Vec::new();
    let mut failed_count = 0usize;
    for sha in String::from_utf8_lossy(&out.stdout).lines() {
        let sha = sha.trim();
        if sha.is_empty() {
            continue;
        }
        let msg_out = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(repo_root)
            .env("LC_ALL", "C")
            .args(["log", "-n", "1", "--format=%B", sha])
            .output()?;
        if !msg_out.status.success() {
            anyhow::bail!("git log `%B` failed for `{sha}`");
        }
        let raw_msg = String::from_utf8_lossy(&msg_out.stdout);
        let rep = crate::commit_spec::validate_commit_message_strict(raw_msg.trim_end(), mode);
        if !rep.ok {
            failed_count += 1;
        }
        commits.push(CommitRangeLintEntry {
            sha: sha.to_owned(),
            report: rep,
        });
    }
    Ok(CommitRangeLintReport {
        ok: failed_count == 0,
        range: trimmed.to_owned(),
        mode,
        checked_count: commits.len(),
        failed_count,
        commits,
    })
}

pub fn run_changelog_notes(
    repo_root: &Path,
    ver_opt: Option<&str>,
    out_file: Option<&Path>,
) -> anyhow::Result<ChangelogNotesReport> {
    let ver = match ver_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => SemVer3::parse_cli(s)?,
        None => read_workspace_version(&maint_core::RepoPaths::new(repo_root).cargo_toml())?,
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
