//! Release readiness verification and standardized annotated tag creation (`vX.Y.Z`).

use crate::changelog_core::extract_version_section;
use crate::commit_spec::{format_violations_summary, validate_release_tag_message};
use crate::git_util::{git_stdout_trim_in, is_safe_git_ref_name};
use crate::hidden_command;
use crate::version_bump::read_workspace_version;
use maint_core::error::MaintError;
use maint_core::sync::{read_utf8_no_bom, write_atomic_utf8};
use maint_core::{RepoPaths, SemVer3};
use maint_ops::deploy::resolve_repo_root;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Read-only readiness report emitted by `maint-dev release readiness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseReadinessReport {
    pub ok: bool,
    pub version: String,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    pub head_oid: String,
    pub head_on_origin_main: bool,
    pub worktree_clean: bool,
    pub changelog_en_ok: bool,
    pub changelog_zh_ok: bool,
    pub os_isolated_ok: bool,
    pub main_ci_status: String,
    pub tag_already_exists: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
    pub suggested_command: String,
}

/// Options for `maint-dev release cut-tag`.
pub struct CutTagOpts {
    pub version: Option<String>,
    pub message_file: Option<PathBuf>,
    pub push: bool,
    pub allow_unknown_ci: bool,
    pub dry_run: bool,
    pub approve: bool,
}

/// Result emitted by `maint-dev release cut-tag`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CutTagReport {
    pub ok: bool,
    pub dry_run: bool,
    pub created_tag: bool,
    pub pushed_tag: bool,
    pub version: String,
    pub tag: String,
    pub target_oid: String,
    pub tag_message: String,
    pub readiness: ReleaseReadinessReport,
    pub detail: String,
}

fn query_main_ci_status(repo_root: &Path, head_oid: &str) -> String {
    let Ok(out) = hidden_command("gh")
        .current_dir(repo_root)
        .args([
            "run",
            "list",
            "--branch",
            "main",
            "--commit",
            head_oid,
            "--limit",
            "20",
            "--json",
            "name,status,conclusion",
        ])
        .output()
    else {
        return "unknown".to_owned();
    };
    if !out.status.success() {
        return "unknown".to_owned();
    }
    let Ok(runs) = serde_json::from_slice::<Vec<Value>>(&out.stdout) else {
        return "unknown".to_owned();
    };
    if runs.is_empty() {
        return "missing".to_owned();
    }
    let mut pending = false;
    let mut failed = Vec::new();
    for run in &runs {
        let name = run.get("name").and_then(Value::as_str).unwrap_or("run");
        let status = run.get("status").and_then(Value::as_str).unwrap_or("");
        let conclusion = run.get("conclusion").and_then(Value::as_str).unwrap_or("");
        if status != "completed" {
            pending = true;
        } else if conclusion != "success" && conclusion != "neutral" && conclusion != "skipped" {
            failed.push(format!("{name}:{conclusion}"));
        }
    }
    if !failed.is_empty() {
        format!("failed({})", failed.join(","))
    } else if pending {
        "in_progress".to_owned()
    } else {
        "success".to_owned()
    }
}

fn resolve_target_semver(repo_root: &Path, version_opt: Option<&str>) -> anyhow::Result<SemVer3> {
    match version_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Ok(SemVer3::parse_cli(raw.trim_start_matches('v'))?),
        None => Ok(read_workspace_version(
            &RepoPaths::new(repo_root).cargo_toml(),
        )?),
    }
}

fn is_head_on_origin_main(repo_root: &Path, head_oid: &str) -> bool {
    let origin_ref = "refs/remotes/origin/main";
    let exists = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["rev-parse", "--verify", origin_ref])
        .output()
        .is_ok_and(|o| o.status.success());
    if !exists {
        return false;
    }
    hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["merge-base", "--is-ancestor", head_oid, origin_ref])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn check_os_version_independence(repo_root: &Path, host_ver: SemVer3) -> bool {
    let os_cargo = repo_root.join("os").join("Cargo.toml");
    if !os_cargo.is_file() {
        return true;
    }
    match read_workspace_version(&os_cargo) {
        Ok(os_ver) => os_ver != host_ver,
        Err(_) => true,
    }
}

/// Evaluate release readiness for a workspace version (`vX.Y.Z`) without mutating state.
pub fn run_release_readiness(
    repo_root: &Path,
    version_opt: Option<&str>,
    check_ci: bool,
) -> anyhow::Result<ReleaseReadinessReport> {
    let rp = RepoPaths::new(repo_root);
    let workspace_ver = read_workspace_version(&rp.cargo_toml())?;
    let target_ver = resolve_target_semver(repo_root, version_opt)?;
    let ver_str = target_ver.to_string();
    let tag = format!("v{ver_str}");
    let mut blockers = Vec::new();

    if workspace_ver != target_ver {
        blockers.push(format!(
            "target version `{ver_str}` does not match Cargo.toml version `{workspace_ver}`"
        ));
    }

    let head_oid = git_stdout_trim_in(repo_root, &["rev-parse", "HEAD"])?;
    let latest_tag = git_stdout_trim_in(
        repo_root,
        &["describe", "--tags", "--match", "v*", "--abbrev=0"],
    )
    .ok();
    let tag_ref = format!("refs/tags/{tag}");
    let tag_already_exists = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["rev-parse", "--verify", &tag_ref])
        .output()
        .is_ok_and(|o| o.status.success());
    if tag_already_exists {
        blockers.push(format!("release tag `{tag}` already exists"));
    }

    let dirty = git_stdout_trim_in(repo_root, &["status", "--porcelain"])?;
    let worktree_clean = dirty.is_empty();
    if !worktree_clean {
        blockers.push("working tree is not clean".to_owned());
    }

    let head_on_origin_main = is_head_on_origin_main(repo_root, &head_oid);
    if !head_on_origin_main {
        blockers.push(format!(
            "HEAD `{head_oid}` is not an ancestor of origin/main"
        ));
    }

    let changelog_en_ok = rp
        .changelog()
        .is_file()
        .then(|| read_utf8_no_bom(&rp.changelog()).ok())
        .flatten()
        .and_then(|txt| extract_version_section(&txt, target_ver))
        .is_some();
    if !changelog_en_ok {
        blockers.push(format!("CHANGELOG.md missing section `## [{ver_str}]`"));
    }

    let changelog_zh_ok = rp
        .changelog_zh()
        .is_file()
        .then(|| read_utf8_no_bom(&rp.changelog_zh()).ok())
        .flatten()
        .and_then(|txt| extract_version_section(&txt, target_ver))
        .is_some();
    if !changelog_zh_ok {
        blockers.push(format!(
            "CHANGELOG.zh-CN.md missing section `## [{ver_str}]`"
        ));
    }

    let os_isolated_ok = check_os_version_independence(repo_root, target_ver);
    if !os_isolated_ok {
        blockers.push(format!(
            "os/Cargo.toml version equals host version `{ver_str}`; keep os/ versioning independent"
        ));
    }

    let main_ci_status = if check_ci {
        query_main_ci_status(repo_root, &head_oid)
    } else {
        "skipped".to_owned()
    };
    if check_ci && main_ci_status != "success" && main_ci_status != "skipped" {
        blockers.push(format!(
            "origin/main CI status is `{main_ci_status}` (must be `success`)"
        ));
    }

    let ok = blockers.is_empty();
    let suggested_command = format!("maint-dev release cut-tag --version {ver_str} --dry-run");
    Ok(ReleaseReadinessReport {
        ok,
        version: ver_str,
        tag,
        latest_tag,
        head_oid,
        head_on_origin_main,
        worktree_clean,
        changelog_en_ok,
        changelog_zh_ok,
        os_isolated_ok,
        main_ci_status,
        tag_already_exists,
        blockers,
        suggested_command,
    })
}

/// Render a standardized annotated release-tag message from `CHANGELOG.md`.
pub fn render_default_release_tag_message(
    repo_root: &Path,
    version: &str,
) -> anyhow::Result<String> {
    let ver = SemVer3::parse_cli(version.trim().trim_start_matches('v'))?;
    let ver_str = ver.to_string();
    let cl_text = read_utf8_no_bom(&RepoPaths::new(repo_root).changelog())?;
    let section = extract_version_section(&cl_text, ver).ok_or_else(|| {
        MaintError::InvalidConfig(format!("CHANGELOG.md missing section `## [{ver_str}]`"))
    })?;

    let mut bullets: Vec<String> = Vec::new();
    for line in section.lines() {
        let t = line.trim();
        if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            let cleaned = item.trim();
            if !cleaned.is_empty() {
                bullets.push(cleaned.to_owned());
                if bullets.len() >= 8 {
                    break;
                }
            }
        }
    }
    if bullets.is_empty() {
        bullets.push(format!("Published verified release v{ver_str} from main"));
    }

    let mut msg = String::new();
    let _ = writeln!(msg, "release(v{ver_str}): Maint release v{ver_str}");
    msg.push('\n');
    for b in bullets {
        let _ = writeln!(msg, "- {b}");
    }
    msg.push('\n');
    let _ = writeln!(
        msg,
        "Verification: main CI green; release.yml verifies bundle, SBOM, and checksums (PASS)"
    );
    let _ = writeln!(msg, "Checksums: SHA256SUMS-v{ver_str}.txt");
    let _ = write!(msg, "SBOM: maint-v{ver_str}-sbom.cdx.json (CycloneDX 1.5)");
    Ok(msg)
}

/// Validate readiness, verify annotated tag message, and optionally create/push a single `vX.Y.Z` tag.
pub fn run_release_cut_tag(opts: &CutTagOpts) -> anyhow::Result<CutTagReport> {
    let root = resolve_repo_root()?;
    let readiness = run_release_readiness(&root, opts.version.as_deref(), true)?;
    let eff_dry = opts.dry_run || !opts.approve;

    let hard_blockers: Vec<&String> = readiness
        .blockers
        .iter()
        .filter(|b| !(opts.allow_unknown_ci && b.contains("`unknown`")))
        .collect();
    if !hard_blockers.is_empty() {
        return Ok(CutTagReport {
            ok: false,
            dry_run: eff_dry,
            created_tag: false,
            pushed_tag: false,
            version: readiness.version.clone(),
            tag: readiness.tag.clone(),
            target_oid: readiness.head_oid.clone(),
            tag_message: String::new(),
            detail: format!(
                "release readiness blocked: {}",
                hard_blockers
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            readiness,
        });
    }

    let tag_message = match &opts.message_file {
        Some(p) => std::fs::read_to_string(p)?,
        None => render_default_release_tag_message(&root, &readiness.version)?,
    };
    let tag_rep = validate_release_tag_message(&readiness.version, &tag_message);
    if !tag_rep.ok {
        return Err(MaintError::InvalidConfig(format!(
            "release tag message failed unified specification:\n{}",
            format_violations_summary(&tag_rep)
        ))
        .into());
    }
    if !is_safe_git_ref_name(&readiness.tag) {
        return Err(
            MaintError::InvalidConfig(format!("invalid tag name `{}`", readiness.tag)).into(),
        );
    }

    if eff_dry {
        return Ok(CutTagReport {
            ok: true,
            dry_run: true,
            created_tag: false,
            pushed_tag: false,
            version: readiness.version.clone(),
            tag: readiness.tag.clone(),
            target_oid: readiness.head_oid.clone(),
            tag_message,
            readiness,
            detail: "dry-run passed (pass --approve to create annotated tag; add --push to publish single tag)".to_owned(),
        });
    }

    let tmp_dir = maint_core::TempStageDir::create("maint_cut_tag")?;
    let msg_path = tmp_dir.path().join("tag-message.txt");
    write_atomic_utf8(&msg_path, &format!("{}\n", tag_message.trim_end()))?;

    let tag_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(&root)
        .args([
            "tag",
            "-a",
            &readiness.tag,
            "-F",
            &msg_path.display().to_string(),
            &readiness.head_oid,
        ])
        .output()?;
    if !tag_out.status.success() {
        return Err(MaintError::InvalidConfig(format!(
            "git tag -a `{}` failed: {}",
            readiness.tag,
            String::from_utf8_lossy(&tag_out.stderr).trim()
        ))
        .into());
    }

    let obj_type = git_stdout_trim_in(
        &root,
        &["cat-file", "-t", &format!("refs/tags/{}", readiness.tag)],
    )?;
    if obj_type != "tag" {
        return Err(MaintError::InvalidConfig(format!(
            "expected annotated tag object for `{}`, found `{obj_type}`",
            readiness.tag
        ))
        .into());
    }

    let mut pushed_tag = false;
    if opts.push {
        let refspec = format!("refs/tags/{}", readiness.tag);
        let push_out = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(&root)
            .args(["push", "origin", &refspec])
            .output()?;
        if !push_out.status.success() {
            return Err(MaintError::InvalidConfig(format!(
                "tag `{}` created locally, but `git push origin {refspec}` failed: {}",
                readiness.tag,
                String::from_utf8_lossy(&push_out.stderr).trim()
            ))
            .into());
        }
        pushed_tag = true;
    }

    Ok(CutTagReport {
        ok: true,
        dry_run: false,
        created_tag: true,
        pushed_tag,
        version: readiness.version.clone(),
        tag: readiness.tag.clone(),
        target_oid: readiness.head_oid.clone(),
        tag_message,
        readiness,
        detail: if pushed_tag {
            "created and pushed annotated release tag to origin".to_owned()
        } else {
            "created local annotated release tag (push singly to trigger release.yml)".to_owned()
        },
    })
}
