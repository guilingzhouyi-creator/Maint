use crate::ops_bench::{run_bench_gate, BenchGateOpts};
use crate::ops_changelog::{collect_repo_commits, resolve_prev_release_tag};
use crate::ops_deploy::{
    build_manifest_value, probe_binary_version, run_deploy, DeployOpts, DeployReport,
};
use crate::zip_bundle::write_directory_zip;
use chrono::Utc;
use maint_core::error::MaintError;
use maint_core::sync::{read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    compose_release_body, compute_next_version, extract_version_section, find_repo_root_near,
    read_workspace_version, recommend_bump_from_commits, sha256_hex_file,
    stamp_changelog_with_notes, write_workspace_version_atomic, BumpIntent, RecommendedBump,
    SemVer3,
};
use maint_win32::hidden_command;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct ReleaseOpts {
    pub bump_patch: bool,
    pub bump_minor: bool,
    pub bump_major: bool,
    pub set_major: Option<u64>,
    pub set_minor: Option<u64>,
    pub set_version: Option<String>,
    pub keep_version: bool,
    pub confirm_major: bool,
    pub follow_commits: bool,
    pub allow_empty_changelog: bool,
    pub skip_checks: bool,
    pub run_bench: bool,
    pub dist_dir: Option<PathBuf>,
    pub deploy_target: Option<PathBuf>,
    pub git_commit: bool,
    pub git_tag: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReleaseReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "repoRoot")]
    pub repo_root: String,
    #[serde(rename = "previousVersion")]
    pub previous_version: String,
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "recommendedBump")]
    pub recommended_bump: RecommendedBump,
    #[serde(rename = "bumpAdvisory", skip_serializing_if = "Option::is_none")]
    pub bump_advisory: Option<String>,
    #[serde(rename = "bundleDir")]
    pub bundle_dir: String,
    #[serde(rename = "zipPath")]
    pub zip_path: String,
    #[serde(rename = "zipSha256")]
    pub zip_sha256: Option<String>,
    #[serde(rename = "zipBytes")]
    pub zip_bytes: u64,
    #[serde(rename = "sha256SumsPath")]
    pub sha256_sums_path: String,
    #[serde(rename = "manifestPath")]
    pub manifest_path: String,
    #[serde(rename = "releaseNotesPath")]
    pub release_notes_path: String,
    #[serde(
        rename = "releaseNotesPreview",
        skip_serializing_if = "Option::is_none"
    )]
    pub release_notes_preview: Option<String>,
    #[serde(rename = "changelogUpdated")]
    pub changelog_updated: bool,
    #[serde(rename = "checksRan")]
    pub checks_ran: bool,
    #[serde(rename = "gitCommitted")]
    pub git_committed: bool,
    #[serde(rename = "gitTagged")]
    pub git_tagged: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deploy: Option<DeployReport>,
}

struct ReleaseFileGuard {
    backups: Vec<(PathBuf, Vec<u8>)>,
    armed: bool,
}

impl ReleaseFileGuard {
    fn capture(paths: &[&Path]) -> anyhow::Result<Self> {
        let mut backups = Vec::new();
        for p in paths {
            if p.is_file() {
                backups.push(((*p).to_path_buf(), fs::read(p)?));
            }
        }
        Ok(Self {
            backups,
            armed: true,
        })
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReleaseFileGuard {
    fn drop(&mut self) {
        if self.armed {
            for (p, bytes) in &self.backups {
                let _ = fs::write(p, bytes);
            }
        }
    }
}

fn resolve_bump_intent(opts: &ReleaseOpts, rec: RecommendedBump) -> anyhow::Result<BumpIntent> {
    let bump_flags =
        usize::from(opts.bump_patch) + usize::from(opts.bump_minor) + usize::from(opts.bump_major);
    if bump_flags > 1 {
        return Err(MaintError::InvalidConfig(
            "--bump-patch, --bump-minor, and --bump-major are mutually exclusive".to_owned(),
        )
        .into());
    }
    let has_explicit = bump_flags > 0
        || opts.keep_version
        || opts.set_major.is_some()
        || opts.set_minor.is_some()
        || opts.set_version.is_some();
    if opts.follow_commits && has_explicit {
        return Err(MaintError::InvalidConfig(
            "--follow-commits cannot be combined with explicit bump/set/keep version flags"
                .to_owned(),
        )
        .into());
    }
    if opts.keep_version
        && (bump_flags > 0
            || opts.set_major.is_some()
            || opts.set_minor.is_some()
            || opts.set_version.is_some())
    {
        return Err(MaintError::InvalidConfig(
            "--keep-version cannot be combined with bump or set version flags".to_owned(),
        )
        .into());
    }
    if opts.set_version.is_some()
        && (bump_flags > 0 || opts.set_major.is_some() || opts.set_minor.is_some())
    {
        return Err(MaintError::InvalidConfig(
            "--set-version cannot be combined with --bump-* or --set-major/--set-minor".to_owned(),
        )
        .into());
    }
    if opts.bump_minor && (opts.set_major.is_some() || opts.set_minor.is_some()) {
        return Err(MaintError::InvalidConfig(
            "--bump-minor cannot be combined with --set-major or --set-minor".to_owned(),
        )
        .into());
    }
    if opts.bump_major && opts.set_major.is_some() {
        return Err(MaintError::InvalidConfig(
            "--bump-major cannot be combined with --set-major".to_owned(),
        )
        .into());
    }

    if let Some(ref raw) = opts.set_version {
        let target = SemVer3::parse_cli(raw)?;
        return Ok(BumpIntent::Exact {
            target,
            confirm_major: opts.confirm_major,
        });
    }
    if opts.keep_version {
        return Ok(BumpIntent::KeepCurrent);
    }
    if opts.bump_major || opts.set_major.is_some() {
        return Ok(BumpIntent::ExplicitMajor {
            set_major: opts.set_major,
            set_minor: opts.set_minor,
            confirm_major: opts.confirm_major,
        });
    }
    if opts.bump_minor || opts.set_minor.is_some() {
        return Ok(BumpIntent::ExplicitMinor {
            set_minor: opts.set_minor,
            keep_patch: false,
        });
    }
    if opts.follow_commits {
        return Ok(match rec {
            RecommendedBump::Major => BumpIntent::ExplicitMajor {
                set_major: None,
                set_minor: None,
                confirm_major: opts.confirm_major,
            },
            RecommendedBump::Minor => BumpIntent::ExplicitMinor {
                set_minor: None,
                keep_patch: false,
            },
            RecommendedBump::Patch => BumpIntent::AutoPatch,
        });
    }
    Ok(BumpIntent::AutoPatch)
}

fn run_cargo_checked(repo_root: &Path, args: &[&str], label: &str) -> anyhow::Result<()> {
    let status = hidden_command("cargo")
        .current_dir(repo_root)
        .args(args)
        .status()?;
    if !status.success() {
        anyhow::bail!(
            "release gate `{label}` failed with exit code {:?}",
            status.code()
        );
    }
    Ok(())
}

fn resolve_target_release_dir(repo_root: &Path) -> anyhow::Result<PathBuf> {
    if let Ok(ctd) = std::env::var("CARGO_TARGET_DIR") {
        let trimmed = ctd.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("release"));
        }
    }
    let out = hidden_command("cargo")
        .current_dir(repo_root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()?;
    if out.status.success() {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(td) = v.get("target_directory").and_then(|x| x.as_str()) {
                return Ok(PathBuf::from(td).join("release"));
            }
        }
    }
    Ok(repo_root.join("target").join("release"))
}

fn resolve_release_repo_root() -> anyhow::Result<PathBuf> {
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
    Err(MaintError::InvalidConfig(
        "cannot locate pc-maintenance-rs workspace Cargo.toml root from cwd or binary".to_owned(),
    )
    .into())
}

pub(crate) fn run_release(opts: &ReleaseOpts) -> anyhow::Result<ReleaseReport> {
    let repo_root = resolve_release_repo_root()?;
    let cargo_toml = repo_root.join("Cargo.toml");
    let cargo_lock = repo_root.join("Cargo.lock");
    let changelog = repo_root.join("CHANGELOG.md");
    let prev_ver = read_workspace_version(&cargo_toml)?;

    let prev_tag = resolve_prev_release_tag(&repo_root);
    let commits = collect_repo_commits(&repo_root, prev_tag.as_deref(), "HEAD").unwrap_or_default();
    let rec_bump = recommend_bump_from_commits(&commits);
    let intent = resolve_bump_intent(opts, rec_bump)?;
    let next_ver = compute_next_version(prev_ver, intent)?;

    let bump_advisory = if !opts.follow_commits
        && matches!(intent, BumpIntent::AutoPatch)
        && rec_bump != RecommendedBump::Patch
    {
        Some(format!(
            "commits since {} suggest `{}` bump; pass --follow-commits or explicit bump flags to adopt",
            prev_tag.as_deref().unwrap_or("initial"),
            rec_bump.as_str()
        ))
    } else {
        None
    };

    let cl_text = if changelog.is_file() {
        read_utf8_no_bom(&changelog)?
    } else {
        String::new()
    };
    let composed_notes = if next_ver != prev_ver {
        compose_release_body(
            &cl_text,
            &commits,
            opts.allow_empty_changelog || opts.dry_run,
        )?
    } else {
        extract_version_section(&cl_text, next_ver).unwrap_or_default()
    };

    let dist_root = opts
        .dist_dir
        .clone()
        .unwrap_or_else(|| repo_root.join("dist"));
    let bundle_name = format!("pc-maintenance-v{next_ver}-win64");
    let bundle_dir = dist_root.join(&bundle_name);
    let zip_path = dist_root.join(format!("{bundle_name}.zip"));
    let sums_path = dist_root.join(format!("SHA256SUMS-v{next_ver}.txt"));
    let release_notes_path = dist_root.join(format!("RELEASE-NOTES-v{next_ver}.md"));
    let manifest_path = bundle_dir.join("bin").join("maint-build-manifest.json");

    if opts.dry_run {
        return Ok(ReleaseReport {
            ok: true,
            dry_run: true,
            repo_root: repo_root.display().to_string(),
            previous_version: prev_ver.to_string(),
            version: next_ver.to_string(),
            recommended_bump: rec_bump,
            bump_advisory,
            bundle_dir: bundle_dir.display().to_string(),
            zip_path: zip_path.display().to_string(),
            zip_sha256: None,
            zip_bytes: 0,
            sha256_sums_path: sums_path.display().to_string(),
            manifest_path: manifest_path.display().to_string(),
            release_notes_path: release_notes_path.display().to_string(),
            release_notes_preview: (!composed_notes.is_empty()).then_some(composed_notes),
            changelog_updated: false,
            checks_ran: false,
            git_committed: false,
            git_tagged: None,
            deploy: None,
        });
    }

    let mut file_guard = ReleaseFileGuard::capture(&[&cargo_toml, &cargo_lock, &changelog])?;
    let mut changelog_updated = false;
    if next_ver != prev_ver {
        write_workspace_version_atomic(&cargo_toml, next_ver)?;
        let date_iso = Utc::now().format("%Y-%m-%d").to_string();
        changelog_updated =
            stamp_changelog_with_notes(&changelog, next_ver, &date_iso, Some(&composed_notes))?;
        // Refresh workspace package version entries inside Cargo.lock offline before --locked builds.
        run_cargo_checked(
            &repo_root,
            &["update", "--workspace", "--offline"],
            "sync Cargo.lock",
        )?;
    }

    if !opts.skip_checks {
        run_cargo_checked(&repo_root, &["fmt", "--all", "--", "--check"], "cargo fmt")?;
        run_cargo_checked(
            &repo_root,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            "clippy default",
        )?;
        run_cargo_checked(
            &repo_root,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--features",
                "maint-core/testing",
                "--",
                "-D",
                "warnings",
            ],
            "clippy testing",
        )?;
        run_cargo_checked(
            &repo_root,
            &["test", "--workspace", "--features", "maint-core/testing"],
            "cargo test",
        )?;
    }

    run_cargo_checked(
        &repo_root,
        &["build", "--release", "--locked", "--bins"],
        "cargo build --release --bins",
    )?;

    let release_bin_dir = resolve_target_release_dir(&repo_root)?;
    let bins = ["maint.exe", "maintd-user.exe", "maintd-sys.exe"];
    for b in bins {
        let bp = release_bin_dir.join(b);
        if !bp.is_file() {
            anyhow::bail!("missing built release binary: {}", bp.display());
        }
        let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
        let reported = probe_binary_version(&bp)?;
        if reported != next_ver {
            anyhow::bail!("built binary {b} reported version {reported}, expected {next_ver}");
        }
    }

    let help_out = hidden_command(release_bin_dir.join("maint.exe"))
        .arg("--help")
        .output()?;
    let help_txt = String::from_utf8_lossy(&help_out.stdout).to_ascii_lowercase();
    if help_txt.contains("self-test") || help_txt.contains("selftest") {
        anyhow::bail!("release maint.exe unexpectedly exposes self-test route");
    }

    if opts.run_bench {
        let bench = run_bench_gate(&BenchGateOpts {
            record: false,
            exe_path: Some(release_bin_dir.join("maint.exe")),
            live_home: maint_core::discovery::resolve_maint_home(None, None).main_dir,
            baseline_path: None,
            sandbox_only: true,
            include_live_host_readonly: false,
            skip_micro: false,
            strict_baseline: false,
            iterations: 3,
            out_json: None,
            out_md: None,
        })?;
        if !bench.ok {
            anyhow::bail!(
                "release benchmark gate failed (failures={})",
                bench.fail_count
            );
        }
    }

    if bundle_dir.exists() {
        fs::remove_dir_all(&bundle_dir)?;
    }
    let bundle_bin = bundle_dir.join("bin");
    let bundle_docs = bundle_dir.join("docs");
    fs::create_dir_all(&bundle_bin)?;
    fs::create_dir_all(&bundle_docs)?;

    let mut manifest_files: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut sha_lines: Vec<String> = Vec::new();
    for b in bins {
        let src_b = release_bin_dir.join(b);
        let dst_b = bundle_bin.join(b);
        fs::copy(&src_b, &dst_b)?;
        let (sha, sz) = sha256_hex_file(&dst_b)?;
        manifest_files.insert(
            b.to_owned(),
            serde_json::json!({ "sha256": sha, "bytes": sz }),
        );
        sha_lines.push(format!("{sha}  {bundle_name}/bin/{b}"));
    }

    let mut git_committed = false;
    if opts.git_commit {
        let st_add = hidden_command("git.exe")
            .current_dir(&repo_root)
            .args(["add", "--", "Cargo.toml", "Cargo.lock", "CHANGELOG.md"])
            .status()?;
        if st_add.success() {
            let diff_chk = hidden_command("git.exe")
                .current_dir(&repo_root)
                .args(["diff", "--cached", "--quiet"])
                .status()?;
            if !diff_chk.success() {
                let commit_msg = format!("chore(release): v{next_ver}");
                let st_commit = hidden_command("git.exe")
                    .current_dir(&repo_root)
                    .args(["commit", "-m", &commit_msg])
                    .status()?;
                if !st_commit.success() {
                    anyhow::bail!("git release commit failed");
                }
                git_committed = true;
            }
        }
    }
    file_guard.disarm();

    let manifest_val = build_manifest_value(next_ver, Some(&repo_root), manifest_files);
    write_atomic_utf8(
        &manifest_path,
        &format!("{}\n", serde_json::to_string_pretty(&manifest_val)?),
    )?;
    let (mf_sha, _) = sha256_hex_file(&manifest_path)?;
    sha_lines.push(format!(
        "{mf_sha}  {bundle_name}/bin/maint-build-manifest.json"
    ));

    for root_doc in ["README.md", "README.zh-CN.md", "CHANGELOG.md"] {
        let src = repo_root.join(root_doc);
        if src.is_file() {
            fs::copy(&src, bundle_dir.join(root_doc))?;
        }
    }
    let contract_doc = repo_root.join("docs").join("agent-telemetry-contract.md");
    if contract_doc.is_file() {
        fs::copy(
            &contract_doc,
            bundle_docs.join("agent-telemetry-contract.md"),
        )?;
    }

    let extracted_notes = fs::read_to_string(&changelog)
        .ok()
        .and_then(|s| extract_version_section(&s, next_ver))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("## [{next_ver}]\n\n{composed_notes}"));
    write_atomic_utf8(&release_notes_path, &format!("{extracted_notes}\n"))?;

    let _zip_entries = write_directory_zip(&bundle_dir, &bundle_name, &zip_path)?;
    let (zip_sha, zip_bytes) = sha256_hex_file(&zip_path)?;
    sha_lines.insert(0, format!("{zip_sha}  {bundle_name}.zip"));
    write_atomic_utf8(&sums_path, &format!("{}\n", sha_lines.join("\n")))?;
    let single_sha_path = dist_root.join(format!("{bundle_name}.zip.sha256"));
    write_atomic_utf8(&single_sha_path, &format!("{zip_sha}  {bundle_name}.zip\n"))?;

    let mut git_tagged: Option<String> = None;
    if opts.git_tag {
        let tag_name = format!("v{next_ver}");
        let tag_msg = format!("Release {tag_name}");
        let st_tag = hidden_command("git.exe")
            .current_dir(&repo_root)
            .args(["tag", "-a", &tag_name, "-m", &tag_msg])
            .status()?;
        if !st_tag.success() {
            anyhow::bail!("git tag {tag_name} failed (tag may already exist)");
        }
        git_tagged = Some(tag_name);
    }

    let deploy = if let Some(ref target_home) = opts.deploy_target {
        Some(run_deploy(&DeployOpts {
            source_bin_dir: Some(bundle_bin),
            target_home: target_home.clone(),
            out_dir_override: None,
            site_overlay_dir: None,
            git_commit_msg: Some(format!("chore(prod): deploy v{next_ver}")),
            include_devmem_bridge: false,
            optimize_dev_drive_defender: false,
            cleanup_legacy_shims: false,
            install_tasks: false,
            include_elevated_tasks: false,
            run_bench: false,
            dry_run: false,
        })?)
    } else {
        None
    };

    Ok(ReleaseReport {
        ok: deploy.as_ref().is_none_or(|d| d.ok),
        dry_run: false,
        repo_root: repo_root.display().to_string(),
        previous_version: prev_ver.to_string(),
        version: next_ver.to_string(),
        recommended_bump: rec_bump,
        bump_advisory,
        bundle_dir: bundle_dir.display().to_string(),
        zip_path: zip_path.display().to_string(),
        zip_sha256: Some(zip_sha),
        zip_bytes,
        sha256_sums_path: sums_path.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        release_notes_path: release_notes_path.display().to_string(),
        release_notes_preview: None,
        changelog_updated,
        checks_ran: !opts.skip_checks,
        git_committed,
        git_tagged,
        deploy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_opts() -> ReleaseOpts {
        ReleaseOpts {
            bump_patch: false,
            bump_minor: false,
            bump_major: false,
            set_major: None,
            set_minor: None,
            set_version: None,
            keep_version: false,
            confirm_major: false,
            follow_commits: false,
            allow_empty_changelog: false,
            skip_checks: true,
            run_bench: false,
            dist_dir: None,
            deploy_target: None,
            git_commit: false,
            git_tag: false,
            dry_run: true,
        }
    }

    #[test]
    fn resolve_bump_intent_enforces_exclusivity_and_defaults_to_auto_patch() {
        assert_eq!(
            resolve_bump_intent(&default_opts(), RecommendedBump::Minor).ok(),
            Some(BumpIntent::AutoPatch)
        );
        let mut follow = default_opts();
        follow.follow_commits = true;
        assert_eq!(
            resolve_bump_intent(&follow, RecommendedBump::Minor).ok(),
            Some(BumpIntent::ExplicitMinor {
                set_minor: None,
                keep_patch: false
            })
        );
        follow.bump_patch = true;
        assert!(resolve_bump_intent(&follow, RecommendedBump::Patch).is_err());

        let mut bad = default_opts();
        bad.bump_minor = true;
        bad.set_minor = Some(5);
        assert!(resolve_bump_intent(&bad, RecommendedBump::Patch).is_err());

        let mut major_unconfirmed = default_opts();
        major_unconfirmed.bump_major = true;
        let intent = resolve_bump_intent(&major_unconfirmed, RecommendedBump::Major);
        assert!(intent.is_ok());
        if let Ok(i) = intent {
            assert!(compute_next_version(SemVer3::new(0, 2, 1), i).is_err());
        }
    }

    #[test]
    fn release_file_guard_restores_modified_files_on_drop() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p = td.path().join("Cargo.toml");
        assert!(fs::write(&p, "original\n").is_ok());
        {
            let Ok(_guard) = ReleaseFileGuard::capture(&[&p]) else {
                return;
            };
            assert!(fs::write(&p, "corrupted\n").is_ok());
        }
        assert_eq!(fs::read_to_string(&p).ok().as_deref(), Some("original\n"));
    }
}
