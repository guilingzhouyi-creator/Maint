use crate::ops_bench::{run_bench_gate, BenchGateOpts};
use crate::ops_deploy::{
    build_manifest_value, find_repo_root_near, probe_binary_version, run_deploy, sha256_hex,
    DeployOpts, DeployReport,
};
use crate::zip_bundle::write_directory_zip;
use chrono::Utc;
use maint_core::error::MaintError;
use maint_core::sync::write_atomic_utf8;
use maint_core::{
    compute_next_version, read_workspace_version, stamp_changelog_release,
    write_workspace_version_atomic, BumpIntent, SemVer3,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

fn resolve_bump_intent(opts: &ReleaseOpts) -> anyhow::Result<BumpIntent> {
    let bump_flags =
        usize::from(opts.bump_patch) + usize::from(opts.bump_minor) + usize::from(opts.bump_major);
    if bump_flags > 1 {
        return Err(MaintError::InvalidConfig(
            "--bump-patch, --bump-minor, and --bump-major are mutually exclusive".to_owned(),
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
    Ok(BumpIntent::AutoPatch)
}

fn run_cargo_checked(repo_root: &Path, args: &[&str], label: &str) -> anyhow::Result<()> {
    let status = Command::new("cargo")
        .current_dir(repo_root)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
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
    let out = Command::new("cargo")
        .current_dir(repo_root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .creation_flags(CREATE_NO_WINDOW)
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
    let prev_ver = read_workspace_version(&cargo_toml)?;
    let intent = resolve_bump_intent(opts)?;
    let next_ver = compute_next_version(prev_ver, intent)?;

    let dist_root = opts
        .dist_dir
        .clone()
        .unwrap_or_else(|| repo_root.join("dist"));
    let bundle_name = format!("pc-maintenance-v{next_ver}-win64");
    let bundle_dir = dist_root.join(&bundle_name);
    let zip_path = dist_root.join(format!("{bundle_name}.zip"));
    let sums_path = dist_root.join(format!("SHA256SUMS-v{next_ver}.txt"));
    let manifest_path = bundle_dir.join("bin").join("maint-build-manifest.json");

    if opts.dry_run {
        return Ok(ReleaseReport {
            ok: true,
            dry_run: true,
            repo_root: repo_root.display().to_string(),
            previous_version: prev_ver.to_string(),
            version: next_ver.to_string(),
            bundle_dir: bundle_dir.display().to_string(),
            zip_path: zip_path.display().to_string(),
            zip_sha256: None,
            zip_bytes: 0,
            sha256_sums_path: sums_path.display().to_string(),
            manifest_path: manifest_path.display().to_string(),
            changelog_updated: false,
            checks_ran: false,
            git_committed: false,
            git_tagged: None,
            deploy: None,
        });
    }

    let mut changelog_updated = false;
    if next_ver != prev_ver {
        write_workspace_version_atomic(&cargo_toml, next_ver)?;
        let changelog = repo_root.join("CHANGELOG.md");
        let date_iso = Utc::now().format("%Y-%m-%d").to_string();
        changelog_updated = stamp_changelog_release(&changelog, next_ver, &date_iso)?;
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

    let help_out = Command::new(release_bin_dir.join("maint.exe"))
        .arg("--help")
        .creation_flags(CREATE_NO_WINDOW)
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
        let (sha, sz) = sha256_hex(&dst_b)?;
        manifest_files.insert(
            b.to_owned(),
            serde_json::json!({ "sha256": sha, "bytes": sz }),
        );
        sha_lines.push(format!("{sha}  {bundle_name}/bin/{b}"));
    }

    let manifest_val = build_manifest_value(next_ver, Some(&repo_root), manifest_files);
    write_atomic_utf8(
        &manifest_path,
        &format!("{}\n", serde_json::to_string_pretty(&manifest_val)?),
    )?;
    let (mf_sha, _) = sha256_hex(&manifest_path)?;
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

    let _zip_entries = write_directory_zip(&bundle_dir, &bundle_name, &zip_path)?;
    let (zip_sha, zip_bytes) = sha256_hex(&zip_path)?;
    sha_lines.insert(0, format!("{zip_sha}  {bundle_name}.zip"));
    write_atomic_utf8(&sums_path, &format!("{}\n", sha_lines.join("\n")))?;
    let single_sha_path = dist_root.join(format!("{bundle_name}.zip.sha256"));
    write_atomic_utf8(&single_sha_path, &format!("{zip_sha}  {bundle_name}.zip\n"))?;

    let mut git_committed = false;
    let mut git_tagged: Option<String> = None;
    if opts.git_commit {
        let st_add = Command::new("git.exe")
            .current_dir(&repo_root)
            .args(["add", "--", "Cargo.toml", "Cargo.lock", "CHANGELOG.md"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        if st_add.success() {
            let diff_chk = Command::new("git.exe")
                .current_dir(&repo_root)
                .args(["diff", "--cached", "--quiet"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()?;
            if !diff_chk.success() {
                let commit_msg = format!("chore(release): v{next_ver}");
                let st_commit = Command::new("git.exe")
                    .current_dir(&repo_root)
                    .args(["commit", "-m", &commit_msg])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()?;
                if !st_commit.success() {
                    anyhow::bail!("git release commit failed");
                }
                git_committed = true;
            }
        }
    }
    if opts.git_tag {
        let tag_name = format!("v{next_ver}");
        let tag_msg = format!("Release {tag_name}");
        let st_tag = Command::new("git.exe")
            .current_dir(&repo_root)
            .args(["tag", "-a", &tag_name, "-m", &tag_msg])
            .creation_flags(CREATE_NO_WINDOW)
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
            git_commit_msg: None,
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
        bundle_dir: bundle_dir.display().to_string(),
        zip_path: zip_path.display().to_string(),
        zip_sha256: Some(zip_sha),
        zip_bytes,
        sha256_sums_path: sums_path.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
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
            resolve_bump_intent(&default_opts()).ok(),
            Some(BumpIntent::AutoPatch)
        );
        let mut bad = default_opts();
        bad.bump_minor = true;
        bad.set_minor = Some(5);
        assert!(resolve_bump_intent(&bad).is_err());

        let mut major_unconfirmed = default_opts();
        major_unconfirmed.bump_major = true;
        let intent = resolve_bump_intent(&major_unconfirmed);
        assert!(intent.is_ok());
        if let Ok(i) = intent {
            assert!(compute_next_version(SemVer3::new(0, 2, 1), i).is_err());
        }
    }
}
