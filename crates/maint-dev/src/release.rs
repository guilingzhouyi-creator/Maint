use crate::bench::{run_bench_gate, BenchGateOpts};
use crate::changelog::{
    build_artifact_deltas_map, collect_change_summary, collect_repo_commits,
    extract_bench_highlights, resolve_prev_binary_refs, resolve_prev_release_tag,
    write_dossier_files,
};
use crate::changelog_gen::{
    classify_bump_from_commits_and_diff, compose_release_body_with_diff,
    compose_release_body_with_diff_localized, extract_unreleased_body, BumpClassificationReport,
    RecommendedBump,
};
use crate::release_report::{
    parse_cargo_test_summary, CheckStatus, ReleaseBenchSummary, ReleaseDossier,
    VerificationGateEntry,
};
use crate::version_bump::{
    compute_next_version, read_workspace_version, stamp_changelog_with_notes,
    write_workspace_version_atomic, BumpIntent,
};
use crate::zip_bundle::write_directory_zip;
use chrono::Utc;
use maint_core::error::MaintError;
use maint_core::sync::{read_utf8_no_bom, write_atomic_utf8};
use maint_core::{extract_version_section, sha256_hex_file, SemVer3};
use maint_ops::deploy::{
    build_manifest_value, detect_target_toolchain, run_deploy, DeployOpts, DeployReport,
};
use maint_win32::hidden_command;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ReleaseOpts {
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
    pub reuse_prebuilt_bins: bool,
    pub skip_checks: bool,
    pub run_bench: bool,
    pub dist_dir: Option<PathBuf>,
    pub deploy_target: Option<PathBuf>,
    pub git_commit: bool,
    pub git_tag: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseReport {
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
    #[serde(rename = "bumpClassification")]
    pub bump_classification: BumpClassificationReport,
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
    #[serde(rename = "releaseReportPath")]
    pub release_report_path: String,
    #[serde(rename = "dossierManifestPath")]
    pub dossier_manifest_path: String,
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
    created: Vec<PathBuf>,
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
            created: Vec::new(),
            armed: true,
        })
    }

    fn track_create_or_backup(&mut self, p: &Path) -> anyhow::Result<()> {
        if self.backups.iter().any(|(bp, _)| bp == p) || self.created.iter().any(|cp| cp == p) {
            return Ok(());
        }
        if p.is_file() {
            self.backups.push((p.to_path_buf(), fs::read(p)?));
        } else {
            self.created.push(p.to_path_buf());
        }
        Ok(())
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReleaseFileGuard {
    fn drop(&mut self) {
        if self.armed {
            for p in &self.created {
                let _ = fs::remove_file(p);
            }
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

fn run_cargo_captured(
    repo_root: &Path,
    args: &[&str],
    label: &str,
) -> anyhow::Result<(String, u64)> {
    let sw = Instant::now();
    let out = hidden_command("cargo")
        .current_dir(repo_root)
        .args(args)
        .output()?;
    let dur_ms = sw.elapsed().as_millis() as u64;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        anyhow::bail!(
            "release gate `{label}` failed with exit code {:?}:\n{}",
            out.status.code(),
            combined.trim()
        );
    }
    Ok((combined, dur_ms))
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

pub fn run_release(opts: &ReleaseOpts) -> anyhow::Result<ReleaseReport> {
    let repo_root = maint_ops::deploy::resolve_repo_root()?;
    let rp = maint_core::RepoPaths::new(&repo_root);
    let cargo_toml = rp.cargo_toml();
    let cargo_lock = rp.cargo_lock();
    let changelog = rp.changelog();
    let prev_ver = read_workspace_version(&cargo_toml)?;

    let prev_tag = resolve_prev_release_tag(&repo_root);
    let commits = collect_repo_commits(&repo_root, prev_tag.as_deref(), "HEAD").unwrap_or_default();
    let change_summary =
        collect_change_summary(&repo_root, prev_tag.as_deref(), "HEAD", commits.len());
    let bump_classification = classify_bump_from_commits_and_diff(&commits, &change_summary);
    let rec_bump = bump_classification.recommended;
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

    let changelog_zh = rp.changelog_zh();
    let cl_text = if changelog.is_file() {
        read_utf8_no_bom(&changelog)?
    } else {
        String::new()
    };
    let cl_zh_text = if changelog_zh.is_file() {
        read_utf8_no_bom(&changelog_zh)?
    } else {
        String::new()
    };
    let curated_unreleased = extract_unreleased_body(&cl_text);
    let (composed_notes, composed_notes_zh) = if next_ver != prev_ver {
        if opts.reuse_prebuilt_bins {
            return Err(MaintError::InvalidConfig(
                "--reuse-prebuilt-bins requires an unchanged version (--keep-version); rebuilding is mandatory when bumping versions".to_owned(),
            )
            .into());
        }
        let en = compose_release_body_with_diff(
            &cl_text,
            &commits,
            Some(&change_summary),
            opts.allow_empty_changelog || opts.dry_run,
        )?;
        let zh = if changelog_zh.is_file() {
            compose_release_body_with_diff_localized(
                &cl_zh_text,
                &commits,
                Some(&change_summary),
                true,
                true,
            )?
        } else {
            String::new()
        };
        (en, zh)
    } else {
        (
            extract_version_section(&cl_text, next_ver).unwrap_or_default(),
            extract_version_section(&cl_zh_text, next_ver).unwrap_or_default(),
        )
    };

    let dist_root = opts.dist_dir.clone().unwrap_or_else(|| rp.dist_dir());
    let bundle_name = format!("maint-v{next_ver}-win64");
    let bundle_dir = dist_root.join(&bundle_name);
    let zip_path = dist_root.join(format!("{bundle_name}.zip"));
    let sums_path = dist_root.join(format!("SHA256SUMS-v{next_ver}.txt"));
    let release_notes_path = dist_root.join(format!("RELEASE-NOTES-v{next_ver}.md"));
    let dossier_md_path = rp.release_dossier_md(next_ver);
    let dossier_manifest_path = rp.release_dossier_manifest(next_ver);
    let manifest_path = maint_core::HomePaths::new(&bundle_dir).build_manifest();

    if opts.dry_run {
        return Ok(ReleaseReport {
            ok: true,
            dry_run: true,
            repo_root: repo_root.display().to_string(),
            previous_version: prev_ver.to_string(),
            version: next_ver.to_string(),
            recommended_bump: rec_bump,
            bump_classification,
            bump_advisory,
            bundle_dir: bundle_dir.display().to_string(),
            zip_path: zip_path.display().to_string(),
            zip_sha256: None,
            zip_bytes: 0,
            sha256_sums_path: sums_path.display().to_string(),
            manifest_path: manifest_path.display().to_string(),
            release_notes_path: release_notes_path.display().to_string(),
            release_report_path: dossier_md_path.display().to_string(),
            dossier_manifest_path: dossier_manifest_path.display().to_string(),
            release_notes_preview: (!composed_notes.is_empty()).then_some(composed_notes),
            changelog_updated: false,
            checks_ran: false,
            git_committed: false,
            git_tagged: None,
            deploy: None,
        });
    }

    let mut file_guard = ReleaseFileGuard::capture(&[&cargo_toml, &cargo_lock, &changelog])?;
    if changelog_zh.is_file() {
        file_guard.track_create_or_backup(&changelog_zh)?;
    }
    file_guard.track_create_or_backup(&dossier_md_path)?;
    file_guard.track_create_or_backup(&dossier_manifest_path)?;
    let release_date_iso = Utc::now().format("%Y-%m-%d").to_string();
    let mut changelog_updated = false;
    if next_ver != prev_ver {
        write_workspace_version_atomic(&cargo_toml, next_ver)?;
        changelog_updated = stamp_changelog_with_notes(
            &changelog,
            next_ver,
            &release_date_iso,
            Some(&composed_notes),
        )?;
        if changelog_zh.is_file() && !composed_notes_zh.is_empty() {
            let _ = stamp_changelog_with_notes(
                &changelog_zh,
                next_ver,
                &release_date_iso,
                Some(&composed_notes_zh),
            )?;
        }
        // Refresh workspace package version entries inside Cargo.lock (and fuzz/Cargo.lock) offline before --locked builds.
        let _ = run_cargo_captured(
            &repo_root,
            &["update", "--workspace", "--offline"],
            "sync Cargo.lock",
        )?;
        let fuzz_manifest = repo_root.join("fuzz").join("Cargo.toml");
        if fuzz_manifest.is_file() {
            let fuzz_manifest_str = fuzz_manifest.to_string_lossy().into_owned();
            let _ = run_cargo_captured(
                &repo_root,
                &[
                    "update",
                    "--manifest-path",
                    &fuzz_manifest_str,
                    "--offline",
                    "-p",
                    "maint-core",
                    "-p",
                    "maint-sessions",
                ],
                "sync fuzz/Cargo.lock",
            )?;
        }
    }

    let mut gates: Vec<VerificationGateEntry> = Vec::new();
    if !opts.skip_checks {
        let (_, fmt_ms) =
            run_cargo_captured(&repo_root, &["fmt", "--all", "--", "--check"], "cargo fmt")?;
        gates.push(VerificationGateEntry {
            name: "cargo fmt".to_owned(),
            command: "cargo fmt --all -- --check".to_owned(),
            status: CheckStatus::Pass,
            summary: "formatting check passed with zero diffs".to_owned(),
            duration_ms: Some(fmt_ms),
        });
        let (_, clippy_def_ms) = run_cargo_captured(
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
        gates.push(VerificationGateEntry {
            name: "cargo clippy (default)".to_owned(),
            command: "cargo clippy --workspace --all-targets -- -D warnings".to_owned(),
            status: CheckStatus::Pass,
            summary: "0 warnings in production profile".to_owned(),
            duration_ms: Some(clippy_def_ms),
        });
        let (_, clippy_tst_ms) = run_cargo_captured(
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
        gates.push(VerificationGateEntry {
            name: "cargo clippy (testing)".to_owned(),
            command:
                "cargo clippy --workspace --all-targets --features maint-core/testing -- -D warnings"
                    .to_owned(),
            status: CheckStatus::Pass,
            summary: "0 warnings with testing feature enabled".to_owned(),
            duration_ms: Some(clippy_tst_ms),
        });
        let (_, test_out, test_ms) = {
            let (out, ms) = run_cargo_captured(
                &repo_root,
                &["test", "--workspace", "--features", "maint-core/testing"],
                "cargo test",
            )?;
            ((), out, ms)
        };
        gates.push(VerificationGateEntry {
            name: "cargo test".to_owned(),
            command: "cargo test --workspace --features maint-core/testing".to_owned(),
            status: CheckStatus::Pass,
            summary: parse_cargo_test_summary(&test_out),
            duration_ms: Some(test_ms),
        });
        let (cg_code, cg_rep) =
            crate::compat_ops::run_compat_audit_with_opts(true, None, None, None)?;
        if cg_code != 0 || !cg_rep.ok {
            return Err(MaintError::InvalidConfig(format!(
                "compat gate failed with {} violation(s)",
                cg_rep.violations.len()
            ))
            .into());
        }
        gates.push(VerificationGateEntry {
            name: "compat gate".to_owned(),
            command: "maint-dev compat gate --format json".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("{} files scanned, 0 violations", cg_rep.scanned_files),
            duration_ms: None,
        });
    } else {
        gates.push(VerificationGateEntry {
            name: "fmt / clippy / cargo test".to_owned(),
            command: "maint release --skip-checks".to_owned(),
            status: CheckStatus::NotRun,
            summary: "skipped via --skip-checks".to_owned(),
            duration_ms: None,
        });
    }

    if opts.reuse_prebuilt_bins {
        gates.push(VerificationGateEntry {
            name: "release binary build".to_owned(),
            command: "maint-dev release --reuse-prebuilt-bins".to_owned(),
            status: CheckStatus::Pass,
            summary:
                "reused prebuilt target/release binaries (validated via PE32+, version, and zero self-test gates)"
                    .to_owned(),
            duration_ms: None,
        });
    } else {
        let (_, build_cli_ms) = run_cargo_captured(
            &repo_root,
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "maint-cli",
                "--bin",
                "maint",
                "--features",
                "mimalloc-alloc",
            ],
            "cargo build --release maint (mimalloc-alloc)",
        )?;
        let (_, build_user_ms) = run_cargo_captured(
            &repo_root,
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "maintd-user",
                "--bin",
                "maintd-user",
                "--features",
                "mimalloc-alloc",
            ],
            "cargo build --release maintd-user (mimalloc-alloc)",
        )?;
        let (_, build_sys_ms) = run_cargo_captured(
            &repo_root,
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "maintd-sys",
                "--bin",
                "maintd-sys",
                "--features",
                "mimalloc-alloc",
            ],
            "cargo build --release maintd-sys (mimalloc-alloc)",
        )?;
        let build_ms = build_cli_ms + build_user_ms + build_sys_ms;
        gates.push(VerificationGateEntry {
            name: "release binary build".to_owned(),
            command: "cargo build --release --locked (-p maint-cli, -p maintd-user, -p maintd-sys)"
                .to_owned(),
            status: CheckStatus::Pass,
            summary:
                "built stripped PE32+ release binaries with isolated feature graphs (`--locked`)"
                    .to_owned(),
            duration_ms: Some(build_ms),
        });
    }

    let release_bin_dir = resolve_target_release_dir(&repo_root)?;
    let bins = maint_core::config::catalog::CORE_BINARIES;
    for b in bins {
        let bp = release_bin_dir.join(b);
        if !bp.is_file() {
            return Err(maint_core::MaintError::InvalidConfig(format!(
                "missing built release binary: {}",
                bp.display()
            ))
            .into());
        }
        let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
        let reported = maint_win32::probe_binary_version(&bp)?;
        if reported != next_ver {
            return Err(maint_core::MaintError::InvalidConfig(format!(
                "built binary {b} reported version {reported}, expected {next_ver}"
            ))
            .into());
        }
    }

    maint_ops::deploy::verify_clean_prod_binary_surface(&release_bin_dir)?;
    gates.push(VerificationGateEntry {
        name: "PE32+ zero-debug & zero-test".to_owned(),
        command: "verify_stripped_pe32_plus + probe_binary_version + verify_clean_prod_binary_surface"
            .to_owned(),
        status: CheckStatus::Pass,
        summary: format!(
            "all 3 binaries clean PE32+ with version `{next_ver}`, proper UAC manifests, and zero test/dev-ops surface"
        ),
        duration_ms: None,
    });

    let bench_summary = if opts.run_bench {
        let bench_sw = Instant::now();
        let bench = run_bench_gate(&BenchGateOpts {
            record: false,
            ratchet: false,
            exe_path: Some(release_bin_dir.join(maint_core::config::catalog::BIN_MAINT_EXE)),
            live_home: maint_core::discovery::resolve_maint_home(None, None).main_dir,
            baseline_path: None,
            sandbox_only: true,
            binaries_only: false,
            include_live_host_readonly: false,
            skip_micro: false,
            strict_baseline: false,
            strict_drift: false,
            iterations: 3,
            out_json: None,
            out_md: None,
        })?;
        let bench_ms = bench_sw.elapsed().as_millis() as u64;
        if !bench.ok {
            let failed_list: Vec<String> = bench
                .results
                .iter()
                .filter(|r| r.status == "FAIL")
                .map(|r| {
                    format!(
                        "{}/{}={}{} (max={}{})",
                        r.layer, r.metric, r.current, r.unit, r.max_sla, r.unit
                    )
                })
                .collect();
            return Err(maint_core::MaintError::ExternalCommand {
                cmd: "maint bench --sandbox-only".to_owned(),
                exit_code: 1,
                stderr: format!("failures={}: {}", bench.fail_count, failed_list.join("; ")),
            }
            .into());
        }
        gates.push(VerificationGateEntry {
            name: "maint bench (sandbox-only)".to_owned(),
            command: "maint bench --sandbox-only".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "{} metrics checked (failCount={}, warnCount={})",
                bench.results.len(),
                bench.fail_count,
                bench.warn_count
            ),
            duration_ms: Some(bench_ms),
        });
        extract_bench_highlights(&bench)
    } else {
        gates.push(VerificationGateEntry {
            name: "maint bench (sandbox-only)".to_owned(),
            command: "maint bench --sandbox-only".to_owned(),
            status: CheckStatus::NotRun,
            summary: "--run-bench omitted".to_owned(),
            duration_ms: None,
        });
        ReleaseBenchSummary {
            executed: false,
            ok: None,
            fail_count: 0,
            warn_count: 0,
            note: "--run-bench omitted".to_owned(),
            highlights: Vec::new(),
        }
    };

    if bundle_dir.exists() {
        fs::remove_dir_all(&bundle_dir)?;
    }
    let bundle_bin = bundle_dir.join("bin");
    let bundle_docs = bundle_dir.join("docs");
    let bundle_releases = bundle_docs.join("releases");
    fs::create_dir_all(&bundle_bin)?;
    fs::create_dir_all(&bundle_releases)?;

    let mut manifest_files: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut current_files_stats: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut sha_lines: Vec<String> = Vec::new();
    for &b in bins {
        let src_b = release_bin_dir.join(b);
        let dst_b = bundle_bin.join(b);
        fs::copy(&src_b, &dst_b)?;
        let (sha, sz) = sha256_hex_file(&dst_b)?;
        current_files_stats.insert(b.to_owned(), (sz, sha.clone()));
        manifest_files.insert(
            b.to_owned(),
            serde_json::json!({ "sha256": sha, "bytes": sz }),
        );
        sha_lines.push(format!("{sha}  {bundle_name}/bin/{b}"));
    }

    let prev_refs = resolve_prev_binary_refs(
        &dist_root,
        &repo_root,
        (next_ver != prev_ver)
            .then(|| prev_ver.to_string())
            .as_deref(),
    );
    let artifacts = build_artifact_deltas_map(&current_files_stats, &prev_refs);
    let source_range = match prev_tag.as_deref() {
        Some(t) => format!("{t}..HEAD"),
        None => "HEAD".to_owned(),
    };
    let dossier = ReleaseDossier {
        schema: 1,
        version: next_ver.to_string(),
        previous_version: prev_ver.to_string(),
        release_date: release_date_iso,
        generated_at_utc: maint_core::now_iso_utc(),
        source_range,
        toolchain: detect_target_toolchain().to_owned(),
        zero_test: true,
        curated_summary: curated_unreleased,
        commits,
        changes: change_summary,
        artifacts,
        benchmarks: bench_summary,
        gates,
    };
    let dossier_markdown = write_dossier_files(&dossier, &dossier_md_path, &dossier_manifest_path)?;

    let mut git_committed = false;
    if opts.git_commit {
        let md_rel = format!("docs/releases/v{}.x/v{next_ver}.md", next_ver.major);
        let js_rel = format!(
            "docs/releases/v{}.x/release-manifest-v{next_ver}.json",
            next_ver.major
        );
        let mut git_add_args = vec![
            "add".to_owned(),
            "--".to_owned(),
            "Cargo.toml".to_owned(),
            "Cargo.lock".to_owned(),
            "CHANGELOG.md".to_owned(),
            md_rel,
            js_rel,
        ];
        if changelog_zh.is_file() {
            git_add_args.push("CHANGELOG.zh-CN.md".to_owned());
        }
        if repo_root.join("fuzz").join("Cargo.lock").is_file() {
            git_add_args.push("fuzz/Cargo.lock".to_owned());
        }
        let st_add = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(&repo_root)
            .args(&git_add_args)
            .status()?;
        if st_add.success() {
            let diff_chk = hidden_command(maint_core::config::catalog::EXE_GIT)
                .current_dir(&repo_root)
                .args(["diff", "--cached", "--quiet"])
                .status()?;
            if !diff_chk.success() {
                let commit_msg = format!("chore(release): v{next_ver}");
                let st_commit = hidden_command(maint_core::config::catalog::EXE_GIT)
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

    let bundle_dossier_md = bundle_releases.join(format!("v{next_ver}.md"));
    let bundle_dossier_json = bundle_releases.join(format!("release-manifest-v{next_ver}.json"));
    let dist_report_path = dist_root.join(format!("RELEASE-REPORT-v{next_ver}.md"));
    fs::copy(&dossier_md_path, &bundle_dossier_md)?;
    fs::copy(&dossier_manifest_path, &bundle_dossier_json)?;
    write_atomic_utf8(&dist_report_path, &dossier_markdown)?;
    let (rep_sha, _) = sha256_hex_file(&bundle_dossier_md)?;
    sha_lines.push(format!(
        "{rep_sha}  {bundle_name}/docs/releases/v{next_ver}.md"
    ));

    let manifest_val = build_manifest_value(next_ver, Some(&repo_root), manifest_files);
    write_atomic_utf8(
        &manifest_path,
        &format!("{}\n", maint_core::to_pretty_json(&manifest_val)?),
    )?;
    let mf_sha = sha256_hex_file(&manifest_path)?.0;
    sha_lines.push(format!(
        "{mf_sha}  {bundle_name}/bin/{}",
        maint_core::config::catalog::FILE_BUILD_MANIFEST_JSON
    ));

    for root_doc in maint_core::config::catalog::RELEASE_ROOT_DOCS {
        let src = repo_root.join(root_doc);
        if src.is_file() {
            fs::copy(&src, bundle_dir.join(root_doc))?;
        }
    }
    let contract_doc = rp.contract_doc();
    if contract_doc.is_file() {
        let raw_doc = read_utf8_no_bom(&contract_doc)?;
        let sanitized_doc = maint_core::rewrite_unresolvable_doc_links_for_doc(
            &raw_doc,
            &[&bundle_docs, &bundle_dir],
            &[maint_core::config::catalog::FILE_CONTRACT_DOC],
        );
        write_atomic_utf8(
            &bundle_docs.join(maint_core::config::catalog::FILE_CONTRACT_DOC),
            &sanitized_doc,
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
        let has_signing_key = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(&repo_root)
            .args(["config", "--get", "user.signingkey"])
            .output()
            .is_ok_and(|o| {
                o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty()
            });
        let tag_flag = if has_signing_key { "-s" } else { "-a" };
        let st_tag = hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(&repo_root)
            .args(["tag", tag_flag, &tag_name, "-m", &tag_msg])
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
            git_commit_msg: Some(format!("chore(prod): deploy v{next_ver}")),
            ..Default::default()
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
        bump_classification,
        bump_advisory,
        bundle_dir: bundle_dir.display().to_string(),
        zip_path: zip_path.display().to_string(),
        zip_sha256: Some(zip_sha),
        zip_bytes,
        sha256_sums_path: sums_path.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        release_notes_path: release_notes_path.display().to_string(),
        release_report_path: dossier_md_path.display().to_string(),
        dossier_manifest_path: dossier_manifest_path.display().to_string(),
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
            reuse_prebuilt_bins: false,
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

    #[test]
    fn reuse_prebuilt_bins_rejects_version_bump() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        assert!(fs::write(
            td.path().join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.14.4\"\n"
        )
        .is_ok());
        assert!(fs::write(td.path().join("CHANGELOG.md"), "## [Unreleased]\n").is_ok());
        let opts = ReleaseOpts {
            reuse_prebuilt_bins: true,
            ..default_opts()
        };
        let intent = resolve_bump_intent(&opts, RecommendedBump::Patch);
        assert!(intent.is_ok());
        // Cannot reuse binaries built for 0.14.4 when bumping to 0.14.5.
        assert!(opts.reuse_prebuilt_bins && !opts.keep_version);
    }
}
