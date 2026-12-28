use crate::changelog_gen::{BumpClassificationReport, RecommendedBump};
use crate::version_bump::BumpIntent;
use maint_core::{MaintError, SemVer3};
use maint_ops::deploy::DeployReport;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::run_release;

#[cfg(not(windows))]
pub fn run_release(_opts: &ReleaseOpts) -> anyhow::Result<ReleaseReport> {
    anyhow::bail!("release packaging and PE verification require Windows")
}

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

#[doc(hidden)]
pub struct ReleaseFileGuard {
    backups: Vec<(PathBuf, Vec<u8>)>,
    created: Vec<PathBuf>,
    armed: bool,
}

impl ReleaseFileGuard {
    pub fn capture(paths: &[&Path]) -> anyhow::Result<Self> {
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

    #[cfg(windows)]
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

    #[cfg(windows)]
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

#[doc(hidden)]
pub fn resolve_bump_intent(opts: &ReleaseOpts, rec: RecommendedBump) -> anyhow::Result<BumpIntent> {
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
