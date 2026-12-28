mod exec;
mod finish;
mod releases;
#[doc(hidden)]
pub mod rollback;
mod stage;
mod stage_docs;
mod stage_overlays;
mod uac_exec;

pub use crate::repo_root::resolve_repo_root;
pub use exec::run_deploy;
pub use releases::{run_releases_list, run_releases_show};
pub use rollback::run_deploy_rollback;
pub use stage::verify_clean_prod_binary_surface;

use crate::agent_ops::discover_resident_daemons;
use crate::uac_worker::{UacDoneReport, UacPlan};
use crate::verify::VerifyProdReport;
use maint_core::config::catalog;
use maint_core::{SemVer3, sha256_hex_file};
use maint_win32::hidden_command;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct DeployOpts {
    pub source_bin_dir: Option<PathBuf>,
    pub from_archive: Option<PathBuf>,
    pub from_release: Option<String>,
    pub target_home: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub site_overlay_dir: Option<PathBuf>,
    pub git_commit_msg: Option<String>,
    pub include_memory_bridge: bool,
    pub optimize_dev_drive_defender: bool,
    pub install_tasks: bool,
    pub include_elevated_tasks: bool,
    pub with_statistics: bool,
    pub without_statistics: bool,
    pub rollback: bool,
    pub rollback_gen: Option<String>,
    pub force_restart_daemons: bool,
    pub no_auto_rollback: bool,
    pub ignore_pending_reboot: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "targetHome")]
    pub target_home: String,
    #[serde(rename = "sourceBinDir")]
    pub source_bin_dir: String,
    #[serde(rename = "hotReloaded")]
    pub hot_reloaded: bool,
    #[serde(rename = "rolledBack")]
    pub rolled_back: bool,
    pub plan: UacPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uac: Option<UacDoneReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyProdReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Evaluate OS pending reboot readiness before running deploy / servicing steps.
/// Returns `(warnings, blocking_reason)` separating routine advisory notices from high-risk guards.
pub fn evaluate_pending_reboot_guard(
    pending_reboot: bool,
    has_high_risk_os_ops: bool,
    ignore_pending_reboot: bool,
) -> (Vec<String>, Option<String>) {
    if !pending_reboot {
        return (Vec::new(), None);
    }
    if ignore_pending_reboot {
        return (
            vec![
                "OS reports pending reboot; proceeding due to --ignore-pending-reboot.".to_owned(),
            ],
            None,
        );
    }
    if has_high_risk_os_ops {
        return (
            Vec::new(),
            Some(
                "OS reports pending reboot (CBS / Windows Update / PendingFileRenameOperations); reboot before running high-risk servicing operations or pass --ignore-pending-reboot".to_owned(),
            ),
        );
    }
    (
        vec!["OS reports pending reboot (CBS / Windows Update / PendingFileRenameOperations); reboot recommended after deployment.".to_owned()],
        None,
    )
}

pub fn resolve_git_short_rev(repo_root: Option<&Path>) -> String {
    let Some(root) = repo_root else {
        return "standalone".to_owned();
    };
    hidden_command(catalog::EXE_GIT)
        .args(["-C"])
        .arg(root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

pub fn detect_target_toolchain() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        if cfg!(target_env = "msvc") {
            "stable-aarch64-pc-windows-msvc"
        } else {
            "stable-aarch64-pc-windows-gnu"
        }
    } else if cfg!(target_env = "msvc") {
        "stable-x86_64-pc-windows-msvc"
    } else {
        "stable-x86_64-pc-windows-gnu"
    }
}

#[derive(Serialize)]
struct BuildManifestSemVer {
    major: u64,
    minor: u64,
    patch: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BuildManifest {
    schema: u32,
    version: String,
    semver: BuildManifestSemVer,
    built_at: String,
    git_commit: String,
    toolchain: &'static str,
    zero_test: bool,
    files: BTreeMap<String, Value>,
}

pub fn build_manifest_value(
    version: SemVer3,
    repo_root: Option<&Path>,
    manifest_files: BTreeMap<String, Value>,
) -> Value {
    maint_core::to_json_value(BuildManifest {
        schema: 3,
        version: version.to_string(),
        semver: BuildManifestSemVer {
            major: version.major,
            minor: version.minor,
            patch: version.patch,
        },
        built_at: maint_core::now_iso_utc(),
        git_commit: resolve_git_short_rev(repo_root),
        toolchain: detect_target_toolchain(),
        zero_test: true,
        files: manifest_files,
    })
    .unwrap_or(Value::Null)
}

pub(super) fn detect_resident_daemons(
    target_home: &Path,
    net_profile: &maint_core::config::NetworkProfileCfg,
) -> bool {
    discover_resident_daemons(target_home, net_profile).any_alive()
}

#[doc(hidden)]
pub fn binaries_differ_from_target(
    stage_shas: &BTreeMap<String, String>,
    target_home: &Path,
) -> bool {
    let bin_dir = target_home.join(catalog::REL_BIN_DIR);
    for b in catalog::CORE_BINARIES {
        let tb = bin_dir.join(b);
        if !tb.is_file() {
            return true;
        }
        let Ok((target_sha, _)) = sha256_hex_file(&tb) else {
            return true;
        };
        if stage_shas.get(*b) != Some(&target_sha) {
            return true;
        }
    }
    false
}
