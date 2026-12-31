//! Non-Windows portable facades for Windows-specific admin/elevation/COM modules (`deploy`, `tasks`,
//! `uac_worker`, `verify`) so `maint-ops` and `maint-cli` compile and pass Clippy/tests
//! cleanly on Linux, POSIX, and future custom Rust OSes while preserving full Windows API parity.

mod deploy_tasks;

pub use deploy_tasks::{deploy, tasks};

use maint_core::error::MaintError;

fn unsupported_err(feature: &str) -> MaintError {
    MaintError::InvalidConfig(format!(
        "{feature} requires a native Windows platform adapter (active platform: `{}`)",
        maint_core::platform_ports().identity.id
    ))
}

pub mod uac_worker {
    use super::unsupported_err;
    use maint_core::error::Result;
    use serde::{Deserialize, Serialize};
    use std::path::Path;

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct GitCommitSpec {
        #[serde(rename = "repoDir")]
        pub repo_dir: String,
        pub message: String,
        #[serde(rename = "addAll")]
        pub add_all: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct SyncPair {
        pub src: String,
        pub dst: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct UacPlan {
        pub schema: u32,
        #[serde(rename = "opId")]
        pub op_id: String,
        #[serde(rename = "mainDir")]
        pub main_dir: String,
        #[serde(rename = "outDirOverride", default)]
        pub out_dir_override: Option<String>,
        #[serde(rename = "sysTemp")]
        pub sys_temp: bool,
        #[serde(rename = "winUpdate")]
        pub win_update: bool,
        #[serde(rename = "nvidiaCache")]
        pub nvidia_cache: bool,
        #[serde(rename = "removeTasks")]
        pub remove_tasks: Vec<String>,
        #[serde(rename = "disableTasks")]
        pub disable_tasks: Vec<String>,
        #[serde(rename = "uninstallMsiCodes")]
        pub uninstall_msi_codes: Vec<String>,
        #[serde(rename = "pruneDeadHklm")]
        pub prune_dead_hklm: Vec<String>,
        #[serde(rename = "vssCheck")]
        pub vss_check: bool,
        #[serde(rename = "optimizeDevDriveDefender")]
        pub optimize_dev_drive_defender: bool,
        #[serde(rename = "extraExclusions")]
        pub extra_exclusions: Vec<String>,
        #[serde(rename = "tuneMemoryAgent")]
        pub tune_memory_agent: bool,
        #[serde(rename = "systemHygiene")]
        pub system_hygiene: bool,
        #[serde(rename = "vhdxPaths")]
        pub vhdx_paths: Vec<String>,
        #[serde(rename = "proxyHardening")]
        pub proxy_hardening: bool,
        #[serde(rename = "syncPairs")]
        pub sync_pairs: Vec<SyncPair>,
        #[serde(rename = "removeFiles")]
        pub remove_files: Vec<String>,
        #[serde(rename = "removeDirs")]
        pub remove_dirs: Vec<String>,
        #[serde(rename = "restartDaemons")]
        pub restart_daemons: bool,
        #[serde(rename = "notifyHotReload")]
        pub notify_hot_reload: bool,
        #[serde(rename = "backupDir", default)]
        pub backup_dir: Option<String>,
        #[serde(rename = "rollbackKeepGenerations", default)]
        pub rollback_keep_generations: usize,
        #[serde(rename = "isRollback", default)]
        pub is_rollback: bool,
        #[serde(rename = "installTasks")]
        pub install_tasks: bool,
        #[serde(rename = "installElevatedTasks")]
        pub install_elevated_tasks: bool,
        #[serde(rename = "installDigestTask", default)]
        pub install_digest_task: bool,
        #[serde(rename = "manualLogNote")]
        pub manual_log_note: Option<String>,
        #[serde(rename = "gitCommits")]
        pub git_commits: Vec<GitCommitSpec>,
        #[serde(rename = "dismComponentCleanup")]
        pub dism_component_cleanup: bool,
        #[serde(rename = "removeStaleDrivers")]
        pub remove_stale_drivers: Vec<String>,
        #[serde(rename = "quarantineOrphanMsi")]
        pub quarantine_orphan_msi: Vec<String>,
        #[serde(rename = "enableLongPaths")]
        pub enable_long_paths: bool,
        #[serde(rename = "ignorePendingReboot")]
        pub ignore_pending_reboot: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct UacDoneReport {
        pub ok: bool,
        #[serde(rename = "opId")]
        pub op_id: String,
        pub executed: Vec<String>,
        pub errors: Vec<String>,
        #[serde(rename = "reclaimedMb")]
        pub reclaimed_mb: f64,
        #[serde(rename = "finishedAt")]
        pub finished_at: String,
    }

    pub fn run_uac_worker(_plan_path: &Path) -> Result<UacDoneReport> {
        Err(unsupported_err("uac-worker"))
    }

    pub fn launch_uac_batch(_plan_path: &Path, _timeout_sec: u32) -> Result<UacDoneReport> {
        Err(unsupported_err("uac-batch"))
    }
}

pub mod verify {
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    #[derive(Debug, Clone)]
    pub struct VerifyProdOpts {
        pub main_dir: PathBuf,
        pub out_dir_override: Option<PathBuf>,
        pub expect_daemons: bool,
        pub expect_network_proxy: bool,
        pub verify_signatures: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct VerifyProdReport {
        pub ok: bool,
        pub home: String,
        pub asserts: usize,
        #[serde(rename = "logsBytes")]
        pub logs_bytes: usize,
        pub errors: Vec<String>,
    }

    pub fn run_verify_prod(opts: &VerifyProdOpts) -> anyhow::Result<VerifyProdReport> {
        Ok(VerifyProdReport {
            ok: false,
            home: opts.main_dir.display().to_string(),
            asserts: 0,
            logs_bytes: 0,
            errors: vec![format!(
                "verify-prod PE32+ verification requires Windows (active platform: `{}`)",
                maint_core::platform_ports().identity.id
            )],
        })
    }
}
