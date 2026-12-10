mod releases;
mod rollback;
mod stage;
mod uac_exec;

use crate::agent_ops::discover_resident_daemons;
use crate::ops_verify::VerifyProdReport;
use crate::uac_worker::{GitCommitSpec, UacDoneReport, UacPlan};
use maint_core::config::catalog;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::read_json_no_bom;
use maint_core::{find_repo_root_near, sha256_hex_file, MaintError, SemVer3, TempSandboxDir};
use maint_win32::hidden_command;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) use releases::{run_releases_list, run_releases_show};
pub(crate) use rollback::run_deploy_rollback;
#[cfg(feature = "dev-ops")]
use stage::maybe_run_predeploy_bench;
#[cfg(feature = "dev-ops")]
pub(crate) use stage::verify_clean_prod_binary_surface;
use stage::{
    append_deploy_ledger_to_sync, resolve_deploy_source_bin_dir, stage_and_verify_binaries,
    stage_docs_configs_and_ledger, DeployLedgerSyncInput, StageDocsConfigsInput,
};
use uac_exec::{
    execute_staged_uac_plan, is_dir_writable_probe, record_deploy_audit,
    run_verify_prod_out_of_process,
};

#[derive(Debug, Clone, Default)]
pub(crate) struct DeployOpts {
    pub source_bin_dir: Option<PathBuf>,
    pub from_archive: Option<PathBuf>,
    pub from_release: Option<String>,
    pub target_home: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub site_overlay_dir: Option<PathBuf>,
    pub git_commit_msg: Option<String>,
    pub include_devmem_bridge: bool,
    pub optimize_dev_drive_defender: bool,
    pub install_tasks: bool,
    pub include_elevated_tasks: bool,
    pub with_statistics: bool,
    pub without_statistics: bool,
    #[cfg(feature = "dev-ops")]
    pub run_bench: bool,
    pub rollback: bool,
    pub rollback_gen: Option<String>,
    pub force_restart_daemons: bool,
    pub no_auto_rollback: bool,
    pub ignore_pending_reboot: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DeployReport {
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
pub(crate) fn evaluate_pending_reboot_guard(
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

pub(crate) fn resolve_git_short_rev(repo_root: Option<&Path>) -> String {
    let Some(root) = repo_root else {
        return "standalone".to_owned();
    };
    hidden_command("git.exe")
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

pub(crate) fn detect_target_toolchain() -> &'static str {
    if cfg!(target_env = "msvc") {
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

pub(crate) fn build_manifest_value(
    version: SemVer3,
    repo_root: Option<&Path>,
    manifest_files: BTreeMap<String, Value>,
) -> Value {
    serde_json::to_value(BuildManifest {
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

fn binaries_differ_from_target(stage_shas: &BTreeMap<String, String>, target_home: &Path) -> bool {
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

/// Native single-bundle zero-test, zero-debug deployer replacing `deploy-prod.ps1`.
pub(crate) fn run_deploy(opts: &DeployOpts) -> anyhow::Result<DeployReport> {
    if opts.rollback || opts.rollback_gen.is_some() {
        return run_deploy_rollback(
            &opts.target_home,
            opts.out_dir_override.as_deref(),
            opts.rollback_gen.as_deref(),
            opts.dry_run,
        );
    }
    let os_ready = maint_win32::query_os_readiness_telemetry();
    let (mut deploy_warnings, _) =
        evaluate_pending_reboot_guard(os_ready.pending_reboot, false, opts.ignore_pending_reboot);

    let v14_mig = if opts.target_home.join(catalog::REL_POLICY_JSON).is_file() {
        crate::ops_config_migrate::prepare_v14_migration(&opts.target_home)?
    } else {
        crate::ops_config_migrate::prepare_v14_migration(&opts.target_home)
            .ok()
            .filter(|m| m.migration_needed)
            .unwrap_or_else(|| crate::ops_config_migrate::PreparedV14Migration {
                migration_needed: false,
                effective_policy: maint_core::Policy::default(),
                effective_network: maint_core::config::NetworkConfig::default(),
                writes: Vec::new(),
                removals: Vec::new(),
                retired_keys: Vec::new(),
                catalog_overrides_populated: false,
                warnings: Vec::new(),
            })
    };
    let (pol_cfg, net_cfg) = if v14_mig.migration_needed {
        (
            std::sync::Arc::new(v14_mig.effective_policy.clone()),
            std::sync::Arc::new(v14_mig.effective_network.clone()),
        )
    } else {
        let cfg_snap = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(&opts.target_home)
            .ok();
        (
            cfg_snap
                .as_ref()
                .map(|s| s.policy.clone())
                .unwrap_or_default(),
            cfg_snap
                .as_ref()
                .map(|s| s.network.clone())
                .unwrap_or_default(),
        )
    };

    let (source_bin_dir, _archive_stage_td) = resolve_deploy_source_bin_dir(opts, &pol_cfg)?;
    let src_maint = source_bin_dir.join(catalog::BIN_MAINT_EXE);

    let stage_td = TempSandboxDir::create(catalog::TEMP_STAGE_PREFIX)?;
    let stage_dir = stage_td.path();
    let stage_bin = stage_dir.join(catalog::REL_BIN_DIR);
    let stage_cfg = stage_dir.join(catalog::REL_CONFIG_DIR);
    let stage_doc = stage_dir.join(catalog::REL_DOCS_DIR);
    let stage_releases = stage_dir.join(catalog::REL_RELEASES_DIR);
    fs::create_dir_all(&stage_bin)?;
    fs::create_dir_all(&stage_cfg)?;
    fs::create_dir_all(&stage_doc)?;
    fs::create_dir_all(&stage_releases)?;

    let (maint_ver, staged_bins) =
        stage_and_verify_binaries(&source_bin_dir, &stage_bin, catalog::CORE_BINARIES)?;
    #[cfg(feature = "dev-ops")]
    maybe_run_predeploy_bench(opts, &src_maint, &pol_cfg)?;

    let stamp = maint_core::utc_compact_iso_stamp();
    let op_id = format!("deploy-{stamp}");
    let prev_deployed_version =
        read_json_no_bom::<Value>(&opts.target_home.join(catalog::REL_BUILD_MANIFEST))
            .ok()
            .and_then(|v| {
                v.get("version")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });

    let repo_root = find_repo_root_near(&source_bin_dir);
    let (mut payloads, source_git_commit) = stage_docs_configs_and_ledger(
        StageDocsConfigsInput {
            opts,
            source_bin_dir: &source_bin_dir,
            stage_dir,
            repo_root: repo_root.as_deref(),
            maint_ver,
            staged_bins,
            op_id: &op_id,
            prev_deployed_version: prev_deployed_version.as_deref(),
            v14_mig: v14_mig.migration_needed.then_some(&v14_mig),
        },
        &mut deploy_warnings,
    )?;

    let has_resident_daemons = detect_resident_daemons(&opts.target_home, &net_cfg.profile);
    let binaries_changed =
        binaries_differ_from_target(&payloads.artifact_sha256s, &opts.target_home);
    let need_restart = has_resident_daemons
        && (binaries_changed
            || v14_mig.migration_needed
            || opts.force_restart_daemons
            || !pol_cfg.deploy_pipeline.skip_daemon_restart_on_config_only);
    let notify_hot_reload = has_resident_daemons && !need_restart;
    let effective_install_tasks = opts.install_tasks
        || (binaries_changed && pol_cfg.deploy_pipeline.reconcile_tasks_on_binary_upgrade);
    let effective_elevated_tasks =
        opts.include_elevated_tasks || (effective_install_tasks && net_cfg.profile.enabled);
    let mut git_commits = Vec::new();
    if opts.target_home.join(".git").exists() {
        if let Some(ref msg) = opts.git_commit_msg {
            if !msg.trim().is_empty() {
                git_commits.push(GitCommitSpec {
                    repo_dir: opts.target_home.display().to_string(),
                    message: msg.clone(),
                    add_all: true,
                });
            }
        }
    }

    append_deploy_ledger_to_sync(
        DeployLedgerSyncInput {
            opts,
            stage_releases: &stage_releases,
            op_id: &op_id,
            prev_deployed_version: prev_deployed_version.clone(),
            maint_ver,
            source_git_commit,
            need_restart,
            artifact_sha256s: payloads.artifact_sha256s,
        },
        &mut payloads.sync_pairs,
    )?;

    let backup_dir_opt = if opts.target_home.join(catalog::REL_BIN_DIR).is_dir()
        && pol_cfg.deploy_pipeline.resolved_rollback_keep_generations() > 0
    {
        Some(
            opts.target_home
                .join(catalog::REL_LAST_GOOD_BACKUP)
                .display()
                .to_string(),
        )
    } else {
        None
    };

    let plan = UacPlan {
        schema: 2,
        op_id: op_id.clone(),
        main_dir: opts.target_home.display().to_string(),
        out_dir_override: opts
            .out_dir_override
            .as_ref()
            .map(|p| p.display().to_string()),
        optimize_dev_drive_defender: opts.optimize_dev_drive_defender,
        restart_daemons: need_restart,
        notify_hot_reload,
        backup_dir: backup_dir_opt,
        rollback_keep_generations: pol_cfg.deploy_pipeline.resolved_rollback_keep_generations(),
        is_rollback: false,
        install_tasks: effective_install_tasks,
        install_elevated_tasks: effective_elevated_tasks,
        install_digest_task: opts.with_statistics && !opts.without_statistics,
        sync_pairs: payloads.sync_pairs,
        remove_files: payloads.remove_files,
        remove_dirs: payloads.remove_dirs,
        git_commits,
        ..Default::default()
    };

    if opts.dry_run {
        return Ok(DeployReport {
            ok: true,
            dry_run: true,
            target_home: opts.target_home.display().to_string(),
            source_bin_dir: source_bin_dir.display().to_string(),
            hot_reloaded: notify_hot_reload,
            rolled_back: false,
            plan,
            uac: None,
            verify: None,
            warnings: deploy_warnings,
        });
    }

    let eff_out_dir =
        resolve_out_dir_from_home(&opts.target_home, opts.out_dir_override.as_deref());
    if binaries_changed {
        deploy_warnings
            .extend(maint_sessions::usage_ledger::checkpoint_canonical_wal_stores(&eff_out_dir));
    }
    if v14_mig.migration_needed {
        if let Ok((Some(bak_dir), bak_files)) =
            crate::ops_config_migrate::snapshot_pre_v14_configs(&opts.target_home, &eff_out_dir)
        {
            deploy_warnings.push(format!(
                "Snapshotted {} pre-v1.4 config file(s) to {}",
                bak_files.len(),
                bak_dir
            ));
        }
    }

    let needs_uac = plan.restart_daemons
        || plan.optimize_dev_drive_defender
        || !plan.git_commits.is_empty()
        || (plan.install_tasks && plan.install_elevated_tasks)
        || !is_dir_writable_probe(&opts.target_home);
    let timeout_sec = pol_cfg.deploy_pipeline.resolved_uac_timeout_sec();
    let shadow_hint = pol_cfg
        .deploy_pipeline
        .use_shadow_uac_worker
        .then_some(src_maint.as_path());
    let uac_res = execute_staged_uac_plan(
        &plan,
        "maint_uac_deploy",
        &stamp,
        needs_uac,
        timeout_sec,
        shadow_hint,
    );

    let can_auto_rollback = !opts.no_auto_rollback
        && pol_cfg.deploy_pipeline.auto_rollback_on_verify_fail
        && opts
            .target_home
            .join(catalog::REL_LAST_GOOD_BACKUP)
            .join(catalog::REL_BIN_DIR)
            .join("maint.exe")
            .is_file();

    let uac = match uac_res {
        Ok(u) if u.ok => u,
        Ok(u) => {
            let err_msg = u.errors.join("; ");
            let rb_ok = can_auto_rollback
                && run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                )
                .is_ok();
            record_deploy_audit(
                &opts.target_home,
                opts.out_dir_override.as_deref(),
                &json!({
                    "schema": 1,
                    "ts": maint_core::now_iso_utc(),
                    "opId": op_id,
                    "action": "deploy_uac_error",
                    "version": maint_ver.to_string(),
                    "rolledBack": rb_ok,
                    "errors": err_msg,
                }),
            );
            return Err(MaintError::ExternalCommand {
                cmd: "uac-batch(deploy)".to_owned(),
                exit_code: 1,
                stderr: format!("{err_msg} (autoRollback={rb_ok})"),
            }
            .into());
        }
        Err(e) => {
            if can_auto_rollback {
                let _ = run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                );
            }
            return Err(e);
        }
    };

    let deployed_maint = opts
        .target_home
        .join(catalog::REL_BIN_DIR)
        .join("maint.exe");
    match hidden_command(&deployed_maint)
        .args(["--home"])
        .arg(&opts.target_home)
        .args(["schema", "audit"])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let stderr_s = String::from_utf8_lossy(&o.stderr).trim().to_owned();
            let rb_ok = can_auto_rollback
                && run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                )
                .is_ok();
            return Err(MaintError::ExternalCommand {
                cmd: format!("{} schema audit", deployed_maint.display()),
                exit_code: o.status.code().unwrap_or(-1),
                stderr: format!("{stderr_s} (autoRollback={rb_ok})"),
            }
            .into());
        }
        Err(e) => {
            if can_auto_rollback {
                let _ = run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                );
            }
            return Err(MaintError::Io(e).into());
        }
    }

    let snap_after = maint_core::config_plane::global_config_plane_pool()
        .force_reload(&opts.target_home)
        .ok();
    let pol_after = snap_after
        .as_ref()
        .map(|s| s.policy.clone())
        .unwrap_or_default();
    let net_after = snap_after
        .as_ref()
        .map(|s| s.network.clone())
        .unwrap_or_default();
    let verify = run_verify_prod_out_of_process(
        &deployed_maint,
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        has_resident_daemons,
        has_resident_daemons && net_after.profile.enabled,
    )?;

    let mut rolled_back = false;
    if !verify.ok
        && !opts.no_auto_rollback
        && pol_after.deploy_pipeline.auto_rollback_on_verify_fail
        && opts
            .target_home
            .join(catalog::REL_LAST_GOOD_BACKUP)
            .join(catalog::REL_BIN_DIR)
            .join("maint.exe")
            .is_file()
        && run_deploy_rollback(
            &opts.target_home,
            opts.out_dir_override.as_deref(),
            None,
            false,
        )
        .is_ok()
    {
        rolled_back = true;
    }

    record_deploy_audit(
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        &json!({
            "schema": 1,
            "ts": maint_core::now_iso_utc(),
            "opId": op_id,
            "action": if notify_hot_reload { "l1_hot_reload" } else { "l2_deploy" },
            "version": maint_ver.to_string(),
            "previousDeployedVersion": prev_deployed_version,
            "targetHome": opts.target_home.display().to_string(),
            "hotReloaded": notify_hot_reload,
            "rolledBack": rolled_back,
            "verifyOk": verify.ok,
            "verifyAsserts": verify.asserts,
            "verifyErrors": verify.errors,
        }),
    );

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: opts.target_home.display().to_string(),
        source_bin_dir: source_bin_dir.display().to_string(),
        hot_reloaded: notify_hot_reload,
        rolled_back,
        plan,
        uac: Some(uac),
        verify: Some(verify),
        warnings: deploy_warnings,
    })
}

pub(crate) fn resolve_repo_root() -> anyhow::Result<PathBuf> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::sync::write_atomic_utf8;
    use rollback::collect_backup_sync_pairs;

    #[test]
    fn binaries_differ_detects_matching_and_changed_files() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_sha_diff")?;
        let bin_dir = td.path().join(catalog::REL_BIN_DIR);
        fs::create_dir_all(&bin_dir)?;
        let mut shas = BTreeMap::new();
        for b in catalog::CORE_BINARIES {
            let fp = bin_dir.join(b);
            write_atomic_utf8(&fp, &format!("payload-{b}"))?;
            let (sha, _) = sha256_hex_file(&fp)?;
            shas.insert((*b).to_owned(), sha);
        }
        anyhow::ensure!(!binaries_differ_from_target(&shas, td.path()));
        write_atomic_utf8(&bin_dir.join("maintd-user.exe"), "changed-payload")?;
        anyhow::ensure!(binaries_differ_from_target(&shas, td.path()));
        Ok(())
    }

    #[test]
    fn collect_backup_sync_pairs_maps_relative_files() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_backup_pairs")?;
        let home = td.path().join("home");
        let last_good = home.join(catalog::REL_LAST_GOOD_BACKUP);
        fs::create_dir_all(last_good.join("bin"))?;
        fs::create_dir_all(last_good.join("config"))?;
        write_atomic_utf8(&last_good.join("bin").join("maint.exe"), "v1")?;
        write_atomic_utf8(&last_good.join("config").join("policy.json"), "{}")?;
        let mut pairs = Vec::new();
        collect_backup_sync_pairs(&last_good, &last_good, &home, &mut pairs)?;
        anyhow::ensure!(pairs.len() == 2);
        anyhow::ensure!(pairs
            .iter()
            .any(|p| p.dst == home.join("bin").join("maint.exe").display().to_string()));
        anyhow::ensure!(pairs.iter().any(|p| p.dst
            == home
                .join("config")
                .join("policy.json")
                .display()
                .to_string()));
        Ok(())
    }

    #[test]
    fn check_no_pdbs_ignores_cargo_build_scratch_and_blocks_stage_pdbs() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_pdb_guard")?;
        let cargo_rel = td.path().join("target_release");
        fs::create_dir_all(cargo_rel.join("deps"))?;
        fs::create_dir_all(cargo_rel.join(r"build\anyhow\out"))?;
        write_atomic_utf8(
            &cargo_rel.join(r"build\anyhow\out\build_script_build.pdb"),
            "ok",
        )?;
        maint_win32::check_no_pdbs_in(&cargo_rel, true)?;

        write_atomic_utf8(&cargo_rel.join("maint.pdb"), "bad")?;
        anyhow::ensure!(maint_win32::check_no_pdbs_in(&cargo_rel, true).is_err());

        let dist_bin = td.path().join("dist_bin");
        fs::create_dir_all(dist_bin.join("build"))?;
        write_atomic_utf8(&dist_bin.join(r"build\leak.pdb"), "bad")?;
        anyhow::ensure!(maint_win32::check_no_pdbs_in(&dist_bin, true).is_err());
        Ok(())
    }

    #[test]
    fn canonical_daemon_bin_name_handles_hot_swap_old_sync_suffix() {
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-sys.exe"),
            Some("maintd-sys.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-user.exe.38804.old-sync"),
            Some("maintd-user.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-sys.exe.38804.old-sync"),
            Some("maintd-sys.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maint.exe"),
            None
        );
    }

    #[test]
    fn pending_reboot_guard_separates_advisory_warning_from_high_risk_block() {
        let (w_clear, b_clear) = evaluate_pending_reboot_guard(false, true, false);
        assert!(w_clear.is_empty() && b_clear.is_none());

        let (w_routine, b_routine) = evaluate_pending_reboot_guard(true, false, false);
        assert_eq!(w_routine.len(), 1);
        assert!(b_routine.is_none());

        let (w_high, b_high) = evaluate_pending_reboot_guard(true, true, false);
        assert!(w_high.is_empty());
        assert!(b_high.is_some());

        let (w_ovr, b_ovr) = evaluate_pending_reboot_guard(true, true, true);
        assert_eq!(w_ovr.len(), 1);
        assert!(b_ovr.is_none());
    }
}
