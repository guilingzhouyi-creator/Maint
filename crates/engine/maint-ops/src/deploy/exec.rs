use super::finish::{FinishDeployCtx, finish_deploy_execution};
use super::rollback::run_deploy_rollback;
use super::stage::{resolve_deploy_source_bin_dir, stage_and_verify_binaries};
use super::stage_docs::{StageDocsConfigsInput, stage_docs_configs_and_ledger};
use super::stage_overlays::{DeployLedgerSyncInput, append_deploy_ledger_to_sync};
use super::{
    DeployOpts, DeployReport, binaries_differ_from_target, detect_resident_daemons,
    evaluate_pending_reboot_guard,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use crate::uac_worker::{GitCommitSpec, UacPlan};
use maint_core::AccessTier;
use maint_core::config::catalog;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::read_json_no_bom;
use maint_core::{TempStageDir, find_git_repo_root_in_ancestors};
use serde_json::Value;
use std::fs;

/// Native single-bundle zero-test, zero-debug deployer replacing `deploy-prod.ps1`.
pub fn run_deploy(opts: &DeployOpts) -> anyhow::Result<DeployReport> {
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

    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(&opts.target_home)
        .ok();
    let (pol_cfg, net_cfg) = (
        cfg_snap
            .as_ref()
            .map(|s| s.policy.clone())
            .unwrap_or_default(),
        cfg_snap
            .as_ref()
            .map(|s| s.network.clone())
            .unwrap_or_default(),
    );
    if !opts.dry_run {
        let out_dir = opts
            .out_dir_override
            .clone()
            .unwrap_or_else(|| resolve_out_dir_from_home(&opts.target_home, None));
        let _receipt = authorize_ops_mutation_with_policy_req(
            &pol_cfg,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "deploy.apply",
                required_tier: AccessTier::ElevatedSystem,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }

    let (source_bin_dir, _archive_stage_td) = resolve_deploy_source_bin_dir(opts, &pol_cfg)?;
    let src_maint = source_bin_dir.join(catalog::BIN_MAINT_EXE);

    let stage_td = TempStageDir::create(catalog::TEMP_STAGE_PREFIX)?;
    let stage_dir = stage_td.path();
    let stage_bin = stage_dir.join(catalog::REL_BIN_DIR);
    let stage_cfg = stage_dir.join(catalog::REL_CONFIG_DIR);
    let stage_doc = stage_dir.join(catalog::REL_DOCS_DIR);
    let stage_releases = stage_dir.join(catalog::REL_RELEASES_DIR);
    fs::create_dir_all(&stage_bin)?;
    fs::create_dir_all(&stage_cfg)?;
    fs::create_dir_all(&stage_doc)?;
    fs::create_dir_all(&stage_releases)?;

    let (maint_ver, staged_bins) = stage_and_verify_binaries(
        &source_bin_dir,
        &stage_bin,
        catalog::CORE_BINARIES,
        pol_cfg.runtime_pools.resolved_deploy_hash_threads(),
    )?;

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

    let repo_root = find_git_repo_root_in_ancestors(&source_bin_dir);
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
        },
        &mut deploy_warnings,
    )?;

    let has_resident_daemons = detect_resident_daemons(&opts.target_home, &net_cfg.profile);
    let binaries_changed =
        binaries_differ_from_target(&payloads.artifact_sha256s, &opts.target_home);
    let need_restart = has_resident_daemons
        && (binaries_changed
            || opts.force_restart_daemons
            || !pol_cfg.deploy_pipeline.skip_daemon_restart_on_config_only);
    let notify_hot_reload = has_resident_daemons && !need_restart;
    let effective_install_tasks = opts.install_tasks
        || (binaries_changed && pol_cfg.deploy_pipeline.reconcile_tasks_on_binary_upgrade);
    let effective_elevated_tasks =
        opts.include_elevated_tasks || (effective_install_tasks && net_cfg.profile.enabled);
    let mut git_commits = Vec::new();
    if opts.target_home.join(".git").exists()
        && let Some(ref msg) = opts.git_commit_msg
        && !msg.trim().is_empty()
    {
        git_commits.push(GitCommitSpec {
            repo_dir: opts.target_home.display().to_string(),
            message: msg.clone(),
            add_all: true,
        });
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

    finish_deploy_execution(FinishDeployCtx {
        opts,
        pol_cfg: &pol_cfg,
        source_bin_dir: &source_bin_dir,
        src_maint: &src_maint,
        op_id,
        stamp,
        maint_ver,
        prev_deployed_version,
        has_resident_daemons,
        binaries_changed,
        notify_hot_reload,
        plan,
        deploy_warnings,
    })
}
