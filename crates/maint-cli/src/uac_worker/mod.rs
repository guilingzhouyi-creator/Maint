mod fs_ops;
mod git_ops;
mod sys_ops;
#[cfg(test)]
mod tests;

pub use git_ops::GitCommitSpec;

use chrono::Utc;
use fs_ops::{
    ensure_start_resident_daemons, execute_elevated_cache_cleanup, execute_scoped_removals,
    quarantine_orphaned_msi_files, sync_file_pair_with_purgatory, wait_stop_resident_daemons,
    ReclaimAccumulator,
};
use git_ops::execute_git_commit;
use maint_analytics::gc::{
    build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent, GcLedgerItem,
};
use maint_core::config::{expand_env_vars, NetworkConfig, Policy};
use maint_core::discovery::resolve_maint_home;
use maint_core::error::{MaintError, Result};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_win32::doh::apply_proxy_hardening_with;
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use maint_win32::memory_pdh::round_n;
use maint_win32::os_env::{is_current_process_admin, write_maint_event};
use maint_win32::sys_info::shell_execute_elevated;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use sys_ops::{apply_system_tuning, apply_task_and_msi_actions, compact_plan_vhdx};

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

/// Execute allowlisted elevated plan (`maint.exe uac-worker --plan <json>`). Requires Administrator token.
pub fn run_uac_worker(plan_path: &Path) -> Result<UacDoneReport> {
    if !is_current_process_admin() {
        return Err(MaintError::RequiresAdmin { op: "uac-worker" });
    }
    execute_uac_plan_inner(plan_path)
}

fn is_safe_uac_op_id(id: &str) -> bool {
    maint_core::is_safe_op_id(id)
}

pub(crate) fn execute_uac_plan_inner(plan_path: &Path) -> Result<UacDoneReport> {
    let plan: UacPlan = read_json_no_bom(plan_path)?;
    let trimmed_op = plan.op_id.trim();
    if !trimmed_op.is_empty() && !is_safe_uac_op_id(trimmed_op) {
        return Err(MaintError::InvalidConfig(format!(
            "unsafe uac opId `{}`",
            plan.op_id
        )));
    }
    let main_dir = if plan.main_dir.trim().is_empty() {
        resolve_maint_home(None, std::env::current_exe().ok().as_deref()).main_dir
    } else {
        PathBuf::from(&plan.main_dir)
    };
    let policy_path = maint_core::HomePaths::new(&main_dir).policy();
    let (mut policy, mut network) = if policy_path.is_file() {
        let snap = maint_core::config_plane::global_config_plane_pool().snapshot_for(&main_dir)?;
        ((*snap.policy).clone(), (*snap.network).clone())
    } else if !plan.sync_pairs.is_empty() {
        // Fresh bootstrap deploy where `policy.json` is being materialized by `sync_pairs`.
        (Policy::default(), NetworkConfig::default())
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "missing policy.json for uac-worker at {}",
            policy_path.display()
        )));
    };
    let has_destructive_pre_sync = plan.sys_temp
        || plan.win_update
        || plan.nvidia_cache
        || !plan.quarantine_orphan_msi.is_empty();
    if has_destructive_pre_sync {
        policy.require_mutation_safelist()?;
    }
    let has_high_risk_servicing =
        plan.dism_component_cleanup || !plan.remove_stale_drivers.is_empty();
    if has_high_risk_servicing && !plan.ignore_pending_reboot {
        let ready = maint_win32::query_os_readiness_telemetry();
        let (_, blocker) = crate::ops_deploy::evaluate_pending_reboot_guard(
            ready.pending_reboot,
            true,
            plan.ignore_pending_reboot,
        );
        if let Some(msg) = blocker {
            return Err(MaintError::InvalidConfig(msg));
        }
    }
    let out_override = plan
        .out_dir_override
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(expand_env_vars(s)));
    let mut out_dir = out_override
        .clone()
        .unwrap_or_else(|| policy.resolved_output_dir());
    let op_id = if trimmed_op.is_empty() {
        new_op_id("uac")
    } else {
        trimmed_op.to_owned()
    };

    let sys_drv = policy.resolved_system_drive();
    let sys_key = sys_drv.trim_end_matches(':').to_owned();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let c_before = query_drive_free_gb(&sys_drv);
    let r_before = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let mut executed = Vec::new();
    let mut errors = Vec::new();
    let mut tot_mb = 0.0_f64;
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut items: Vec<GcLedgerItem> = Vec::new();

    {
        let mut reclaim = ReclaimAccumulator {
            sys_key: &sys_key,
            tot_mb: &mut tot_mb,
            by_drive: &mut by_drive,
            by_cat: &mut by_cat,
            items: &mut items,
        };
        execute_elevated_cache_cleanup(&plan, &policy, &mut reclaim, &mut executed);
        quarantine_orphaned_msi_files(
            &plan,
            &out_dir,
            &op_id,
            &mut reclaim,
            &mut executed,
            &mut errors,
        );
        apply_task_and_msi_actions(&plan, &out_dir, &mut executed, &mut errors);
        apply_system_tuning(&plan, &policy, &out_dir, &mut executed, &mut errors);
        compact_plan_vhdx(
            &plan,
            &policy,
            &out_dir,
            &mut reclaim,
            &mut executed,
            &mut errors,
        );
    }

    if plan.proxy_hardening {
        match apply_proxy_hardening_with(&network.profile) {
            Ok(msgs) => executed.push(format!("ProxyHardening:{}", msgs.join(","))),
            Err(e) => errors.push(format!("ProxyHardening failed: {e}")),
        }
    }

    if plan.restart_daemons {
        let sup_task_opt = network
            .profile
            .enabled
            .then_some(network.profile.resolved_supervisor_task_name());
        wait_stop_resident_daemons(
            &main_dir.join(maint_core::config::catalog::REL_BIN_DIR),
            &out_dir,
            &policy,
            &network.profile,
            policy.daemon_schedule.resolved_user_daemon_task_name(),
            sup_task_opt,
        );
    }

    sync_plan_files_and_reload(
        &plan,
        &main_dir,
        out_override.as_deref(),
        &mut SyncPlanState {
            policy: &mut policy,
            network: &mut network,
            out_dir: &mut out_dir,
            executed: &mut executed,
            errors: &mut errors,
        },
    );

    if !plan.remove_files.is_empty() || !plan.remove_dirs.is_empty() {
        policy.require_mutation_safelist()?;
        execute_scoped_removals(
            &main_dir,
            &policy,
            &plan.remove_files,
            &plan.remove_dirs,
            &mut executed,
            &mut errors,
        );
    }

    apply_tasks_and_restart(
        &plan,
        &main_dir,
        &policy,
        &network,
        &mut executed,
        &mut errors,
    );
    if plan.notify_hot_reload {
        match maint_win32::trigger_daemon_reload_and_verify(&main_dir, &out_dir) {
            Ok(rep) => {
                let ok = rep
                    .get("ok")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                executed.push(format!("HotReload:verified={ok}"));
                if !ok {
                    let msg = rep
                        .get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(serde_json::Value::as_str)
                                .collect::<Vec<_>>()
                                .join("; ")
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "daemon hot-reload verification failed".to_owned());
                    errors.push(format!("HotReload verify failed: {msg}"));
                }
            }
            Err(e) => errors.push(format!("HotReload verify failed: {e}")),
        }
    }
    apply_manual_note_and_git(&plan, &main_dir, &policy, &mut executed, &mut errors);

    record_uac_ledger_and_done(UacFinalizeCtx {
        plan_path,
        main_dir: &main_dir,
        out_dir: &out_dir,
        op_id: &op_id,
        sys_drv: &sys_drv,
        dev_drv_opt: dev_drv_opt.as_deref(),
        c_before,
        r_before,
        tot_mb,
        by_drive,
        by_cat,
        items,
        executed,
        errors,
    })
}

fn copy_dir_recursive_plain(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let p = ent.path();
        let target = dst.join(ent.file_name());
        if ent.file_type()?.is_dir() {
            copy_dir_recursive_plain(&p, &target)?;
        } else if ent.file_type()?.is_file() {
            fs::copy(&p, &target)?;
        }
    }
    Ok(())
}

fn is_ledger_append_only_rel(rel: &Path) -> bool {
    let s = rel
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    s == maint_core::config::catalog::REL_DEPLOYMENT_LEDGER.to_ascii_lowercase()
        || s == r"releases\readme.md"
}

fn rotate_last_good_into_generations(
    bdir: &Path,
    main_dir: &Path,
    keep_gens: usize,
) -> Option<String> {
    let cur_maint = bdir
        .join(maint_core::config::catalog::REL_BIN_DIR)
        .join(maint_core::config::catalog::BIN_MAINT_EXE);
    if !cur_maint.is_file() {
        return None;
    }
    let live_maint = main_dir
        .join(maint_core::config::catalog::REL_BIN_DIR)
        .join(maint_core::config::catalog::BIN_MAINT_EXE);
    let snap_sha = maint_core::sha256_hex_file(&cur_maint).ok().map(|x| x.0);
    let live_sha = maint_core::sha256_hex_file(&live_maint).ok().map(|x| x.0);
    // When redeploying the exact same binary hash already occupying `last-good`, keep existing `last-good`
    // only if we already saved the prior generation; archiving always preserves distinct binaries.
    let gens_root = main_dir.join(maint_core::config::catalog::REL_DEPLOY_GENERATIONS_DIR);
    let snap_ver = read_json_no_bom::<serde_json::Value>(
        &bdir.join(maint_core::config::catalog::REL_BUILD_MANIFEST),
    )
    .ok()
    .and_then(|v| {
        v.get("version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    })
    .unwrap_or_else(|| "unknown".to_owned());
    let stamp = maint_core::utc_compact_iso_stamp();
    let gen_name = format!("{stamp}-v{snap_ver}");
    let gen_dir = gens_root.join(&gen_name);

    let duplicate_latest = fs::read_dir(&gens_root)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .any(|e| {
            let p = e
                .path()
                .join(maint_core::config::catalog::REL_BIN_DIR)
                .join(maint_core::config::catalog::BIN_MAINT_EXE);
            snap_sha.is_some() && maint_core::sha256_hex_file(&p).ok().map(|x| x.0) == snap_sha
        });

    let archived = if keep_gens > 1 && (!duplicate_latest || snap_sha != live_sha) {
        if copy_dir_recursive_plain(bdir, &gen_dir).is_ok() {
            Some(gen_name)
        } else {
            None
        }
    } else {
        None
    };

    if let Ok(rd) = fs::read_dir(&gens_root) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect();
        dirs.sort();
        let excess = dirs.len().saturating_sub(keep_gens);
        for stale in dirs.into_iter().take(excess) {
            let _ = fs::remove_dir_all(stale);
        }
    }
    archived
}

struct SyncPlanState<'a> {
    policy: &'a mut Policy,
    network: &'a mut NetworkConfig,
    out_dir: &'a mut PathBuf,
    executed: &'a mut Vec<String>,
    errors: &'a mut Vec<String>,
}

fn sync_plan_files_and_reload(
    plan: &UacPlan,
    main_dir: &Path,
    out_override: Option<&Path>,
    st: &mut SyncPlanState<'_>,
) {
    let SyncPlanState {
        policy,
        network,
        out_dir,
        executed,
        errors,
    } = st;
    let purgatory_dir = main_dir.join(maint_core::config::catalog::REL_PURGATORY_BACKUP);
    let backup_root = plan
        .backup_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref bdir) = backup_root {
        if !plan.is_rollback {
            let keep_gens = if plan.rollback_keep_generations > 0 {
                plan.rollback_keep_generations
            } else {
                policy.deploy_pipeline.resolved_rollback_keep_generations()
            };
            if let Some(gen_name) = rotate_last_good_into_generations(bdir, main_dir, keep_gens) {
                executed.push(format!("BackupGenerationArchived:{gen_name}"));
            }
            if bdir.is_dir() {
                let _ = fs::remove_dir_all(bdir);
            }
        }
        let _ = fs::create_dir_all(bdir);
        for sp in &plan.sync_pairs {
            let dst = PathBuf::from(expand_env_vars(&sp.dst));
            if dst.is_file() {
                if let Ok(rel) = dst.strip_prefix(main_dir) {
                    if is_ledger_append_only_rel(rel) {
                        continue;
                    }
                    let bdst = bdir.join(rel);
                    if let Some(par) = bdst.parent() {
                        let _ = fs::create_dir_all(par);
                    }
                    let _ = fs::copy(&dst, &bdst);
                }
            }
        }
        let meta = serde_json::json!({
            "opId": plan.op_id,
            "capturedAtUtc": maint_core::now_iso_utc(),
            "mainDir": main_dir.display().to_string(),
        });
        let _ = write_atomic_utf8(
            &bdir.join(maint_core::config::catalog::FILE_ROLLBACK_META_JSON),
            &format!("{meta}\n"),
        );
        executed.push(format!("BackupSnapshot:{}", bdir.display()));
    }
    for sp in &plan.sync_pairs {
        let src = PathBuf::from(expand_env_vars(&sp.src));
        let dst = PathBuf::from(expand_env_vars(&sp.dst));
        match sync_file_pair_with_purgatory(&src, &dst, Some(&purgatory_dir)) {
            Ok(()) => executed.push(format!("Sync:{}->{}", src.display(), dst.display())),
            Err(e) => errors.push(format!(
                "Sync failed {}->{}: {e}",
                src.display(),
                dst.display()
            )),
        }
    }
    let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
        &purgatory_dir,
        std::time::Duration::from_secs(1),
    );
    if !plan.sync_pairs.is_empty() {
        if let Ok(reloaded) =
            maint_core::config_plane::global_config_plane_pool().force_reload(main_dir)
        {
            **policy = (*reloaded.policy).clone();
            **network = (*reloaded.network).clone();
            **out_dir = out_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| policy.resolved_output_dir());
        }
    }
}

fn apply_tasks_and_restart(
    plan: &UacPlan,
    main_dir: &Path,
    policy: &Policy,
    network: &NetworkConfig,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if plan.install_tasks {
        match crate::ops_tasks::run_tasks_install_with_opts(
            main_dir,
            policy,
            plan.install_elevated_tasks,
            plan.install_digest_task,
            false,
        ) {
            Ok(tr) => {
                for r in tr.registered {
                    executed.push(format!("InstallTask:{r}"));
                }
                for s in tr.skipped {
                    executed.push(format!("SkipTask:{s}"));
                }
                for e in tr.errors {
                    errors.push(format!("InstallTask:{e}"));
                }
            }
            Err(e) => errors.push(format!("InstallTasks failed: {e}")),
        }
    }
    if plan.restart_daemons {
        let sup_task_opt = network
            .profile
            .enabled
            .then_some(network.profile.resolved_supervisor_task_name());
        ensure_start_resident_daemons(
            executed,
            policy,
            policy.daemon_schedule.resolved_user_daemon_task_name(),
            sup_task_opt,
        );
    }
}

fn apply_manual_note_and_git(
    plan: &UacPlan,
    main_dir: &Path,
    policy: &Policy,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if let Some(ref note) = plan.manual_log_note {
        let man = PathBuf::from(expand_env_vars(&policy.manual_path));
        if man.is_file() && !note.trim().is_empty() {
            match fs::read(&man) {
                Ok(raw) => match maint_core::validate_utf8_no_bom_nl(&raw) {
                    Ok((cur, _)) => {
                        let stamp = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                        let trimmed = note.trim();
                        let line = if trimmed.starts_with("[v") || trimmed.starts_with("[maint|") {
                            trimmed.to_owned()
                        } else {
                            format!("[maint|{stamp}] {trimmed}")
                        };
                        match maint_core::append_manual_history_line(cur, &line)
                            .and_then(|updated| write_atomic_utf8(&man, &updated))
                        {
                            Ok(()) => executed.push("ManualLog:appended".to_owned()),
                            Err(e) => errors.push(format!("ManualLog write failed: {e}")),
                        }
                    }
                    Err(e) => errors.push(format!("ManualLog invalid UTF-8/BOM: {e}")),
                },
                Err(e) => errors.push(format!("ManualLog read failed: {e}")),
            }
        }
    }
    for gc in &plan.git_commits {
        match execute_git_commit(gc, main_dir, policy) {
            Ok(Some(msg)) => executed.push(msg),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
    }
}

struct UacFinalizeCtx<'a> {
    plan_path: &'a Path,
    main_dir: &'a Path,
    out_dir: &'a Path,
    op_id: &'a str,
    sys_drv: &'a str,
    dev_drv_opt: Option<&'a str>,
    c_before: Option<f64>,
    r_before: Option<f64>,
    tot_mb: f64,
    by_drive: BTreeMap<String, f64>,
    by_cat: BTreeMap<String, f64>,
    items: Vec<GcLedgerItem>,
    executed: Vec<String>,
    errors: Vec<String>,
}

fn record_uac_ledger_and_done(ctx: UacFinalizeCtx<'_>) -> Result<UacDoneReport> {
    let UacFinalizeCtx {
        plan_path,
        main_dir,
        out_dir,
        op_id,
        sys_drv,
        dev_drv_opt,
        c_before,
        r_before,
        tot_mb,
        by_drive,
        by_cat,
        items,
        executed,
        errors,
    } = ctx;
    let c_after = query_drive_free_gb(sys_drv);
    let r_after = dev_drv_opt.and_then(query_drive_free_gb);
    if tot_mb >= 0.1 {
        let _ = write_maint_gc_event(
            out_dir,
            main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("uac|{op_id}"),
                ts: maint_core::now_iso_utc(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "uac".to_owned(),
                mode: "ELEVATED".to_owned(),
                op_id: op_id.to_owned(),
                log_ref: r"logs\maintenance.jsonl".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                system_free_before_gb: c_before,
                system_free_after_gb: c_after,
                dev_free_before_gb: r_before,
                dev_free_after_gb: r_after,
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(out_dir, main_dir, false);
    }

    let summary_msg = format!(
        "uac-worker op={op_id} ok={} exec={} errs={} reclaimed={}MB",
        errors.is_empty(),
        executed.len(),
        errors.len(),
        round_n(tot_mb, 1)
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "uac-worker",
        event: "uac_done",
        message: &summary_msg,
        level: if errors.is_empty() {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id,
        data: None,
    });

    let done = UacDoneReport {
        ok: errors.is_empty(),
        op_id: op_id.to_owned(),
        executed,
        errors,
        reclaimed_mb: round_n(tot_mb, 2),
        finished_at: maint_core::now_iso_utc(),
    };
    let done_path = plan_path.with_extension("done");
    write_atomic_utf8(&done_path, &maint_core::to_pretty_json(&done)?)?;
    Ok(done)
}

struct ShadowExeGuard(Option<PathBuf>);
impl Drop for ShadowExeGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// Launch single-UAC `maint.exe uac-worker` with optional shadow worker isolation to avoid self-locking `bin\maint.exe`.
pub fn launch_uac_batch_with_worker(
    plan_path: &Path,
    timeout_sec: u32,
    shadow_worker_hint: Option<&Path>,
) -> Result<UacDoneReport> {
    let cur_exe = std::env::current_exe()?;
    let abs_plan = std::path::absolute(plan_path)?;
    let plan: UacPlan = read_json_no_bom(&abs_plan)?;

    let cur_norm = maint_core::config::normalize_win_path(&cur_exe).to_ascii_lowercase();
    let targets_self = plan.sync_pairs.iter().any(|sp| {
        maint_core::config::normalize_win_path(Path::new(&expand_env_vars(&sp.dst)))
            .to_ascii_lowercase()
            == cur_norm
    });

    let mut _shadow_guard = ShadowExeGuard(None);
    let worker_exe = if targets_self {
        let src_worker = shadow_worker_hint
            .filter(|p| p.is_file())
            .unwrap_or(&cur_exe);
        let shadow = std::env::temp_dir().join(format!(
            "{}_{}.exe",
            maint_core::config::catalog::TEMP_UAC_SHADOW_PREFIX,
            new_op_id("shd")
        ));
        if fs::copy(src_worker, &shadow).is_ok() {
            _shadow_guard = ShadowExeGuard(Some(shadow.clone()));
            shadow
        } else {
            cur_exe
        }
    } else {
        cur_exe
    };

    if is_current_process_admin() {
        return run_uac_worker(&abs_plan);
    }
    let done_path = abs_plan.with_extension("done");
    let _ = fs::remove_file(&done_path);
    let args = format!("uac-worker --plan \"{}\"", abs_plan.display());
    let exit = shell_execute_elevated(&worker_exe, &args, timeout_sec.saturating_mul(1000))?;
    if !done_path.is_file() {
        return Err(MaintError::Win32 {
            api: "ShellExecuteExW",
            code: exit as u32,
            detail: format!("uac-worker exited code={exit} without .done file"),
        });
    }
    let raw = fs::read_to_string(&done_path)?;
    Ok(serde_json::from_str::<UacDoneReport>(&raw)?)
}

/// Launch single-UAC `maint.exe uac-worker` cleanly via `ShellExecuteExW(runas)`.
pub fn launch_uac_batch(plan_path: &Path, timeout_sec: u32) -> Result<UacDoneReport> {
    launch_uac_batch_with_worker(plan_path, timeout_sec, None)
}
