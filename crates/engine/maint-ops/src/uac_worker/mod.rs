#[doc(hidden)]
pub mod fs_ops;
#[doc(hidden)]
pub mod git_ops;
mod plan;
mod remove_guard;
mod sync_backup;
#[doc(hidden)]
pub mod sys_ops;

pub use git_ops::GitCommitSpec;
pub use plan::{SyncPair, UacDoneReport, UacPlan, write_early_failure_done};

use self::fs_ops::{
    ReclaimAccumulator, execute_elevated_cache_cleanup, execute_scoped_removals,
    quarantine_orphaned_msi_files, wait_stop_resident_daemons,
};
use self::sync_backup::{
    SyncPlanState, UacFinalizeCtx, apply_manual_note_and_git, apply_tasks_and_restart,
    record_uac_ledger_and_done, sync_plan_files_and_reload,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{NetworkConfig, Policy, expand_env_vars};
use maint_core::discovery::resolve_maint_home;
use maint_core::error::{MaintError, Result};
use maint_core::logging::new_op_id;
use maint_core::sync::read_json_no_bom;
use maint_observe::storage_reclaim::ReclaimLedgerItem;
use maint_win32::doh::apply_proxy_hardening_with;
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::sys_info::shell_execute_elevated;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use sys_ops::{apply_system_tuning, apply_task_and_msi_actions, compact_plan_vhdx};

/// Execute allowlisted elevated plan (`maint.exe uac-worker --plan <json>`). Requires Administrator token.
pub fn run_uac_worker(plan_path: &Path) -> Result<UacDoneReport> {
    if !is_current_process_admin() {
        return Err(MaintError::RequiresAdmin { op: "uac-worker" });
    }
    let res = execute_uac_plan_inner(plan_path);
    if let Err(ref err) = res {
        let _ = write_early_failure_done(plan_path, err);
    }
    res
}

fn is_safe_uac_op_id(id: &str) -> bool {
    maint_core::is_safe_op_id(id)
}

pub fn execute_uac_plan_inner(plan_path: &Path) -> Result<UacDoneReport> {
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
    let policy_local_path = maint_core::HomePaths::new(&main_dir).policy_local();
    let staged_policy_src = plan
        .sync_pairs
        .iter()
        .find(|p| Path::new(&p.dst) == policy_path)
        .map(|p| PathBuf::from(&p.src));
    let staged_local_src = plan
        .sync_pairs
        .iter()
        .find(|p| Path::new(&p.dst) == policy_local_path)
        .map(|p| PathBuf::from(&p.src));
    let active_auth_policy: Option<Policy> = if policy_path.is_file() {
        maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(&main_dir)
            .ok()
            .map(|s| (*s.policy).clone())
    } else {
        None
    };
    let (mut policy, mut network) = if staged_policy_src.is_some() || staged_local_src.is_some() {
        // Cross-major upgrades stage replacement policy files in sync_pairs; validate the incoming
        // policy instead of failing on the older on-disk file before sync runs.
        let base_src = staged_policy_src
            .as_deref()
            .filter(|p| p.is_file())
            .unwrap_or(&policy_path);
        let local_src = staged_local_src
            .as_deref()
            .filter(|p| p.is_file())
            .unwrap_or(&policy_local_path);
        let pol = if base_src.is_file() {
            let mut root: serde_json::Value = maint_core::sync::read_json_no_bom(base_src)?;
            if let Some(overlay) = maint_core::config::read_optional_overlay(local_src)? {
                maint_core::config::merge_json_overlay(&mut root, overlay);
            }
            maint_core::from_json_value::<Policy>(root)?
        } else {
            Policy::default()
        };
        let net = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(&main_dir)
            .map(|s| (*s.network).clone())
            .unwrap_or_default();
        (pol, net)
    } else if policy_path.is_file() {
        let snap = maint_core::config_plane::global_config_plane_pool().snapshot_for(&main_dir)?;
        ((*snap.policy).clone(), (*snap.network).clone())
    } else if !plan.sync_pairs.is_empty() {
        (Policy::default(), NetworkConfig::default())
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "missing policy.json for uac-worker at {}",
            policy_path.display()
        )));
    };
    // Always authorize the UAC batch against the currently active on-disk policy when present
    // so an incoming staged policy.json cannot self-authorize relaxed safelists/protections.
    let auth_policy = active_auth_policy.as_ref().unwrap_or(&policy);
    let has_destructive_pre_sync = plan.sys_temp
        || plan.win_update
        || plan.nvidia_cache
        || !plan.quarantine_orphan_msi.is_empty()
        || !plan.remove_files.is_empty()
        || !plan.remove_dirs.is_empty()
        || plan.dism_component_cleanup
        || !plan.remove_stale_drivers.is_empty();
    if has_destructive_pre_sync {
        auth_policy.require_mutation_safelist()?;
    }
    let mut uac_targets: Vec<PathBuf> = Vec::new();
    for p in &plan.remove_files {
        uac_targets.push(PathBuf::from(expand_env_vars(p)));
    }
    for p in &plan.remove_dirs {
        uac_targets.push(PathBuf::from(expand_env_vars(p)));
    }
    let out_for_gov = plan
        .out_dir_override
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| maint_core::resolve_out_dir_from_home(&main_dir, None));
    let _uac_receipt = authorize_ops_mutation_with_policy_req(
        auth_policy,
        Some(&out_for_gov),
        OpsMutationGateReq {
            ctx: None,
            action_name: "uac.execute_batch",
            required_tier: AccessTier::ElevatedBatch,
            approve: true,
            target_paths: &uac_targets,
            requires_safelist: has_destructive_pre_sync,
        },
    )?;
    let has_high_risk_servicing =
        plan.dism_component_cleanup || !plan.remove_stale_drivers.is_empty();
    if has_high_risk_servicing && !plan.ignore_pending_reboot {
        let ready = maint_win32::query_os_readiness_telemetry();
        let (_, blocker) = crate::deploy::evaluate_pending_reboot_guard(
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
    let mut items: Vec<ReclaimLedgerItem> = Vec::new();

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
    Ok(maint_core::from_json_bytes::<UacDoneReport>(
        raw.as_bytes(),
    )?)
}

/// Launch single-UAC `maint.exe uac-worker` cleanly via `ShellExecuteExW(runas)`.
pub fn launch_uac_batch(plan_path: &Path, timeout_sec: u32) -> Result<UacDoneReport> {
    launch_uac_batch_with_worker(plan_path, timeout_sec, None)
}
