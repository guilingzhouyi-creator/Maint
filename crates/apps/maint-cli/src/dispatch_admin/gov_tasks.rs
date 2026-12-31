use crate::args::{GovCmd, ManualCmd, TasksCmd};
use crate::protocol::{CliOutputFormat, print_value};
use maint_core::AccessTier;
use maint_ops::manual::{run_manual_archive, run_manual_log, run_manual_snapshot};
use maint_ops::services::{ControlPlaneService, HostOpsRuntime, resolve_gov_profile_input};
use maint_ops::tasks::{
    TaskControlOp, run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
};
use std::path::Path;

#[inline(never)]
pub(super) fn dispatch_gov_cmd(
    action: GovCmd,
    main_dir: &Path,
    out_dir: &Path,
    output_format: Option<CliOutputFormat>,
    global_dry_run: bool,
    global_approve: bool,
    global_quiet: bool,
) -> anyhow::Result<i32> {
    let effective_dry_run = global_dry_run || !global_approve;
    let is_readonly = matches!(
        action,
        GovCmd::Presets | GovCmd::Inspect | GovCmd::ExportCedar | GovCmd::PlanApply { .. }
    );
    let mut exec_ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: if is_readonly || effective_dry_run {
                AccessTier::ReadOnly
            } else {
                AccessTier::ReversibleLocal
            },
            dry_run: is_readonly || effective_dry_run,
            approve: !is_readonly && global_approve,
            ..Default::default()
        },
        None,
    );
    let response_value = match action {
        GovCmd::Presets => HostOpsRuntime.gov_presets(&mut exec_ctx)?,
        GovCmd::Inspect => HostOpsRuntime.gov_inspect(&mut exec_ctx, main_dir, out_dir)?,
        GovCmd::ExportCedar => HostOpsRuntime.gov_export_cedar(&mut exec_ctx, main_dir, out_dir)?,
        GovCmd::PlanApply {
            preset,
            profile_file,
            profile_json,
            precondition_etag,
        } => {
            let candidate = resolve_gov_profile_input(
                preset.as_deref(),
                profile_file.as_deref(),
                profile_json.as_deref(),
            )?;
            HostOpsRuntime.gov_plan_apply(
                &mut exec_ctx,
                main_dir,
                out_dir,
                &candidate,
                precondition_etag.as_deref(),
            )?
        }
        GovCmd::Apply {
            preset,
            profile_file,
            profile_json,
            precondition_etag,
        } => {
            let candidate = resolve_gov_profile_input(
                preset.as_deref(),
                profile_file.as_deref(),
                profile_json.as_deref(),
            )?;
            HostOpsRuntime.gov_apply(
                &mut exec_ctx,
                main_dir,
                out_dir,
                &candidate,
                precondition_etag.as_deref(),
            )?
        }
        GovCmd::Rollback {
            snapshot_generation,
        } => HostOpsRuntime.gov_rollback(&mut exec_ctx, main_dir, out_dir, snapshot_generation)?,
        GovCmd::RepairLedger => {
            let mut repair_ctx = maint_core::ExecutionContext::enter(
                None,
                None,
                None,
                maint_core::ExposurePolicy {
                    tier: if effective_dry_run {
                        AccessTier::ReadOnly
                    } else {
                        AccessTier::ElevatedSystem
                    },
                    dry_run: effective_dry_run,
                    approve: global_approve,
                    ..Default::default()
                },
                None,
            );
            let rep = maint_ops::services::repair_governance_ledger_with_ctx(
                &repair_ctx,
                main_dir,
                out_dir,
                repair_ctx.exposure.dry_run,
                repair_ctx.exposure.approve,
            )?;
            let _ = &mut repair_ctx;
            maint_core::to_json_value(rep)?
        }
    };
    if !global_quiet {
        print_value(&response_value, output_format)?;
    }
    Ok(0)
}

#[inline(never)]
pub(super) fn dispatch_tasks_cmd(
    action: TasksCmd,
    main_dir: &Path,
    pol: maint_core::config::Policy,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    let rep = match action {
        TasksCmd::Status {
            target,
            include_elevated,
            include_digest_task,
        } => run_tasks_status_filtered(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            target.as_deref(),
        )?,
        TasksCmd::Install {
            include_elevated,
            include_digest_task,
        } => run_tasks_install_with_opts(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            g_dry,
        )?,
        TasksCmd::Uninstall {
            include_elevated,
            include_digest_task,
        } => run_tasks_uninstall_with_opts(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            g_dry,
        )?,
        TasksCmd::Register {
            spec_json,
            spec_file,
            register_elevation,
            user_scope,
            optional,
            owner,
            log_component,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                std::fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::error::MaintError::InvalidConfig(
                    "tasks register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let mut spec: maint_core::config::ScheduledTaskTemplateSpec =
                maint_core::from_json_bytes(raw.as_bytes())?;
            if optional {
                spec.optional = true;
            }
            if let Some(o) = owner {
                spec.owner = o;
            }
            if let Some(lc) = log_component {
                spec.log_component = lc;
            }
            run_task_register_scoped(
                main_dir,
                None,
                &pol,
                spec,
                register_elevation,
                user_scope,
                g_dry || !g_approve,
            )?
        }
        TasksCmd::Unregister {
            target,
            remove_config,
            user_scope,
        } => run_task_unregister_scoped(
            main_dir,
            None,
            &pol,
            &target,
            remove_config,
            user_scope,
            g_dry || !g_approve,
        )?,
        TasksCmd::Run { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Run, g_dry)?
        }
        TasksCmd::Stop { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Stop, g_dry)?
        }
        TasksCmd::Enable { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Enable, g_dry)?
        }
        TasksCmd::Disable { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Disable, g_dry)?
        }
    };
    print_value(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

#[inline(never)]
pub(super) fn dispatch_manual_cmd(
    kind: ManualCmd,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let val = match kind {
        ManualCmd::Log {
            agent,
            sections,
            reclaim,
            note,
        } => {
            let eff_agent = agent.unwrap_or_else(|| {
                maint_core::cached_agent_catalog(main_dir)
                    .ok()
                    .and_then(|cat| cat.adapters.first().map(|a| a.label.clone()))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Agent".to_owned())
            });
            run_manual_log(
                main_dir,
                out_dir,
                &eff_agent,
                &sections,
                &reclaim,
                &note,
                g_approve && !g_dry,
            )?
        }
        ManualCmd::Snapshot => run_manual_snapshot(main_dir, out_dir, g_approve && !g_dry)?,
        ManualCmd::Archive { keep_latest } => {
            run_manual_archive(main_dir, out_dir, keep_latest, g_approve && !g_dry)?
        }
    };
    if !g_quiet {
        print_value(&val, out_fmt)?;
    }
    Ok(0)
}
