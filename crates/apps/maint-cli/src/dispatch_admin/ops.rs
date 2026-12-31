use crate::args::{DohCmd, NetStacksCmd, UacBatchCliArgs};
use crate::protocol::{CliOutputFormat, print_value};
use maint_core::AccessTier;
use maint_core::config::{NetworkConfig, Policy};
use maint_core::sync::write_atomic_utf8;
use maint_ops::net_stacks::{
    remove_network_stack_spec, run_net_stacks_diff, run_net_stacks_env,
    run_net_stacks_rollback_gen, run_net_stacks_status, run_net_stacks_sync,
    upsert_network_stack_spec,
};
use maint_ops::services::{
    DohServiceAction, HostOpsRuntime, RemediateService, parse_volume_scan_backend,
    remediate_api::dedup::{DedupExecutionMode, DedupOpts},
    run_doh_service_action, run_token_ledger_sync,
};
use maint_ops::uac_worker::{self, GitCommitSpec, UacPlan};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

#[inline(never)]
pub(super) fn dispatch_net_stacks_cmd(
    action: NetStacksCmd,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let snap = maint_core::config_plane::global_config_plane_pool().snapshot_for(main_dir)?;
    let policy = &snap.policy;
    let net_cfg = &snap.network;
    let rep = match action {
        NetStacksCmd::Status => run_net_stacks_status(main_dir, out_dir, net_cfg)?,
        NetStacksCmd::Register {
            spec_json,
            spec_file,
            user_scope,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::MaintError::InvalidConfig(
                    "net-stacks register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let spec: maint_core::network_stacks::NetworkStackSpec =
                maint_core::from_json_bytes(raw.as_bytes())?;
            upsert_network_stack_spec(
                main_dir,
                out_dir,
                policy,
                net_cfg,
                spec,
                user_scope,
                g_dry || !g_approve,
            )?
        }
        NetStacksCmd::Remove { id, user_scope } => remove_network_stack_spec(
            main_dir,
            out_dir,
            policy,
            net_cfg,
            &id,
            user_scope,
            g_dry || !g_approve,
        )?,
        NetStacksCmd::Sync { rollback } => run_net_stacks_sync(
            main_dir, out_dir, policy, net_cfg, g_dry, g_approve, rollback,
        )?,
        NetStacksCmd::Diff => run_net_stacks_diff(main_dir, out_dir, net_cfg)?,
        NetStacksCmd::Rollback {
            snapshot_generation,
        } => run_net_stacks_rollback_gen(
            main_dir,
            out_dir,
            policy,
            net_cfg,
            snapshot_generation,
            g_dry,
            g_approve,
        )?,
        NetStacksCmd::Env { id } => run_net_stacks_env(main_dir, out_dir, net_cfg, &id)?,
    };
    if !g_quiet {
        print_value(&rep, out_fmt)?;
    }
    Ok(if rep.ok { 0 } else { 10 })
}

#[inline(never)]
pub(super) fn dispatch_doh_cmd(
    action: DohCmd,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&NetworkConfig>,
    g_fmt: Option<CliOutputFormat>,
    out_fmt: Option<CliOutputFormat>,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let svc_act = match action {
        DohCmd::Check { setup_dir } => DohServiceAction::Check { setup_dir },
        DohCmd::Ensure { setup_dir } => DohServiceAction::Ensure {
            setup_dir,
            quiet: g_quiet,
        },
        DohCmd::Apply {
            server,
            secondary,
            template,
            setup_dir,
        } => DohServiceAction::Apply {
            server,
            secondary,
            template,
            setup_dir,
        },
        DohCmd::Restore { full, setup_dir } => DohServiceAction::Restore {
            full,
            quiet: g_quiet,
            setup_dir,
        },
        DohCmd::Nudge { setup_dir } => DohServiceAction::Nudge {
            quiet: g_quiet,
            setup_dir,
        },
        DohCmd::Status { setup_dir } => DohServiceAction::Status { setup_dir },
    };
    let res = run_doh_service_action(svc_act, main_dir, out_dir, net_opt)?;
    if let Some(payload) = res.payload {
        let fmt = if res.compact_default {
            Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl))
        } else {
            out_fmt
        };
        print_value(&payload, fmt)?;
    }
    Ok(res.exit_code)
}

#[inline(never)]
pub(super) fn dispatch_token_ledger_cmd(
    csv: Option<PathBuf>,
    full_sync: bool,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    let rep = run_token_ledger_sync(csv, full_sync, main_dir, out_dir, g_dry, g_approve)?;
    print_value(&rep, out_fmt)?;
    Ok(0)
}

#[inline(never)]
pub(super) fn dispatch_uac_batch_cmd(
    args: UacBatchCliArgs,
    main_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
) -> anyhow::Result<i32> {
    let UacBatchCliArgs {
        plan,
        timeout_sec,
        sys_temp,
        win_update,
        nvidia_cache,
        vss_check,
        vhdx_path,
        remove_tasks,
        uninstall_msi_codes,
        prune_dead_hklm,
        optimize_dev_drive_defender,
        tune_memory_agent,
        system_hygiene,
        proxy_hardening,
        enable_long_paths,
        git_commit_msg,
        manual_log_note,
    } = args;
    let resolved_timeout = timeout_sec.unwrap_or_else(|| {
        maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map_or(
                maint_core::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
                |s| s.policy.deploy_pipeline.resolved_uac_timeout_sec(),
            )
    });
    if let Some(plan_path) = plan {
        if g_dry {
            let val: Value = maint_core::sync::read_json_no_bom(&plan_path)?;
            print_value(&val, out_fmt)?;
            return Ok(0);
        }
        let done = uac_worker::launch_uac_batch(&plan_path, resolved_timeout)?;
        print_value(&done, out_fmt)?;
        Ok(if done.ok { 0 } else { 1 })
    } else {
        let stamp = maint_core::utc_compact_iso_stamp();
        let mut git_commits = Vec::new();
        if let Some(msg) = git_commit_msg.filter(|m| !m.trim().is_empty()) {
            git_commits.push(GitCommitSpec {
                repo_dir: main_dir.display().to_string(),
                message: msg,
                add_all: true,
            });
        }
        let built = UacPlan {
            schema: 2,
            op_id: format!("uac-{stamp}"),
            main_dir: main_dir.display().to_string(),
            sys_temp,
            win_update,
            nvidia_cache,
            remove_tasks,
            uninstall_msi_codes,
            prune_dead_hklm,
            vss_check,
            optimize_dev_drive_defender,
            tune_memory_agent,
            system_hygiene,
            vhdx_paths: vhdx_path,
            proxy_hardening,
            enable_long_paths,
            manual_log_note,
            git_commits,
            ..Default::default()
        };
        if g_dry {
            print_value(&built, out_fmt)?;
            return Ok(0);
        }
        let tmp_plan = std::env::temp_dir().join(format!("maint_uac_plan_{stamp}.json"));
        write_atomic_utf8(
            &tmp_plan,
            &format!("{}\n", maint_core::to_pretty_json(&built)?),
        )?;
        let res = uac_worker::launch_uac_batch(&tmp_plan, resolved_timeout);
        let _ = fs::remove_file(&tmp_plan);
        let _ = fs::remove_file(tmp_plan.with_extension("done"));
        let done = res?;
        print_value(&done, out_fmt)?;
        Ok(if done.ok { 0 } else { 1 })
    }
}

pub(super) struct DedupDispatchOpts<'a> {
    pub path: Option<PathBuf>,
    pub min_kb: u64,
    pub refs_clone: bool,
    pub ntfs_hardlink: bool,
    pub mode: String,
    pub ignore_hw_guard: bool,
    pub scan_backend: String,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub pol: Policy,
    pub out_fmt: Option<CliOutputFormat>,
    pub g_stream: bool,
    pub g_dry: bool,
    pub g_approve: bool,
    pub g_quiet: bool,
}

pub(super) fn dispatch_dedup_cmd(opts: DedupDispatchOpts<'_>) -> anyhow::Result<i32> {
    let DedupDispatchOpts {
        path,
        min_kb,
        refs_clone,
        ntfs_hardlink,
        mode,
        ignore_hw_guard,
        scan_backend,
        main_dir,
        out_dir,
        pol,
        out_fmt,
        g_stream,
        g_dry,
        g_approve,
        g_quiet,
    } = opts;
    let exec_mode = if ntfs_hardlink {
        DedupExecutionMode::NtfsImmutableHardlink
    } else if refs_clone {
        DedupExecutionMode::RefsClone
    } else {
        match mode.trim().to_ascii_lowercase().as_str() {
            "dry_run" => DedupExecutionMode::DryRun,
            "refs_clone" => DedupExecutionMode::RefsClone,
            "ntfs_immutable_hardlink" => DedupExecutionMode::NtfsImmutableHardlink,
            "auto" | "auto_by_volume" => DedupExecutionMode::AutoByVolume,
            other => {
                return Err(maint_core::MaintError::InvalidConfig(format!(
                    "invalid --mode `{other}` (expected auto, auto_by_volume, dry_run, refs_clone, ntfs_immutable_hardlink)"
                ))
                .into());
            }
        }
    };
    let has_mut_intent = refs_clone || ntfs_hardlink || exec_mode != DedupExecutionMode::DryRun;
    let eff_dry = g_dry || !g_approve || !has_mut_intent;
    let scan_root = path
        .or_else(|| pol.resolved_dev_drive())
        .unwrap_or_else(|| main_dir.to_owned());
    let backend = parse_volume_scan_backend(&scan_backend);
    let dedup_opts = DedupOpts {
        root: scan_root,
        min_kb,
        refs_clone: exec_mode == DedupExecutionMode::RefsClone,
        execution_mode: if eff_dry {
            DedupExecutionMode::DryRun
        } else {
            exec_mode
        },
        dry_run: eff_dry,
        ignore_hw_guard,
        out_dir: Some(out_dir.to_path_buf()),
        cache_dir: Some(maint_core::OutPaths::new(out_dir).state_dir()),
        scan_backend: backend,
        max_groups_reported: 50,
    };
    let exp = maint_core::ExposurePolicy {
        tier: if eff_dry {
            AccessTier::ReadOnly
        } else {
            AccessTier::ReversibleLocal
        },
        dry_run: eff_dry,
        approve: g_approve,
        ..Default::default()
    };
    if g_stream && !g_quiet {
        let stdout = std::io::stdout();
        let mut sink =
            maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id("dedup"));
        let mut exec_ctx =
            maint_core::ExecutionContext::enter(None, None, None, exp, Some(&mut sink));
        let _rep = HostOpsRuntime.run_dedup(&mut exec_ctx, &pol, &dedup_opts)?;
        drop(exec_ctx);
        let _ = sink.flush();
    } else {
        let mut exec_ctx = maint_core::ExecutionContext::enter(None, None, None, exp, None);
        let rep = HostOpsRuntime.run_dedup(&mut exec_ctx, &pol, &dedup_opts)?;
        print_value(&rep, out_fmt)?;
    }
    Ok(0)
}
