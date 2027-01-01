mod config;
mod gov_tasks;
mod ops;

pub use config::parse_config_json_value;

use crate::args::{Cmd, ReleasesCmd};
use crate::dispatch_agent::resolve_setup_dir;
use crate::protocol::{CliOutputFormat, effective_output_format, print_value};
use config::dispatch_config_cmd;
use gov_tasks::{dispatch_gov_cmd, dispatch_manual_cmd, dispatch_tasks_cmd};
use maint_core::discovery::MaintHomeResolution;
use maint_ops::deploy::{DeployOpts, run_deploy, run_releases_list, run_releases_show};
use maint_ops::services::{HostOpsRuntime, ObserveService, run_harden_service};
use maint_ops::uac_worker;
use maint_ops::verify::{VerifyProdOpts, run_verify_prod};
use ops::{
    DedupDispatchOpts, dispatch_dedup_cmd, dispatch_doh_cmd, dispatch_net_stacks_cmd,
    dispatch_token_ledger_cmd, dispatch_uac_batch_cmd,
};
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
use std::path::{Path, PathBuf};

pub(crate) struct AdminDispatchCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub home_res: &'a MaintHomeResolution,
    pub g_fmt: Option<CliOutputFormat>,
    pub g_agent: bool,
    pub g_stream: bool,
    pub g_dry: bool,
    pub g_approve: bool,
    pub g_quiet: bool,
}

pub(crate) fn dispatch_admin_cmd(cmd: Cmd, ctx: AdminDispatchCtx<'_>) -> anyhow::Result<i32> {
    let AdminDispatchCtx {
        main_dir,
        out_dir,
        out_dir_override,
        home_res,
        g_fmt,
        g_agent,
        g_stream,
        g_dry,
        g_approve,
        g_quiet,
    } = ctx;
    let out_fmt = effective_output_format(g_fmt, g_agent);
    let _ = home_res;
    let cfg_snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let policy_opt = cfg_snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy));
    let net_opt = cfg_snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network));

    match cmd {
        Cmd::SyncMemoryBridge {
            apply,
            all_repos,
            wake_gpu,
            max_insert,
        } => {
            #[cfg(windows)]
            {
                let policy = maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(main_dir)?
                    .policy;
                let res =
                    maint_ops::services::remediate_api::sessions_pipeline::lifecycle::run_memory_bridge_sync(
                        main_dir,
                        &out_dir,
                        &policy,
                        (apply || g_approve) && !g_dry,
                        all_repos,
                        wake_gpu,
                        max_insert as usize,
                    )?;
                if !g_quiet {
                    if res.skipped {
                        print_value(
                            &maint_core::from_json_bytes::<Value>(res.stdout.as_bytes())
                                .unwrap_or_else(|_| json!({"ok":true,"status":res.status})),
                            Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                        )?;
                    } else if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl))
                    {
                        if let Some(ref rep) = res.report {
                            print_value(rep, g_fmt)?;
                        } else if !res.stdout.trim().is_empty() {
                            println!("{}", res.stdout.trim());
                        }
                    } else if !res.stdout.trim().is_empty() {
                        println!("{}", res.stdout.trim());
                    }
                }
                if !res.ok && !res.stderr.trim().is_empty() {
                    maint_core::redaction::write_sanitized_stderr_line("", res.stderr.trim());
                }
                Ok(if res.ok { 0 } else { 1 })
            }
            #[cfg(not(windows))]
            {
                let _ = (apply, all_repos, wake_gpu, max_insert, policy_opt);
                Err(maint_core::MaintError::InvalidConfig(
                    "sync-memory-bridge requires full-scanners platform adapter".to_owned(),
                )
                .into())
            }
        }
        Cmd::NetVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.net_verify(&mut exec_ctx, &sdir, main_dir)?;
            let failed = rep.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
            print_value(&rep, out_fmt)?;
            Ok(if failed == 0 { 0 } else { 10 })
        }
        Cmd::NetStacks { action } => dispatch_net_stacks_cmd(
            action, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet,
        ),
        Cmd::TzProbe { deep, setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.tz_probe(&mut exec_ctx, &sdir, main_dir, &out_dir, deep)?;
            let conflict = rep.get("ok").and_then(Value::as_bool) == Some(false);
            print_value(&rep, out_fmt)?;
            Ok(if conflict { 10 } else { 0 })
        }
        Cmd::DocsVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.docs_verify(&mut exec_ctx, &sdir, main_dir)?;
            print_value(&rep, out_fmt)?;
            let failed = rep.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
            Ok(if failed == 0 { 0 } else { 10 })
        }
        Cmd::Doh { action } => dispatch_doh_cmd(
            action,
            main_dir,
            &out_dir,
            net_opt.as_deref(),
            g_fmt,
            out_fmt,
            g_quiet,
        ),
        Cmd::Harden => {
            let msgs = run_harden_service(net_opt.as_deref())?;
            print_value(&msgs, out_fmt)?;
            Ok(0)
        }
        Cmd::TokenLedger { csv, full_sync } => dispatch_token_ledger_cmd(
            csv, full_sync, main_dir, &out_dir, out_fmt, g_dry, g_approve,
        ),
        Cmd::UacWorker { plan } => {
            let done = uac_worker::run_uac_worker(&plan)?;
            print_value(&done, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
            Ok(if done.ok { 0 } else { 1 })
        }
        Cmd::UacBatch(args) => dispatch_uac_batch_cmd(*args, main_dir, out_fmt, g_dry),
        Cmd::VerifyProd {
            expect_daemons,
            expect_network_proxy,
            verify_signatures,
        } => {
            let rep = run_verify_prod(&VerifyProdOpts {
                main_dir: main_dir.to_owned(),
                out_dir_override,
                expect_daemons,
                expect_network_proxy,
                verify_signatures,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, out_fmt)?;
            } else if rep.ok {
                println!(
                    "PROD_VERIFY_PASS home={} asserts={} logsBytes={}",
                    rep.home, rep.asserts, rep.logs_bytes
                );
            } else {
                for err in &rep.errors {
                    maint_core::redaction::write_sanitized_stderr_line("", err);
                }
                println!(
                    "PROD_VERIFY_FAIL home={} asserts={} errors={}",
                    rep.home,
                    rep.asserts,
                    rep.errors.len()
                );
            }
            Ok(if rep.ok { 0 } else { 10 })
        }
        Cmd::Deploy {
            source_bin_dir,
            from_archive,
            from_release,
            target,
            site_overlay_dir,
            git_commit_msg,
            include_memory_bridge,
            optimize_dev_drive_defender,
            install_tasks,
            include_elevated_tasks,
            with_statistics,
            without_statistics,
            rollback,
            rollback_gen,
            force_restart_daemons,
            no_auto_rollback,
            ignore_pending_reboot,
        } => {
            let rep = run_deploy(&DeployOpts {
                source_bin_dir,
                from_archive,
                from_release,
                target_home: target.unwrap_or_else(|| main_dir.to_owned()),
                out_dir_override,
                site_overlay_dir,
                git_commit_msg,
                include_memory_bridge,
                optimize_dev_drive_defender,
                install_tasks,
                include_elevated_tasks,
                with_statistics,
                without_statistics,
                rollback,
                rollback_gen,
                force_restart_daemons,
                no_auto_rollback,
                ignore_pending_reboot,
                dry_run: g_dry,
            })?;
            if g_fmt.is_some() || g_agent || rep.dry_run {
                print_value(&rep, out_fmt)?;
            } else if let Some(ref v) = rep.verify {
                if v.ok {
                    println!(
                        "PROD_VERIFY_PASS home={} asserts={} logsBytes={}",
                        v.home, v.asserts, v.logs_bytes
                    );
                    println!(
                        "DEPLOY_PROD_PASS target={} hotReloaded={} rolledBack={}",
                        rep.target_home, rep.hot_reloaded, rep.rolled_back
                    );
                } else {
                    for err in &v.errors {
                        maint_core::redaction::write_sanitized_stderr_line("", err);
                    }
                    println!(
                        "PROD_VERIFY_FAIL home={} asserts={} errors={}",
                        v.home,
                        v.asserts,
                        v.errors.len()
                    );
                    println!(
                        "DEPLOY_PROD_FAIL target={} rolledBack={}",
                        rep.target_home, rep.rolled_back
                    );
                }
            } else {
                println!(
                    "DEPLOY_PROD_PASS target={} hotReloaded={} rolledBack={}",
                    rep.target_home, rep.hot_reloaded, rep.rolled_back
                );
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Tasks { action } => dispatch_tasks_cmd(
            action,
            main_dir,
            policy_opt
                .map(std::sync::Arc::unwrap_or_clone)
                .unwrap_or_default(),
            out_fmt,
            g_dry,
            g_approve,
        ),
        Cmd::Config { action } => dispatch_config_cmd(
            action,
            main_dir,
            &out_dir,
            policy_opt.unwrap_or_default(),
            out_fmt,
            g_dry,
            g_approve,
        ),
        Cmd::Dedup {
            path,
            min_kb,
            refs_clone,
            ntfs_hardlink,
            mode,
            ignore_hw_guard,
            scan_backend,
        } => dispatch_dedup_cmd(DedupDispatchOpts {
            path,
            min_kb,
            refs_clone,
            ntfs_hardlink,
            mode,
            ignore_hw_guard,
            scan_backend,
            main_dir,
            out_dir: &out_dir,
            pol: policy_opt
                .map(std::sync::Arc::unwrap_or_clone)
                .unwrap_or_default(),
            out_fmt,
            g_stream,
            g_dry,
            g_approve,
            g_quiet,
        }),
        Cmd::Releases { action } => match action {
            ReleasesCmd::List => {
                let rep = run_releases_list(main_dir, &out_dir)?;
                print_value(&rep, out_fmt)?;
                Ok(0)
            }
            ReleasesCmd::Show { version } => {
                let rep = run_releases_show(main_dir, version.as_deref())?;
                if matches!(g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
                    if let Some(md) = rep.get("markdown").and_then(Value::as_str) {
                        println!("{md}");
                    }
                } else {
                    print_value(&rep, out_fmt)?;
                }
                Ok(0)
            }
        },
        Cmd::Manual { kind } => {
            dispatch_manual_cmd(kind, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet)
        }
        Cmd::Gov { action } => dispatch_gov_cmd(
            action, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet,
        ),
        _ => Ok(2),
    }
}
