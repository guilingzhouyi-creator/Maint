#[cfg(feature = "dev-ops")]
use crate::cli_args::{ChangelogCmd, CompatCmd, GitCmd};
use crate::cli_args::{Cmd, ConfigCmd, DohCmd, ManualCmd, ReleasesCmd, TasksCmd};
#[cfg(feature = "dev-ops")]
use crate::ops_bench::{
    format_bench_table, run_bench_gate, run_check_baseline_gate, BenchGateOpts,
};
#[cfg(feature = "dev-ops")]
use crate::ops_changelog::{
    run_changelog_lint, run_changelog_lint_commit, run_changelog_notes, run_changelog_preview,
    run_changelog_report, run_changelog_sync,
};
#[cfg(feature = "dev-ops")]
use crate::ops_compat::run_compat_audit_with_opts;
use crate::ops_config::{
    config_domains, config_get, config_inventory, config_patch_or_set, config_reset_overlay,
    config_schema_summary, config_split_local,
};
#[cfg(feature = "dev-ops")]
use crate::ops_deploy::resolve_repo_root;
use crate::ops_deploy::{run_deploy, run_releases_list, run_releases_show, DeployOpts};
#[cfg(feature = "dev-ops")]
use crate::ops_git::{run_git_install_hooks, run_git_preflight, run_git_push, GitPushOpts};
use crate::ops_manual::{run_manual_archive, run_manual_log, run_manual_snapshot};
#[cfg(feature = "dev-ops")]
use crate::ops_release::{run_release, ReleaseOpts};
use crate::ops_tasks::{
    run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
    TaskControlOp,
};
use crate::ops_verify::{run_verify_prod, VerifyProdOpts};
use crate::protocol::{effective_output_format, print_value, CliOutputFormat};
use crate::uac_worker::{self, GitCommitSpec, UacPlan};
use maint_analytics::audit::verify_docs_contract;
use maint_core::config::{expand_env_vars, NetworkConfig};
use maint_core::discovery::MaintHomeResolution;
use maint_core::sync::write_atomic_utf8;
use maint_sessions::usage_ledger::{
    build_token_analytics, ingest_magpie_csv, open_ledger, pull_magpie_usage_incremental,
    usage_ledger_db_path, IngestStats,
};
#[cfg(feature = "testing")]
use maint_win32::doh::doh_guard_decision;
use maint_win32::doh::{
    apply_proxy_hardening_with, ensure_doh_tick_for_network, ensure_doh_tick_with,
    restore_dns_baseline_with, set_doh_resolver_with, verify_ports_contract,
    verify_ports_contract_for_cfg_with_tcp, DohApplyOpts, DohPaths, DohRestoreOpts,
};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::find_path_executables;
use serde_json::{json, Value};
use std::fs;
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

pub(crate) fn resolve_setup_dir(
    cli_dir: Option<PathBuf>,
    net_cfg: Option<&NetworkConfig>,
    main_dir: &Path,
) -> PathBuf {
    cli_dir.unwrap_or_else(|| {
        net_cfg.map_or_else(
            || {
                let root = PathBuf::from(expand_env_vars(
                    maint_core::config::catalog::DEFAULT_NETWORK_ROOT,
                ));
                maint_core::ProxySetupPaths::new(&root).setup_dir()
            },
            |n| n.resolved_proxy_setup_dir_in(main_dir),
        )
    })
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
    #[cfg(not(feature = "testing"))]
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
        Cmd::SyncDevmem {
            apply,
            all_repos,
            wake_gpu,
            max_insert,
        } => {
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let res = maint_analytics::session_lifecycle::run_devmem_sync_bridge(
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
                        &serde_json::from_str::<Value>(&res.stdout)
                            .unwrap_or_else(|_| json!({"ok":true,"status":res.status})),
                        Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                    )?;
                } else if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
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
                eprintln!("{}", res.stderr.trim());
            }
            Ok(if res.ok { 0 } else { 1 })
        }
        Cmd::NetVerify { setup_dir } => {
            let rep = if let Some(sd) = setup_dir {
                verify_ports_contract(&sd.join(maint_core::config::catalog::FILE_PORTS_JSON))?
            } else {
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let sdir = net_cfg.resolved_proxy_setup_dir_in(main_dir);
                let tcp_rows = maint_win32::network_win::query_tcp_listener_rows();
                verify_ports_contract_for_cfg_with_tcp(&sdir, &net_cfg.ports, &tcp_rows)?
            };
            print_value(&rep, out_fmt)?;
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::NetStacks { action } => crate::ops_net_stacks::cmd_net_stacks(
            action,
            main_dir,
            &out_dir,
            crate::protocol::CliGlobalCtx {
                dry_run: g_dry,
                approve: g_approve,
                format: g_fmt,
                agent_summary: g_agent,
                quiet: g_quiet,
            },
        ),
        Cmd::TzProbe { deep, setup_dir } => {
            let has_override = setup_dir.is_some();
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
            let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
            let baseline = maint_win32::read_env_tz_baseline(&baseline_p);
            let expected_exit_iana = baseline
                .as_ref()
                .filter(|b| b.override_active)
                .and_then(|b| b.managed_exit_iana.as_deref());
            let wsl_file = sdir
                .join(maint_core::config::catalog::DIR_ARCHIVE)
                .join(maint_core::config::catalog::FILE_CURRENT_TZ_IANA);
            let ports_cfg_opt = if has_override {
                maint_core::cached_ports_config(
                    &sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                )
                .ok()
                .map(|a| (*a).clone())
            } else {
                net_cfg
                    .is_ports_configured()
                    .then_some(net_cfg.ports.clone())
            };
            let runtime = maint_win32::discover_active_proxy_runtime(
                &net_cfg.profile,
                ports_cfg_opt.as_ref(),
            );
            let probe = maint_win32::probe_toolchain_timezone_with_runtimes(
                expected_exit_iana,
                Some(&baseline_p),
                Some(&wsl_file),
                deep,
            );
            let conflict = probe.conflict_detected;
            print_value(
                &json!({
                    "ok": !conflict,
                    "activeProxyRuntime": runtime,
                    "toolchainTzProbe": probe,
                    "baselineActive": baseline.as_ref().is_some_and(|b| b.override_active),
                }),
                out_fmt,
            )?;
            Ok(if conflict { 10 } else { 0 })
        }
        Cmd::DocsVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let rep = verify_docs_contract(&sdir, Some(main_dir))?;
            print_value(&rep, out_fmt)?;
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::Doh { action } => match action {
            DohCmd::Check { setup_dir } => {
                let has_override = setup_dir.is_some();
                let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                let arch = sdir.join("archive");
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let hp = maint_core::HomePaths::new(main_dir);
                let (ports_p, doh_p) = if has_override {
                    (
                        sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        hp.network(),
                    )
                } else {
                    (hp.network(), hp.network())
                };
                let paths = DohPaths::with_files(&sdir, &arch, &ports_p, &doh_p);
                let r = if has_override {
                    ensure_doh_tick_with(&paths, &net_cfg.profile, true, false)?
                } else {
                    ensure_doh_tick_for_network(&paths, &net_cfg, true, false)?
                };
                print_value(&r, out_fmt)?;
                Ok(0)
            }
            DohCmd::Ensure { setup_dir } => {
                let has_override = setup_dir.is_some();
                let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                let arch = sdir.join("archive");
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let hp = maint_core::HomePaths::new(main_dir);
                let (ports_p, doh_p) = if has_override {
                    (
                        sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        hp.network(),
                    )
                } else {
                    (hp.network(), hp.network())
                };
                let paths = DohPaths::with_files(&sdir, &arch, &ports_p, &doh_p);
                let r = if has_override {
                    ensure_doh_tick_with(&paths, &net_cfg.profile, g_quiet, true)?
                } else {
                    ensure_doh_tick_for_network(&paths, &net_cfg, g_quiet, true)?
                };
                if !g_quiet {
                    print_value(&r, out_fmt)?;
                }
                Ok(0)
            }
            DohCmd::Apply {
                server,
                secondary,
                template,
                setup_dir,
            } => {
                let has_override = setup_dir.is_some();
                let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                let arch = sdir.join("archive");
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let hp = maint_core::HomePaths::new(main_dir);
                let (ports_p, doh_p) = if has_override {
                    (
                        sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        hp.network(),
                    )
                } else {
                    (hp.network(), hp.network())
                };
                let dd = net_cfg.profile.doh_defaults.clone();
                let cfg_srv = net_cfg.doh.server.trim().to_owned();
                let cfg_sec = net_cfg.doh.secondary.trim().to_owned();
                let cfg_tpl = net_cfg.doh.template.trim().to_owned();
                let resolved_srv = server
                    .or_else(|| (!cfg_srv.is_empty()).then_some(cfg_srv))
                    .unwrap_or(dd.server);
                let resolved_sec = secondary
                    .or_else(|| (!cfg_sec.is_empty()).then_some(cfg_sec))
                    .unwrap_or(dd.secondary);
                let resolved_tpl = template
                    .or_else(|| (!cfg_tpl.is_empty()).then_some(cfg_tpl))
                    .unwrap_or(dd.template);
                let paths = DohPaths::with_files(&sdir, &arch, &ports_p, &doh_p);
                let rc = set_doh_resolver_with(
                    &paths,
                    DohApplyOpts {
                        server: resolved_srv,
                        secondary: resolved_sec,
                        template: resolved_tpl,
                        probe_timeout_sec: net_cfg.profile.doh_policy.resolved_probe_timeout_sec(),
                        ..Default::default()
                    },
                    &net_cfg.profile,
                )?;
                Ok(if rc == 0 { 0 } else { 1 })
            }
            DohCmd::Restore { full, setup_dir } => {
                let has_override = setup_dir.is_some();
                let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                let arch = sdir.join("archive");
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let hp = maint_core::HomePaths::new(main_dir);
                let (ports_p, doh_p) = if has_override {
                    (
                        sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        hp.network(),
                    )
                } else {
                    (hp.network(), hp.network())
                };
                let paths = DohPaths::with_files(&sdir, &arch, &ports_p, &doh_p);
                let rc = restore_dns_baseline_with(
                    &paths,
                    DohRestoreOpts {
                        quiet: g_quiet,
                        full,
                        fallback_iana_tz: net_cfg.profile.fallback_iana_tz.clone(),
                    },
                    &net_cfg.profile,
                )?;
                if full && rc != 2 {
                    let _ = maint_win32::write_cascade_proxy_state(
                        &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
                        &maint_win32::CascadeProxyState {
                            schema: 1,
                            cascade_owned: false,
                            upstream_port: 0,
                            wsl_proxy_script: net_cfg
                                .profile
                                .resolved_wsl_proxy_script()
                                .to_owned(),
                            updated_utc: maint_core::now_iso_utc(),
                        },
                    );
                    let _ = maint_win32::restore_env_tz_from_baseline(
                        &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
                        Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
                        Some(net_cfg.profile.resolved_sys_tz_sync_event()),
                    );
                }
                Ok(if rc == 0 { 0 } else { 1 })
            }
            DohCmd::Nudge { setup_dir } => {
                let admin = is_current_process_admin();
                let net_cfg = net_opt.as_deref().cloned().unwrap_or_default();
                let signaled =
                    NamedEvent::signal_existing(net_cfg.profile.resolved_sys_wake_event());
                let mut fallback_ran = false;
                if !signaled && admin {
                    let has_override = setup_dir.is_some();
                    let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                    let arch = sdir.join("archive");
                    let hp = maint_core::HomePaths::new(main_dir);
                    let (ports_p, doh_p) = if has_override {
                        (
                            sdir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                            hp.network(),
                        )
                    } else {
                        (hp.network(), hp.network())
                    };
                    let paths = DohPaths::with_files(&sdir, &arch, &ports_p, &doh_p);
                    fallback_ran = if has_override {
                        ensure_doh_tick_with(&paths, &net_cfg.profile, g_quiet, false).is_ok()
                    } else {
                        ensure_doh_tick_for_network(&paths, &net_cfg, g_quiet, false).is_ok()
                    };
                }
                if !g_quiet {
                    print_value(
                        &json!({"nudged":signaled,"admin":admin,"fallbackApplied":fallback_ran}),
                        Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                    )?;
                }
                Ok(0)
            }
            DohCmd::Status { setup_dir } => {
                let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
                let health_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
                let st: Value = fs::read_to_string(&health_p)
                    .ok()
                    .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
                    .unwrap_or_else(|| json!({}));
                let sup_mutex = net_opt
                    .as_deref()
                    .map_or(r"Global\MaintNetworkSupervisor", |n| {
                        n.profile.resolved_supervisor_mutex()
                    });
                let out = json!({
                    "supervisorAlive": NamedMutex::is_existing(sup_mutex),
                    "dnsHealth": st,
                });
                print_value(&out, out_fmt)?;
                Ok(0)
            }
            #[cfg(feature = "testing")]
            DohCmd::Selftest => {
                anyhow::ensure!(
                    doh_guard_decision(false, true, true) == "cooldown"
                        && doh_guard_decision(true, false, false) == "failopen"
                        && doh_guard_decision(false, false, false) == "skip"
                        && doh_guard_decision(true, true, false) == "continue",
                    "doh guard decision table check failed"
                );
                println!("{{\"selftest\":\"ok\"}}");
                Ok(0)
            }
        },
        Cmd::Harden => {
            let net_cfg = net_opt
                .as_ref()
                .map(|n| n.profile.clone())
                .unwrap_or_default();
            let msgs = apply_proxy_hardening_with(&net_cfg)?;
            print_value(&msgs, out_fmt)?;
            Ok(0)
        }
        Cmd::TokenLedger { csv, full_sync } => {
            let ledger_p = usage_ledger_db_path(&out_dir);
            let con = open_ledger(&ledger_p)?;
            let mut ingest_st = IngestStats {
                total_csv_rows: 0,
                inserted_rows: 0,
                window: None,
            };
            let csv_str = if let Some(p) = csv {
                fs::read_to_string(p).unwrap_or_default()
            } else {
                let bins = find_path_executables(&["magpie"]);
                let magpie = bins
                    .get("magpie")
                    .and_then(|v| v.first())
                    .map(String::as_str)
                    .unwrap_or("magpie.com");
                let (c, _) = pull_magpie_usage_incremental(&con, magpie, full_sync);
                c
            };
            if !csv_str.is_empty() {
                ingest_st = ingest_magpie_csv(&con, &csv_str)?;
            }
            let built = build_token_analytics(&con, &out_dir, ingest_st, None)?;
            print_value(&built.report, out_fmt)?;
            Ok(0)
        }
        Cmd::UacWorker { plan } => {
            let done = uac_worker::run_uac_worker(&plan)?;
            print_value(&done, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
            Ok(if done.ok { 0 } else { 1 })
        }
        Cmd::UacBatch {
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
        } => {
            if let Some(plan_path) = plan {
                if g_dry {
                    let val: Value = maint_core::sync::read_json_no_bom(&plan_path)?;
                    print_value(&val, out_fmt)?;
                    return Ok(0);
                }
                let done = uac_worker::launch_uac_batch(&plan_path, timeout_sec)?;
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
                let res = uac_worker::launch_uac_batch(&tmp_plan, timeout_sec);
                let _ = fs::remove_file(&tmp_plan);
                let _ = fs::remove_file(tmp_plan.with_extension("done"));
                let done = res?;
                print_value(&done, out_fmt)?;
                Ok(if done.ok { 0 } else { 1 })
            }
        }
        Cmd::VerifyProd {
            expect_daemons,
            expect_network_proxy,
        } => {
            let rep = run_verify_prod(&VerifyProdOpts {
                main_dir: main_dir.to_owned(),
                out_dir_override,
                expect_daemons,
                expect_network_proxy,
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
                    eprintln!("{err}");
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
            include_devmem_bridge,
            optimize_dev_drive_defender,
            install_tasks,
            include_elevated_tasks,
            with_statistics,
            without_statistics,
            #[cfg(feature = "dev-ops")]
            run_bench,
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
                include_devmem_bridge,
                optimize_dev_drive_defender,
                install_tasks,
                include_elevated_tasks,
                with_statistics,
                without_statistics,
                #[cfg(feature = "dev-ops")]
                run_bench,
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
                        eprintln!("{err}");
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
        #[cfg(feature = "dev-ops")]
        Cmd::Release {
            bump_patch,
            bump_minor,
            bump_major,
            set_major,
            set_minor,
            set_version,
            keep_version,
            confirm_major,
            follow_commits,
            allow_empty_changelog,
            reuse_prebuilt_bins,
            skip_checks,
            run_bench,
            dist_dir,
            deploy_target,
            git_commit,
            git_tag,
        } => {
            let rep = run_release(&ReleaseOpts {
                bump_patch,
                bump_minor,
                bump_major,
                set_major,
                set_minor,
                set_version,
                keep_version,
                confirm_major,
                follow_commits,
                allow_empty_changelog,
                reuse_prebuilt_bins,
                skip_checks,
                run_bench,
                dist_dir,
                deploy_target,
                git_commit,
                git_tag,
                dry_run: g_dry,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, out_fmt)?;
            } else if rep.dry_run {
                println!(
                    "RELEASE_DRY_RUN prev={} next={} zip={}",
                    rep.previous_version, rep.version, rep.zip_path
                );
            } else {
                println!(
                    "RELEASE_OK prev={} version={} zip={} bytes={} sha256={}",
                    rep.previous_version,
                    rep.version,
                    rep.zip_path,
                    rep.zip_bytes,
                    rep.zip_sha256.as_deref().unwrap_or("-")
                );
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        #[cfg(feature = "dev-ops")]
        Cmd::Bench {
            record,
            ratchet,
            check_baseline,
            base,
            exe_path,
            baseline,
            sandbox_only,
            binaries_only,
            include_live_host_readonly,
            skip_micro,
            strict_baseline,
            strict_drift,
            iterations,
            out_json,
            out_md,
        } => {
            if check_baseline {
                let rep = run_check_baseline_gate(
                    exe_path.as_deref(),
                    baseline.as_deref(),
                    base.as_deref(),
                )?;
                if g_fmt.is_some() || g_agent {
                    print_value(&rep, out_fmt)?;
                } else {
                    println!(
                        "BASELINE_CHECK_{} metrics={} tightened={} added={} violations={}",
                        if rep.ok { "PASS" } else { "FAIL" },
                        rep.total_metrics,
                        rep.tightened_count,
                        rep.added_count,
                        rep.violations.len()
                    );
                    for v in &rep.violations {
                        println!("  - {v}");
                    }
                }
                return Ok(if rep.ok { 0 } else { 1 });
            }
            let rep = run_bench_gate(&BenchGateOpts {
                record,
                ratchet,
                exe_path,
                live_home: main_dir.to_owned(),
                baseline_path: baseline,
                sandbox_only,
                binaries_only,
                include_live_host_readonly,
                skip_micro,
                strict_baseline,
                strict_drift,
                iterations,
                out_json,
                out_md,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, out_fmt)?;
            } else {
                println!("{}", format_bench_table(&rep));
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Tasks { action } => {
            let pol = policy_opt.unwrap_or_default();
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
                        serde_json::from_str(&raw)?;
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
                    keep_config,
                    user_scope,
                } => run_task_unregister_scoped(
                    main_dir,
                    None,
                    &pol,
                    &target,
                    !keep_config,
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
        Cmd::Config { action } => {
            let pol = policy_opt.unwrap_or_default();
            let out = match action {
                ConfigCmd::Inventory => config_inventory(main_dir)?,
                ConfigCmd::Domains => config_domains(main_dir, &out_dir)?,
                ConfigCmd::Get {
                    target,
                    domain,
                    pointer,
                    view,
                } => config_get(
                    main_dir,
                    target.as_deref(),
                    domain.as_deref(),
                    pointer.as_deref(),
                    &view,
                )?,
                ConfigCmd::Patch {
                    target,
                    domain,
                    pointer,
                    json_value,
                    replace_objects,
                } => {
                    let parsed_val: Value = serde_json::from_str(&json_value)
                        .unwrap_or_else(|_| Value::String(json_value.clone()));
                    let rep = config_patch_or_set(crate::ops_config::ConfigPatchReq {
                        main_dir,
                        target_opt: target.as_deref(),
                        domain_opt: domain.as_deref(),
                        pointer_opt: pointer.as_deref(),
                        value: parsed_val,
                        merge_objects: !replace_objects,
                        dry_run: g_dry,
                        approve: g_approve,
                    })?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        let _ = maint_win32::daemon_rt::signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::ResetOverlay {
                    target,
                    domain,
                    pointer,
                } => {
                    let rep = config_reset_overlay(
                        main_dir,
                        target.as_deref(),
                        domain.as_deref(),
                        pointer.as_deref(),
                        g_dry,
                        g_approve,
                    )?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        let _ = maint_win32::daemon_rt::signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::Schema { target, domain } => {
                    config_schema_summary(main_dir, target.as_deref(), domain.as_deref())?
                }
                ConfigCmd::SplitLocal {} => {
                    let rep = config_split_local(main_dir, g_dry, g_approve)?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        let _ = maint_win32::daemon_rt::signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::Migrate {} => {
                    let rep = crate::ops_config_migrate::config_migrate(
                        main_dir, &out_dir, g_dry, g_approve,
                    )?;
                    if rep.persisted {
                        let _ = maint_win32::daemon_rt::signal_daemons_reload(&pol);
                    }
                    serde_json::to_value(rep)?
                }
                ConfigCmd::Doctor { fix } => {
                    let rep = crate::ops_config_doctor::config_doctor(
                        main_dir,
                        &out_dir,
                        fix,
                        g_approve && !g_dry,
                    )?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        let _ = maint_win32::daemon_rt::signal_daemons_reload(&pol);
                    }
                    rep
                }
            };
            print_value(&out, out_fmt)?;
            Ok(0)
        }
        Cmd::Dedup {
            path,
            min_kb,
            refs_clone,
            ntfs_hardlink,
            mode,
            ignore_hw_guard,
            scan_backend,
        } => {
            let pol = policy_opt.unwrap_or_default();
            let exec_mode = if ntfs_hardlink {
                maint_analytics::dedup::DedupExecutionMode::NtfsImmutableHardlink
            } else if refs_clone {
                maint_analytics::dedup::DedupExecutionMode::RefsClone
            } else {
                match mode.trim().to_ascii_lowercase().as_str() {
                    "dry_run" | "dry-run" => maint_analytics::dedup::DedupExecutionMode::DryRun,
                    "refs_clone" | "refs" => maint_analytics::dedup::DedupExecutionMode::RefsClone,
                    "ntfs_immutable_hardlink" | "ntfs_hardlink" | "hardlink" => {
                        maint_analytics::dedup::DedupExecutionMode::NtfsImmutableHardlink
                    }
                    _ => maint_analytics::dedup::DedupExecutionMode::AutoByVolume,
                }
            };
            let has_mut_intent = refs_clone
                || ntfs_hardlink
                || exec_mode != maint_analytics::dedup::DedupExecutionMode::DryRun;
            let eff_dry = g_dry || !g_approve || !has_mut_intent;
            if !eff_dry {
                pol.require_mutation_safelist()?;
            }
            let scan_root = path
                .or_else(|| pol.resolved_dev_drive())
                .unwrap_or_else(|| main_dir.to_owned());
            let backend = match scan_backend.trim().to_ascii_lowercase().as_str() {
                "mft" | "mft_usn_enum" => maint_win32::VolumeScanBackend::MftUsnEnum,
                "worksteal" | "walk" => maint_win32::VolumeScanBackend::WorkstealDirWalk,
                _ => maint_win32::VolumeScanBackend::Auto,
            };
            let dedup_opts = maint_analytics::dedup::DedupOpts {
                root: scan_root,
                min_kb,
                refs_clone: exec_mode == maint_analytics::dedup::DedupExecutionMode::RefsClone,
                execution_mode: if eff_dry {
                    maint_analytics::dedup::DedupExecutionMode::DryRun
                } else {
                    exec_mode
                },
                dry_run: eff_dry,
                ignore_hw_guard,
                cache_dir: Some(out_dir.join("state")),
                scan_backend: backend,
                max_groups_reported: 50,
            };
            if g_stream && !g_quiet {
                let stdout = std::io::stdout();
                let mut sink = maint_core::NdjsonWriterSink::new(
                    stdout.lock(),
                    maint_core::new_op_id("dedup"),
                );
                let _rep = maint_analytics::dedup::run_dedup_with_sink(
                    &pol,
                    &dedup_opts,
                    Some(&mut sink),
                )?;
                let _ = sink.flush();
            } else {
                let rep = maint_analytics::dedup::run_dedup_with_sink(&pol, &dedup_opts, None)?;
                print_value(&rep, out_fmt)?;
            }
            Ok(0)
        }
        #[cfg(feature = "dev-ops")]
        Cmd::Changelog { action } => match action {
            ChangelogCmd::LintCommit { file } => {
                let val = run_changelog_lint_commit(&file)?;
                if !g_quiet {
                    print_value(&val, out_fmt)?;
                }
                Ok(0)
            }
            ChangelogCmd::Preview { since, to } => {
                let root = resolve_repo_root()?;
                let rep = run_changelog_preview(&root, since.as_deref(), &to)?;
                if matches!(g_fmt, Some(CliOutputFormat::Md)) {
                    println!("{}", rep.rendered_notes);
                } else {
                    print_value(&rep, out_fmt)?;
                }
                Ok(0)
            }
            ChangelogCmd::Sync { since } => {
                let root = resolve_repo_root()?;
                let rep = run_changelog_sync(&root, since.as_deref(), g_dry, g_approve)?;
                print_value(&rep, out_fmt)?;
                Ok(0)
            }
            ChangelogCmd::Lint { strict_version } => {
                let root = resolve_repo_root()?;
                let rep = run_changelog_lint(&root, strict_version)?;
                if !g_quiet {
                    print_value(&rep, out_fmt)?;
                }
                Ok(if rep.ok { 0 } else { 30 })
            }
            ChangelogCmd::Notes { version, out } => {
                let root = resolve_repo_root()?;
                let rep = run_changelog_notes(&root, version.as_deref(), out.as_deref())?;
                if matches!(g_fmt, Some(CliOutputFormat::Md)) {
                    println!("{}", rep.notes);
                } else {
                    print_value(&rep, out_fmt)?;
                }
                Ok(0)
            }
            ChangelogCmd::Report {
                version,
                since,
                to,
                write,
            } => {
                let root = resolve_repo_root()?;
                let rep = run_changelog_report(
                    &root,
                    version.as_deref(),
                    since.as_deref(),
                    to.as_deref(),
                    write,
                    g_dry,
                )?;
                if matches!(g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
                    println!("{}", rep.markdown);
                } else {
                    print_value(&rep, out_fmt)?;
                }
                Ok(0)
            }
        },
        #[cfg(feature = "dev-ops")]
        Cmd::Git { action } => match action {
            GitCmd::InstallHooks => {
                let rep = run_git_install_hooks(g_dry, g_approve)?;
                print_value(&rep, out_fmt)?;
                Ok(if rep.ok { 0 } else { 1 })
            }
            GitCmd::Preflight {
                full,
                skip_tests,
                check_release_size,
            } => {
                let rep = run_git_preflight(main_dir, full, skip_tests, check_release_size)?;
                print_value(&rep, out_fmt)?;
                Ok(if rep.ok { 0 } else { 1 })
            }
            GitCmd::Push {
                remote,
                branch,
                tag,
                follow_latest_tag,
                skip_preflight,
                full,
            } => {
                let rep = run_git_push(&GitPushOpts {
                    remote,
                    branch,
                    tag,
                    follow_latest_tag,
                    skip_preflight,
                    full_preflight: full,
                    dry_run: g_dry,
                    approve: g_approve,
                    main_dir: main_dir.to_owned(),
                })?;
                print_value(&rep, out_fmt)?;
                Ok(if rep.ok { 0 } else { 1 })
            }
        },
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
        #[cfg(feature = "testing")]
        Cmd::SelfTest => {
            let val = json!({
                "ok": true,
                "admin": is_current_process_admin(),
                "maintHome": main_dir.display().to_string(),
                "homeSource": home_res.source,
                "initialized": home_res.initialized,
                "mainDir": main_dir.display().to_string(),
                "outDir": out_dir.display().to_string(),
            });
            print_value(&val, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
            Ok(0)
        }
        Cmd::Manual { kind } => match kind {
            ManualCmd::Log {
                agent,
                sections,
                reclaim,
                note,
            } => {
                let val = run_manual_log(
                    main_dir,
                    &out_dir,
                    &agent,
                    &sections,
                    &reclaim,
                    &note,
                    g_approve && !g_dry,
                )?;
                if !g_quiet {
                    print_value(&val, out_fmt)?;
                }
                Ok(0)
            }
            ManualCmd::Snapshot => {
                let val = run_manual_snapshot(main_dir, &out_dir, g_approve && !g_dry)?;
                if !g_quiet {
                    print_value(&val, out_fmt)?;
                }
                Ok(0)
            }
            ManualCmd::Archive { keep_latest } => {
                let val = run_manual_archive(main_dir, &out_dir, keep_latest, g_approve && !g_dry)?;
                if !g_quiet {
                    print_value(&val, out_fmt)?;
                }
                Ok(0)
            }
        },
        #[cfg(feature = "dev-ops")]
        Cmd::Compat { action } => {
            let (fail_closed, base_ref, sarif_out, md_out) = match action {
                CompatCmd::Inventory => (false, None, None, None),
                CompatCmd::Audit {
                    base,
                    sarif,
                    markdown_out,
                } => (false, base, sarif, markdown_out),
                CompatCmd::Diff {
                    base,
                    sarif,
                    markdown_out,
                    advisory,
                } => (!advisory, Some(base), sarif, markdown_out),
                CompatCmd::Gate {
                    base,
                    sarif,
                    markdown_out,
                } => (true, base, sarif, markdown_out),
            };
            let (code, rep) = run_compat_audit_with_opts(
                fail_closed,
                base_ref.as_deref(),
                sarif_out.as_deref(),
                md_out.as_deref(),
            )?;
            if !g_quiet {
                if matches!(
                    out_fmt,
                    Some(
                        crate::protocol::CliOutputFormat::Md
                            | crate::protocol::CliOutputFormat::Human
                    )
                ) {
                    println!("{}", maint_core::render_compat_markdown(&rep));
                } else {
                    print_value(&rep, out_fmt)?;
                }
            }
            Ok(code)
        }
        _ => Ok(2),
    }
}
