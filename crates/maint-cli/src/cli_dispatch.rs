use crate::agent_ops::{cmd_capabilities, cmd_daemon_status, cmd_schema};
use crate::cli_args::{Cli, Cmd, DaemonCmd, DohCmd, ReportCmd, TasksCmd};
use crate::mcp_server::run_mcp_serve;
use crate::ops_bench::{format_bench_table, run_bench_gate, BenchGateOpts};
use crate::ops_deploy::{run_deploy, DeployOpts};
use crate::ops_release::{run_release, ReleaseOpts};
use crate::ops_tasks::{run_tasks_install, run_tasks_status, run_tasks_uninstall};
use crate::ops_verify::{run_verify_prod, VerifyProdOpts};
use crate::plan_engine::{cmd_apply_plan, cmd_plan, cmd_rollback_plan, PlanCmdOpts};
use crate::protocol::{print_value, CliOutputFormat};
use crate::uac_worker::{self, GitCommitSpec, UacPlan};
use maint_analytics::audit::{run_audit, verify_docs_contract, AuditOpts};
use maint_analytics::autogc::{run_auto_gc, AutoGcOpts};
use maint_analytics::clean::{run_clean, CleanOpts};
use maint_analytics::context_telemetry::invoke_context_audit;
use maint_analytics::discovery::probe_capabilities;
use maint_analytics::gc::{
    build_maint_gc_trend_report, format_gc_agent_summary, sync_maint_gc_history,
};
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_analytics::logs::{
    format_logs_agent_summary, format_logs_markdown, get_maint_log_analytics, LogFilterOpts,
};
use maint_analytics::memcache::{build_maint_mem_cache_report, format_mem_cache_agent_summary};
use maint_analytics::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use maint_analytics::usage_ledger::{
    build_token_analytics, ingest_magpie_csv, open_ledger, pull_magpie_usage_incremental,
    usage_ledger_db_path, IngestStats,
};
use maint_core::capabilities::init_maint_home;
use maint_core::config::{expand_env_vars, Policy};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::sync::write_atomic_utf8;
#[cfg(feature = "testing")]
use maint_win32::doh::doh_guard_decision;
use maint_win32::doh::{
    apply_proxy_hardening, ensure_doh_tick, restore_dns_baseline, set_doh_resolver,
    verify_ports_contract, DohApplyOpts, DohRestoreOpts,
};
use maint_win32::os_env::{decode_win_cli_bytes, is_current_process_admin};
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::find_path_executables;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn resolve_setup_dir(cli_dir: Option<PathBuf>, policy: Option<&Policy>) -> PathBuf {
    cli_dir.unwrap_or_else(|| {
        policy.map_or_else(
            || {
                PathBuf::from(expand_env_vars(
                    r"%LOCALAPPDATA%\AntigravityProxyPair\setup",
                ))
            },
            Policy::resolved_proxy_setup_dir,
        )
    })
}

pub(crate) fn run_cli(cli: Cli) -> anyhow::Result<i32> {
    let exe_p = std::env::current_exe().ok();
    let home_res = resolve_maint_home(cli.main_dir.as_deref(), exe_p.as_deref());
    let main_dir = &home_res.main_dir;
    let policy_opt = Policy::load_from_main_dir(main_dir).ok();
    let out_dir = resolve_out_dir_from_home(main_dir, cli.out_dir.as_deref());
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let g_fmt = cli.format;
    let g_agent = cli.agent_summary;
    let g_dry = cli.dry_run;
    let g_approve = cli.approve && !g_dry;
    let g_quiet = cli.quiet;

    match cli.cmd {
        Cmd::Init { discover: _, force } => {
            fs::create_dir_all(out_dir.join("logs"))?;
            fs::create_dir_all(out_dir.join("reports"))?;
            fs::create_dir_all(out_dir.join("analytics"))?;
            let mut registry = probe_capabilities(Some(main_dir), Some(&out_dir));
            registry.home_source = home_res.source.to_owned();
            let init_rep = init_maint_home(main_dir, &registry, force)?;
            let payload = json!({
                "ok": true,
                "maintHome": main_dir.display().to_string(),
                "homeSource": home_res.source,
                "outDir": out_dir.display().to_string(),
                "initialized": init_rep,
                "capabilities": registry,
            });
            print_value(&payload, g_fmt, g_agent)?;
            Ok(0)
        }
        Cmd::Capabilities => cmd_capabilities(&home_res, &out_dir, g_fmt, g_agent),
        Cmd::Schema { command } => cmd_schema(command.as_deref(), g_fmt, g_agent),
        Cmd::Plan {
            target,
            categories,
            out,
            max_temp_days,
        } => cmd_plan(PlanCmdOpts {
            main_dir,
            out_dir: &out_dir,
            target,
            categories: &categories,
            max_temp_days,
            out_file: out.as_deref(),
            format: g_fmt,
            agent_summary: g_agent,
        }),
        Cmd::Apply { plan } => cmd_apply_plan(&plan, &out_dir, g_dry, g_approve, g_fmt, g_agent),
        Cmd::Rollback { plan } => cmd_rollback_plan(&plan, &out_dir, g_dry, g_fmt, g_agent),
        Cmd::Daemon { action } => match action {
            DaemonCmd::Status => cmd_daemon_status(main_dir, &out_dir, g_fmt, g_agent),
        },
        Cmd::McpServe => run_mcp_serve(main_dir, &out_dir),
        Cmd::Audit {
            scope,
            no_wsl,
            json_only,
            include_context,
            all_zones,
        } => {
            let res = run_audit(&AuditOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                scope: scope.into(),
                no_wsl,
                quiet: g_quiet,
                agent_summary: g_agent,
                include_context,
                all_zones,
            })?;
            if json_only {
                print_value(
                    &res.report,
                    Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                    true,
                )?;
            } else if g_fmt == Some(CliOutputFormat::Md) {
                println!("{}", fs::read_to_string(&res.report_md_path)?);
            } else if g_fmt == Some(CliOutputFormat::Json) {
                if g_agent {
                    let v: Value = serde_json::from_str(&res.agent_summary_json)?;
                    print_value(&v, Some(CliOutputFormat::Json), false)?;
                } else {
                    print_value(&res.report, Some(CliOutputFormat::Json), false)?;
                }
            } else if g_agent || !g_quiet || g_fmt == Some(CliOutputFormat::Jsonl) {
                println!("{}", res.agent_summary_json);
            }
            Ok(res.exit_code)
        }
        Cmd::Governor {
            once,
            reason,
            force_memcache_report,
            force_log_distill,
            skip_wsl,
            wsl_only,
            inference_only,
            immediate_if_idle,
        } => {
            let eff_reason = if once && reason == "manual" {
                "once".to_owned()
            } else {
                reason
            };
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                reason: &eff_reason,
                dry_run: g_dry,
                force_memcache_report,
                force_log_distill,
                skip_wsl,
                wsl_only,
                inference_only,
                immediate_if_idle,
            })?;
            if !g_quiet {
                print_value(&rep, g_fmt, g_agent)?;
            }
            Ok(0)
        }
        Cmd::Autogc {
            all_safe,
            auto_safe_tier1,
            include_dormant_scan,
            force_cargo_sweep,
            auto_compact_cold,
            compact_only,
            include_soft_locked,
            interleaved,
            all_zones,
            skip_context_audit,
            ids,
            categories,
        } => {
            let rep = run_auto_gc(&AutoGcOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                approve: g_approve,
                auto_safe_tier1: all_safe || auto_safe_tier1,
                dry_run: g_dry,
                include_dormant_scan,
                force_cargo_sweep,
                auto_compact_cold,
                skip_context_audit,
                ids,
                categories,
                compact_only,
                include_soft_locked,
                interleaved,
                all_zones,
            })?;
            if !g_quiet {
                if g_agent {
                    let compact = json!({
                        "mode": rep.mode,
                        "watermark": rep.watermark,
                        "drives": rep.drives,
                        "summary": rep.summary,
                        "executedCount": rep.executed.len(),
                        "executed": rep.executed,
                    });
                    print_value(
                        &compact,
                        Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                        true,
                    )?;
                } else {
                    print_value(&rep, g_fmt, false)?;
                }
            }
            Ok(0)
        }
        Cmd::Clean {
            categories,
            paths,
            max_temp_days,
        } => {
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                categories: if categories.is_empty() && paths.is_empty() {
                    vec!["A1".to_owned(), "A3".to_owned()]
                } else {
                    categories
                },
                paths,
                approve: g_approve,
                max_temp_days,
            })?;
            if !g_quiet {
                print_value(&rep, g_fmt, g_agent)?;
            }
            Ok(0)
        }
        Cmd::Report { kind } => match kind {
            ReportCmd::Memcache {
                hours,
                include_live,
                json_only,
            } => {
                let live_val = if include_live {
                    let pol = Policy::load_from_main_dir(main_dir)?;
                    let samp = maint_win32::memory_pdh::PdhSampler::open_system_monitor(false).ok();
                    let t0 = samp.as_ref().and_then(|s| s.collect().ok());
                    if t0.is_some() {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                    let os_m = maint_win32::memory_pdh::query_os_memory_quick()?;
                    let t1 = samp.as_ref().and_then(|s| s.collect().ok());
                    let d = match (&t0, &t1) {
                        (Some(a), Some(b)) => maint_win32::memory_pdh::compute_mem_cache_delta(
                            a,
                            b,
                            os_m.available_gb,
                            os_m.commit_pct,
                            &pol.runtime_monitoring,
                        ),
                        _ => maint_win32::memory_pdh::compute_mem_cache_delta(
                            &Default::default(),
                            &Default::default(),
                            os_m.available_gb,
                            os_m.commit_pct,
                            &pol.runtime_monitoring,
                        ),
                    };
                    Some(json!({
                        "ts": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        "reason": "live",
                        "usedGb": os_m.used_gb,
                        "freeGb": os_m.available_gb,
                        "freeZeroGb": d.free_zero_gb,
                        "standbyGb": d.standby_gb,
                        "standbySqueezed": d.standby_squeezed,
                        "compMb": 0.0,
                        "commitPct": os_m.commit_pct,
                        "pagesInSec": d.pages_input_per_sec,
                        "repurposedSec": d.repurposed_per_sec,
                        "copyActive": d.copy_read_active,
                        "copyHitPct": d.copy_read_hit_pct,
                        "copyHitDeltaPct": d.copy_read_hit_delta_pct,
                        "copyOpsSec": d.copy_read_ops_per_sec,
                        "softHitPct": d.soft_fault_hit_pct,
                        "regime": d.cache_regime,
                    }))
                } else {
                    None
                };
                let built =
                    build_maint_mem_cache_report(&out_dir, main_dir, hours, live_val.as_ref())?;
                if json_only
                    || matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl))
                {
                    let raw = fs::read_to_string(&built.json_path)?;
                    if g_fmt == Some(CliOutputFormat::Jsonl) {
                        let v: Value = serde_json::from_str(&raw)?;
                        println!("{}", serde_json::to_string(&v)?);
                    } else {
                        println!("{raw}");
                    }
                } else if g_agent {
                    println!("{}", format_mem_cache_agent_summary(&built, &out_dir));
                } else {
                    println!("{}", fs::read_to_string(&built.md_path)?);
                }
                Ok(0)
            }
            ReportCmd::Gc {
                sync_history,
                json_only,
            } => {
                if sync_history {
                    let _ = sync_maint_gc_history(&out_dir, main_dir, false)?;
                }
                let built = build_maint_gc_trend_report(&out_dir, main_dir, sync_history)?;
                if json_only
                    || matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl))
                {
                    let raw = fs::read_to_string(&built.json_path)?;
                    if g_fmt == Some(CliOutputFormat::Jsonl) {
                        let v: Value = serde_json::from_str(&raw)?;
                        println!("{}", serde_json::to_string(&v)?);
                    } else {
                        println!("{raw}");
                    }
                } else if g_agent {
                    println!("{}", format_gc_agent_summary(&built));
                } else {
                    println!("{}", fs::read_to_string(&built.md_path)?);
                }
                Ok(0)
            }
            ReportCmd::Logs {
                hours,
                level,
                component,
                domain,
                op_id,
                no_external,
                json_only,
            } => {
                let an = get_maint_log_analytics(
                    Some(&out_dir),
                    main_dir,
                    &LogFilterOpts {
                        hours,
                        levels: level,
                        components: component,
                        domains: domain,
                        op_id: op_id.clone().unwrap_or_default(),
                        include_external: !no_external,
                    },
                )?;
                let op = op_id.as_deref().unwrap_or("");
                if json_only
                    || matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl))
                {
                    print_value(&an, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)), true)?;
                } else if g_agent {
                    println!("{}", format_logs_agent_summary(&an, op));
                } else {
                    println!("{}", format_logs_markdown(&an, op));
                }
                Ok(0)
            }
        },
        Cmd::Distill {
            mode,
            skip_magpie,
            full_ledger_sync,
            json_only,
        } => {
            let policy = Policy::load_from_main_dir(main_dir)?;
            let eff_mode = if g_dry { "dry-run" } else { mode.as_str() };
            let res = run_unified_pipeline(&UnifiedPipelineOpts {
                mode: eff_mode,
                home: &home,
                out_dir: &out_dir,
                policy_cfg: &policy.gemini_governance,
                main_dir: Some(main_dir),
                policy: Some(&policy),
                skip_magpie,
                magpie_csv_file: None,
                full_ledger_sync,
            })?;
            if !g_quiet {
                print_value(&res, g_fmt, json_only || g_agent)?;
            }
            Ok(0)
        }
        Cmd::Context {
            force_refresh,
            json_only,
        } => {
            let policy = Policy::load_from_main_dir(main_dir)?;
            let built =
                invoke_context_audit(&home, &out_dir, main_dir, &policy, force_refresh, "cli")?;
            if json_only || matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                let jp = out_dir.join(r"analytics\context\context-audit-latest.json");
                if jp.is_file() {
                    let raw = fs::read_to_string(&jp)?;
                    if g_fmt == Some(CliOutputFormat::Jsonl) {
                        let v: Value = serde_json::from_str(&raw)?;
                        println!("{}", serde_json::to_string(&v)?);
                    } else {
                        println!("{raw}");
                    }
                } else {
                    println!("{}", built.agent_summary_json);
                }
            } else if g_agent {
                println!("{}", built.agent_summary_json);
            } else {
                println!("{}", built.md_text);
            }
            Ok(0)
        }
        Cmd::SyncDevmem {
            apply,
            all_repos,
            wake_gpu,
            max_insert,
            json_only,
        } => {
            let policy = Policy::load_from_main_dir(main_dir)?;
            let local_script = main_dir.join(r"lib\devmem_bridge.py");
            let script_opt = policy
                .resolved_memory_bridge_script(main_dir)
                .or_else(|| local_script.is_file().then_some(local_script.clone()));
            let py_raw = expand_env_vars(&policy.memory_bridge.python_bin);
            let py_trimmed = py_raw.trim();
            let venv_py = policy
                .resolved_dev_drive()
                .map(|d| d.join(r"dev-memory\.venv\Scripts\python.exe"))
                .filter(|p| p.is_file());
            let py_cmd = if py_trimmed.is_empty() || py_trimmed.eq_ignore_ascii_case("python") {
                venv_py.map_or_else(|| "python".to_owned(), |p| p.display().to_string())
            } else {
                py_trimmed.to_owned()
            };
            let py_is_path = py_cmd.contains('\\') || py_cmd.contains('/');
            let Some(script) = script_opt else {
                if !g_quiet {
                    print_value(
                        &json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge disabled or script missing"}),
                        g_fmt,
                        true,
                    )?;
                }
                return Ok(0);
            };
            if py_is_path && !Path::new(&py_cmd).is_file() {
                if !g_quiet {
                    print_value(
                        &json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge python_bin missing"}),
                        g_fmt,
                        true,
                    )?;
                }
                return Ok(0);
            }
            let pol_p = main_dir.join(r"config\policy.json");
            let mut cmd = Command::new(&py_cmd);
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            cmd.env("PYTHONUTF8", "1")
                .env("PYTHONIOENCODING", "utf-8")
                .arg(&script)
                .arg("--out-dir")
                .arg(&out_dir)
                .arg("--policy-json")
                .arg(&pol_p)
                .arg("--max-insert")
                .arg(max_insert.to_string());
            if (apply || g_approve) && !g_dry {
                cmd.arg("--apply");
            }
            if all_repos {
                cmd.arg("--all-repos");
            }
            if wake_gpu {
                cmd.arg("--wake-gpu");
            }
            let out = cmd.output()?;
            let stdout_s = decode_win_cli_bytes(&out.stdout);
            let stderr_s = decode_win_cli_bytes(&out.stderr);
            let combined = if stderr_s.trim().is_empty() {
                stdout_s.clone()
            } else {
                format!("{stdout_s}\n[stderr]\n{stderr_s}")
            };
            let _ = write_atomic_utf8(&out_dir.join(r"logs\devmem-sync-last.log"), &combined);
            if !g_quiet {
                if json_only {
                    let rep_p = out_dir.join(r"analytics\sessions\devmem-sync-latest.json");
                    if out.status.success() && rep_p.is_file() {
                        println!("{}", fs::read_to_string(&rep_p)?);
                    } else if !stdout_s.trim().is_empty() {
                        println!("{}", stdout_s.trim());
                    }
                } else if !stdout_s.trim().is_empty() {
                    println!("{}", stdout_s.trim());
                }
            }
            if !out.status.success() && !stderr_s.trim().is_empty() {
                eprintln!("{}", stderr_s.trim());
            }
            Ok(if out.status.success() { 0 } else { 1 })
        }
        Cmd::NetVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
            let rep = verify_ports_contract(&sdir)?;
            print_value(&rep, g_fmt, g_agent)?;
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::DocsVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
            let rep = verify_docs_contract(&sdir, Some(main_dir))?;
            print_value(&rep, g_fmt, g_agent)?;
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::Doh { action } => match action {
            DohCmd::Check { setup_dir } => {
                let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                let arch = sdir.join("archive");
                let r = ensure_doh_tick(&sdir, &arch, true, false)?;
                print_value(&r, g_fmt, g_agent)?;
                Ok(0)
            }
            DohCmd::Ensure { setup_dir } => {
                let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                let arch = sdir.join("archive");
                let r = ensure_doh_tick(&sdir, &arch, g_quiet, true)?;
                if !g_quiet {
                    print_value(&r, g_fmt, g_agent)?;
                }
                Ok(0)
            }
            DohCmd::Apply {
                server,
                secondary,
                template,
                setup_dir,
            } => {
                let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                let arch = sdir.join("archive");
                let dd = policy_opt
                    .as_ref()
                    .map(|p| p.network_profile.doh_defaults.clone())
                    .unwrap_or_default();
                let rc = set_doh_resolver(
                    &sdir,
                    &arch,
                    DohApplyOpts {
                        server: server.unwrap_or(dd.server),
                        secondary: secondary.unwrap_or(dd.secondary),
                        template: template.unwrap_or(dd.template),
                        ..Default::default()
                    },
                )?;
                Ok(rc)
            }
            DohCmd::Restore { full, setup_dir } => {
                let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                let arch = sdir.join("archive");
                let rc = restore_dns_baseline(
                    &sdir,
                    &arch,
                    DohRestoreOpts {
                        quiet: g_quiet,
                        full,
                        fallback_iana_tz: policy_opt
                            .as_ref()
                            .and_then(|p| p.network_profile.fallback_iana_tz.clone()),
                    },
                )?;
                Ok(rc)
            }
            DohCmd::Nudge { setup_dir } => {
                let admin = is_current_process_admin();
                let signaled = NamedEvent::signal_existing(r"Global\MaintSysDohWake");
                let mut fallback_ran = false;
                if !signaled && admin {
                    let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                    let arch = sdir.join("archive");
                    fallback_ran = ensure_doh_tick(&sdir, &arch, g_quiet, false).is_ok();
                }
                if !g_quiet {
                    print_value(
                        &json!({"nudged":signaled,"admin":admin,"fallbackApplied":fallback_ran}),
                        g_fmt,
                        true,
                    )?;
                }
                Ok(0)
            }
            DohCmd::Status { setup_dir } => {
                let sdir = resolve_setup_dir(setup_dir, policy_opt.as_ref());
                let health_p = sdir.join(r"archive\dns-health.json");
                let st: Value = fs::read_to_string(&health_p)
                    .ok()
                    .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
                    .unwrap_or_else(|| json!({}));
                let out = json!({
                    "supervisorAlive": NamedMutex::is_existing(r"Global\AntigravityProxyPairSupervisor"),
                    "dnsHealth": st,
                });
                print_value(&out, g_fmt, g_agent)?;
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
            let msgs = apply_proxy_hardening()?;
            print_value(&msgs, g_fmt, g_agent)?;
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
            print_value(&built.report, g_fmt, g_agent)?;
            Ok(0)
        }
        Cmd::UacWorker { plan } => {
            let done = uac_worker::run_uac_worker(&plan)?;
            print_value(&done, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)), true)?;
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
            git_commit_msg,
            manual_log_note,
        } => {
            if let Some(plan_path) = plan {
                if g_dry {
                    let val: Value = maint_core::sync::read_json_no_bom(&plan_path)?;
                    print_value(&val, g_fmt, g_agent)?;
                    return Ok(0);
                }
                let done = uac_worker::launch_uac_batch(&plan_path, timeout_sec)?;
                print_value(&done, g_fmt, g_agent)?;
                Ok(if done.ok { 0 } else { 1 })
            } else {
                let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%SZ").to_string();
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
                    manual_log_note,
                    git_commits,
                    ..Default::default()
                };
                if g_dry {
                    print_value(&built, g_fmt, g_agent)?;
                    return Ok(0);
                }
                let tmp_plan = std::env::temp_dir().join(format!("maint_uac_plan_{stamp}.json"));
                write_atomic_utf8(
                    &tmp_plan,
                    &format!("{}\n", serde_json::to_string_pretty(&built)?),
                )?;
                let res = uac_worker::launch_uac_batch(&tmp_plan, timeout_sec);
                let _ = fs::remove_file(&tmp_plan);
                let _ = fs::remove_file(tmp_plan.with_extension("done"));
                let done = res?;
                print_value(&done, g_fmt, g_agent)?;
                Ok(if done.ok { 0 } else { 1 })
            }
        }
        Cmd::VerifyProd {
            expect_daemons,
            expect_network_proxy,
            allow_legacy_shims,
        } => {
            let rep = run_verify_prod(&VerifyProdOpts {
                main_dir: main_dir.clone(),
                out_dir_override: cli.out_dir.clone(),
                expect_daemons,
                expect_network_proxy,
                allow_legacy_shims,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, g_fmt, g_agent)?;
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
            target,
            site_overlay_dir,
            git_commit_msg,
            include_devmem_bridge,
            optimize_dev_drive_defender,
            cleanup_legacy_shims,
            install_tasks,
            include_elevated_tasks,
            run_bench,
        } => {
            let rep = run_deploy(&DeployOpts {
                source_bin_dir,
                target_home: target.unwrap_or_else(|| main_dir.clone()),
                out_dir_override: cli.out_dir.clone(),
                site_overlay_dir,
                git_commit_msg,
                include_devmem_bridge,
                optimize_dev_drive_defender,
                cleanup_legacy_shims,
                install_tasks,
                include_elevated_tasks,
                run_bench,
                dry_run: g_dry,
            })?;
            if g_fmt.is_some() || g_agent || rep.dry_run {
                print_value(&rep, g_fmt, g_agent)?;
            } else if let Some(ref v) = rep.verify {
                if v.ok {
                    println!(
                        "PROD_VERIFY_PASS home={} asserts={} logsBytes={}",
                        v.home, v.asserts, v.logs_bytes
                    );
                    println!("DEPLOY_PROD_PASS target={}", rep.target_home);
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
                    println!("DEPLOY_PROD_FAIL target={}", rep.target_home);
                }
            } else {
                println!("DEPLOY_PROD_PASS target={}", rep.target_home);
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Release {
            bump_patch,
            bump_minor,
            bump_major,
            set_major,
            set_minor,
            set_version,
            keep_version,
            confirm_major,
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
                skip_checks,
                run_bench,
                dist_dir,
                deploy_target,
                git_commit,
                git_tag,
                dry_run: g_dry,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, g_fmt, g_agent)?;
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
        Cmd::Bench {
            record,
            exe_path,
            baseline,
            sandbox_only,
            include_live_host_readonly,
            skip_micro,
            strict_baseline,
            iterations,
            out_json,
            out_md,
        } => {
            let rep = run_bench_gate(&BenchGateOpts {
                record,
                exe_path,
                live_home: main_dir.clone(),
                baseline_path: baseline,
                sandbox_only,
                include_live_host_readonly,
                skip_micro,
                strict_baseline,
                iterations,
                out_json,
                out_md,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, g_fmt, g_agent)?;
            } else {
                println!("{}", format_bench_table(&rep));
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Tasks { action } => {
            let pol = policy_opt.unwrap_or_default();
            let rep = match action {
                TasksCmd::Status { include_elevated } => {
                    run_tasks_status(main_dir, &pol, include_elevated)?
                }
                TasksCmd::Install { include_elevated } => {
                    run_tasks_install(main_dir, &pol, include_elevated, g_dry)?
                }
                TasksCmd::Uninstall { include_elevated } => {
                    run_tasks_uninstall(main_dir, &pol, include_elevated, g_dry)?
                }
            };
            print_value(&rep, g_fmt, g_agent)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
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
            print_value(&val, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)), true)?;
            Ok(0)
        }
    }
}
