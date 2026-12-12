use crate::agent_ops::{cmd_capabilities, cmd_daemon_reload, cmd_daemon_status, cmd_schema};
use crate::cli_args::{Cli, CliNetworkInitMode, Cmd, DaemonCmd, ReportCmd};
use crate::dispatch_admin::{dispatch_admin_cmd, AdminDispatchCtx};
use crate::mcp_server::{run_mcp_serve, McpExposureProfile};
use crate::protocol::{effective_output_format, print_value, CliOutputFormat};
use maint_analytics::audit::{run_audit_with_sink, AuditOpts};
use maint_analytics::autogc::{run_auto_gc_with_sink, AutoGcOpts};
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
use maint_analytics::plan_engine::{
    apply_plan_file, build_plan_from_scan, rollback_plan_file, run_session_lifecycle_op,
    SessionLifecyclePlanOpts,
};
use maint_analytics::sessions_pipeline::{
    run_session_lifecycle_tick, run_unified_pipeline, SessionLifecycleOpts, UnifiedPipelineOpts,
};
use maint_core::capabilities::{init_maint_home_with_network, NetworkInitMode};
use maint_core::config::OutPaths;
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::now_iso_utc;
use maint_core::sync::write_atomic_utf8;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

struct InitCliOpts<'a> {
    main_dir: &'a std::path::Path,
    out_dir: &'a std::path::Path,
    home: &'a std::path::Path,
    home_source: &'static str,
    discover: bool,
    force: bool,
    network_mode: CliNetworkInitMode,
    network_preset: Option<String>,
    with_statistics: bool,
    without_statistics: bool,
    ctx: crate::protocol::CliGlobalCtx,
}

#[inline(never)]
fn cmd_init(opts: InitCliOpts<'_>) -> anyhow::Result<i32> {
    let InitCliOpts {
        main_dir,
        out_dir,
        home,
        home_source,
        discover,
        force,
        network_mode,
        network_preset,
        with_statistics,
        without_statistics,
        ctx,
    } = opts;
    let g_fmt = ctx.format;
    let g_agent = ctx.agent_summary;
    let outp = maint_core::OutPaths::new(out_dir);
    fs::create_dir_all(outp.logs_dir())?;
    fs::create_dir_all(outp.reports_dir())?;
    fs::create_dir_all(outp.analytics_dir())?;
    let mut registry = Box::new(probe_capabilities(Some(main_dir), Some(out_dir)));
    registry.home_source = home_source.to_owned();
    let resolved_net_mode = match network_mode {
        CliNetworkInitMode::Managed => NetworkInitMode::Managed,
        CliNetworkInitMode::Skip => NetworkInitMode::Skip,
        CliNetworkInitMode::Preset => {
            NetworkInitMode::Preset(network_preset.unwrap_or_else(|| "local_ports".to_owned()))
        }
        CliNetworkInitMode::Ask => {
            if let Some(p) = network_preset {
                NetworkInitMode::Preset(p)
            } else {
                NetworkInitMode::Ask
            }
        }
    };
    let init_rep = init_maint_home_with_network(main_dir, &registry, force, resolved_net_mode)?;
    if with_statistics || without_statistics {
        let enable_stats = with_statistics && !without_statistics;
        let lp_base = maint_core::HomePaths::new(main_dir).logging_policy();
        let _ = maint_core::pool::update_config_local_overlay(
            &lp_base,
            &[(
                "/telemetryDigest",
                json!({
                    "enabled": enable_stats,
                    "scheduled_weekly_digest": enable_stats,
                }),
            )],
            true,
        )?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }
    let ext_rep = if discover {
        let rep = maint_analytics::discovery::discover_suggested_extensions(
            home,
            main_dir,
            registry.dev_drive_root.as_deref().map(std::path::Path::new),
        );
        let _ = maint_analytics::discovery::apply_discovered_extensions_to_local_overlay(
            main_dir, &rep, force,
        )?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
        Some(rep)
    } else {
        None
    };
    let payload = json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "homeSource": home_source,
        "outDir": out_dir.display().to_string(),
        "initialized": init_rep,
        "capabilities": registry,
        "discoveredExtensions": ext_rep,
    });
    print_value(&payload, effective_output_format(g_fmt, g_agent))?;
    Ok(0)
}

pub(crate) fn run_cli(cli: Box<Cli>) -> anyhow::Result<i32> {
    let _trace_scope = maint_core::TraceScope::enter(maint_core::new_op_id("cli"), None);
    let exe_p = std::env::current_exe().ok();
    let home_res = resolve_maint_home(cli.main_dir.as_deref(), exe_p.as_deref());
    let main_dir = &home_res.main_dir;
    let out_dir = resolve_out_dir_from_home(main_dir, cli.out_dir.as_deref());
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let g_fmt = cli.format;
    let g_agent = cli.agent_summary;
    let g_stream = cli.stream;
    let out_fmt = effective_output_format(g_fmt, g_agent);
    let g_dry = cli.dry_run;
    let g_approve = cli.approve && !g_dry;
    let g_quiet = cli.quiet;

    match cli.cmd {
        Cmd::Init {
            discover,
            force,
            network_mode,
            network_preset,
            with_statistics,
            without_statistics,
        } => cmd_init(InitCliOpts {
            main_dir,
            out_dir: &out_dir,
            home: &home,
            home_source: home_res.source,
            discover,
            force,
            network_mode,
            network_preset,
            with_statistics,
            without_statistics,
            ctx: crate::protocol::CliGlobalCtx {
                format: g_fmt,
                agent_summary: g_agent,
                quiet: g_quiet,
            },
        }),
        Cmd::Capabilities => cmd_capabilities(&home_res, &out_dir, g_fmt, g_agent),
        Cmd::Schema { command } => cmd_schema(command.as_deref(), g_fmt, g_agent),
        Cmd::Plan {
            target,
            categories,
            out,
            max_temp_days,
        } => {
            let resolved_temp_days = match max_temp_days {
                Some(d) => d.max(0),
                None => maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(main_dir)
                    .map_or(7, |s| s.policy.thresholds.resolved_a1_days()),
            };
            let plan =
                build_plan_from_scan(main_dir, &out_dir, target, &categories, resolved_temp_days)?;
            let saved_path = out.unwrap_or_else(|| {
                OutPaths::new(&out_dir)
                    .plans_dir()
                    .join(format!("{}.json", plan.plan_id))
            });
            let mut text = maint_core::to_pretty_json(&plan)?;
            text.push('\n');
            write_atomic_utf8(&saved_path, &text)?;
            let out_val = json!({
                "ok": true,
                "planPath": saved_path.display().to_string(),
                "plan": plan,
            });
            if g_stream {
                crate::protocol::stream_ndjson_batch(
                    "plan",
                    &json!({
                        "command": "plan",
                        "planId": plan.plan_id,
                        "planPath": saved_path.display().to_string(),
                        "stepCount": plan.steps.len(),
                    }),
                    &plan.steps,
                    &json!({
                        "ok": true,
                        "planId": plan.plan_id,
                        "planPath": saved_path.display().to_string(),
                        "stepCount": plan.steps.len(),
                    }),
                )?;
            } else {
                print_value(&out_val, out_fmt)?;
            }
            Ok(0)
        }
        Cmd::Apply { plan } => {
            let val = apply_plan_file(&plan, &out_dir, g_dry, g_approve)?;
            print_value(&val, out_fmt)?;
            Ok(0)
        }
        Cmd::Rollback { plan } => {
            let val = rollback_plan_file(&plan, &out_dir, g_dry)?;
            print_value(&val, out_fmt)?;
            Ok(0)
        }
        Cmd::Daemon { action } => match action {
            DaemonCmd::Status => cmd_daemon_status(main_dir, &out_dir, g_fmt, g_agent),
            DaemonCmd::Reload => cmd_daemon_reload(main_dir, &out_dir, g_fmt, g_agent),
        },
        Cmd::Zones { action } => {
            crate::agent_ops::cmd_zones(action, main_dir, g_dry, g_approve, g_fmt, g_agent)
        }
        Cmd::Companion { action } => {
            use crate::cli_args::CompanionCmd;
            use maint_ops::companion::{execute_companion_report, CompanionOp};
            let op = match action {
                CompanionCmd::Status { id, no_liveness } => CompanionOp::Status { id, no_liveness },
                CompanionCmd::Register {
                    spec_json,
                    spec_file,
                    user_scope,
                    optional,
                    owner,
                    log_component,
                } => CompanionOp::Register {
                    spec_json,
                    spec_file,
                    user_scope,
                    optional,
                    owner,
                    log_component,
                },
                CompanionCmd::Remove { id, user_scope } => CompanionOp::Remove { id, user_scope },
                CompanionCmd::Logs {
                    id,
                    lines,
                    include_app_logs,
                    cluster_errors,
                    prune_app_logs,
                } => CompanionOp::Logs {
                    id,
                    lines,
                    include_app_logs,
                    cluster_errors,
                    prune_app_logs,
                },
                CompanionCmd::Pause {
                    id,
                    ttl_sec,
                    reason,
                } => CompanionOp::Pause {
                    id,
                    ttl_sec,
                    reason,
                },
                CompanionCmd::Resume { id } => CompanionOp::Resume { id },
                CompanionCmd::Sync {
                    id,
                    wait_sec,
                    stop_if_dep_down,
                } => CompanionOp::Sync {
                    id,
                    wait_sec,
                    stop_if_dep_down,
                },
                CompanionCmd::Stop { id } => CompanionOp::Stop { id },
                CompanionCmd::Topology => CompanionOp::Topology,
                CompanionCmd::CircuitReset { id } => CompanionOp::CircuitReset { id },
            };
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let report =
                execute_companion_report(op, main_dir, &out_dir, &policy, g_dry, g_approve)?;
            if !g_quiet {
                print_value(&report, out_fmt)?;
            }
            Ok(if report.ok { 0 } else { 1 })
        }
        Cmd::McpServe { profile } => run_mcp_serve(
            main_dir,
            &out_dir,
            profile.map(|p| match p {
                crate::cli_args::CliMcpProfile::Core => McpExposureProfile::Core,
                crate::cli_args::CliMcpProfile::Standard => McpExposureProfile::Standard,
                crate::cli_args::CliMcpProfile::Full => McpExposureProfile::Full,
            }),
        ),
        Cmd::Audit {
            scope,
            no_wsl,
            include_context,
            all_zones,
        } => {
            let audit_opts = AuditOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                scope: scope.into(),
                no_wsl,
                quiet: g_quiet,
                agent_summary: g_agent,
                include_context,
                all_zones,
            };
            let res = if g_stream {
                let stdout = std::io::stdout();
                let mut sink = maint_core::NdjsonWriterSink::new(
                    stdout.lock(),
                    maint_core::new_op_id("audit"),
                );
                let res = run_audit_with_sink(&audit_opts, Some(&mut sink))?;
                let _ = sink.flush();
                return Ok(res.exit_code);
            } else {
                run_audit_with_sink(&audit_opts, None)?
            };
            if g_fmt == Some(CliOutputFormat::Md) {
                println!("{}", fs::read_to_string(&res.report_md_path)?);
            } else if g_fmt == Some(CliOutputFormat::Json) {
                if g_agent {
                    let v: Value = serde_json::from_str(&res.agent_summary_json)?;
                    print_value(&v, Some(CliOutputFormat::Json))?;
                } else {
                    print_value(&res.report, Some(CliOutputFormat::Json))?;
                }
            } else if g_fmt == Some(CliOutputFormat::Jsonl) {
                if g_agent {
                    println!("{}", res.agent_summary_json);
                } else {
                    print_value(&res.report, Some(CliOutputFormat::Jsonl))?;
                }
            } else if g_agent || !g_quiet {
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
                print_value(&rep, out_fmt)?;
            }
            Ok(0)
        }
        Cmd::Autogc(args) => {
            let crate::cli_args::AutogcCliArgs {
                all_safe,
                auto_safe_tier1,
                include_dormant_scan,
                include_git,
                force_cargo_sweep,
                auto_compact_cold,
                compact_only,
                include_soft_locked,
                interleaved,
                all_zones,
                ignore_boot_quiet,
                ignore_hw_guard,
                include_wsl,
                skip_context_audit,
                ids,
                categories,
                only_zones,
                watermark_mode,
                yellow_gb,
                red_gb,
                yellow_pct,
                red_pct,
            } = *args;
            let mut ag_opts = AutoGcOpts::new(main_dir);
            ag_opts.out_dir_override = cli.out_dir.as_deref();
            ag_opts.approve = g_approve;
            ag_opts.auto_safe_tier1 = all_safe || auto_safe_tier1;
            ag_opts.dry_run = g_dry;
            ag_opts.include_dormant_scan = include_dormant_scan;
            ag_opts.include_git = include_git;
            ag_opts.force_cargo_sweep = force_cargo_sweep;
            ag_opts.auto_compact_cold = auto_compact_cold;
            ag_opts.skip_context_audit = skip_context_audit;
            ag_opts.ids = ids;
            ag_opts.categories = categories;
            ag_opts.only_zone_ids = only_zones;
            ag_opts.compact_only = compact_only;
            ag_opts.include_soft_locked = include_soft_locked;
            ag_opts.interleaved = interleaved;
            ag_opts.all_zones = all_zones;
            ag_opts.ignore_boot_quiet = ignore_boot_quiet;
            ag_opts.ignore_hw_guard = ignore_hw_guard;
            ag_opts.include_wsl = include_wsl;
            ag_opts.watermark_mode_override = watermark_mode.as_deref();
            ag_opts.yellow_gb_override = yellow_gb;
            ag_opts.red_gb_override = red_gb;
            ag_opts.yellow_pct_override = yellow_pct;
            ag_opts.red_pct_override = red_pct;
            if g_stream && !g_quiet {
                let stdout = std::io::stdout();
                let mut sink = maint_core::NdjsonWriterSink::new(
                    stdout.lock(),
                    maint_core::new_op_id("autogc"),
                );
                let _rep = run_auto_gc_with_sink(&ag_opts, Some(&mut sink))?;
                let _ = sink.flush();
            } else {
                let rep = run_auto_gc_with_sink(&ag_opts, None)?;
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
                        print_value(&compact, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
                    } else {
                        print_value(&rep, g_fmt)?;
                    }
                }
            }
            Ok(0)
        }
        Cmd::Clean {
            categories,
            paths,
            max_temp_days,
            wsl,
        } => {
            let pol_cur = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let resolved_cats = if categories.is_empty() && paths.is_empty() {
                maint_analytics::clean_catalog::default_safe_clean_categories(&pol_cur)
            } else {
                categories
            };
            let resolved_temp_days = max_temp_days
                .unwrap_or_else(|| pol_cur.thresholds.resolved_a1_days())
                .max(0);
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                categories: resolved_cats,
                paths,
                approve: g_approve,
                max_temp_days: resolved_temp_days,
                include_wsl: wsl,
            })?;
            if !g_quiet {
                print_value(&rep, out_fmt)?;
            }
            Ok(0)
        }
        Cmd::Report { kind } => match kind {
            ReportCmd::Memcache {
                hours,
                include_live,
            } => {
                let live_val = if include_live {
                    let pol = maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)?
                        .policy;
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
                        "ts": now_iso_utc(),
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
                if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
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
            ReportCmd::Gc { sync_history } => {
                if sync_history {
                    let _ = sync_maint_gc_history(&out_dir, main_dir, false)?;
                }
                let built = build_maint_gc_trend_report(&out_dir, main_dir, sync_history)?;
                if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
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
                trace_id,
                scope,
                no_external,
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
                        trace_id: trace_id.unwrap_or_default(),
                        include_external: !no_external,
                        source_scope: Some(scope),
                    },
                )?;
                let op = op_id.as_deref().unwrap_or("");
                if g_stream {
                    crate::protocol::stream_ndjson_batch(
                        "logs",
                        &json!({
                            "command": "report.logs",
                            "hours": hours,
                            "verdict": an.triage_verdict,
                            "totalMatchedEvents": an.total_matched_events,
                        }),
                        &an.warn_error_clusters,
                        &json!({
                            "ok": true,
                            "verdict": an.triage_verdict,
                            "warnErrorCount": an.warn_error_count,
                            "uniqueClustersCount": an.unique_clusters_count,
                        }),
                    )?;
                } else if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                    print_value(&an, g_fmt)?;
                } else if g_agent {
                    println!("{}", format_logs_agent_summary(&an, op));
                } else {
                    println!("{}", format_logs_markdown(&an, op));
                }
                Ok(0)
            }
            #[cfg(feature = "telemetry-digest")]
            ReportCmd::Digest {
                window,
                days,
                hours,
                from,
                to,
                bucket,
                export_spec,
            } => run_digest_cli(DigestCliOpts {
                main_dir,
                out_dir: &out_dir,
                window,
                days,
                hours,
                from,
                to,
                bucket,
                export_spec: &export_spec,
                push: false,
                ctx: crate::protocol::CliGlobalCtx {
                    format: g_fmt,
                    agent_summary: g_agent,
                    quiet: g_quiet,
                },
            }),
        },
        #[cfg(feature = "telemetry-digest")]
        Cmd::Digest {
            window,
            days,
            hours,
            from,
            to,
            bucket,
            export_spec,
            push,
        } => run_digest_cli(DigestCliOpts {
            main_dir,
            out_dir: &out_dir,
            window,
            days,
            hours,
            from,
            to,
            bucket,
            export_spec: &export_spec,
            push: push && !g_dry,
            ctx: crate::protocol::CliGlobalCtx {
                format: g_fmt,
                agent_summary: g_agent,
                quiet: g_quiet,
            },
        }),
        Cmd::Distill(args) => {
            let crate::cli_args::DistillCliArgs {
                mode,
                lifecycle_auto,
                force_interval,
                reclaim_categories,
                include_l1_compact,
                include_l4_seal,
                sync_devmem,
                subagent_gc_mode,
                subagent_min_age_days,
                backfill_fts_limit,
                skip_gateway,
                full_ledger_sync,
                agent,
                search,
                export_ir,
                seal_session,
                restore_archive,
                sources,
            } = *args;
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let eff_mode = if restore_archive.is_some() {
                "restore"
            } else if seal_session.is_some() {
                "seal"
            } else if export_ir {
                "export-ir"
            } else {
                mode.as_str()
            };
            if search.is_some() || matches!(eff_mode, "export-ir" | "seal" | "restore") {
                let res = run_session_lifecycle_op(&SessionLifecyclePlanOpts {
                    out_dir: &out_dir,
                    policy: &policy,
                    mode: eff_mode,
                    agent: agent.as_deref(),
                    session_id: seal_session.as_deref(),
                    archive_id: restore_archive.as_deref(),
                    query: search.as_deref(),
                    sources: &sources,
                    allow_mut: !g_dry && g_approve,
                })?;
                if !g_quiet {
                    print_value(&res, out_fmt)?;
                }
                return Ok(0);
            }
            if lifecycle_auto
                || force_interval
                || !reclaim_categories.is_empty()
                || include_l1_compact.is_some()
                || include_l4_seal.is_some()
                || sync_devmem.is_some()
                || subagent_gc_mode.is_some()
                || subagent_min_age_days.is_some()
                || backfill_fts_limit.is_some()
            {
                let target_agents: Vec<String> = agent
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| vec![s.to_owned()])
                    .unwrap_or_default();
                let rep = run_session_lifecycle_tick(&SessionLifecycleOpts {
                    main_dir,
                    home: &home,
                    out_dir: &out_dir,
                    policy: &policy,
                    dry_run: g_dry,
                    approve: g_approve,
                    lifecycle_auto,
                    force_interval,
                    skip_magpie: skip_gateway,
                    full_ledger_sync,
                    skip_ledger_write: false,
                    mode_override: (!lifecycle_auto).then_some(eff_mode),
                    target_agents: &target_agents,
                    reclaim_categories: &reclaim_categories,
                    include_l1_compact,
                    include_l4_seal,
                    sync_devmem,
                    subagent_gc_mode_override: subagent_gc_mode.as_deref(),
                    subagent_min_age_override: subagent_min_age_days,
                    backfill_fts_limit,
                })?;
                if !g_quiet {
                    print_value(&rep, out_fmt)?;
                }
                return Ok(0);
            }
            let run_mode = if g_dry { "dry-run" } else { eff_mode };
            let mtx =
                maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
            let res = maint_win32::sync::with_named_mutex(&mtx, 15_000, || {
                run_unified_pipeline(&UnifiedPipelineOpts {
                    mode: run_mode,
                    home: &home,
                    out_dir: &out_dir,
                    policy_cfg: &policy.agent_storage_governance,
                    main_dir: Some(main_dir),
                    policy: Some(&policy),
                    skip_magpie: skip_gateway,
                    magpie_csv_file: None,
                    full_ledger_sync,
                })
            })?;
            if !g_quiet {
                print_value(&res, out_fmt)?;
            }
            Ok(0)
        }
        Cmd::Context { force_refresh } => {
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let built =
                invoke_context_audit(&home, &out_dir, main_dir, &policy, force_refresh, "cli")?;
            if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                let jp = maint_core::OutPaths::new(&out_dir).context_audit_latest_json();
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
        other => dispatch_admin_cmd(
            other,
            AdminDispatchCtx {
                main_dir,
                out_dir,
                out_dir_override: cli.out_dir,
                home_res: &home_res,
                g_fmt,
                g_agent,
                g_stream,
                g_dry,
                g_approve,
                g_quiet,
            },
        ),
    }
}

#[cfg(feature = "telemetry-digest")]
struct DigestCliOpts<'a> {
    main_dir: &'a std::path::Path,
    out_dir: &'a std::path::Path,
    window: Option<String>,
    days: Option<f64>,
    hours: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    bucket: Option<String>,
    export_spec: &'a str,
    push: bool,
    ctx: crate::protocol::CliGlobalCtx,
}

#[cfg(feature = "telemetry-digest")]
fn run_digest_cli(opts: DigestCliOpts<'_>) -> anyhow::Result<i32> {
    let DigestCliOpts {
        main_dir,
        out_dir,
        window,
        days,
        hours,
        from,
        to,
        bucket,
        export_spec,
        push,
        ctx,
    } = opts;
    let g_fmt = ctx.format;
    let g_agent = ctx.agent_summary;
    let g_quiet = ctx.quiet;
    use maint_analytics::telemetry_digest::{
        build_otlp_metrics_json, build_telemetry_digest_report, emit_telemetry_push_event,
        format_digest_agent_summary, render_openmetrics_1_0, DigestWindowQuery,
    };

    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let td_cfg = snap_opt
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    if !td_cfg.enabled {
        if !g_quiet {
            match export_spec.trim().to_ascii_lowercase().as_str() {
                "openmetrics" | "prom" | "prometheus" => {
                    println!("# EOF");
                }
                "otlp" | "otlp-json" => {
                    let empty = serde_json::json!({ "resourceMetrics": [] });
                    print_value(&empty, Some(g_fmt.unwrap_or(CliOutputFormat::Json)))?;
                }
                _ => {
                    let payload = serde_json::json!({
                        "ok": true,
                        "enabled": false,
                        "skipped": true,
                        "reason": "telemetry_digest_disabled"
                    });
                    print_value(&payload, effective_output_format(g_fmt, g_agent))?;
                }
            }
        }
        return Ok(0);
    }
    let query = DigestWindowQuery {
        preset: window,
        days,
        hours,
        from_utc: from,
        to_utc: to,
        bucket,
        tz_offset_minutes: None,
        week_start_day: None,
    };
    let built = build_telemetry_digest_report(out_dir, main_dir, &query, None, true)?;
    let push_outcome = if push {
        Some(emit_telemetry_push_event(
            out_dir,
            main_dir,
            maint_core::CLOUD_EVENT_DIGEST_READY,
            &built.digest,
            &td_cfg,
        )?)
    } else {
        None
    };
    if g_quiet {
        return Ok(0);
    }
    match export_spec.trim().to_ascii_lowercase().as_str() {
        "openmetrics" | "prom" | "prometheus" => {
            print!("{}", render_openmetrics_1_0(&built.digest));
            return Ok(0);
        }
        "otlp" | "otlp-json" => {
            let otlp = build_otlp_metrics_json(&built.digest);
            print_value(&otlp, Some(g_fmt.unwrap_or(CliOutputFormat::Json)))?;
            return Ok(0);
        }
        _ => {}
    }
    if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
        if let Some(po) = push_outcome {
            let mut val = serde_json::to_value(&built.digest)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("pushOutcome".to_owned(), serde_json::to_value(po)?);
            }
            print_value(&val, g_fmt)?;
        } else {
            print_value(&built.digest, g_fmt)?;
        }
    } else if g_agent {
        let mut summary = format_digest_agent_summary(&built.digest);
        if let Some(po) = push_outcome {
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("pushOutcome".to_owned(), serde_json::to_value(po)?);
            }
        }
        print_value(&summary, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
    } else {
        println!("{}", built.markdown);
    }
    Ok(0)
}
