mod uac_worker;

use clap::{Parser, Subcommand, ValueEnum};
use maint_analytics::audit::{run_audit, verify_docs_contract, AuditOpts, AuditScope};
use maint_analytics::autogc::{run_auto_gc, AutoGcOpts};
use maint_analytics::clean::{run_clean, CleanOpts};
use maint_analytics::context_telemetry::invoke_context_audit;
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
    IngestStats,
};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::logging::{decode_win_cli_bytes, enable_utf8_console, is_current_process_admin};
use maint_core::sync::{write_atomic_utf8, NamedEvent, NamedMutex};
use maint_win32::doh::{
    apply_proxy_hardening, doh_guard_decision, ensure_doh_tick, restore_dns_baseline,
    set_doh_resolver, verify_ports_contract, DohApplyOpts, DohRestoreOpts,
};
use maint_win32::sys_info::find_path_executables;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl From<CliAuditScope> for AuditScope {
    fn from(v: CliAuditScope) -> Self {
        match v {
            CliAuditScope::Quick => Self::Quick,
            CliAuditScope::Full => Self::Full,
            CliAuditScope::Security => Self::Security,
            CliAuditScope::Network => Self::Network,
            CliAuditScope::Context => Self::Context,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "maint",
    version,
    about = "Unified Rust PC Maintenance & Network Governance CLI"
)]
struct Cli {
    #[arg(long, default_value = r"C:\Maintenance", global = true)]
    main_dir: PathBuf,
    #[arg(long, global = true)]
    out_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    Audit {
        #[arg(long, value_enum, ignore_case = true, default_value_t = CliAuditScope::Quick)]
        scope: CliAuditScope,
        #[arg(long)]
        no_wsl: bool,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        agent_summary: bool,
        #[arg(long)]
        json_only: bool,
        #[arg(long)]
        include_context: bool,
    },
    Governor {
        #[arg(long)]
        once: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "manual")]
        reason: String,
        #[arg(long)]
        force_memcache_report: bool,
        #[arg(long)]
        force_log_distill: bool,
        #[arg(long)]
        skip_wsl: bool,
        #[arg(long)]
        wsl_only: bool,
        #[arg(long)]
        inference_only: bool,
        #[arg(long)]
        immediate_if_idle: bool,
        #[arg(long)]
        agent_summary: bool,
    },
    Autogc {
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        all_safe: bool,
        #[arg(long)]
        auto_safe_tier1: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        include_dormant_scan: bool,
        #[arg(long)]
        force_cargo_sweep: bool,
        #[arg(long)]
        auto_compact_cold: bool,
        #[arg(long)]
        compact_only: bool,
        #[arg(long)]
        include_soft_locked: bool,
        #[arg(long)]
        skip_context_audit: bool,
        #[arg(long, value_delimiter = ',')]
        ids: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long)]
        agent_summary: bool,
    },
    Clean {
        #[arg(long, value_delimiter = ',')]
        categories: Vec<String>,
        #[arg(long)]
        paths: Vec<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_t = 7)]
        max_temp_days: i64,
        #[arg(long)]
        include_protected_exceptions: bool,
    },
    Report {
        #[command(subcommand)]
        kind: ReportCmd,
    },
    Distill {
        #[arg(long, default_value = "clean")]
        mode: String,
        #[arg(long)]
        skip_magpie: bool,
        #[arg(long)]
        full_ledger_sync: bool,
        #[arg(long)]
        json_only: bool,
        #[arg(long)]
        quiet: bool,
    },
    Context {
        #[arg(long)]
        force_refresh: bool,
        #[arg(long)]
        agent_summary: bool,
        #[arg(long)]
        json_only: bool,
    },
    SyncDevmem {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        all_repos: bool,
        #[arg(long)]
        wake_gpu: bool,
        #[arg(long, default_value_t = 40)]
        max_insert: u32,
        #[arg(long)]
        json_only: bool,
        #[arg(long)]
        quiet: bool,
    },
    NetVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    DocsVerify {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Doh {
        #[command(subcommand)]
        action: DohCmd,
    },
    Harden,
    TokenLedger {
        #[arg(long)]
        csv: Option<PathBuf>,
        #[arg(long)]
        full_sync: bool,
    },
    UacWorker {
        #[arg(long)]
        plan: PathBuf,
    },
    UacBatch {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value_t = 180)]
        timeout_sec: u32,
    },
    SelfTest,
}

#[derive(Debug, Subcommand)]
enum ReportCmd {
    Memcache {
        #[arg(long, default_value_t = 48)]
        hours: i64,
        #[arg(long)]
        include_live: bool,
        #[arg(long)]
        agent_summary: bool,
        #[arg(long)]
        json_only: bool,
    },
    Gc {
        #[arg(long)]
        sync_history: bool,
        #[arg(long)]
        agent_summary: bool,
        #[arg(long)]
        json_only: bool,
    },
    Logs {
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long, value_delimiter = ',')]
        level: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        component: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        domain: Vec<String>,
        #[arg(long)]
        op_id: Option<String>,
        #[arg(long)]
        no_external: bool,
        #[arg(long)]
        agent_summary: bool,
        #[arg(long)]
        json_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DohCmd {
    Check {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Apply {
        #[arg(long, default_value = "1.12.12.12")]
        server: String,
        #[arg(long, default_value = "120.53.53.53")]
        secondary: String,
        #[arg(long, default_value = "https://doh.pub/dns-query")]
        template: String,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Restore {
        #[arg(long)]
        full: bool,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        setup_dir: Option<PathBuf>,
    },
    Selftest,
}

fn default_setup_dir(cli_dir: Option<PathBuf>) -> PathBuf {
    cli_dir.unwrap_or_else(|| {
        PathBuf::from(expand_env_vars(
            r"%LOCALAPPDATA%\AntigravityProxyPair\setup",
        ))
    })
}

fn resolve_out_dir(main_dir: &Path, ov: Option<&PathBuf>) -> PathBuf {
    if let Some(d) = ov {
        return d.clone();
    }
    Policy::load_from_main_dir(main_dir)
        .map(|p| p.resolved_output_dir())
        .unwrap_or_else(|_| PathBuf::from(expand_env_vars(r"%LOCALAPPDATA%\PC-Maintenance")))
}

fn main() {
    enable_utf8_console();
    let cli = Cli::parse();
    let code = match run_cli(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("maint error: {e}");
            1
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

fn run_cli(cli: Cli) -> anyhow::Result<i32> {
    let main_dir = &cli.main_dir;
    let out_dir = resolve_out_dir(main_dir, cli.out_dir.as_ref());
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());

    match cli.cmd {
        Cmd::Audit {
            scope,
            no_wsl,
            quiet,
            agent_summary,
            json_only,
            include_context,
        } => {
            let res = run_audit(&AuditOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                scope: scope.into(),
                no_wsl,
                quiet,
                agent_summary,
                include_context,
            })?;
            if json_only {
                println!("{}", serde_json::to_string(&res.report)?);
            } else if agent_summary || !quiet {
                println!("{}", res.agent_summary_json);
            }
            Ok(res.exit_code)
        }
        Cmd::Governor {
            once: _,
            dry_run,
            reason,
            force_memcache_report,
            force_log_distill,
            skip_wsl,
            wsl_only,
            inference_only,
            immediate_if_idle,
            agent_summary,
        } => {
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                reason: &reason,
                dry_run,
                force_memcache_report,
                force_log_distill,
                skip_wsl,
                wsl_only,
                inference_only,
                immediate_if_idle,
            })?;
            if agent_summary {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
            Ok(0)
        }
        Cmd::Autogc {
            approve,
            all_safe,
            auto_safe_tier1,
            dry_run,
            include_dormant_scan,
            force_cargo_sweep,
            auto_compact_cold,
            compact_only,
            include_soft_locked,
            skip_context_audit,
            ids,
            categories,
            agent_summary,
        } => {
            let eff_approve = approve || all_safe || auto_safe_tier1;
            let rep = run_auto_gc(&AutoGcOpts {
                main_dir,
                out_dir_override: cli.out_dir.as_deref(),
                approve: eff_approve,
                dry_run,
                include_dormant_scan,
                force_cargo_sweep,
                auto_compact_cold,
                skip_context_audit,
                ids,
                categories,
                compact_only,
                include_soft_locked,
            })?;
            let compact = json!({
                "mode": rep.mode,
                "watermark": rep.watermark,
                "drives": rep.drives,
                "summary": rep.summary,
                "executedCount": rep.executed.len(),
                "executed": rep.executed,
            });
            if agent_summary {
                println!("{}", serde_json::to_string(&compact)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
            Ok(0)
        }
        Cmd::Clean {
            categories,
            paths,
            approve,
            max_temp_days,
            include_protected_exceptions,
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
                approve,
                max_temp_days,
                include_protected_exceptions,
            })?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(0)
        }
        Cmd::Report { kind } => match kind {
            ReportCmd::Memcache {
                hours,
                include_live,
                agent_summary,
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
                if json_only {
                    println!("{}", fs::read_to_string(&built.json_path)?);
                } else if agent_summary {
                    println!("{}", format_mem_cache_agent_summary(&built, &out_dir));
                } else {
                    println!("{}", fs::read_to_string(&built.md_path)?);
                }
                Ok(0)
            }
            ReportCmd::Gc {
                sync_history,
                agent_summary,
                json_only,
            } => {
                if sync_history {
                    let _ = sync_maint_gc_history(&out_dir, main_dir, false)?;
                }
                let built = build_maint_gc_trend_report(&out_dir, main_dir, sync_history)?;
                if json_only {
                    println!("{}", fs::read_to_string(&built.json_path)?);
                } else if agent_summary {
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
                agent_summary,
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
                if json_only {
                    println!("{}", serde_json::to_string(&an)?);
                } else if agent_summary {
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
            quiet,
        } => {
            let policy = Policy::load_from_main_dir(main_dir)?;
            let res = run_unified_pipeline(&UnifiedPipelineOpts {
                mode: &mode,
                home: &home,
                out_dir: &out_dir,
                policy_cfg: &policy.gemini_governance,
                skip_magpie,
                magpie_csv_file: None,
                full_ledger_sync,
            })?;
            if !quiet {
                if json_only {
                    println!("{}", serde_json::to_string(&res)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
            Ok(0)
        }
        Cmd::Context {
            force_refresh,
            agent_summary,
            json_only,
        } => {
            let policy = Policy::load_from_main_dir(main_dir)?;
            let built =
                invoke_context_audit(&home, &out_dir, main_dir, &policy, force_refresh, "cli")?;
            if json_only {
                let jp = out_dir.join(r"analytics\context\context-audit-latest.json");
                if jp.is_file() {
                    println!("{}", fs::read_to_string(&jp)?);
                } else {
                    println!("{}", built.agent_summary_json);
                }
            } else if agent_summary {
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
            quiet,
        } => {
            let py = Path::new(r"R:\dev-memory\.venv\Scripts\python.exe");
            let local_script = main_dir.join(r"lib\devmem_bridge.py");
            let script = if local_script.is_file() {
                local_script.as_path()
            } else {
                Path::new(r"R:\dev-memory\scripts\devmem_bridge.py")
            };
            if !py.is_file() || !script.is_file() {
                if !quiet {
                    println!("{{\"ok\":false,\"reason\":\"dev-memory bridge missing\"}}");
                }
                return Ok(1);
            }
            let pol_p = main_dir.join(r"config\policy.json");
            let mut cmd = Command::new(py);
            cmd.env("PYTHONUTF8", "1")
                .env("PYTHONIOENCODING", "utf-8")
                .arg(script)
                .arg("--out-dir")
                .arg(&out_dir)
                .arg("--policy-json")
                .arg(&pol_p)
                .arg("--max-insert")
                .arg(max_insert.to_string());
            if apply {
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
            if !quiet {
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
            let sdir = default_setup_dir(setup_dir);
            let rep = verify_ports_contract(&sdir)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::DocsVerify { setup_dir } => {
            let sdir = default_setup_dir(setup_dir);
            let rep = verify_docs_contract(&sdir, Some(main_dir))?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(if rep.failed_count == 0 { 0 } else { 10 })
        }
        Cmd::Doh { action } => match action {
            DohCmd::Check { setup_dir } => {
                let sdir = default_setup_dir(setup_dir);
                let arch = sdir.join("archive");
                let r = ensure_doh_tick(&sdir, &arch, true, false)?;
                println!("{}", serde_json::to_string_pretty(&r)?);
                Ok(0)
            }
            DohCmd::Ensure { quiet, setup_dir } => {
                let sdir = default_setup_dir(setup_dir);
                let arch = sdir.join("archive");
                let r = ensure_doh_tick(&sdir, &arch, quiet, true)?;
                if !quiet {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                }
                Ok(0)
            }
            DohCmd::Apply {
                server,
                secondary,
                template,
                setup_dir,
            } => {
                let sdir = default_setup_dir(setup_dir);
                let arch = sdir.join("archive");
                let rc = set_doh_resolver(
                    &sdir,
                    &arch,
                    DohApplyOpts {
                        server,
                        secondary,
                        template,
                        ..Default::default()
                    },
                )?;
                Ok(rc)
            }
            DohCmd::Restore {
                full,
                quiet,
                setup_dir,
            } => {
                let sdir = default_setup_dir(setup_dir);
                let arch = sdir.join("archive");
                let rc = restore_dns_baseline(&sdir, &arch, DohRestoreOpts { quiet, full })?;
                Ok(rc)
            }
            DohCmd::Nudge { quiet, setup_dir } => {
                let admin = is_current_process_admin();
                let signaled = NamedEvent::signal_existing(r"Global\MaintSysDohWake");
                let mut fallback_ran = false;
                if !signaled && admin {
                    let sdir = default_setup_dir(setup_dir);
                    let arch = sdir.join("archive");
                    fallback_ran = ensure_doh_tick(&sdir, &arch, quiet, false).is_ok();
                }
                if !quiet {
                    println!(
                        "{{\"nudged\":{signaled},\"admin\":{admin},\"fallbackApplied\":{fallback_ran}}}"
                    );
                }
                Ok(0)
            }
            DohCmd::Status { setup_dir } => {
                let sdir = default_setup_dir(setup_dir);
                let health_p = sdir.join(r"archive\dns-health.json");
                let st: Value = fs::read_to_string(&health_p)
                    .ok()
                    .and_then(|s| {
                        serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok()
                    })
                    .unwrap_or_else(|| json!({}));
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "supervisorAlive": NamedMutex::is_existing(r"Global\AntigravityProxyPairSupervisor"),
                        "dnsHealth": st,
                    }))?
                );
                Ok(0)
            }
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
            println!("{}", serde_json::to_string_pretty(&msgs)?);
            Ok(0)
        }
        Cmd::TokenLedger { csv, full_sync } => {
            let ledger_p = out_dir.join(r"analytics\sessions\usage-ledger.sqlite");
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
            println!("{}", serde_json::to_string_pretty(&built.report)?);
            Ok(0)
        }
        Cmd::UacWorker { plan } => {
            let done = uac_worker::run_uac_worker(&plan)?;
            println!("{}", serde_json::to_string(&done)?);
            Ok(if done.ok { 0 } else { 1 })
        }
        Cmd::UacBatch { plan, timeout_sec } => {
            let done = uac_worker::launch_uac_batch(&plan, timeout_sec)?;
            println!("{}", serde_json::to_string_pretty(&done)?);
            Ok(if done.ok { 0 } else { 1 })
        }
        Cmd::SelfTest => {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "ok": true,
                    "admin": is_current_process_admin(),
                    "mainDir": main_dir.display().to_string(),
                    "outDir": out_dir.display().to_string(),
                }))?
            );
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_subcommand_parses_all_production_routes() {
        let p1 = Cli::try_parse_from([
            "maint",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--agent-summary",
        ]);
        assert!(p1.is_ok());
        let p1_lower = Cli::try_parse_from([
            "maint",
            "audit",
            "--scope",
            "full",
            "--quiet",
            "--json-only",
        ]);
        assert!(p1_lower.is_ok());
        let p2 = Cli::try_parse_from(["maint", "doh", "nudge", "--quiet"]);
        assert!(p2.is_ok());
        let p3 = Cli::try_parse_from(["maint", "uac-worker", "--plan", "plan.json"]);
        assert!(p3.is_ok());
        let p4 = Cli::try_parse_from([
            "maint",
            "report",
            "logs",
            "--hours",
            "12",
            "--level",
            "WARN,ERROR",
            "--domain",
            "MEM",
            "--no-external",
            "--agent-summary",
        ]);
        assert!(p4.is_ok());
        let p5 = Cli::try_parse_from([
            "maint",
            "governor",
            "--once",
            "--wsl-only",
            "--immediate-if-idle",
            "--agent-summary",
        ]);
        assert!(p5.is_ok());
        let p6 = Cli::try_parse_from([
            "maint",
            "autogc",
            "--all-safe",
            "--ids",
            "GC-1,GC-2",
            "--categories",
            "CargoSweep",
            "--compact-only",
            "--include-soft-locked",
            "--agent-summary",
        ]);
        assert!(p6.is_ok());
    }

    #[test]
    fn manifested_cli_decodes_cp936_fsutil_bytes_losslessly() {
        let gbk_fsutil = [
            0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7, 0xBF, 0xAA, 0xB7, 0xA2, 0xC8, 0xCB, 0xD4, 0xB1,
            0xBE, 0xED,
        ];
        assert_eq!(decode_win_cli_bytes(&gbk_fsutil), "这不是开发人员卷");
    }
}
