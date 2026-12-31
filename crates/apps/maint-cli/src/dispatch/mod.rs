mod init_plan;
mod inventory;
mod observe_reports;
mod remediate;

use crate::args::{Cli, CliMcpTransport, Cmd, DaemonCmd};
use crate::dispatch_admin::{AdminDispatchCtx, dispatch_admin_cmd};
use crate::dispatch_agent::{cmd_capabilities, cmd_daemon_reload, cmd_daemon_status, cmd_schema};
use crate::mcp_server::{McpExposureProfile, run_mcp_serve_with_role};
use crate::protocol::{CliGlobalCtx, CliOutputFormat, effective_output_format};
use init_plan::{
    InitCliOpts, cmd_apply_plan, cmd_init, cmd_plan, cmd_plan_purge, cmd_rollback_plan,
};
#[cfg(feature = "telemetry-digest")]
use observe_reports::{DigestCliOpts, run_digest_cli};
use observe_reports::{cmd_audit, cmd_context, cmd_report_dispatch};
use remediate::{
    GovernorCliOpts, cmd_autogc_dispatch, cmd_clean_dispatch, cmd_companion_dispatch,
    cmd_distill_dispatch, cmd_governor_dispatch,
};

#[derive(Clone, Copy)]
pub(super) struct CmdRunCtx<'a> {
    pub main_dir: &'a std::path::Path,
    pub out_dir: &'a std::path::Path,
    #[cfg(windows)]
    pub out_dir_override: Option<&'a std::path::Path>,
    pub home: &'a std::path::Path,
    pub g_fmt: Option<CliOutputFormat>,
    pub out_fmt: Option<CliOutputFormat>,
    pub g_agent: bool,
    pub g_stream: bool,
    pub g_dry: bool,
    pub g_approve: bool,
    pub g_quiet: bool,
}

pub(crate) fn run_cli(cli: Box<Cli>) -> anyhow::Result<i32> {
    let _trace_scope = maint_core::TraceScope::enter(maint_core::new_op_id("cli"), None);
    let exe_p = std::env::current_exe().ok();
    let home_res =
        maint_core::discovery::resolve_maint_home(cli.main_dir.as_deref(), exe_p.as_deref());
    let main_dir = &home_res.main_dir;
    let out_dir =
        maint_core::discovery::resolve_out_dir_from_home(main_dir, cli.out_dir.as_deref());
    let home = maint_core::host_user_dirs().home;
    let g_fmt = cli.format;
    let g_agent = cli.agent_summary;
    let g_stream = cli.stream;
    let out_fmt = effective_output_format(g_fmt, g_agent);
    let g_dry = cli.dry_run;
    let g_approve = cli.approve && !g_dry;
    let g_quiet = cli.quiet;

    let run_ctx = CmdRunCtx {
        main_dir,
        out_dir: &out_dir,
        #[cfg(windows)]
        out_dir_override: cli.out_dir.as_deref(),
        home: &home,
        g_fmt,
        out_fmt,
        g_agent,
        g_stream,
        g_dry,
        g_approve,
        g_quiet,
    };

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
            ctx: CliGlobalCtx {
                format: g_fmt,
                agent_summary: g_agent,
                quiet: g_quiet,
            },
        }),
        Cmd::Capabilities => cmd_capabilities(&home_res, &out_dir, g_fmt, g_agent),
        Cmd::Inventory(args) => inventory::run(&args, main_dir, &out_dir, g_stream, out_fmt),
        Cmd::Schema { command } => cmd_schema(command.as_deref(), g_fmt, g_agent),
        Cmd::Plan(plan_args) => cmd_plan(*plan_args, main_dir, &out_dir, out_fmt, g_stream),
        Cmd::PlanPurge { older_than_days } => cmd_plan_purge(
            older_than_days,
            main_dir,
            &out_dir,
            out_fmt,
            g_dry,
            g_approve,
        ),
        Cmd::Apply { plan } => cmd_apply_plan(plan, &out_dir, out_fmt, g_dry, g_approve),
        Cmd::Rollback { plan } => cmd_rollback_plan(plan, &out_dir, out_fmt, g_dry, g_approve),
        Cmd::Daemon { action } => match action {
            DaemonCmd::Status => cmd_daemon_status(main_dir, &out_dir, g_fmt, g_agent),
            DaemonCmd::Reload => cmd_daemon_reload(main_dir, &out_dir, g_fmt, g_agent),
        },
        Cmd::Zones { action } => {
            crate::dispatch_agent::cmd_zones(action, main_dir, g_dry, g_approve, g_fmt, g_agent)
        }
        Cmd::Companion { action } => cmd_companion_dispatch(action, &run_ctx),
        Cmd::McpServe {
            profile,
            transport,
            bind,
            port,
            trusted_hosts,
            audience,
            token_env,
            role,
        } => {
            let prof_override = profile.map(|p| match p {
                crate::args::CliMcpProfile::Core => McpExposureProfile::Core,
                crate::args::CliMcpProfile::Standard => McpExposureProfile::Standard,
                crate::args::CliMcpProfile::Full => McpExposureProfile::Full,
            });
            match transport {
                CliMcpTransport::Stdio => {
                    run_mcp_serve_with_role(main_dir, &out_dir, prof_override, role)
                }
                CliMcpTransport::Http => Ok(maint_ops::mcp::run_http_mcp_serve_loop(
                    main_dir,
                    &out_dir,
                    maint_ops::mcp::HttpMcpServeOpts {
                        profile_override: prof_override,
                        role_override: role,
                        bind_addr: bind,
                        port,
                        trusted_hosts,
                        audience,
                        token_env,
                        cli_schema_fn: Some(std::sync::Arc::new(crate::protocol::build_cli_schema)),
                    },
                    |banner| {
                        println!("{banner}");
                    },
                )?),
            }
        }
        Cmd::Audit {
            scope,
            no_wsl,
            include_context,
            all_zones,
        } => cmd_audit(scope, no_wsl, include_context, all_zones, &run_ctx),
        Cmd::Governor {
            once,
            reason,
            force_memory_file_cache_report,
            force_log_distill,
            skip_wsl,
            wsl_only,
            inference_only,
            immediate_if_idle,
        } => cmd_governor_dispatch(
            GovernorCliOpts {
                once,
                reason,
                force_memory_file_cache_report,
                force_log_distill,
                skip_wsl,
                wsl_only,
                inference_only,
                immediate_if_idle,
            },
            &run_ctx,
        ),
        Cmd::Autogc(args) => cmd_autogc_dispatch(*args, &run_ctx),
        Cmd::Clean {
            categories,
            paths,
            max_temp_days,
            wsl,
        } => cmd_clean_dispatch(categories, paths, max_temp_days, wsl, &run_ctx),
        Cmd::Report { kind } => cmd_report_dispatch(kind, &run_ctx),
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
            ctx: CliGlobalCtx {
                format: g_fmt,
                agent_summary: g_agent,
                quiet: g_quiet,
            },
        }),
        Cmd::Distill(args) => cmd_distill_dispatch(*args, &run_ctx),
        Cmd::Context { force_refresh } => cmd_context(force_refresh, &run_ctx),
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
