use super::CmdRunCtx;
#[cfg(feature = "telemetry-digest")]
use crate::args::ReportDigestArgs;
use crate::args::{CliAuditScope, ReportCmd, ReportLogsArgs};
#[cfg(feature = "telemetry-digest")]
use crate::formatters::format_telemetry_digest_markdown;
use crate::formatters::{
    format_audit_markdown, format_context_telemetry_markdown, format_logs_markdown,
    format_memory_file_cache_markdown, format_storage_reclaim_markdown,
};
#[cfg(feature = "telemetry-digest")]
use crate::protocol::{CliGlobalCtx, effective_output_format};
use crate::protocol::{CliOutputFormat, print_value};
use maint_ops::services::HostOpsRuntime;
use maint_ops::services::ObserveService;
use maint_ops::services::observe_api::context_telemetry::invoke_context_audit;
use maint_ops::services::observe_api::logs::{
    LogFilterOpts, format_logs_agent_summary, get_maint_log_analytics,
};
use maint_ops::services::observe_api::memory_file_cache::{
    build_maint_memory_file_cache_report, format_memory_file_cache_agent_summary,
};
use maint_ops::services::observe_api::storage_reclaim::{
    build_maint_storage_reclaim_report, format_storage_reclaim_agent_summary,
};
use serde::Serialize;
#[cfg(windows)]
use serde_json::Value;
#[cfg(feature = "telemetry-digest")]
use std::path::Path;

#[cfg(not(windows))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PortableAuditReply {
    ok: bool,
    supported: bool,
    scope: &'static str,
    platform: &'static str,
    host_telemetry: serde_json::Value,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EmptyOtlpReply {
    resource_metrics: &'static [u8],
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
struct DigestDisabledReply {
    ok: bool,
    enabled: bool,
    skipped: bool,
    reason: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogsStreamMeta<'a> {
    command: &'static str,
    hours: i64,
    verdict: &'a str,
    total_matched_events: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogsStreamSummary<'a> {
    ok: bool,
    verdict: &'a str,
    warn_error_count: usize,
    unique_clusters_count: usize,
}

pub(super) fn cmd_audit(
    scope: CliAuditScope,
    no_wsl: bool,
    include_context: bool,
    all_zones: bool,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        use maint_ops::services::observe_api::audit::{AuditOpts, run_audit_with_sink};
        let audit_opts = AuditOpts {
            main_dir: rc.main_dir,
            out_dir_override: rc.out_dir_override,
            scope: scope.into(),
            no_wsl,
            quiet: rc.g_quiet,
            agent_summary: rc.g_agent,
            include_context,
            all_zones,
        };
        let res = if rc.g_stream {
            let stdout = std::io::stdout();
            let mut sink =
                maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id("audit"));
            let res = run_audit_with_sink(&audit_opts, Some(&mut sink))?;
            let _ = sink.flush();
            return Ok(res.exit_code);
        } else {
            run_audit_with_sink(&audit_opts, None)?
        };
        if matches!(rc.g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
            println!(
                "{}",
                format_audit_markdown(&res.verdict, res.exit_code, &res.op_id, &res.report)
            );
        } else if rc.g_fmt == Some(CliOutputFormat::Json) {
            if rc.g_agent {
                let v: Value = maint_core::from_json_bytes(res.agent_summary_json.as_bytes())?;
                print_value(&v, Some(CliOutputFormat::Json))?;
            } else {
                print_value(&res.report, Some(CliOutputFormat::Json))?;
            }
        } else if rc.g_fmt == Some(CliOutputFormat::Jsonl) {
            if rc.g_agent {
                println!("{}", res.agent_summary_json);
            } else {
                print_value(&res.report, Some(CliOutputFormat::Jsonl))?;
            }
        } else if rc.g_agent || !rc.g_quiet {
            println!("{}", res.agent_summary_json);
        }
        Ok(res.exit_code)
    }
    #[cfg(not(windows))]
    {
        let _ = (no_wsl, include_context, all_zones);
        let hw = maint_ops::services::observe_api::facade::build_portable_host_hardware_payload(
            rc.main_dir,
            rc.out_dir,
        );
        let payload = maint_core::to_json_value(PortableAuditReply {
            ok: true,
            supported: true,
            scope: maint_core::platform_dto::AuditScope::from(scope).as_str(),
            platform: maint_core::platform_ports().identity.id,
            host_telemetry: hw,
        })?;
        if matches!(rc.g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
            println!(
                "{}",
                format_audit_markdown("HEALTHY", 0, "portable", &payload)
            );
        } else if !rc.g_quiet {
            print_value(&payload, rc.out_fmt)?;
        }
        Ok(0)
    }
}

pub(super) fn cmd_context(force_refresh: bool, rc: &CmdRunCtx<'_>) -> anyhow::Result<i32> {
    let policy = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(rc.main_dir)?
        .policy;
    let built = invoke_context_audit(rc.home, rc.out_dir, rc.main_dir, &policy, force_refresh)?;
    if matches!(
        rc.g_fmt,
        Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)
    ) {
        print_value(&built.report, rc.g_fmt)?;
    } else if rc.g_agent {
        println!("{}", built.agent_summary_json);
    } else {
        println!("{}", format_context_telemetry_markdown(&built));
    }
    Ok(0)
}

#[cfg(feature = "telemetry-digest")]
pub(super) struct DigestCliOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub window: Option<String>,
    pub days: Option<f64>,
    pub hours: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub bucket: Option<String>,
    pub export_spec: &'a str,
    pub push: bool,
    pub ctx: CliGlobalCtx,
}

#[cfg(feature = "telemetry-digest")]
pub(super) fn run_digest_cli(opts: DigestCliOpts<'_>) -> anyhow::Result<i32> {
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
    use maint_ops::services::observe_api::telemetry_digest::{
        DigestWindowQuery, build_otlp_metrics_json, build_telemetry_digest_report,
        format_digest_agent_summary, render_openmetrics_1_0,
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
                "openmetrics" => {
                    println!("# EOF");
                }
                "otlp" => {
                    let empty = EmptyOtlpReply {
                        resource_metrics: &[],
                    };
                    print_value(&empty, Some(g_fmt.unwrap_or(CliOutputFormat::Json)))?;
                }
                _ => {
                    let payload = DigestDisabledReply {
                        ok: true,
                        enabled: false,
                        skipped: true,
                        reason: "telemetry_digest_disabled",
                    };
                    if matches!(g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
                        println!("# Telemetry Digest Summary\n\nTelemetry digest is disabled.");
                    } else {
                        print_value(&payload, effective_output_format(g_fmt, g_agent))?;
                    }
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
        Some(maint_ops::persist::append_digest_push_event(
            out_dir,
            main_dir,
            "dev.maint.telemetry.digest.ready.v1",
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
        "openmetrics" => {
            print!("{}", render_openmetrics_1_0(&built.digest));
            return Ok(0);
        }
        "otlp" => {
            let otlp = build_otlp_metrics_json(&built.digest);
            print_value(&otlp, Some(g_fmt.unwrap_or(CliOutputFormat::Json)))?;
            return Ok(0);
        }
        _ => {}
    }
    if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
        if let Some(po) = push_outcome {
            let mut val = maint_core::to_json_value(&built.digest)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("pushOutcome".to_owned(), po);
            }
            print_value(&val, g_fmt)?;
        } else {
            print_value(&built.digest, g_fmt)?;
        }
    } else if g_agent {
        let mut summary = format_digest_agent_summary(&built.digest);
        if let (Some(po), Some(obj)) = (push_outcome, summary.as_object_mut()) {
            obj.insert("pushOutcome".to_owned(), po);
        }
        print_value(&summary, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
    } else {
        println!("{}", format_telemetry_digest_markdown(&built));
    }
    Ok(0)
}

#[inline(never)]
pub(super) fn cmd_report_dispatch(kind: ReportCmd, rc: &CmdRunCtx<'_>) -> anyhow::Result<i32> {
    let CmdRunCtx {
        main_dir,
        out_dir,
        g_fmt,
        g_agent,
        g_stream,
        g_quiet,
        ..
    } = *rc;
    #[cfg(not(feature = "telemetry-digest"))]
    let _ = g_quiet;
    match kind {
        ReportCmd::MemoryFileCache {
            hours,
            include_live,
        } => {
            let live_val = if include_live {
                let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
                Some(HostOpsRuntime.sample_live_memory_file_cache(&mut exec_ctx, main_dir)?)
            } else {
                None
            };
            let built =
                build_maint_memory_file_cache_report(out_dir, main_dir, hours, live_val.as_ref())?;
            if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                print_value(&built.analytics, g_fmt)?;
            } else if g_agent {
                println!(
                    "{}",
                    format_memory_file_cache_agent_summary(&built, out_dir)
                );
            } else {
                println!("{}", format_memory_file_cache_markdown(&built));
            }
            Ok(0)
        }
        ReportCmd::StorageReclaim { sync_history } => {
            let _ = sync_history;
            let built = build_maint_storage_reclaim_report(out_dir, main_dir)?;
            if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                print_value(&built.analytics, g_fmt)?;
            } else if g_agent {
                print_value(
                    &format_storage_reclaim_agent_summary(&built),
                    Some(CliOutputFormat::Jsonl),
                )?;
            } else {
                println!("{}", format_storage_reclaim_markdown(&built));
            }
            Ok(0)
        }
        ReportCmd::Logs(logs_args) => {
            let ReportLogsArgs {
                hours,
                level,
                component,
                domain,
                op_id,
                trace_id,
                scope,
                include_external,
            } = *logs_args;
            let an = get_maint_log_analytics(
                Some(out_dir),
                main_dir,
                &LogFilterOpts {
                    hours,
                    levels: level,
                    components: component,
                    domains: domain,
                    op_id: op_id.clone().unwrap_or_default(),
                    trace_id: trace_id.unwrap_or_default(),
                    include_external,
                    source_scope: Some(scope),
                },
            )?;
            let op = op_id.as_deref().unwrap_or("");
            if g_stream {
                crate::protocol::stream_ndjson_batch(
                    "logs",
                    &maint_core::to_json_value(LogsStreamMeta {
                        command: "report.logs",
                        hours,
                        verdict: &an.triage_verdict,
                        total_matched_events: an.total_matched_events,
                    })?,
                    &an.warn_error_clusters,
                    &maint_core::to_json_value(LogsStreamSummary {
                        ok: true,
                        verdict: &an.triage_verdict,
                        warn_error_count: an.warn_error_count,
                        unique_clusters_count: an.unique_clusters_count,
                    })?,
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
        ReportCmd::Digest(digest_args) => {
            let ReportDigestArgs {
                window,
                days,
                hours,
                from,
                to,
                bucket,
                export_spec,
            } = *digest_args;
            run_digest_cli(DigestCliOpts {
                main_dir,
                out_dir,
                window,
                days,
                hours,
                from,
                to,
                bucket,
                export_spec: &export_spec,
                push: false,
                ctx: CliGlobalCtx {
                    format: g_fmt,
                    agent_summary: g_agent,
                    quiet: g_quiet,
                },
            })
        }
    }
}
