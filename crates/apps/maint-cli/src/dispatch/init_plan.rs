use crate::args::{CliNetworkInitMode, PlanCliArgs};
use crate::protocol::{CliGlobalCtx, CliOutputFormat, effective_output_format, print_value};
use maint_core::capabilities::{NetworkInitMode, init_maint_home_with_network};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct TelemetryDigestTogglePatch {
    enabled: bool,
    scheduled_weekly_digest: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitCliReply<'a, I: Serialize, C: Serialize, E: Serialize> {
    ok: bool,
    maint_home: String,
    home_source: &'a str,
    out_dir: String,
    initialized: I,
    capabilities: C,
    discovered_extensions: Option<E>,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanStreamMeta<'a> {
    command: &'static str,
    plan_id: &'a str,
    plan_path: String,
    step_count: usize,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanStreamSummary<'a> {
    ok: bool,
    plan_id: &'a str,
    plan_path: String,
    step_count: usize,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanSummaryOnlyReply<'a> {
    ok: bool,
    plan_path: String,
    plan_id: &'a str,
    target: &'a str,
    expires_at_utc: &'a str,
    step_count: usize,
    fingerprint_sha256: &'a str,
    summary_only: bool,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanFullReply<P: Serialize> {
    ok: bool,
    plan_path: String,
    total_steps: usize,
    plan: P,
}

pub(super) struct InitCliOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub home: &'a Path,
    pub home_source: &'static str,
    pub discover: bool,
    pub force: bool,
    pub network_mode: CliNetworkInitMode,
    pub network_preset: Option<String>,
    pub with_statistics: bool,
    pub without_statistics: bool,
    pub ctx: CliGlobalCtx,
}

#[inline(never)]
pub(super) fn cmd_init(opts: InitCliOpts<'_>) -> anyhow::Result<i32> {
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
    let outp = maint_core::OutPaths::new(out_dir);
    fs::create_dir_all(outp.logs_dir())?;
    fs::create_dir_all(outp.reports_dir())?;
    fs::create_dir_all(outp.analytics_dir())?;
    #[cfg(windows)]
    let mut registry = Box::new(
        maint_ops::services::observe_api::discovery::probe_capabilities(
            Some(main_dir),
            Some(out_dir),
        ),
    );
    #[cfg(not(windows))]
    let mut registry = Box::new(maint_core::capabilities::build_capability_registry(
        maint_core::capabilities::ProbeSnapshot {
            maint_home: main_dir.to_path_buf(),
            out_dir: out_dir.to_path_buf(),
            home_source: home_source.to_owned(),
            ..Default::default()
        },
    ));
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
                maint_core::to_json_value(TelemetryDigestTogglePatch {
                    enabled: enable_stats,
                    scheduled_weekly_digest: enable_stats,
                })?,
            )],
            true,
        )?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }
    let ext_rep = if discover {
        #[cfg(windows)]
        {
            let rep = maint_ops::services::observe_api::discovery::discover_suggested_extensions(
                home,
                main_dir,
                registry.dev_drive_root.as_deref().map(Path::new),
            );
            let policy_base = maint_core::HomePaths::new(main_dir).policy();
            let mut patches: Vec<(&str, Value)> = Vec::new();
            if !rep.discovered_adapters.is_empty() {
                patches.push((
                    "/agent_adapters",
                    maint_core::to_json_value(&rep.discovered_adapters)?,
                ));
            }
            if !rep.process_families.is_empty() {
                patches.push((
                    "/process_families",
                    maint_core::to_json_value(&rep.process_families)?,
                ));
            }
            if !patches.is_empty() {
                let _ =
                    maint_core::pool::update_config_local_overlay(&policy_base, &patches, !force)?;
                let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
            }
            Some(rep)
        }
        #[cfg(not(windows))]
        {
            let _ = home;
            Option::<Value>::None
        }
    } else {
        None
    };
    let payload = maint_core::to_json_value(InitCliReply {
        ok: true,
        maint_home: main_dir.display().to_string(),
        home_source,
        out_dir: out_dir.display().to_string(),
        initialized: init_rep,
        capabilities: registry,
        discovered_extensions: ext_rep,
    })?;
    if !ctx.quiet {
        print_value(
            &payload,
            effective_output_format(ctx.format, ctx.agent_summary),
        )?;
    }
    Ok(0)
}

pub(super) fn cmd_plan(
    args: PlanCliArgs,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_stream: bool,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        use maint_core::config::OutPaths;
        use maint_core::sync::write_atomic_utf8;
        use maint_ops::services::remediate_api::plan_engine::{
            PlanBuildOpts, build_plan_from_scan_opts,
        };

        let PlanCliArgs {
            target,
            categories,
            reclaim_categories,
            out,
            max_temp_days,
            dedup_root,
            dedup_min_kib,
            dedup_mode,
            include_cold_seal,
            summary_only,
            max_steps,
        } = args;

        let resolved_temp_days = match max_temp_days {
            Some(d) => d.max(0),
            None => maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map_or(7, |s| {
                    s.policy.thresholds.resolved_temp_file_retention_days()
                }),
        };
        let mut plan = build_plan_from_scan_opts(&PlanBuildOpts {
            main_dir,
            out_dir,
            target,
            categories: &categories,
            max_temp_days: resolved_temp_days,
            include_cold_seal: include_cold_seal.then_some(true),
            reclaim_categories: &reclaim_categories,
            only_zones: &[],
            all_zones: false,
            dedup_root: dedup_root.as_deref(),
            dedup_min_kb: dedup_min_kib,
            dedup_mode: dedup_mode.as_deref(),
        })?;
        let total_steps = plan.steps.len();
        let saved_path = out.unwrap_or_else(|| {
            OutPaths::new(out_dir)
                .plans_dir()
                .join(format!("{}.json", plan.plan_id))
        });
        let mut text = maint_core::to_pretty_json(&plan)?;
        text.push('\n');
        write_atomic_utf8(&saved_path, &text)?;

        if g_stream {
            let truncated_steps: &[maint_ops::services::remediate_api::plan_engine::PlanStep] =
                if summary_only {
                    &[]
                } else if let Some(limit) = max_steps {
                    let keep = limit.min(plan.steps.len());
                    &plan.steps[..keep]
                } else {
                    &plan.steps
                };
            let meta_val = maint_core::to_json_value(PlanStreamMeta {
                command: "plan",
                plan_id: &plan.plan_id,
                plan_path: saved_path.display().to_string(),
                step_count: total_steps,
            })?;
            let sum_val = maint_core::to_json_value(PlanStreamSummary {
                ok: true,
                plan_id: &plan.plan_id,
                plan_path: saved_path.display().to_string(),
                step_count: total_steps,
            })?;
            crate::protocol::stream_ndjson_batch("plan", &meta_val, truncated_steps, &sum_val)?;
        } else {
            let out_val = if summary_only {
                maint_core::to_json_value(PlanSummaryOnlyReply {
                    ok: true,
                    plan_path: saved_path.display().to_string(),
                    plan_id: &plan.plan_id,
                    target: &plan.target,
                    expires_at_utc: &plan.expires_at_utc,
                    step_count: total_steps,
                    fingerprint_sha256: &plan.fingerprint_sha256,
                    summary_only: true,
                })?
            } else {
                if let Some(limit) = max_steps {
                    plan.steps.truncate(limit);
                }
                maint_core::to_json_value(PlanFullReply {
                    ok: true,
                    plan_path: saved_path.display().to_string(),
                    total_steps,
                    plan,
                })?
            };
            print_value(&out_val, out_fmt)?;
        }
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (args, main_dir, out_dir, out_fmt, g_stream);
        Err(maint_core::MaintError::InvalidConfig(
            "plan requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}

pub(super) fn cmd_plan_purge(
    older_than_days: Option<u32>,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        use maint_ops::services::remediate_api::plan_engine::purge_expired_plan_quarantines_for_home;
        let ttl_days = match older_than_days {
            Some(d) => d.max(1),
            None => maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map_or(7, |s| {
                    s.policy.clean_behavior.resolved_quarantine_plan_ttl_days()
                }),
        };
        let eff_dry = g_dry || !g_approve;
        let rep = purge_expired_plan_quarantines_for_home(main_dir, out_dir, ttl_days, eff_dry)?;
        print_value(&rep, out_fmt)?;
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            older_than_days,
            main_dir,
            out_dir,
            out_fmt,
            g_dry,
            g_approve,
        );
        Err(maint_core::MaintError::InvalidConfig(
            "plan purge requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}

pub(super) fn cmd_apply_plan(
    plan: PathBuf,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        let val = maint_ops::services::remediate_api::plan_engine::apply_plan_file(
            &plan, out_dir, g_dry, g_approve,
        )?;
        print_value(&val, out_fmt)?;
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (plan, out_dir, out_fmt, g_dry, g_approve);
        Err(maint_core::MaintError::InvalidConfig(
            "apply requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}

pub(super) fn cmd_rollback_plan(
    plan: PathBuf,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        let val =
            maint_ops::services::remediate_api::plan_engine::rollback_plan_file_with_approval(
                &plan, out_dir, g_dry, g_approve,
            )?;
        print_value(&val, out_fmt)?;
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (plan, out_dir, out_fmt, g_dry, g_approve);
        Err(maint_core::MaintError::InvalidConfig(
            "rollback requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}
