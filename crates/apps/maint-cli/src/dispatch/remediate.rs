use super::CmdRunCtx;
use crate::args::{AutogcCliArgs, CompanionCmd, DistillCliArgs};
#[cfg(windows)]
use crate::protocol::CliOutputFormat;
use crate::protocol::print_value;
#[cfg(windows)]
use serde_json::json;

#[inline(never)]
pub(super) fn cmd_companion_dispatch(
    action: CompanionCmd,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    let CmdRunCtx {
        main_dir,
        out_dir,
        out_fmt,
        g_dry,
        g_approve,
        g_quiet,
        ..
    } = *rc;
    use maint_ops::companion::{CompanionOp, execute_companion_report};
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
    let report = execute_companion_report(op, main_dir, out_dir, &policy, g_dry, g_approve)?;
    if !g_quiet {
        print_value(&report, out_fmt)?;
    }
    Ok(if report.ok { 0 } else { 1 })
}

#[cfg(not(windows))]
pub(super) fn cmd_autogc_dispatch(args: AutogcCliArgs, rc: &CmdRunCtx<'_>) -> anyhow::Result<i32> {
    let _ = (args, rc);
    Err(maint_core::MaintError::InvalidConfig(
        "autogc requires full-scanners platform adapter".to_owned(),
    )
    .into())
}

#[cfg(windows)]
#[inline(never)]
pub(super) fn cmd_autogc_dispatch(args: AutogcCliArgs, rc: &CmdRunCtx<'_>) -> anyhow::Result<i32> {
    use maint_ops::services::remediate_api::autogc::{AutoGcOpts, run_auto_gc_with_sink};
    let CmdRunCtx {
        main_dir,
        out_dir_override,
        g_fmt,
        g_agent,
        g_stream,
        g_dry,
        g_approve,
        g_quiet,
        ..
    } = *rc;
    let AutogcCliArgs {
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
        rule_ids,
        categories,
        only_zones,
        watermark_mode,
        yellow_gb,
        red_gb,
        yellow_pct,
        red_pct,
    } = args;
    let mut ag_opts = AutoGcOpts::new(main_dir);
    ag_opts.out_dir_override = out_dir_override;
    ag_opts.approve = g_approve;
    ag_opts.auto_safe_tier1 = all_safe || auto_safe_tier1;
    ag_opts.dry_run = g_dry;
    ag_opts.include_dormant_scan = include_dormant_scan;
    ag_opts.include_git = include_git;
    ag_opts.force_cargo_sweep = force_cargo_sweep;
    ag_opts.auto_compact_cold = auto_compact_cold;
    ag_opts.skip_context_audit = skip_context_audit;
    ag_opts.ids = ids;
    ag_opts.rule_ids = rule_ids;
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
        let mut sink =
            maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id("autogc"));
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

pub(super) fn cmd_clean_dispatch(
    categories: Vec<String>,
    paths: Vec<String>,
    max_temp_days: Option<i64>,
    wsl: bool,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    #[cfg(windows)]
    {
        use maint_ops::services::remediate_api::clean::{CleanOpts, run_clean};
        let pol_cur = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(rc.main_dir)?
            .policy;
        let resolved_cats = if categories.is_empty() && paths.is_empty() {
            maint_ops::services::observe_api::clean_catalog::default_safe_clean_categories(&pol_cur)
        } else {
            categories
        };
        let resolved_temp_days = max_temp_days
            .unwrap_or_else(|| pol_cur.thresholds.resolved_temp_file_retention_days())
            .max(0);
        let rep = run_clean(CleanOpts {
            main_dir: rc.main_dir,
            out_dir_override: rc.out_dir_override,
            categories: resolved_cats,
            paths,
            approve: rc.g_approve,
            max_temp_days: resolved_temp_days,
            include_wsl: wsl,
        })?;
        if !rc.g_quiet {
            print_value(&rep, rc.out_fmt)?;
        }
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (categories, paths, max_temp_days, wsl, rc);
        Err(maint_core::MaintError::InvalidConfig(
            "clean requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}

pub(super) struct GovernorCliOpts {
    pub once: bool,
    pub reason: String,
    pub force_memory_file_cache_report: bool,
    pub force_log_distill: bool,
    pub skip_wsl: bool,
    pub wsl_only: bool,
    pub inference_only: bool,
    pub immediate_if_idle: bool,
}

pub(super) fn cmd_governor_dispatch(
    opts: GovernorCliOpts,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    let GovernorCliOpts {
        once,
        reason,
        force_memory_file_cache_report,
        force_log_distill,
        skip_wsl,
        wsl_only,
        inference_only,
        immediate_if_idle,
    } = opts;
    #[cfg(windows)]
    {
        use maint_ops::services::remediate_api::governor::{GovernorOpts, run_runtime_governor};
        let eff_reason = if once && reason == "manual" {
            "once".to_owned()
        } else {
            reason
        };
        let rep = run_runtime_governor(&GovernorOpts {
            main_dir: rc.main_dir,
            out_dir_override: rc.out_dir_override,
            reason: &eff_reason,
            dry_run: rc.g_dry,
            force_memory_file_cache_report,
            force_log_distill,
            skip_wsl,
            wsl_only,
            inference_only,
            immediate_if_idle,
        })?;
        if !rc.g_quiet {
            print_value(&rep, rc.out_fmt)?;
        }
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            once,
            reason,
            force_memory_file_cache_report,
            force_log_distill,
            skip_wsl,
            wsl_only,
            inference_only,
            immediate_if_idle,
            rc,
        );
        Err(maint_core::MaintError::InvalidConfig(
            "governor requires full-scanners platform adapter".to_owned(),
        )
        .into())
    }
}

#[cfg(not(windows))]
pub(super) fn cmd_distill_dispatch(
    args: DistillCliArgs,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    let _ = (args, rc);
    Err(maint_core::MaintError::InvalidConfig(
        "distill requires full-scanners platform adapter".to_owned(),
    )
    .into())
}

#[cfg(windows)]
#[inline(never)]
pub(super) fn cmd_distill_dispatch(
    args: DistillCliArgs,
    rc: &CmdRunCtx<'_>,
) -> anyhow::Result<i32> {
    use maint_ops::services::remediate_api::plan_engine::{
        SessionLifecyclePlanOpts, run_session_lifecycle_op,
    };
    use maint_ops::services::remediate_api::sessions_pipeline::{
        SessionLifecycleOpts, UnifiedPipelineOpts, run_session_lifecycle_tick, run_unified_pipeline,
    };
    let CmdRunCtx {
        main_dir,
        out_dir,
        home,
        out_fmt,
        g_dry,
        g_approve,
        g_quiet,
        ..
    } = *rc;
    let DistillCliArgs {
        mode,
        lifecycle_auto,
        force_interval,
        reclaim_categories,
        include_l1_compact,
        include_l4_seal,
        sync_memory_bridge,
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
    } = args;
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
            out_dir,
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
        || sync_memory_bridge.is_some()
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
            home,
            out_dir,
            policy: &policy,
            dry_run: g_dry,
            approve: g_approve,
            lifecycle_auto,
            force_interval,
            skip_gateway,
            full_ledger_sync,
            skip_ledger_write: false,
            mode_override: (!lifecycle_auto).then_some(eff_mode),
            target_agents: &target_agents,
            reclaim_categories: &reclaim_categories,
            include_l1_compact,
            include_l4_seal,
            sync_memory_bridge,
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
    let mtx = maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
    let res = maint_ops::services::with_named_mutex(&mtx, 15_000, || {
        run_unified_pipeline(&UnifiedPipelineOpts {
            mode: run_mode,
            home,
            out_dir,
            policy_cfg: &policy.agent_storage_governance,
            main_dir: Some(main_dir),
            policy: Some(&policy),
            skip_gateway,
            usage_csv_file: None,
            full_ledger_sync,
        })
    })?;
    if !g_quiet {
        print_value(&res, out_fmt)?;
    }
    Ok(0)
}
