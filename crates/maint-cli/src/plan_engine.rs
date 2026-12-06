//! CLI adapter over `maint_analytics::plan_engine`.

use crate::protocol::{print_value, CliOutputFormat};
use clap::ValueEnum;
pub(crate) use maint_analytics::plan_engine::{
    apply_plan_file, rollback_plan_file, run_session_lifecycle_op, MaintPlan, PlanTarget,
    SessionLifecycleOpts,
};
use maint_analytics::plan_engine::{
    build_plan_from_scan as core_build_plan_from_scan,
    build_plan_from_scan_opts as core_build_plan_from_scan_opts,
    PlanBuildOpts as CorePlanBuildOpts,
};
use maint_core::config::OutPaths;
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliPlanTarget {
    Clean,
    Autogc,
    Dedup,
    Sessions,
    All,
}

impl From<CliPlanTarget> for PlanTarget {
    fn from(value: CliPlanTarget) -> Self {
        match value {
            CliPlanTarget::Clean => Self::Clean,
            CliPlanTarget::Autogc => Self::Autogc,
            CliPlanTarget::Dedup => Self::Dedup,
            CliPlanTarget::Sessions => Self::Sessions,
            CliPlanTarget::All => Self::All,
        }
    }
}

pub(crate) struct PlanBuildOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub target: CliPlanTarget,
    pub categories: &'a [String],
    pub max_temp_days: i64,
    pub include_cold_seal: Option<bool>,
    pub reclaim_categories: &'a [String],
    pub dedup_root: Option<&'a Path>,
    pub dedup_min_kb: Option<u64>,
    pub dedup_algo: Option<&'a str>,
    pub dedup_mode: Option<&'a str>,
}

pub(crate) fn build_plan_from_scan(
    main_dir: &Path,
    out_dir: &Path,
    target: CliPlanTarget,
    categories: &[String],
    max_temp_days: i64,
) -> Result<MaintPlan> {
    core_build_plan_from_scan(main_dir, out_dir, target.into(), categories, max_temp_days)
}

pub(crate) fn build_plan_from_scan_opts(opts: &PlanBuildOpts<'_>) -> Result<MaintPlan> {
    core_build_plan_from_scan_opts(&CorePlanBuildOpts {
        main_dir: opts.main_dir,
        out_dir: opts.out_dir,
        target: opts.target.into(),
        categories: opts.categories,
        max_temp_days: opts.max_temp_days,
        include_cold_seal: opts.include_cold_seal,
        reclaim_categories: opts.reclaim_categories,
        dedup_root: opts.dedup_root,
        dedup_min_kb: opts.dedup_min_kb,
        dedup_algo: opts.dedup_algo,
        dedup_mode: opts.dedup_mode,
    })
}

pub(crate) struct PlanCmdOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub target: CliPlanTarget,
    pub categories: &'a [String],
    pub max_temp_days: i64,
    pub out_file: Option<&'a Path>,
    pub format: Option<CliOutputFormat>,
    pub agent_summary: bool,
}

pub(crate) fn cmd_plan(opts: PlanCmdOpts<'_>) -> anyhow::Result<i32> {
    let plan = build_plan_from_scan(
        opts.main_dir,
        opts.out_dir,
        opts.target,
        opts.categories,
        opts.max_temp_days,
    )?;
    let saved_path = opts.out_file.map(PathBuf::from).unwrap_or_else(|| {
        OutPaths::new(opts.out_dir)
            .plans_dir()
            .join(format!("{}.json", plan.plan_id))
    });
    let mut text = serde_json::to_string_pretty(&plan)?;
    text.push('\n');
    write_atomic_utf8(&saved_path, &text)?;
    let out = json!({
        "ok": true,
        "planPath": saved_path.display().to_string(),
        "plan": plan,
    });
    print_value(&out, opts.format, opts.agent_summary)?;
    Ok(0)
}

pub(crate) fn cmd_apply_plan(
    plan_path: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = apply_plan_file(plan_path, out_dir, dry_run, approve)?;
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

pub(crate) fn cmd_rollback_plan(
    plan_path: &Path,
    out_dir: &Path,
    dry_run: bool,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = rollback_plan_file(plan_path, out_dir, dry_run)?;
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_plan_target_maps_losslessly_to_library_target() {
        assert_eq!(PlanTarget::from(CliPlanTarget::Clean), PlanTarget::Clean);
        assert_eq!(PlanTarget::from(CliPlanTarget::Autogc), PlanTarget::Autogc);
        assert_eq!(PlanTarget::from(CliPlanTarget::Dedup), PlanTarget::Dedup);
        assert_eq!(
            PlanTarget::from(CliPlanTarget::Sessions),
            PlanTarget::Sessions
        );
        assert_eq!(PlanTarget::from(CliPlanTarget::All), PlanTarget::All);
    }
}
