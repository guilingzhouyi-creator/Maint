#[cfg(windows)]
use super::distill::handle_distill_action;
use crate::mcp::{
    DispatchErr, ToolRpcErr,
    arg_extract::{FromJsonArgs, JsonArgs},
    map_error_envelope, parse_typed_args,
};
use maint_core::ExecutionContext;
use maint_core::config::{OutPaths, expand_env_vars};
#[cfg(not(windows))]
use maint_core::error::MaintError;
#[cfg(windows)]
use maint_observe::clean_catalog::{default_safe_clean_categories, effective_recognition_zones};
#[cfg(windows)]
use maint_observe::scan_zones::ScanZone;
#[cfg(windows)]
use maint_remediate::autogc::{AutoGcOpts, run_auto_gc_with_sink};
#[cfg(windows)]
use maint_remediate::clean::{CleanOpts, run_clean};
use maint_remediate::dedup::{DedupExecutionMode, DedupOpts, run_dedup_with_sink};
#[cfg(windows)]
use maint_remediate::governor::{GovernorOpts, run_runtime_governor};
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct MaintainArgs {
    dry_run: Option<bool>,
    approve: Option<bool>,
    #[cfg(windows)]
    categories: Option<Vec<String>>,
    #[cfg(windows)]
    only_zones: Option<Vec<String>>,
    #[cfg(windows)]
    all_safe: Option<bool>,
    #[cfg(windows)]
    auto_compact_cold: Option<bool>,
    #[cfg(windows)]
    include_dormant_scan: Option<bool>,
    #[cfg(windows)]
    include_git: Option<bool>,
    #[cfg(windows)]
    force_cargo_sweep: Option<bool>,
    #[cfg(windows)]
    compact_only: Option<bool>,
    #[cfg(windows)]
    ignore_boot_quiet: Option<bool>,
    ignore_hw_guard: Option<bool>,
    #[cfg(windows)]
    all_zones: Option<bool>,
    #[cfg(windows)]
    include_wsl: Option<bool>,
    #[cfg(windows)]
    watermark_mode: Option<String>,
    #[cfg(windows)]
    yellow_gb: Option<f64>,
    #[cfg(windows)]
    red_gb: Option<f64>,
    #[cfg(windows)]
    yellow_pct: Option<f64>,
    #[cfg(windows)]
    red_pct: Option<f64>,
    path: Option<String>,
    min_kb: Option<u64>,
    pub mode: Option<String>,
    scan_backend: Option<String>,
    max_groups_reported: Option<u64>,
    #[cfg(windows)]
    max_temp_days: Option<i64>,
    #[cfg(windows)]
    reason: Option<String>,
    #[cfg(windows)]
    force_memory_file_cache_report: Option<bool>,
    #[cfg(windows)]
    force_log_distill: Option<bool>,
    #[cfg(windows)]
    skip_wsl: Option<bool>,
    #[cfg(windows)]
    wsl_only: Option<bool>,
    #[cfg(windows)]
    inference_only: Option<bool>,
    #[cfg(windows)]
    immediate_if_idle: Option<bool>,
    #[cfg(windows)]
    pub agent: Option<String>,
    #[cfg(windows)]
    pub session_id: Option<String>,
    #[cfg(windows)]
    pub archive_id: Option<String>,
    #[cfg(windows)]
    pub query: Option<String>,
    #[cfg(windows)]
    pub sources: Option<Vec<String>>,
    #[cfg(windows)]
    pub skip_gateway: Option<bool>,
    #[cfg(windows)]
    pub full_ledger_sync: Option<bool>,
    #[cfg(windows)]
    pub lifecycle_auto: Option<bool>,
    #[cfg(windows)]
    pub force_interval: Option<bool>,
    #[cfg(windows)]
    pub agents: Option<Vec<String>>,
    #[cfg(windows)]
    pub reclaim_categories: Option<Vec<String>>,
    #[cfg(windows)]
    pub include_l1_compact: Option<bool>,
    #[cfg(windows)]
    pub include_l4_seal: Option<bool>,
    #[cfg(windows)]
    pub sync_memory_bridge: Option<bool>,
    #[cfg(windows)]
    pub subagent_gc_mode: Option<String>,
    #[cfg(windows)]
    pub subagent_min_age_days: Option<u32>,
    #[cfg(windows)]
    pub backfill_fts_limit: Option<usize>,
}

impl FromJsonArgs for MaintainArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            #[cfg(windows)]
            categories: a.opt_str_vec("categories")?,
            #[cfg(windows)]
            only_zones: a.opt_str_vec("onlyZones")?,
            #[cfg(windows)]
            all_safe: a.opt_bool("allSafe")?,
            #[cfg(windows)]
            auto_compact_cold: a.opt_bool("autoCompactCold")?,
            #[cfg(windows)]
            include_dormant_scan: a.opt_bool("includeDormantScan")?,
            #[cfg(windows)]
            include_git: a.opt_bool("includeGit")?,
            #[cfg(windows)]
            force_cargo_sweep: a.opt_bool("forceCargoSweep")?,
            #[cfg(windows)]
            compact_only: a.opt_bool("compactOnly")?,
            #[cfg(windows)]
            ignore_boot_quiet: a.opt_bool("ignoreBootQuiet")?,
            ignore_hw_guard: a.opt_bool("ignoreHwGuard")?,
            #[cfg(windows)]
            all_zones: a.opt_bool("allZones")?,
            #[cfg(windows)]
            include_wsl: a.opt_bool("includeWsl")?,
            #[cfg(windows)]
            watermark_mode: a.opt_str("watermarkMode")?,
            #[cfg(windows)]
            yellow_gb: a.opt_f64("yellowGb")?,
            #[cfg(windows)]
            red_gb: a.opt_f64("redGb")?,
            #[cfg(windows)]
            yellow_pct: a.opt_f64("yellowPct")?,
            #[cfg(windows)]
            red_pct: a.opt_f64("redPct")?,
            path: a.opt_str("path")?,
            min_kb: a.opt_u64("minKb")?,
            mode: a.opt_str("mode")?,
            scan_backend: a.opt_str("scanBackend")?,
            max_groups_reported: a.opt_u64("maxGroupsReported")?,
            #[cfg(windows)]
            max_temp_days: a.opt_i64("maxTempDays")?,
            #[cfg(windows)]
            reason: a.opt_str("reason")?,
            #[cfg(windows)]
            force_memory_file_cache_report: a.opt_bool("forceMemoryFileCacheReport")?,
            #[cfg(windows)]
            force_log_distill: a.opt_bool("forceLogDistill")?,
            #[cfg(windows)]
            skip_wsl: a.opt_bool("skipWsl")?,
            #[cfg(windows)]
            wsl_only: a.opt_bool("wslOnly")?,
            #[cfg(windows)]
            inference_only: a.opt_bool("inferenceOnly")?,
            #[cfg(windows)]
            immediate_if_idle: a.opt_bool("immediateIfIdle")?,
            #[cfg(windows)]
            agent: a.opt_str("agent")?,
            #[cfg(windows)]
            session_id: a.opt_str("sessionId")?,
            #[cfg(windows)]
            archive_id: a.opt_str("archiveId")?,
            #[cfg(windows)]
            query: a.opt_str("query")?,
            #[cfg(windows)]
            sources: a.opt_str_vec("sources")?,
            #[cfg(windows)]
            skip_gateway: a.opt_bool("skipGateway")?,
            #[cfg(windows)]
            full_ledger_sync: a.opt_bool("fullLedgerSync")?,
            #[cfg(windows)]
            lifecycle_auto: a.opt_bool("lifecycleAuto")?,
            #[cfg(windows)]
            force_interval: a.opt_bool("forceInterval")?,
            #[cfg(windows)]
            agents: a.opt_str_vec("agents")?,
            #[cfg(windows)]
            reclaim_categories: a.opt_str_vec("reclaimCategories")?,
            #[cfg(windows)]
            include_l1_compact: a.opt_bool("includeL1Compact")?,
            #[cfg(windows)]
            include_l4_seal: a.opt_bool("includeL4Seal")?,
            #[cfg(windows)]
            sync_memory_bridge: a.opt_bool("syncMemoryBridge")?,
            #[cfg(windows)]
            subagent_gc_mode: a.opt_str("subagentGcMode")?,
            #[cfg(windows)]
            subagent_min_age_days: a.opt_u32("subagentMinAgeDays")?,
            #[cfg(windows)]
            backfill_fts_limit: a.opt_usize("backfillFtsLimit")?,
        })
    }
}

pub(in crate::mcp) fn handle_remediate_action(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: MaintainArgs = parse_typed_args(args)?;
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let allow_mut = !dry_run && approve;

    match action {
        #[cfg(windows)]
        "storage_reclaim" => {
            let categories = parsed.categories.unwrap_or_default();
            let only_zone_ids: Vec<String> = match parsed.only_zones {
                Some(arr) if !arr.is_empty() => {
                    let pol_cur = maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)?
                        .policy;
                    let valid_zones = effective_recognition_zones(&pol_cur);
                    let mut out = Vec::with_capacity(arr.len());
                    for raw in arr {
                        let norm = raw.trim().to_ascii_lowercase();
                        let known = ScanZone::from_id(&raw).is_some()
                            || valid_zones.iter().any(|z| z.id.eq_ignore_ascii_case(&norm));
                        if !known {
                            return Err(DispatchErr::Protocol(
                                -32602,
                                format!("unknown scan zone `{raw}`"),
                            ));
                        }
                        out.push(norm);
                    }
                    out
                }
                _ => Vec::new(),
            };
            let mut opts = AutoGcOpts::new(main_dir);
            opts.out_dir_override = Some(out_dir);
            opts.approve = allow_mut;
            opts.auto_safe_tier1 = allow_mut && parsed.all_safe.unwrap_or(true);
            opts.auto_compact_cold = allow_mut && parsed.auto_compact_cold.unwrap_or(false);
            opts.include_dormant_scan = parsed.include_dormant_scan.unwrap_or(false);
            opts.include_git = parsed.include_git.unwrap_or(false);
            opts.force_cargo_sweep = parsed.force_cargo_sweep.unwrap_or(false);
            opts.compact_only = parsed.compact_only.unwrap_or(false);
            opts.ignore_boot_quiet = parsed.ignore_boot_quiet.unwrap_or(false);
            opts.ignore_hw_guard = parsed.ignore_hw_guard.unwrap_or(false);
            opts.categories = categories;
            opts.only_zone_ids = only_zone_ids;
            opts.all_zones = parsed.all_zones.unwrap_or(false);
            opts.include_wsl = parsed.include_wsl.unwrap_or(false);
            opts.watermark_mode_override = parsed.watermark_mode.as_deref();
            opts.yellow_gb_override = parsed.yellow_gb;
            opts.red_gb_override = parsed.red_gb;
            opts.yellow_pct_override = parsed.yellow_pct;
            opts.red_pct_override = parsed.red_pct;
            opts.dry_run = !allow_mut;
            let res = run_auto_gc_with_sink(&opts, exec_ctx.sink_mut())?;
            let reclaimed_mb: f64 = res.executed.iter().map(|e| e.reclaimed_mb).sum();
            Ok(json!({
                "ok": true,
                "action": "storage_reclaim",
                "dryRun": !allow_mut,
                "watermark": res.watermark,
                "totalReclaimableGb": res.total_reclaimable_gb,
                "reclaimedMb": reclaimed_mb,
                "candidateCount": res.candidates.len(),
                "executedCount": res.executed.len(),
            }))
        }
        "dedup" => handle_dedup_action(&parsed, main_dir, out_dir, allow_mut, exec_ctx),
        #[cfg(not(windows))]
        "storage_reclaim" | "clean" | "governor" | "distill" => {
            let _ = (&parsed, main_dir, out_dir, allow_mut);
            Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                MaintError::InvalidConfig(format!(
                    "maint_remediate({action}) requires full-scanners platform adapter (active platform: `{}`)",
                    maint_core::platform_ports().identity.id
                ))
                .into(),
            ))))
        }
        #[cfg(windows)]
        "clean" => {
            let pol_cur = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let raw_cats = parsed.categories.unwrap_or_default();
            let categories = if raw_cats.is_empty() {
                default_safe_clean_categories(&pol_cur)
            } else {
                raw_cats
            };
            let max_temp_days = parsed
                .max_temp_days
                .unwrap_or_else(|| pol_cur.thresholds.resolved_temp_file_retention_days())
                .max(0);
            exec_ctx.check_cancelled("maint_remediate:clean")?;
            let _ = exec_ctx.emit_progress(0, 1, "running clean action");
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                categories,
                paths: Vec::new(),
                approve: allow_mut,
                max_temp_days,
                include_wsl: parsed.include_wsl.unwrap_or(false),
            })?;
            let _ = exec_ctx.emit_progress(1, 1, "completed clean action");
            maint_core::to_json_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
        }
        #[cfg(windows)]
        "governor" => {
            exec_ctx.check_cancelled("maint_remediate:governor")?;
            let _ = exec_ctx.emit_progress(0, 1, "running runtime governor tick");
            let reason = parsed.reason.as_deref().unwrap_or("mcp");
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                reason,
                dry_run: !allow_mut,
                force_memory_file_cache_report: parsed
                    .force_memory_file_cache_report
                    .unwrap_or(false),
                force_log_distill: parsed.force_log_distill.unwrap_or(false),
                skip_wsl: parsed.skip_wsl.unwrap_or(false),
                wsl_only: parsed.wsl_only.unwrap_or(false),
                inference_only: parsed.inference_only.unwrap_or(false),
                immediate_if_idle: parsed.immediate_if_idle.unwrap_or(false),
            })?;
            let _ = exec_ctx.emit_progress(1, 1, "completed runtime governor tick");
            maint_core::to_json_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
        }
        #[cfg(windows)]
        "distill" => handle_distill_action(parsed, main_dir, out_dir, allow_mut),
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_remediate action `{action}`"),
        )),
    }
}

fn handle_dedup_action(
    parsed: &MaintainArgs,
    main_dir: &Path,
    out_dir: &Path,
    allow_mut: bool,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    if allow_mut {
        pol.require_mutation_safelist()?;
    }
    let scan_root = parsed
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| PathBuf::from(expand_env_vars(s)))
        .or_else(|| pol.resolved_dev_drive())
        .ok_or_else(|| {
            DispatchErr::Protocol(
                -32602,
                "missing `path` (and no Dev Drive configured)".to_owned(),
            )
        })?;
    let min_kb = parsed.min_kb.unwrap_or(64);
    let requested_mode =
        DedupExecutionMode::from_str_opt(parsed.mode.as_deref().or(Some("auto_by_volume")));
    let scan_backend = match parsed.scan_backend.as_deref().unwrap_or("auto") {
        raw @ ("auto" | "mft" | "worksteal") => crate::services::parse_volume_scan_backend(raw),
        other => {
            return Err(DispatchErr::Protocol(
                -32602,
                format!("unknown scanBackend `{other}`"),
            ));
        }
    };
    let eff_mode = if allow_mut {
        requested_mode
    } else {
        DedupExecutionMode::DryRun
    };
    let max_groups = parsed.max_groups_reported.unwrap_or(50) as usize;
    let rep = run_dedup_with_sink(
        &pol,
        &DedupOpts {
            root: scan_root,
            min_kb,
            refs_clone: eff_mode == DedupExecutionMode::RefsClone,
            execution_mode: eff_mode,
            dry_run: !allow_mut,
            ignore_hw_guard: parsed.ignore_hw_guard.unwrap_or(false),
            out_dir: Some(out_dir.to_path_buf()),
            cache_dir: Some(OutPaths::new(out_dir).state_dir()),
            scan_backend,
            max_groups_reported: max_groups,
        },
        exec_ctx.sink_mut(),
    )?;
    maint_core::to_json_value(rep)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
}
