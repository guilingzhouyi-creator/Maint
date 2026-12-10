use super::*;

fn ensure_ok_true(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("ok".to_owned()).or_insert_with(|| json!(true));
    }
    val
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct MaintainArgs {
    action: Option<String>,
    dry_run: Option<bool>,
    approve: Option<bool>,
    categories: Option<Vec<String>>,
    only_zones: Option<Vec<String>>,
    all_safe: Option<bool>,
    auto_compact_cold: Option<bool>,
    include_dormant_scan: Option<bool>,
    include_git: Option<bool>,
    force_cargo_sweep: Option<bool>,
    compact_only: Option<bool>,
    ignore_boot_quiet: Option<bool>,
    ignore_hw_guard: Option<bool>,
    all_zones: Option<bool>,
    include_wsl: Option<bool>,
    watermark_mode: Option<String>,
    yellow_gb: Option<f64>,
    red_gb: Option<f64>,
    yellow_pct: Option<f64>,
    red_pct: Option<f64>,
    path: Option<String>,
    min_kb: Option<u64>,
    mode: Option<String>,
    scan_backend: Option<String>,
    max_groups_reported: Option<u64>,
    max_temp_days: Option<i64>,
    reason: Option<String>,
    force_memcache_report: Option<bool>,
    force_log_distill: Option<bool>,
    skip_wsl: Option<bool>,
    wsl_only: Option<bool>,
    inference_only: Option<bool>,
    immediate_if_idle: Option<bool>,
    agent: Option<String>,
    session_id: Option<String>,
    archive_id: Option<String>,
    query: Option<String>,
    sources: Option<Vec<String>>,
    skip_magpie: Option<bool>,
    full_ledger_sync: Option<bool>,
    lifecycle_auto: Option<bool>,
    force_interval: Option<bool>,
    agents: Option<Vec<String>>,
    reclaim_categories: Option<Vec<String>>,
    include_l1_compact: Option<bool>,
    include_l4_seal: Option<bool>,
    sync_devmem: Option<bool>,
    subagent_gc_mode: Option<String>,
    subagent_min_age_days: Option<u32>,
    backfill_fts_limit: Option<usize>,
}

#[derive(Default, Deserialize)]
// ALLOW_REASON: ReportsArgs is constructed and read only when telemetry-digest feature is enabled.
#[cfg_attr(not(feature = "telemetry-digest"), allow(dead_code))]
#[serde(default, rename_all = "camelCase")]
struct ReportsArgs {
    kind: Option<String>,
    section: Option<String>,
    limit: Option<u64>,
    hours: Option<i64>,
    compact: Option<bool>,
    domain: Option<String>,
    level: Option<String>,
    component: Option<String>,
    op_id: Option<String>,
    trace_id: Option<String>,
    scope: Option<String>,
    include_external: Option<bool>,
    include_live: Option<bool>,
    sync_history: Option<bool>,
    query: Option<String>,
    agent: Option<String>,
    window: Option<String>,
    days: Option<f64>,
    from_utc: Option<String>,
    to_utc: Option<String>,
    bucket: Option<String>,
    tz_offset_minutes: Option<i64>,
    refresh: Option<bool>,
    push: Option<bool>,
}

pub(super) fn handle_maint_maintain(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: MaintainArgs = parse_typed_args(args)?;
    let action = parsed
        .action
        .as_deref()
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing action".to_owned()))?;
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let allow_mut = !dry_run && approve;

    match action {
        "autogc" => {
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
                        let known = maint_analytics::scan_zones::ScanZone::from_id(&raw).is_some()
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
            let res = run_auto_gc(&opts)?;
            let reclaimed_mb: f64 = res.executed.iter().map(|e| e.reclaimed_mb).sum();
            Ok(json!({
                "ok": true,
                "action": "autogc",
                "dryRun": !allow_mut,
                "watermark": res.watermark,
                "totalReclaimableGb": res.total_reclaimable_gb,
                "reclaimedMb": reclaimed_mb,
                "candidateCount": res.candidates.len(),
                "executedCount": res.executed.len(),
            }))
        }
        "dedup" => {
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
                "auto" => maint_win32::VolumeScanBackend::Auto,
                "mft" => maint_win32::VolumeScanBackend::MftUsnEnum,
                "worksteal" => maint_win32::VolumeScanBackend::WorkstealDirWalk,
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
            let rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: scan_root,
                    min_kb,
                    refs_clone: eff_mode == DedupExecutionMode::RefsClone,
                    execution_mode: eff_mode,
                    dry_run: !allow_mut,
                    ignore_hw_guard: parsed.ignore_hw_guard.unwrap_or(false),
                    cache_dir: Some(OutPaths::new(out_dir).state_dir()),
                    scan_backend,
                    max_groups_reported: max_groups,
                },
            )?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "clean" => {
            let raw_cats = parsed.categories.unwrap_or_default();
            let categories = if raw_cats.is_empty() {
                vec!["A1".to_owned(), "A3".to_owned()]
            } else {
                raw_cats
            };
            let max_temp_days = parsed.max_temp_days.unwrap_or(7).max(0);
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                categories,
                paths: Vec::new(),
                approve: allow_mut,
                max_temp_days,
                include_wsl: parsed.include_wsl.unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "governor" => {
            let reason = parsed.reason.as_deref().unwrap_or("mcp");
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                reason,
                dry_run: !allow_mut,
                force_memcache_report: parsed.force_memcache_report.unwrap_or(false),
                force_log_distill: parsed.force_log_distill.unwrap_or(false),
                skip_wsl: parsed.skip_wsl.unwrap_or(false),
                wsl_only: parsed.wsl_only.unwrap_or(false),
                inference_only: parsed.inference_only.unwrap_or(false),
                immediate_if_idle: parsed.immediate_if_idle.unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "distill" => {
            let mode = parsed.mode.as_deref().unwrap_or("audit");
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            if matches!(mode, "export-ir" | "seal" | "restore") {
                let sources: Vec<PathBuf> = parsed
                    .sources
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect();
                let res = run_session_lifecycle_op(&SessionLifecyclePlanOpts {
                    out_dir,
                    policy: &policy,
                    mode,
                    agent: parsed.agent.as_deref(),
                    session_id: parsed.session_id.as_deref(),
                    archive_id: parsed.archive_id.as_deref(),
                    query: parsed.query.as_deref(),
                    sources: &sources,
                    allow_mut,
                })?;
                return Ok(res);
            }
            if parsed.lifecycle_auto.unwrap_or(false)
                || parsed.agents.as_ref().is_some_and(|a| !a.is_empty())
                || parsed
                    .reclaim_categories
                    .as_ref()
                    .is_some_and(|c| !c.is_empty())
                || parsed.include_l1_compact.is_some()
                || parsed.include_l4_seal.is_some()
                || parsed.sync_devmem.is_some()
                || parsed.subagent_gc_mode.is_some()
                || parsed.subagent_min_age_days.is_some()
                || parsed.backfill_fts_limit.is_some()
                || parsed.force_interval.unwrap_or(false)
            {
                let mut agents = parsed.agents.unwrap_or_default();
                if agents.is_empty() {
                    if let Some(a) = parsed
                        .agent
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        agents.push(a.to_owned());
                    }
                }
                let reclaim_cats = parsed.reclaim_categories.unwrap_or_default();
                let lifecycle_auto = parsed.lifecycle_auto.unwrap_or(false);
                let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
                let mtx = maint_core::sync::named_mutex_key(
                    maint_core::config::catalog::IPC_MUTEX_DISTILL,
                );
                let rep = maint_win32::sync::with_named_mutex(&mtx, 15_000, || {
                    run_session_lifecycle_tick(&SessionLifecycleOpts {
                        main_dir,
                        home: &home,
                        out_dir,
                        policy: &policy,
                        dry_run: !allow_mut,
                        approve: allow_mut,
                        lifecycle_auto,
                        force_interval: parsed.force_interval.unwrap_or(false),
                        skip_magpie: parsed.skip_magpie.unwrap_or(false),
                        full_ledger_sync: parsed.full_ledger_sync.unwrap_or(false),
                        skip_ledger_write: false,
                        mode_override: parsed.mode.as_deref(),
                        target_agents: &agents,
                        reclaim_categories: &reclaim_cats,
                        include_l1_compact: parsed.include_l1_compact,
                        include_l4_seal: parsed.include_l4_seal,
                        sync_devmem: parsed.sync_devmem,
                        subagent_gc_mode_override: parsed.subagent_gc_mode.as_deref(),
                        subagent_min_age_override: parsed.subagent_min_age_days,
                        backfill_fts_limit: parsed.backfill_fts_limit,
                    })
                })?;
                return serde_json::to_value(rep)
                    .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))));
            }
            let eff_mode = match mode {
                "audit" => mode,
                "distill" | "clean" => {
                    if allow_mut {
                        mode
                    } else {
                        "audit"
                    }
                }
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_maintain distill mode `{other}`"),
                    ));
                }
            };
            let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
            let mtx =
                maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
            let rep = maint_win32::sync::with_named_mutex(&mtx, 15_000, || {
                run_unified_pipeline(&UnifiedPipelineOpts {
                    mode: eff_mode,
                    home: &home,
                    out_dir,
                    policy_cfg: &policy.agent_storage_governance,
                    main_dir: Some(main_dir),
                    policy: Some(&policy),
                    skip_magpie: parsed.skip_magpie.unwrap_or(false),
                    magpie_csv_file: None,
                    full_ledger_sync: parsed.full_ledger_sync.unwrap_or(false),
                })
            })?;
            let mut val = serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))?;
            if let Some(obj) = val.as_object_mut() {
                if let Some(paths) = obj.get("lzxPendingPaths").and_then(Value::as_array) {
                    let count = paths.len();
                    obj.insert("lzxPendingCount".to_owned(), json!(count));
                    obj.remove("lzxPendingPaths");
                }
            }
            Ok(val)
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_maintain action `{action}`"),
        )),
    }
}

pub(super) fn handle_maint_reports(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ReportsArgs = parse_typed_args(args)?;
    let kind = parsed
        .kind
        .as_deref()
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing kind".to_owned()))?;
    let section = parsed.section.as_deref().unwrap_or("summary");
    let valid_sections: &[&str] = match kind {
        "logs" => &[
            "summary",
            "agent",
            "trace",
            "categories",
            "recent",
            "insights",
            "health",
            "all",
        ],
        "memcache" => &["summary", "all"],
        "gc" => &[
            "summary",
            "categories",
            "daily",
            "recent",
            "insights",
            "all",
        ],
        "sessions" => &[
            "summary",
            "tiers",
            "reclaim",
            "subagents",
            "search",
            "archives",
            "gateway",
            "all",
        ],
        "digest" => &[
            "summary",
            "kpis",
            "curves",
            "domains",
            "insights",
            "openmetrics",
            "otlp",
            "schema",
            "all",
        ],
        other => {
            return Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_reports kind `{other}`; expected one of: logs, memcache, gc, sessions, digest"),
            ));
        }
    };
    if !valid_sections.contains(&section) {
        return Err(DispatchErr::Protocol(
            -32602,
            format!(
                "section `{section}` is invalid for kind `{kind}`; valid sections: {}",
                valid_sections.join(", ")
            ),
        ));
    }
    let limit = parsed.limit.unwrap_or(20) as usize;
    let hours = parsed.hours.unwrap_or(24);
    let compact = parsed.compact.unwrap_or(true);
    match kind {
        "logs" => {
            let domain = parsed
                .domain
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let level = parsed
                .level
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let component = parsed
                .component
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let op_id = parsed
                .op_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let trace_id = parsed
                .trace_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            if section == "health" {
                let health =
                    maint_analytics::logs::build_log_health_snapshot(Some(out_dir), main_dir);
                return Ok(json!({
                    "ok": true,
                    "logHealth": health,
                }));
            }
            let include_external = parsed.include_external.unwrap_or(false);
            let source_scope = parsed
                .scope
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("all")
                .to_owned();
            let an = get_maint_log_analytics(
                Some(out_dir),
                main_dir,
                &LogFilterOpts {
                    hours,
                    levels: level.into_iter().collect(),
                    components: component.into_iter().collect(),
                    domains: domain.into_iter().collect(),
                    op_id: op_id.clone(),
                    trace_id,
                    include_external,
                    source_scope: Some(source_scope),
                },
            )?;
            let cfg_gens = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| s.generations)
                .unwrap_or_default();
            match section {
                "agent" => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
                        m.insert("configGenerations".to_owned(), json!(cfg_gens));
                    }
                    Ok(obj)
                }
                "trace" => {
                    let tr: Vec<String> = an
                        .op_trace
                        .iter()
                        .take(limit)
                        .map(|t| {
                            let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                            format!(
                                "{hms} [{}|{}|{}] {}",
                                t.level,
                                t.component,
                                t.event,
                                maint_core::truncate_chars_ellipsis(&t.message, 160)
                            )
                        })
                        .collect();
                    Ok(json!({
                        "ok": true,
                        "opId": op_id,
                        "count": tr.len(),
                        "trace": tr,
                    }))
                }
                "recent" => {
                    if compact {
                        let rec: Vec<Value> = an
                            .recent_warn_errors
                            .iter()
                            .take(limit)
                            .map(|r| {
                                let hms = r.ts.get(11..19).unwrap_or(&r.ts);
                                json!({
                                    "ts": hms,
                                    "lvl": r.level,
                                    "dom": r.domain,
                                    "ev": r.event,
                                    "op": r.op_id,
                                    "msg": maint_core::truncate_chars_ellipsis(&r.message, 160),
                                })
                            })
                            .collect();
                        Ok(json!({
                            "ok": true,
                            "verdict": an.triage_verdict,
                            "hours": an.window_hours,
                            "recentWarnErrors": rec,
                        }))
                    } else {
                        Ok(json!({
                            "ok": true,
                            "triageVerdict": an.triage_verdict,
                            "windowHours": an.window_hours,
                            "recentWarnErrors": an.recent_warn_errors.into_iter().take(limit).collect::<Vec<_>>(),
                        }))
                    }
                }
                "categories" | "insights" => Ok(json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
                    "externalAnomalies": an.external_anomalies.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "all" => {
                    let mut val = ensure_ok_true(serialize_tool_result(an)?);
                    if let Some(m) = val.as_object_mut() {
                        m.insert("configGenerations".to_owned(), json!(cfg_gens));
                    }
                    Ok(val)
                }
                _ if compact => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
                        m.insert("configGenerations".to_owned(), json!(cfg_gens));
                    }
                    Ok(obj)
                }
                _ => Ok(json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "windowHours": an.window_hours,
                    "totalMatchedEvents": an.total_matched_events,
                    "warnErrorCount": an.warn_error_count,
                    "byLevel": an.by_level,
                    "byDomain": an.by_domain,
                    "configGenerations": cfg_gens,
                    "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
                    "recentIncidents": an.recent_incidents.into_iter().take(limit).collect::<Vec<_>>(),
                })),
            }
        }
        "memcache" => {
            let include_live = parsed.include_live.unwrap_or(false);
            let live_val = if include_live {
                Some(maint_analytics::memcache::sample_live_memcache_value(
                    main_dir, "mcp_live",
                )?)
            } else {
                None
            };
            let built = build_maint_mem_cache_report(out_dir, main_dir, hours, live_val.as_ref())?;
            match section {
                "all" => Ok(ensure_ok_true(serialize_tool_result(built.analytics)?)),
                _ => Ok(json!({ "ok": true, "summary": built.analytics.summary })),
            }
        }
        "gc" => {
            let sync_history = parsed.sync_history.unwrap_or(false);
            let built = build_maint_gc_trend_report(out_dir, main_dir, sync_history)?;
            let an = built.analytics;
            match section {
                "categories" => Ok(json!({
                    "ok": true,
                    "byCategory": an.by_category.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "daily" => Ok(json!({
                    "ok": true,
                    "dailySeries": an.daily_series.into_iter().rev().take(limit).collect::<Vec<_>>(),
                })),
                "recent" => Ok(json!({
                    "ok": true,
                    "recentRuns": an.recent_runs.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "insights" => Ok(json!({
                    "ok": true,
                    "insights": an.insights,
                    "summary": an.summary,
                })),
                "all" => Ok(ensure_ok_true(serialize_tool_result(an)?)),
                _ => Ok(json!({ "ok": true, "summary": an.summary, "insights": an.insights })),
            }
        }
        "sessions" => {
            let query = parsed.query.as_deref().unwrap_or("");
            let agent_filter = parsed
                .agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match section {
                "search" => {
                    let con = open_sessions_catalog_readonly(out_dir)?;
                    let hits = search_sessions_fts(&con, query, agent_filter, limit.max(1))?;
                    Ok(json!({
                        "ok": true,
                        "query": query,
                        "agent": agent_filter,
                        "count": hits.len(),
                        "hits": hits,
                    }))
                }
                "archives" => {
                    let con = open_sessions_catalog_readonly(out_dir)?;
                    let archives = list_cold_archives(&con, limit.max(1))?;
                    Ok(json!({
                        "ok": true,
                        "count": archives.len(),
                        "archives": archives,
                    }))
                }
                "gateway" => {
                    let pol = cached_policy_or_default(main_dir);
                    let paths = OutPaths::new(out_dir);
                    let ir_path = paths.sessions_ir_jsonl();
                    Ok(json!({
                        "ok": true,
                        "activeGateway": pol.session_governance.active_gateway(),
                        "gateways": pol.session_governance.gateway_interop,
                        "sessionsCatalogPath": paths.sessions_catalog_sqlite().display().to_string(),
                        "sessionsIrPath": ir_path.display().to_string(),
                        "sessionsIrExists": ir_path.is_file(),
                    }))
                }
                "tiers" | "reclaim" => {
                    let pol = cached_policy_or_default(main_dir);
                    let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    let cands: Vec<Value> = v
                        .get("reclaimCandidates")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|item| {
                                    agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                                })
                                .take(limit)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(json!({
                        "ok": true,
                        "generatedAt": v.get("generatedAt"),
                        "tiers": v.get("tiers"),
                        "lifecycleStatus": lifecycle_status,
                        "reclaimSummary": v.get("reclaimSummary"),
                        "reclaimCandidates": cands,
                    }))
                }
                "subagents" => {
                    let pol = cached_policy_or_default(main_dir);
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    let cands: Vec<Value> = v
                        .get("reclaimCandidates")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|item| {
                                    let is_sub = item
                                        .get("isSubagent")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false)
                                        || item
                                            .get("ruleId")
                                            .and_then(Value::as_str)
                                            .is_some_and(|r| r.contains("subagent"));
                                    is_sub
                                        && agent_filter.is_none_or(|af| {
                                            item.get("agent")
                                                .and_then(Value::as_str)
                                                .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                        })
                                })
                                .take(limit)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    let recent_sub_rows = open_sessions_catalog_readonly(out_dir)
                        .ok()
                        .and_then(|con| {
                            query_recent_subagent_sessions(&con, agent_filter, limit).ok()
                        })
                        .unwrap_or_default();
                    Ok(json!({
                        "ok": true,
                        "generatedAt": v.get("generatedAt"),
                        "subagentGcConfig": pol.session_governance.subagent_gc,
                        "subagentSummary": v.get("subagentSummary"),
                        "tiers": v.get("tiers"),
                        "subagentCandidates": cands,
                        "recentSubagents": recent_sub_rows,
                    }))
                }
                _ => {
                    let pol = cached_policy_or_default(main_dir);
                    let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    if section == "all" {
                        let mut doc = ensure_ok_true(v);
                        if let Some(obj) = doc.as_object_mut() {
                            obj.insert(
                                "lifecycleStatus".to_owned(),
                                serde_json::to_value(&lifecycle_status).unwrap_or(Value::Null),
                            );
                        }
                        return Ok(doc);
                    }
                    let agents = v.get("agents").and_then(Value::as_array).map(|arr| {
                        Value::Array(
                            arr.iter()
                                .filter(|item| {
                                    agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                                })
                                .take(limit)
                                .cloned()
                                .collect(),
                        )
                    });
                    Ok(json!({
                        "ok": true,
                        "generatedAt": v.get("generatedAt"),
                        "totals": v.get("totals"),
                        "tiers": v.get("tiers"),
                        "lifecycleStatus": lifecycle_status,
                        "reclaimSummary": v.get("reclaimSummary"),
                        "agents": agents.unwrap_or_else(|| v.get("agents").cloned().unwrap_or(Value::Null)),
                    }))
                }
            }
        }
        "digest" => {
            #[cfg(feature = "telemetry-digest")]
            {
                let obs = maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(main_dir)
                    .map(|s| (*s.observability).clone())
                    .unwrap_or_default();
                if !obs.telemetry_digest.enabled {
                    return Ok(json!({
                        "ok": true,
                        "enabled": false,
                        "skipped": true,
                        "reason": "telemetry_digest_disabled",
                    }));
                }
                if section == "schema" && !obs.telemetry_digest.schema_discovery_enabled {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "telemetry schema discovery is disabled in logging-policy".to_owned(),
                    ));
                }
                let window = parsed
                    .window
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let days = parsed.days;
                let from_utc = parsed
                    .from_utc
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let to_utc = parsed
                    .to_utc
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let bucket = parsed
                    .bucket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let tz_offset_minutes =
                    parsed.tz_offset_minutes.and_then(|v| i32::try_from(v).ok());
                let refresh = parsed.refresh.unwrap_or(false);
                let push_requested = parsed.push.unwrap_or(false);
                if push_requested && !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "maint_reports(digest, push=true) is disabled when expose_mutation_tools=false"
                            .to_owned(),
                    ));
                }
                let explicit_hours = parsed.hours;
                let is_default_window = window.is_none()
                    && days.is_none()
                    && from_utc.is_none()
                    && to_utc.is_none()
                    && explicit_hours.is_none();
                let write_artifacts = refresh
                    || (is_default_window
                        && !OutPaths::new(out_dir)
                            .telemetry_digest_latest_json()
                            .is_file());
                let query = DigestWindowQuery {
                    preset: window,
                    days,
                    hours: explicit_hours,
                    from_utc,
                    to_utc,
                    bucket,
                    tz_offset_minutes,
                    week_start_day: None,
                };
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &query,
                    None,
                    write_artifacts,
                )?;
                let push_outcome = if push_requested {
                    Some(
                        maint_analytics::telemetry_digest::emit_telemetry_push_event(
                            out_dir,
                            main_dir,
                            "dev.maint.telemetry.digest.ready.v1",
                            &built.digest,
                            &obs.telemetry_digest,
                        )?,
                    )
                } else {
                    None
                };
                let d = built.digest;
                let mut res = match section {
                    "kpis" => json!({
                        "ok": true,
                        "schemaVersion": d.schema_version,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "kpis": d.kpis,
                    }),
                    "curves" => json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "curves": d.curves,
                    }),
                    "domains" => json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "domains": d.domains,
                    }),
                    "insights" => json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "insights": d.insights,
                    }),
                    "openmetrics" => json!({
                        "ok": true,
                        "contentType": "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "openmetrics": render_openmetrics_1_0(&d),
                    }),
                    "otlp" => json!({
                        "ok": true,
                        "contentType": "application/json",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "otlp": build_otlp_metrics_json(&d),
                    }),
                    "schema" => json!({
                        "ok": true,
                        "schema": build_telemetry_json_schema_2020_12(),
                    }),
                    "all" => ensure_ok_true(serialize_tool_result(d)?),
                    _ => json!({
                        "ok": true,
                        "schemaVersion": d.schema_version,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "kpis": d.kpis,
                        "curves": d.curves,
                        "insights": d.insights,
                        "artifacts": {
                            "jsonPath": d.artifacts.json,
                            "mdPath": d.artifacts.markdown,
                            "openmetricsPath": d.artifacts.openmetrics,
                            "otlpJsonPath": d.artifacts.otlp_json,
                            "historyJsonl": d.artifacts.history_jsonl,
                            "pushStreamPath": OutPaths::new(out_dir).telemetry_push_stream_jsonl().display().to_string(),
                        }
                    }),
                };
                if let (Some(po), Some(obj)) = (push_outcome, res.as_object_mut()) {
                    obj.insert(
                        "pushOutcome".to_owned(),
                        serde_json::to_value(po).unwrap_or(Value::Null),
                    );
                }
                Ok(res)
            }
            #[cfg(not(feature = "telemetry-digest"))]
            {
                let _ = (main_dir, out_dir, ctx);
                Err(DispatchErr::Protocol(
                    -32601,
                    "telemetry-digest feature is not compiled into this binary".to_owned(),
                ))
            }
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown report kind `{kind}`"),
        )),
    }
}
