use super::*;

fn ensure_ok_true(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("ok".to_owned()).or_insert_with(|| json!(true));
    }
    val
}

pub(super) fn handle_maint_maintain(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = opt_str(args, "action")?
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing action".to_owned()))?;
    let dry_run = opt_bool(args, "dryRun")?.unwrap_or(default_dry_run);
    let approve = opt_bool(args, "approve")?.unwrap_or(false);
    let allow_mut = !dry_run && approve;

    match action {
        "autogc" => {
            let categories = opt_str_array(args, "categories")?;
            let only_zone_ids: Vec<String> = match args.get("onlyZones") {
                Some(v) if !v.is_null() => {
                    let arr = v.as_array().ok_or_else(|| {
                        DispatchErr::Protocol(-32602, "`onlyZones` must be an array".to_owned())
                    })?;
                    let pol_cur = maint_core::pool::global_policy_pool()
                        .snapshot_for(main_dir)?
                        .policy;
                    let valid_zones = effective_recognition_zones(&pol_cur);
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        let raw = item.as_str().ok_or_else(|| {
                            DispatchErr::Protocol(
                                -32602,
                                "`onlyZones` elements must be strings".to_owned(),
                            )
                        })?;
                        let norm = raw.trim().to_ascii_lowercase();
                        let known = maint_analytics::scan_zones::ScanZone::from_id(raw).is_some()
                            || valid_zones.iter().any(|z| z.id.eq_ignore_ascii_case(&norm));
                        if !known {
                            return Err(DispatchErr::Protocol(
                                -32602,
                                format!("unknown scan zone `{raw}`"),
                            ));
                        }
                        parsed.push(norm);
                    }
                    parsed
                }
                _ => Vec::new(),
            };
            let mut opts = AutoGcOpts::new(main_dir);
            opts.out_dir_override = Some(out_dir);
            opts.approve = allow_mut;
            opts.auto_safe_tier1 = allow_mut && opt_bool(args, "allSafe")?.unwrap_or(true);
            opts.auto_compact_cold =
                allow_mut && opt_bool(args, "autoCompactCold")?.unwrap_or(false);
            opts.include_dormant_scan = opt_bool(args, "includeDormantScan")?.unwrap_or(false);
            opts.force_cargo_sweep = opt_bool(args, "forceCargoSweep")?.unwrap_or(false);
            opts.compact_only = opt_bool(args, "compactOnly")?.unwrap_or(false);
            opts.ignore_boot_quiet = opt_bool(args, "ignoreBootQuiet")?.unwrap_or(false);
            opts.ignore_hw_guard = opt_bool(args, "ignoreHwGuard")?.unwrap_or(false);
            opts.categories = categories;
            opts.only_zone_ids = only_zone_ids;
            opts.all_zones = opt_bool(args, "allZones")?.unwrap_or(false);
            opts.include_wsl = opt_bool(args, "includeWsl")?.unwrap_or(false);
            opts.watermark_mode_override = opt_str(args, "watermarkMode")?;
            opts.yellow_gb_override = opt_f64(args, "yellowGb")?;
            opts.red_gb_override = opt_f64(args, "redGb")?;
            opts.yellow_pct_override = opt_f64(args, "yellowPct")?;
            opts.red_pct_override = opt_f64(args, "redPct")?;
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
            let pol = maint_core::pool::global_policy_pool()
                .snapshot_for(main_dir)?
                .policy;
            if allow_mut {
                pol.require_mutation_safelist()?;
            }
            let scan_root = args
                .get("path")
                .and_then(Value::as_str)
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
            let min_kb = opt_u64(args, "minKb")?.unwrap_or(64);
            let algo = DedupAlgo::from_str_opt(opt_str(args, "algo")?);
            let requested_mode =
                DedupExecutionMode::from_str_opt(opt_str(args, "mode")?.or(Some("auto_by_volume")));
            let scan_backend = match opt_str(args, "scanBackend")?.unwrap_or("auto") {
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
            let max_groups = opt_u64(args, "maxGroupsReported")?.unwrap_or(50) as usize;
            let rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: scan_root,
                    min_kb,
                    refs_clone: eff_mode == DedupExecutionMode::RefsClone,
                    execution_mode: eff_mode,
                    dry_run: !allow_mut,
                    ignore_hw_guard: opt_bool(args, "ignoreHwGuard")?.unwrap_or(false),
                    cache_dir: Some(OutPaths::new(out_dir).state_dir()),
                    algo,
                    scan_backend,
                    max_groups_reported: max_groups,
                },
            )?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "clean" => {
            let raw_cats = opt_str_array(args, "categories")?;
            let categories = if raw_cats.is_empty() {
                vec!["A1".to_owned(), "A3".to_owned()]
            } else {
                raw_cats
            };
            let max_temp_days = opt_i64(args, "maxTempDays")?.unwrap_or(7).max(0);
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                categories,
                paths: Vec::new(),
                approve: allow_mut,
                max_temp_days,
                include_wsl: opt_bool(args, "includeWsl")?.unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "governor" => {
            let reason = opt_str(args, "reason")?.unwrap_or("mcp").to_owned();
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                reason: &reason,
                dry_run: !allow_mut,
                force_memcache_report: opt_bool(args, "forceMemcacheReport")?.unwrap_or(false),
                force_log_distill: opt_bool(args, "forceLogDistill")?.unwrap_or(false),
                skip_wsl: opt_bool(args, "skipWsl")?.unwrap_or(false),
                wsl_only: opt_bool(args, "wslOnly")?.unwrap_or(false),
                inference_only: opt_bool(args, "inferenceOnly")?.unwrap_or(false),
                immediate_if_idle: opt_bool(args, "immediateIfIdle")?.unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "distill" => {
            let mode = opt_str(args, "mode")?.unwrap_or("audit");
            let policy = maint_core::pool::global_policy_pool()
                .snapshot_for(main_dir)?
                .policy;
            if matches!(mode, "export-ir" | "seal" | "restore") {
                let agent = opt_str(args, "agent")?;
                let session_id = opt_str(args, "sessionId")?;
                let archive_id = opt_str(args, "archiveId")?;
                let query = opt_str(args, "query")?;
                let sources: Vec<PathBuf> = opt_str_array(args, "sources")?
                    .into_iter()
                    .map(PathBuf::from)
                    .collect();
                let res = run_session_lifecycle_op(&SessionLifecycleOpts {
                    out_dir,
                    policy: &policy,
                    mode,
                    agent,
                    session_id,
                    archive_id,
                    query,
                    sources: &sources,
                    allow_mut,
                })?;
                return Ok(res);
            }
            let eff_mode = match mode {
                "audit" | "audit-only" => mode,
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
            let rep = run_unified_pipeline(&UnifiedPipelineOpts {
                mode: eff_mode,
                home: &home,
                out_dir,
                policy_cfg: &policy.gemini_governance,
                main_dir: Some(main_dir),
                policy: Some(&policy),
                skip_magpie: opt_bool(args, "skipMagpie")?.unwrap_or(false),
                magpie_csv_file: None,
                full_ledger_sync: opt_bool(args, "fullLedgerSync")?.unwrap_or(false),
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
    let kind = opt_str(args, "kind")?
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing kind".to_owned()))?;
    let section = opt_str(args, "section")?.unwrap_or("summary");
    if !matches!(
        section,
        "summary"
            | "agent"
            | "trace"
            | "categories"
            | "daily"
            | "recent"
            | "insights"
            | "kpis"
            | "curves"
            | "domains"
            | "openmetrics"
            | "otlp"
            | "schema"
            | "all"
            | "tiers"
            | "reclaim"
            | "search"
            | "archives"
            | "gateway"
    ) {
        return Err(DispatchErr::Protocol(
            -32602,
            format!("unknown report section `{section}`"),
        ));
    }
    let limit = opt_u64(args, "limit")?.unwrap_or(20) as usize;
    let hours = opt_i64(args, "hours")?.unwrap_or(24);
    let compact = opt_bool(args, "compact")?.unwrap_or(true);
    match kind {
        "logs" => {
            let domain = opt_str(args, "domain")?
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let level = opt_str(args, "level")?
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let component = opt_str(args, "component")?
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let op_id = opt_str(args, "opId")?
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let include_external = opt_bool(args, "includeExternal")?.unwrap_or(false);
            let an = get_maint_log_analytics(
                Some(out_dir),
                main_dir,
                &LogFilterOpts {
                    hours,
                    levels: level.into_iter().collect(),
                    components: component.into_iter().collect(),
                    domains: domain.into_iter().collect(),
                    op_id: op_id.clone(),
                    include_external,
                },
            )?;
            match section {
                "agent" => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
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
                "all" => Ok(ensure_ok_true(serialize_tool_result(an)?)),
                _ if compact => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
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
                    "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
                    "recentIncidents": an.recent_incidents.into_iter().take(limit).collect::<Vec<_>>(),
                })),
            }
        }
        "memcache" => {
            let include_live = opt_bool(args, "includeLive")?.unwrap_or(false);
            let live_val = if include_live {
                let pol = cached_policy_or_default(main_dir);
                let os_m = maint_win32::memory_pdh::query_os_memory_quick()?;
                let d = maint_win32::memory_pdh::compute_mem_cache_delta(
                    &Default::default(),
                    &Default::default(),
                    os_m.available_gb,
                    os_m.commit_pct,
                    &pol.runtime_monitoring,
                );
                Some(json!({
                    "ts": maint_core::now_iso_utc(),
                    "reason": "mcp_live",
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
            let built = build_maint_mem_cache_report(out_dir, main_dir, hours, live_val.as_ref())?;
            match section {
                "all" => Ok(ensure_ok_true(serialize_tool_result(built.analytics)?)),
                _ => Ok(json!({ "ok": true, "summary": built.analytics.summary })),
            }
        }
        "gc" => {
            let sync_history = opt_bool(args, "syncHistory")?.unwrap_or(false);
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
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let agent_filter = args
                .get("agent")
                .and_then(Value::as_str)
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
                        "reclaimSummary": v.get("reclaimSummary"),
                        "reclaimCandidates": cands,
                    }))
                }
                _ => {
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    if section == "all" {
                        return Ok(ensure_ok_true(v));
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
                        "reclaimSummary": v.get("reclaimSummary"),
                        "agents": agents.unwrap_or_else(|| v.get("agents").cloned().unwrap_or(Value::Null)),
                    }))
                }
            }
        }
        "digest" => {
            #[cfg(feature = "telemetry-digest")]
            {
                let pol = cached_policy_or_default(main_dir);
                if !pol.telemetry_digest.enabled {
                    return Ok(json!({
                        "ok": true,
                        "enabled": false,
                        "skipped": true,
                        "reason": "telemetry_digest_disabled",
                    }));
                }
                if section == "schema" && !pol.telemetry_digest.schema_discovery_enabled {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "telemetry schema discovery is disabled in policy".to_owned(),
                    ));
                }
                let window = opt_str(args, "window")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let days = opt_f64(args, "days")?;
                let from_utc = opt_str(args, "fromUtc")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let to_utc = opt_str(args, "toUtc")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let bucket = opt_str(args, "bucket")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let tz_offset_minutes =
                    opt_i64(args, "tzOffsetMinutes")?.and_then(|v| i32::try_from(v).ok());
                let refresh = opt_bool(args, "refresh")?.unwrap_or(false);
                let push_requested = opt_bool(args, "push")?.unwrap_or(false);
                if push_requested && !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "maint_reports(digest, push=true) is disabled when expose_mutation_tools=false"
                            .to_owned(),
                    ));
                }
                let explicit_hours = opt_i64(args, "hours")?;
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
                            &pol.telemetry_digest,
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
