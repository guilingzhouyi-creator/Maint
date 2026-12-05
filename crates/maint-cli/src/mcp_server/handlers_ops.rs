use super::*;

pub(super) fn handle_maint_maintain(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing action".to_owned()))?;
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(default_dry_run);
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_mut = !dry_run && approve;

    match action {
        "autogc" => {
            let categories: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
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
            opts.auto_safe_tier1 =
                allow_mut && args.get("allSafe").and_then(Value::as_bool).unwrap_or(true);
            opts.auto_compact_cold = allow_mut
                && args
                    .get("autoCompactCold")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            opts.include_dormant_scan = args
                .get("includeDormantScan")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.force_cargo_sweep = args
                .get("forceCargoSweep")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.compact_only = args
                .get("compactOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.ignore_boot_quiet = args
                .get("ignoreBootQuiet")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.ignore_hw_guard = args
                .get("ignoreHwGuard")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.categories = categories;
            opts.only_zone_ids = only_zone_ids;
            opts.include_wsl = args
                .get("includeWsl")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.watermark_mode_override = args.get("watermarkMode").and_then(Value::as_str);
            opts.yellow_gb_override = args.get("yellowGb").and_then(Value::as_f64);
            opts.red_gb_override = args.get("redGb").and_then(Value::as_f64);
            opts.yellow_pct_override = args.get("yellowPct").and_then(Value::as_f64);
            opts.red_pct_override = args.get("redPct").and_then(Value::as_f64);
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
            let min_kb = args.get("minKb").and_then(Value::as_u64).unwrap_or(64);
            let algo = DedupAlgo::from_str_opt(args.get("algo").and_then(Value::as_str));
            let requested_mode = DedupExecutionMode::from_str_opt(
                args.get("mode")
                    .and_then(Value::as_str)
                    .or(Some("auto_by_volume")),
            );
            let eff_mode = if allow_mut {
                requested_mode
            } else {
                DedupExecutionMode::DryRun
            };
            let max_groups = args
                .get("maxGroupsReported")
                .and_then(Value::as_u64)
                .unwrap_or(50) as usize;
            let rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: scan_root,
                    min_kb,
                    refs_clone: eff_mode == DedupExecutionMode::RefsClone,
                    execution_mode: eff_mode,
                    dry_run: !allow_mut,
                    ignore_hw_guard: args
                        .get("ignoreHwGuard")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    cache_dir: Some(out_dir.join("state")),
                    algo,
                    scan_backend: maint_win32::VolumeScanBackend::Auto,
                    max_groups_reported: max_groups,
                },
            )?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "clean" => {
            let categories: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| vec!["A1".to_owned(), "A3".to_owned()]);
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                categories,
                paths: Vec::new(),
                approve: allow_mut,
                max_temp_days: 7,
                include_wsl: args
                    .get("includeWsl")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "governor" => {
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("mcp")
                .to_owned();
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                reason: &reason,
                dry_run: !allow_mut,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "distill" => {
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("audit");
            let policy = maint_core::pool::global_policy_pool()
                .snapshot_for(main_dir)?
                .policy;
            if matches!(mode, "export-ir" | "seal" | "restore") {
                let agent = args.get("agent").and_then(Value::as_str);
                let session_id = args.get("sessionId").and_then(Value::as_str);
                let archive_id = args.get("archiveId").and_then(Value::as_str);
                let query = args.get("query").and_then(Value::as_str);
                let sources: Vec<PathBuf> = args
                    .get("sources")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(PathBuf::from)
                            .collect()
                    })
                    .unwrap_or_default();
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
                skip_magpie: false,
                magpie_csv_file: None,
                full_ledger_sync: false,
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
) -> std::result::Result<Value, DispatchErr> {
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing kind".to_owned()))?;
    let section = args
        .get("section")
        .and_then(Value::as_str)
        .unwrap_or("summary");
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
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
    let hours = args.get("hours").and_then(Value::as_i64).unwrap_or(24);
    let compact = args.get("compact").and_then(Value::as_bool).unwrap_or(true);
    match kind {
        "logs" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let level = args
                .get("level")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let component = args
                .get("component")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let op_id = args
                .get("opId")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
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
                    include_external: false,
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
                "all" => serialize_tool_result(an),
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
            let built = build_maint_mem_cache_report(out_dir, main_dir, hours, None)?;
            match section {
                "all" => serialize_tool_result(built.analytics),
                _ => Ok(json!({ "ok": true, "summary": built.analytics.summary })),
            }
        }
        "gc" => {
            let built = build_maint_gc_trend_report(out_dir, main_dir, false)?;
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
                "all" => serialize_tool_result(an),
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
                        return Ok(v);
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
                let window = args
                    .get("window")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let days = args.get("days").and_then(Value::as_f64);
                let from_utc = args
                    .get("fromUtc")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let to_utc = args
                    .get("toUtc")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let bucket = args
                    .get("bucket")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let tz_offset_minutes = args
                    .get("tzOffsetMinutes")
                    .and_then(Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let refresh = args
                    .get("refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let explicit_hours = args.get("hours").and_then(Value::as_i64);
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
                let d = built.digest;
                match section {
                    "kpis" => Ok(json!({
                        "ok": true,
                        "schemaVersion": d.schema_version,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "kpis": d.kpis,
                    })),
                    "curves" => Ok(json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "curves": d.curves,
                    })),
                    "domains" => Ok(json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "domains": d.domains,
                    })),
                    "openmetrics" => Ok(json!({
                        "ok": true,
                        "contentType": "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "openmetrics": render_openmetrics_1_0(&d),
                    })),
                    "otlp" => Ok(json!({
                        "ok": true,
                        "contentType": "application/json",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "otlp": build_otlp_metrics_json(&d),
                    })),
                    "schema" => Ok(json!({
                        "ok": true,
                        "schema": build_telemetry_json_schema_2020_12(),
                    })),
                    "all" => serialize_tool_result(d),
                    _ => Ok(json!({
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
                    })),
                }
            }
            #[cfg(not(feature = "telemetry-digest"))]
            {
                let _ = (main_dir, out_dir);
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
