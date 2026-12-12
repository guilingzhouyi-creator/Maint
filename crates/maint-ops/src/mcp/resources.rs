use super::*;

fn json_pretty<T: Serialize>(
    label: &str,
    value: &T,
) -> std::result::Result<(String, String), (i64, String)> {
    let txt = maint_core::to_pretty_json(value)
        .map_err(|e| (-32603, format!("serialize {label} error: {e}")))?;
    Ok(("application/json".to_owned(), txt))
}

pub(super) fn read_mcp_resource_bounded(
    path: &Path,
    mime: &str,
) -> maint_core::error::Result<String> {
    use std::io::Read;
    let max_bytes = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;
    let file = std::fs::File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let total_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut raw = Vec::new();
    file.take((max_bytes + 4) as u64)
        .read_to_end(&mut raw)
        .map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
    let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    if body.len() <= max_bytes {
        return String::from_utf8(body.to_vec()).map_err(|_| {
            MaintError::InvalidConfig(format!("Resource `{}` is not valid UTF-8", path.display()))
        });
    }
    if mime == "application/json" || mime == "application/schema+json" {
        return Err(MaintError::InvalidConfig(format!(
            "JSON resource `{}` exceeds 2 MiB MCP guard ({} bytes); query via `maint_telemetry` with section/limit filters instead",
            path.display(),
            total_len.max(body.len() as u64)
        )));
    }
    let mut cut = max_bytes.min(body.len());
    while cut > 0 && (body[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    let slice = std::str::from_utf8(&body[..cut]).map_err(|_| {
        MaintError::InvalidConfig(format!("Resource `{}` is not valid UTF-8", path.display()))
    })?;
    if mime == "application/x-ndjson" {
        let last_nl = slice.rfind('\n').unwrap_or(0);
        return Ok(slice[..last_nl].to_owned());
    }
    Ok(format!(
        "{slice}\n\n[... truncated at {cut} bytes by MCP resource guard; inspect full file at {}]",
        path.display()
    ))
}

pub(super) fn is_known_resource_uri(uri: &str, ctx: &McpExposureContext) -> bool {
    if let Some(tid) = uri.strip_prefix("maint://config/target/") {
        return ConfigTargetKind::parse(tid).is_ok();
    }
    if uri == "maint://reports/logs"
        || uri.starts_with("maint://reports/logs?")
        || uri == "maint://reports/memcache"
        || uri.starts_with("maint://reports/memcache?")
        || uri == "maint://reports/audit-history"
        || uri.starts_with("maint://reports/audit-history?")
    {
        return true;
    }
    #[cfg(feature = "telemetry-digest")]
    if uri.starts_with("maint://telemetry/snapshot?")
        || uri.starts_with("maint://telemetry/series?")
    {
        return ctx.telemetry_enabled;
    }
    resource_defs(ctx).as_array().is_some_and(|arr| {
        arr.iter()
            .any(|r| r.get("uri").and_then(Value::as_str) == Some(uri))
    })
}

pub(super) fn read_mcp_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
    cli_schema_fn: Option<&super::CliSchemaFn>,
) -> std::result::Result<(String, String), (i64, String)> {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::LoggingPolicy::default()));
    match uri {
        "maint://protocol/catalog" => {
            let prof_lbl = match pol.mcp.profile.trim() {
                "core" => "core",
                "full" => "full",
                _ => "standard",
            };
            json_pretty(
                "protocol catalog",
                &maint_core::build_mcp_protocol_catalog_payload(
                    prof_lbl,
                    pol.mcp.expose_mutation_tools,
                ),
            )
        }
        "maint://config/capabilities" => json_pretty(
            "capabilities",
            &build_capabilities_payload(main_dir, out_dir),
        ),
        "maint://config/domains" => {
            let doms = config_domains(main_dir, out_dir).map_err(|e| (-32000, e.to_string()))?;
            json_pretty("domains", &doms)
        }
        "maint://config/catalog" => {
            let inv = config_inventory(main_dir).map_err(|e| (-32000, e.to_string()))?;
            json_pretty("catalog", &inv)
        }
        other if other.starts_with("maint://config/target/") => {
            let target_id = &other["maint://config/target/".len()..];
            let got = config_get(main_dir, Some(target_id), None, None, "effective")
                .map_err(|e| (-32002, e.to_string()))?;
            json_pretty("config target", &got)
        }
        "maint://config/zones" => {
            let zones = effective_recognition_zones(&pol);
            json_pretty(
                "zones",
                &json!({
                    "ok": true,
                    "customCount": pol.registered_zones.len(),
                    "effectiveCount": zones.len(),
                    "zones": zones,
                }),
            )
        }
        "maint://config/rules" => {
            let rules = effective_registered_rules(&pol);
            json_pretty(
                "rules",
                &json!({
                    "ok": true,
                    "customCount": pol.registered_rules.len(),
                    "effectiveCount": rules.len(),
                    "rules": rules,
                    "customAutogcCount": pol.registered_autogc_paths.len(),
                    "autogcRules": pol.registered_autogc_paths,
                }),
            )
        }
        "maint://config/schema" => json_pretty(
            "schema",
            &cli_schema_fn.map_or_else(
                || json!({
                    "ok": true,
                    "tools": maint_core::project_mcp_tools(maint_core::McpToolProjection::OpenBusReadOnly),
                }),
                |f| f(None),
            ),
        ),
        "maint://config/extensions" => {
            let home_dir = std::env::var("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_default();
            let roam_dir = std::env::var("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
            let effective_adapters = resolve_effective_adapters_for_home(
                Some(&pol),
                &home_dir,
                &roam_dir,
                Some(main_dir),
            );
            json_pretty(
                "extensions",
                &json!({
                    "ok": true,
                    "agentAdapters": pol.agent_adapters,
                    "effectiveAdaptersCount": effective_adapters.len(),
                    "effectiveAdapterIds": effective_adapters.iter().map(|a| &a.id).collect::<Vec<_>>(),
                    "customMeasures": pol.custom_measures,
                    "customProjectMarkers": pol.custom_project_markers,
                    "blindspotVendorSafelistExtra": pol.blindspot_vendor_safelist_extra,
                    "devDriveSkipDirsExtra": pol.dev_drive_skip_dirs_extra,
                    "components": {
                        "memoryBridge": pol.memory_bridge,
                        "contextGovernance": pol.context_governance,
                        "inferenceGovernance": pol.inference_governance,
                        "sessionGovernance": pol.session_governance,
                        "telemetryDigest": obs.telemetry_digest,
                    }
                }),
            )
        }
        "maint://runtime/daemons" => json_pretty(
            "daemon status",
            &build_daemon_status_payload(main_dir, out_dir),
        ),
        "maint://extensions/topology" => {
            let topo = crate::companion::build_topology_report_value(main_dir, out_dir, &pol)
                .map_err(|e| (-32000, e.to_string()))?;
            json_pretty("extensions topology", &topo)
        }
        "maint://reports/audit-latest" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let txt = read_mcp_resource_bounded(&p, "application/json").map_err(|e| {
                (
                    -32002,
                    format!("audit-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        other
            if other == "maint://reports/audit-history"
                || other.starts_with("maint://reports/audit-history?") =>
        {
            let mut limit = 50_usize;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.eq_ignore_ascii_case("limit") {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            limit = n.clamp(1, 500);
                        }
                    }
                }
            }
            let hist_p = OutPaths::new(out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                maint_core::RollingStore::<Value>::new(&hist_p, 0).read_tail(limit)
            } else {
                Vec::new()
            };
            json_pretty(
                "audit history",
                &json!({ "ok": true, "count": rows.len(), "rows": rows }),
            )
        }
        "maint://reports/autogc-latest" => {
            let p = OutPaths::new(out_dir).autogc_latest_json();
            let txt = read_mcp_resource_bounded(&p, "application/json").map_err(|e| {
                (
                    -32002,
                    format!("autogc-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        other
            if other == "maint://reports/memcache"
                || other.starts_with("maint://reports/memcache?") =>
        {
            let mut hours = 24_i64;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.eq_ignore_ascii_case("hours") {
                        if let Ok(h) = v.trim().parse::<i64>() {
                            hours = h.clamp(1, 24 * 30);
                        }
                    }
                }
            }
            let built = maint_analytics::memcache::build_maint_mem_cache_report(
                out_dir, main_dir, hours, None,
            )
            .map_err(|e| (-32000, e.to_string()))?;
            json_pretty(
                "memcache",
                &json!({ "ok": true, "hours": hours, "analytics": built.analytics }),
            )
        }
        "maint://reports/gc-trend" => {
            let built = maint_analytics::gc::build_maint_gc_trend_report(out_dir, main_dir, false)
                .map_err(|e| (-32000, e.to_string()))?;
            json_pretty(
                "gc trend",
                &json!({ "ok": true, "analytics": built.analytics }),
            )
        }
        "maint://logs/health" => {
            let health = build_log_health_snapshot(Some(out_dir), main_dir);
            json_pretty(
                "log health",
                &json!({
                    "ok": true,
                    "schemaVersion": "1.0",
                    "minSessionLogRank": MCP_SESSION_LOG_RANK.load(std::sync::atomic::Ordering::Relaxed),
                    "logHealth": health,
                }),
            )
        }
        other if other == "maint://reports/logs" || other.starts_with("maint://reports/logs?") => {
            read_logs_report_resource(other, main_dir, out_dir)
        }
        "maint://analytics/sessions" => {
            let p = OutPaths::new(out_dir).sessions_analytics_latest_md();
            let txt = read_mcp_resource_bounded(&p, "text/markdown").map_err(|e| {
                (
                    -32002,
                    format!("sessions report missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("text/markdown".to_owned(), txt))
        }
        "maint://analytics/session-lifecycle" => {
            let due = evaluate_session_lifecycle_due(out_dir, &pol);
            json_pretty(
                "session lifecycle",
                &json!({
                    "ok": true,
                    "detectedPreset": pol.session_governance.detected_lifecycle_preset(),
                    "lifecycleStatus": due,
                    "sessionGovernance": pol.session_governance,
                    "subagentGc": pol.session_governance.subagent_gc,
                    "agentStorageGovernance": pol.agent_storage_governance,
                    "memoryBridge": pol.memory_bridge,
                }),
            )
        }
        "maint://analytics/sessions-ir" => {
            let paths = OutPaths::new(out_dir);
            let ir_path = paths.sessions_ir_jsonl();
            if !ir_path.is_file() {
                if let Ok(con) = open_sessions_catalog_readonly(out_dir) {
                    let _ = export_normalized_ir_jsonl(&con, &ir_path);
                }
            }
            let txt = if ir_path.is_file() {
                read_mcp_resource_bounded(&ir_path, "application/x-ndjson")
                    .map_err(|e| (-32002, e.to_string()))?
            } else {
                String::new()
            };
            Ok(("application/x-ndjson".to_owned(), txt))
        }
        "maint://config/gateway-interop" => {
            let paths = OutPaths::new(out_dir);
            json_pretty(
                "gateway-interop",
                &json!({
                    "ok": true,
                    "sessionGovernance": pol.session_governance,
                    "catalogPath": paths.sessions_catalog_sqlite().display().to_string(),
                    "sessionsIrPath": paths.sessions_ir_jsonl().display().to_string(),
                    "archivesDir": paths.session_archives_dir().display().to_string(),
                }),
            )
        }
        "maint://releases/deployments" => {
            let mut entries = crate::deploy::run_releases_list(main_dir, out_dir)
                .map_err(|e| (-32000, e.to_string()))?;
            if let Some(arr) = entries.get_mut("deployments").and_then(Value::as_array_mut) {
                if arr.len() > 20 {
                    let drop_n = arr.len() - 20;
                    *arr = arr.split_off(drop_n);
                }
            }
            json_pretty("deployments", &entries)
        }
        "maint://manual/guide" => {
            let raw = expand_env_vars(pol.manual_path.trim());
            let txt = read_mcp_resource_bounded(Path::new(&raw), "text/markdown")
                .map_err(|e| (-32002, format!("manual missing ({raw}): {e}")))?;
            Ok(("text/markdown".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        other if other.starts_with("maint://telemetry/") => {
            read_telemetry_resource(other, &obs, main_dir, out_dir)
        }
        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}

fn read_logs_report_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    let mut hours = 24_i64;
    let mut domain: Option<String> = None;
    let mut level: Option<String> = None;
    let mut component: Option<String> = None;
    let mut op_id = String::new();
    let mut trace_id = String::new();
    let mut source_scope = "all".to_owned();
    let parsed = maint_core::parse_maint_resource_uri(uri);
    for (k, v_raw) in &parsed.query {
        let v = v_raw.trim();
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "hours" => {
                if let Ok(h) = v.parse::<i64>() {
                    hours = h.clamp(1, 24 * 365);
                }
            }
            "domain" => domain = Some(v.to_owned()),
            "level" => level = Some(v.to_owned()),
            "component" => component = Some(v.to_owned()),
            "opId" => op_id = v.to_owned(),
            "traceId" => trace_id = v.to_owned(),
            "scope" => source_scope = v.to_owned(),
            _ => {}
        }
    }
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
            include_external: false,
            source_scope: Some(source_scope),
        },
    )
    .map_err(|e| (-32000, e.to_string()))?;
    json_pretty("logs report", &format_logs_agent_summary_value(&an, &op_id))
}

#[cfg(feature = "telemetry-digest")]
fn read_telemetry_resource(
    uri: &str,
    obs: &maint_core::config::LoggingPolicy,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    if !obs.telemetry_digest.enabled {
        return Err((
            -32002,
            "telemetryDigest is disabled in logging-policy".to_owned(),
        ));
    }
    let parsed = maint_core::parse_maint_resource_uri(uri);
    let base_uri = parsed.base;
    let query_opt = uri.split_once('?').map(|(_, q)| q);
    match base_uri {
        "maint://telemetry/snapshot" => {
            if let Some(qs) = query_opt {
                let q = parse_digest_window_query(qs);
                let built = build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                    .map_err(|e| (-32000, e.to_string()))?;
                return json_pretty("digest", &built.digest);
            }
            let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
            if p.is_file() {
                let txt = read_mcp_resource_bounded(&p, "application/json")
                    .map_err(|e| (-32002, e.to_string()))?;
                Ok(("application/json".to_owned(), txt))
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                json_pretty("digest", &built.digest)
            }
        }
        "maint://telemetry/series" => {
            let mut domain_filter: Option<String> = None;
            let mut has_window_override = false;
            if let Some(qs) = query_opt {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let v = v.trim();
                    if v.is_empty() {
                        continue;
                    }
                    if k.eq_ignore_ascii_case("domain") {
                        domain_filter = Some(v.to_owned());
                    } else if k.eq_ignore_ascii_case("window")
                        || k.eq_ignore_ascii_case("bucket")
                        || k.eq_ignore_ascii_case("days")
                    {
                        has_window_override = true;
                    }
                }
            }
            let digest: maint_analytics::telemetry_digest::MaintTelemetryDigestV1 =
                if has_window_override {
                    let q = parse_digest_window_query(query_opt.unwrap_or(""));
                    build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                        .map_err(|e| (-32000, e.to_string()))?
                        .digest
                } else {
                    let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
                    if p.is_file() {
                        read_json_no_bom(&p).map_err(|e| (-32002, e.to_string()))?
                    } else {
                        build_telemetry_digest_report(
                            out_dir,
                            main_dir,
                            &DigestWindowQuery::default(),
                            None,
                            true,
                        )
                        .map_err(|e| (-32000, e.to_string()))?
                        .digest
                    }
                };
            let curves = filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
            json_pretty(
                "curves",
                &json!({
                    "ok": true,
                    "schemaVersion": digest.schema_version,
                    "generatedAtUtc": digest.generated_at_utc,
                    "window": digest.window,
                    "domainFilter": domain_filter,
                    "kpis": digest.kpis,
                    "series": curves,
                }),
            )
        }
        "maint://telemetry/openmetrics" => {
            let p = OutPaths::new(out_dir).telemetry_openmetrics_prom();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(
                    &p,
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                )
                .map_err(|e| (-32002, e.to_string()))?
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                render_openmetrics_1_0(&built.digest)
            };
            Ok((
                "application/openmetrics-text; version=1.0.0; charset=utf-8".to_owned(),
                txt,
            ))
        }
        "maint://telemetry/otlp-metrics" => {
            let p = OutPaths::new(out_dir).telemetry_otlp_latest_json();
            if p.is_file() {
                let txt = read_mcp_resource_bounded(&p, "application/json")
                    .map_err(|e| (-32002, e.to_string()))?;
                Ok(("application/json".to_owned(), txt))
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                json_pretty("otlp", &build_otlp_metrics_json(&built.digest))
            }
        }
        "maint://telemetry/otlp-logs" => json_pretty(
            "otlp_logs",
            &maint_analytics::telemetry_digest::build_otlp_logs_json(out_dir, main_dir, 24, 100),
        ),
        "maint://telemetry/schema" => {
            if !obs.telemetry_digest.schema_discovery_enabled {
                return Err((
                    -32002,
                    "telemetry schema discovery is disabled in logging-policy".to_owned(),
                ));
            }
            let txt = maint_core::to_pretty_json(&build_telemetry_json_schema_2020_12())
                .map_err(|e| (-32603, format!("serialize schema error: {e}")))?;
            Ok(("application/schema+json".to_owned(), txt))
        }
        "maint://telemetry/endpoints" | "maint://telemetry/discovery" => {
            let (live_ep, live_pipe) = crate::agent_ops::read_live_telemetry_binding(out_dir);
            let payload = build_open_bus_discovery_payload(
                main_dir,
                out_dir,
                &obs.telemetry_digest,
                live_ep.as_deref(),
                live_pipe.as_deref(),
            );
            json_pretty("endpoints", &payload)
        }
        "maint://telemetry/asyncapi" => {
            if !obs.telemetry_digest.schema_discovery_enabled {
                return Err((
                    -32002,
                    "telemetry schema discovery is disabled in logging-policy".to_owned(),
                ));
            }
            let (live_ep, live_pipe) = crate::agent_ops::read_live_telemetry_binding(out_dir);
            let eff_host = live_ep.unwrap_or_else(|| {
                format!(
                    "{}:{}",
                    obs.telemetry_digest.push.resolved_bind_addr(),
                    obs.telemetry_digest.push.sse_port
                )
            });
            let eff_pipe = live_pipe
                .as_deref()
                .unwrap_or(maint_core::config::DEFAULT_DIGEST_PIPE_NAME);
            Ok((
                "application/yaml".to_owned(),
                build_telemetry_asyncapi_3_0_with(&eff_host, eff_pipe),
            ))
        }
        "maint://telemetry/push-stream" => {
            let p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(&p, "application/x-ndjson")
                    .map_err(|e| (-32002, e.to_string()))?
            } else {
                String::new()
            };
            Ok(("application/x-ndjson".to_owned(), txt))
        }
        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}

pub(super) fn get_mcp_prompt(
    name: &str,
    args: &Value,
    expose_mutations: bool,
) -> std::result::Result<Value, (i64, String)> {
    if !args.is_null() && !args.is_object() {
        return Err((-32602, "prompt `arguments` must be an object".to_owned()));
    }
    match name {
        "maint_routine_checkup" => {
            let scope = match args.get("scope") {
                None | Some(Value::Null) => "Quick",
                Some(Value::String(s))
                    if matches!(
                        s.as_str(),
                        "Quick" | "Full" | "Security" | "Network" | "Context"
                    ) =>
                {
                    s.as_str()
                }
                Some(_) => {
                    return Err((
                        -32602,
                        "prompt argument `scope` must be one of Quick|Full|Security|Network|Context"
                            .to_owned(),
                    ));
                }
            };
            let step3 = if expose_mutations {
                "3. Review findings and build a plan via `maint_remediate(action='plan', target='all', summaryOnly=true)` before asking user approval for `maint_remediate(action='apply_plan')`."
            } else {
                "3. Review findings and generate a dry-run plan via `maint_remediate(action='plan', target='all', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Safe host checkup workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("1. Call `maint_observe(action='audit', scope='{scope}')`.\n2. Read `maint://analytics/sessions` or call `maint_telemetry(kind='sessions')` if AI session stores need inspection.\n{step3}")
                    }
                }]
            }))
        }
        "maint_disk_triage" => {
            let body = if expose_mutations {
                "1. Call `maint_telemetry(kind='gc', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Preview recoverable items safely with `maint_remediate(action='autogc', dryRun=true)`.\n3. Register missing custom project/cache dirs with `maint_storage_policy` (`dryRun=true` preview first) or generate a fingerprinted plan with `maint_remediate(action='plan')`."
            } else {
                "1. Call `maint_telemetry(kind='gc', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Inspect host capabilities and generate a dry-run remediation plan with `maint_remediate(action='plan', target='autogc', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Dev Drive & System Drive disk triage workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": body
                    }
                }]
            }))
        }
        _ => Err((-32602, format!("unknown prompt `{name}`"))),
    }
}
