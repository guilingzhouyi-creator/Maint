use super::*;

pub(super) fn dynamic_inspect_targets(ctx: &McpExposureContext) -> Vec<&'static str> {
    let mut targets = vec![
        "capabilities",
        "daemons",
        "tasks",
        "context",
        "dedup",
        "path_collisions",
        "eventlog",
        "extensions",
        "tz_probe",
        "docs_verify",
        "token_ledger",
        "probe_candidate",
        "autogc_paths",
    ];
    if ctx.proxy_configured {
        targets.push("net");
        targets.push("doh_status");
    }
    if ctx.prod_initialized {
        targets.push("verify_prod");
        targets.push("releases");
    }
    #[cfg(feature = "dev-ops")]
    if ctx.repo_present {
        targets.push("changelog");
    }
    #[cfg(not(feature = "dev-ops"))]
    let _ = &ctx;
    targets
}

fn parse_val(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

fn parse_array(raw: &str) -> Vec<Value> {
    match parse_val(raw) {
        Value::Array(items) => items,
        _ => Vec::new(),
    }
}

fn patch_tool_prop(tool: &mut Value, prop: &str, key: &str, val: Value) {
    if let Some(obj) = tool
        .get_mut("inputSchema")
        .and_then(|s| s.get_mut("properties"))
        .and_then(|p| p.get_mut(prop))
        .and_then(Value::as_object_mut)
    {
        obj.insert(key.to_owned(), val);
    }
}

fn make_tool(
    raw: &str,
    mut_ann: Option<(bool, bool)>,
    default_override: Option<(&str, bool)>,
) -> Value {
    let mut tool = parse_val(raw);
    if let Some(obj) = tool.as_object_mut() {
        let ann = match mut_ann {
            Some((destructive, idempotent)) => annotations_mut(destructive, idempotent),
            None => annotations_ro(),
        };
        obj.insert("annotations".to_owned(), ann);
        let tname = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(entry) = maint_core::mcp_catalog_entry(&tname) {
            let transports: &[&str] = if entry.http_open_bus {
                &["stdio", "http"]
            } else {
                &["stdio"]
            };
            obj.insert(
                "_meta".to_owned(),
                json!({
                    "cluster": entry.cluster.as_str(),
                    "tier": entry.tier,
                    "minProfile": entry.min_profile,
                    "actionSubgroups": entry.action_subgroups,
                    "transports": transports,
                }),
            );
        }
        obj.insert(
            "outputSchema".to_owned(),
            maint_core::canonical_tool_output_schema(&tname),
        );
    }
    if let Some((prop, val)) = default_override {
        patch_tool_prop(&mut tool, prop, "default", Value::Bool(val));
    }
    tool
}

const TOOL_MAINT_OBSERVE: &str = r#"{"name":"maint_observe","title":"Host Governance Audit & Subsystem Inspector","description":"Consolidated T0 read-only host audit (`action='audit'`) and dynamic subsystem inspector (`action='inspect'`, including `probe_candidate`, `autogc_paths`, `tz_probe`, `daemons`, `capabilities`).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["audit"],"default":"audit"},"scope":{"type":"string","enum":["Quick","Full","Security","Network","Context"],"default":"Quick"},"noWsl":{"type":"boolean","default":true},"includeContext":{"type":"boolean","default":false},"allZones":{"type":"boolean","default":false},"target":{"type":"string","enum":[]},"path":{"type":"string"},"mode":{"type":"string","enum":["audit","autogc"],"default":"audit"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"matcher":{"type":"object"},"minKb":{"type":"integer","default":64},"limit":{"type":"integer","default":100},"maxGroups":{"type":"integer","default":20},"hours":{"type":"integer","default":168},"forceRefresh":{"type":"boolean","default":false},"inspectAction":{"type":"string","enum":["list","show","discover_optional"],"default":"list"},"version":{"type":"string"},"since":{"type":"string"},"to":{"type":"string"},"setupDir":{"type":"string"},"deep":{"type":"boolean","default":false},"expectDaemons":{"type":"boolean","default":false},"expectNetworkProxy":{"type":"boolean","default":false}}}}"#;

const TOOL_MAINT_TELEMETRY: &str = r#"{"name":"maint_telemetry","title":"Inspect Headless Telemetry & Analytics Reports","description":"Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only unless refresh/push is requested).","inputSchema":{"type":"object","properties":{"kind":{"type":"string","enum":["logs","memcache","gc","sessions","digest"]},"section":{"type":"string","enum":["summary","agent","trace","categories","daily","recent","insights","kpis","curves","domains","openmetrics","otlp","schema","all","tiers","reclaim","subagents","search","archives","gateway","health"],"default":"summary"},"domain":{"type":"string"},"level":{"type":"string"},"component":{"type":"string"},"opId":{"type":"string"},"traceId":{"type":"string"},"scope":{"type":"string","enum":["all","core","third_party"],"default":"all"},"compact":{"type":"boolean","default":true},"includeExternal":{"type":"boolean","default":false},"includeLive":{"type":"boolean","default":false},"syncHistory":{"type":"boolean","default":false},"query":{"type":"string"},"agent":{"type":"string"},"limit":{"type":"integer","default":20},"hours":{"type":"integer","default":24},"window":{"type":"string","enum":["rolling_7d","calendar_week","rolling_24h","24h","rolling_14d","14d","rolling_30d","30d","custom","custom_days"]},"days":{"type":"number"},"fromUtc":{"type":"string"},"toUtc":{"type":"string"},"bucket":{"type":"string","enum":["auto","hour","day"]},"tzOffsetMinutes":{"type":"integer"},"refresh":{"type":"boolean","default":false},"push":{"type":"boolean","default":false}},"required":["kind"]}}"#;

const TOOL_MAINT_REMEDIATE: &str = r#"{"name":"maint_remediate","title":"Plan, Apply, Rollback & Execute Maintenance","description":"Unified remediation cluster (`plan` T0 scan; `apply_plan`, `rollback_plan`, `autogc`, `clean`, `dedup`, `governor`, `distill` T1 reversible). Mutating actions default to dryRun=true and require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["plan"],"default":"plan"},"target":{"type":"string","enum":["clean","autogc","dedup","sessions","all"],"default":"clean"},"planPath":{"type":"string"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"summaryOnly":{"type":"boolean","default":false},"maxSteps":{"type":"integer","default":25},"includeColdSeal":{"type":"boolean"},"dedupRoot":{"type":"string"},"dedupMinKb":{"type":"integer","default":256},"dedupMode":{"type":"string","enum":["auto","refs_clone","ntfs_immutable_hardlink","dry_run"]},"categories":{"type":"array","items":{"type":"string"}},"onlyZones":{"type":"array","items":{"type":"string"}},"allZones":{"type":"boolean","default":false},"allSafe":{"type":"boolean","default":true},"autoCompactCold":{"type":"boolean","default":false},"includeDormantScan":{"type":"boolean","default":false},"includeGit":{"type":"boolean","default":false},"forceCargoSweep":{"type":"boolean","default":false},"compactOnly":{"type":"boolean","default":false},"ignoreBootQuiet":{"type":"boolean","default":false},"ignoreHwGuard":{"type":"boolean","default":false},"includeWsl":{"type":"boolean","default":false},"maxTempDays":{"type":"integer","default":7},"path":{"type":"string"},"minKb":{"type":"integer","default":64},"scanBackend":{"type":"string","enum":["auto","mft","worksteal"],"default":"auto"},"maxGroupsReported":{"type":"integer","default":50},"watermarkMode":{"type":"string","enum":["gb","pct"]},"yellowGb":{"type":"number"},"redGb":{"type":"number"},"yellowPct":{"type":"number"},"redPct":{"type":"number"},"forceMemcacheReport":{"type":"boolean","default":false},"forceLogDistill":{"type":"boolean","default":false},"skipWsl":{"type":"boolean","default":false},"wslOnly":{"type":"boolean","default":false},"inferenceOnly":{"type":"boolean","default":false},"immediateIfIdle":{"type":"boolean","default":false},"skipMagpie":{"type":"boolean","default":false},"fullLedgerSync":{"type":"boolean","default":false},"mode":{"type":"string","enum":["audit","distill","clean","export-ir","seal","restore","auto_by_volume","auto","refs_clone","ntfs_immutable_hardlink","dry_run"],"default":"audit"},"agent":{"type":"string"},"sessionId":{"type":"string"},"archiveId":{"type":"string"},"query":{"type":"string"},"sources":{"type":"array","items":{"type":"string"}},"lifecycleAuto":{"type":"boolean","default":false},"forceInterval":{"type":"boolean","default":false},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncDevmem":{"type":"boolean"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"backfillFtsLimit":{"type":"integer","minimum":0},"reason":{"type":"string","default":"mcp"}},"required":["action"]}}"#;

const TOOL_MAINT_STORAGE_POLICY: &str = r#"{"name":"maint_storage_policy","title":"Manage Recognition Zones & Disk Governance","description":"List, validate, register/unregister custom recognition zones, cleanup rules, AutoGC paths, disk presets, or customize wsl_clean / autogc / host governance settings in policy.local.json (probes live exclusively on maint_observe).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","validate","register_zone","unregister_zone","register_rule","unregister_rule","register_autogc_path","unregister_autogc_path","get_wsl_policy","set_wsl_policy","get_autogc_policy","set_autogc_policy","list_presets","apply_disk_preset","get_governance_policy","set_governance_policy"],"default":"list"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"zone":{"type":"object"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"wslPolicy":{"type":"object"},"autogcPolicy":{"type":"object"},"preset":{"type":"string","enum":["read_only","silent_hygiene","dev_aggressive"]},"governancePolicy":{"type":"object"},"id":{"type":"string"},"name":{"type":"string"}}}}"#;

const TOOL_MAINT_CONTROL_PLANE: &str = r#"{"name":"maint_control_plane","title":"Unified Config, Network, Daemon & Tasks Control Plane","description":"Unified host control plane spanning 8 config domains (`config.*`), network/ports/DoH/LKG stacks (`net.*`), dual-IL daemon status/reload (`daemon.*`), and scheduled task COM lifecycle (`tasks.*`). Mutating actions require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["config.inventory","config.domains","config.get","config.validate","config.schema","config.doctor","net.get","net.list_presets","net.get_stacks","net.compile_diagnostics","net.lkg_history","net.diff_stacks","daemon.status","tasks.status"],"default":"config.inventory"},"target":{"type":"string"},"domain":{"type":"string","enum":["core_host","storage_gc","network","observability_logs","daemon_runtime","sessions_memory","governance_ssot","user_extensions"]},"pointer":{"type":"string"},"view":{"type":"string","enum":["effective","base","local_overlay"],"default":"effective"},"value":{},"fix":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"preset":{"type":"string","enum":["neutral","auto_proxy","local_ports","proxypair_doh"]},"networkProfile":{"type":"object"},"portsConfig":{"type":"object"},"dnsDohConfig":{"type":"object"},"processFamilies":{"type":"object"},"networkStack":{"type":"object"},"stackId":{"type":"string"},"generation":{"type":"integer","minimum":1},"task":{"type":"object"},"registerElevation":{"type":"boolean","default":false},"removeConfig":{"type":"boolean","default":true},"userScope":{"type":"boolean","default":false},"optional":{"type":"boolean","default":false},"owner":{"type":"string"},"logComponent":{"type":"string"},"includeElevated":{"type":"boolean","default":false},"includeDigestTask":{"type":"boolean","default":false},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;

const TOOL_MAINT_EXTENSIONS: &str = r#"{"name":"maint_extensions","title":"Manage Agent Adapters & Optional Extensions","description":"Dynamically discover, inspect, add/toggle agent_adapters, optional component policies (memory_bridge, context_governance, inference_governance, session_governance, session_auto_lifecycle, subagent_gc, agent_storage_governance, telemetry_digest), SubAgent GC customization, per-adapter rules, session lifecycle presets, companion supervision, and custom command measures (dryRun=true default, approve=true to write, shell wrappers rejected).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","show","discover_optional","probe_custom_markers","list_companions","topology","companion_logs","get_session_lifecycle","list_session_presets","preview_session_lifecycle","get_subagent_gc","preview_subagent_gc"],"default":"list"},"id":{"type":"string"},"enabled":{"type":"boolean"},"force":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"adapter":{"type":"object"},"measure":{"type":"object"},"customMarker":{"type":"object"},"companion":{"type":"object"},"userScope":{"type":"boolean","default":false},"waitSec":{"type":"integer","minimum":0},"stopIfDepDown":{"type":"boolean","default":false},"ttlSec":{"type":"integer","minimum":0},"reason":{"type":"string"},"includeAppLogs":{"type":"boolean","default":false},"clusterErrors":{"type":"boolean","default":false},"lines":{"type":"integer","minimum":1,"maximum":500},"component":{"type":"string","enum":["memory_bridge","context_governance","inference_governance","session_governance","session_auto_lifecycle","subagent_gc","agent_storage_governance","telemetry_digest","extras"]},"config":{"type":"object"},"sessionPolicy":{"type":"object"},"subagentGcPolicy":{"type":"object"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"preset":{"type":"string","enum":["disabled_readonly","distill_and_lzx","balanced_hygiene","full_lifecycle_vault"]},"adapterId":{"type":"string"},"ruleId":{"type":"string"},"adapterOverride":{"type":"object"},"ruleOverride":{"type":"object"},"extraRule":{"type":"object"},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncDevmem":{"type":"boolean"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;

pub(super) fn tool_defs(ctx: &McpExposureContext) -> Value {
    let mut observe = make_tool(TOOL_MAINT_OBSERVE, None, None);
    let targets = dynamic_inspect_targets(ctx);
    patch_tool_prop(&mut observe, "target", "enum", json!(targets));
    if ctx.profile != McpExposureProfile::Core {
        patch_tool_prop(&mut observe, "action", "enum", json!(["audit", "inspect"]));
    }

    let telemetry = make_tool(TOOL_MAINT_TELEMETRY, None, None);

    let mut remediate = make_tool(
        TOOL_MAINT_REMEDIATE,
        Some((ctx.expose_mutations, !ctx.expose_mutations)),
        Some(if ctx.expose_mutations {
            ("dryRun", ctx.default_dry_run)
        } else {
            ("summaryOnly", ctx.summary_only_plans)
        }),
    );
    if ctx.expose_mutations {
        patch_tool_prop(
            &mut remediate,
            "action",
            "enum",
            json!([
                "plan",
                "apply_plan",
                "rollback_plan",
                "autogc",
                "clean",
                "dedup",
                "governor",
                "distill"
            ]),
        );
    }

    let mut tools = vec![observe, telemetry, remediate];

    if ctx.expose_mutations {
        tools.push(make_tool(
            TOOL_MAINT_STORAGE_POLICY,
            Some((false, true)),
            Some(("dryRun", ctx.default_dry_run)),
        ));
    }

    if ctx.profile != McpExposureProfile::Core {
        let cp_ann = if ctx.expose_mutations {
            Some((false, true))
        } else {
            None
        };
        let mut cp = make_tool(
            TOOL_MAINT_CONTROL_PLANE,
            cp_ann,
            Some(("dryRun", ctx.default_dry_run)),
        );
        if ctx.expose_mutations {
            patch_tool_prop(
                &mut cp,
                "action",
                "enum",
                json!([
                    "config.inventory",
                    "config.domains",
                    "config.get",
                    "config.validate",
                    "config.schema",
                    "config.doctor",
                    "config.set",
                    "config.patch",
                    "config.reset_overlay",
                    "net.get",
                    "net.list_presets",
                    "net.apply_preset",
                    "net.set_config",
                    "net.get_stacks",
                    "net.sync_stacks",
                    "net.register_stack",
                    "net.remove_stack",
                    "net.rollback_stacks",
                    "net.compile_diagnostics",
                    "net.lkg_history",
                    "net.diff_stacks",
                    "net.rollback_lkg_gen",
                    "daemon.status",
                    "daemon.reload",
                    "tasks.status",
                    "tasks.register",
                    "tasks.unregister",
                    "tasks.run",
                    "tasks.stop",
                    "tasks.enable",
                    "tasks.disable",
                    "tasks.install_all",
                    "tasks.uninstall_all"
                ]),
            );
        }
        tools.push(cp);

        if ctx.should_expose_extensions() {
            let ext_ann = if ctx.expose_mutations {
                Some((false, true))
            } else {
                None
            };
            let mut ext_tool = make_tool(
                TOOL_MAINT_EXTENSIONS,
                ext_ann,
                Some(("dryRun", ctx.default_dry_run)),
            );
            if ctx.expose_mutations {
                patch_tool_prop(
                    &mut ext_tool,
                    "action",
                    "enum",
                    json!([
                        "list",
                        "show",
                        "discover_optional",
                        "apply_discovered",
                        "upsert_adapter",
                        "toggle_adapter",
                        "remove_adapter",
                        "upsert_custom_measure",
                        "toggle_custom_measure",
                        "remove_custom_measure",
                        "probe_custom_markers",
                        "upsert_custom_marker",
                        "remove_custom_marker",
                        "list_companions",
                        "topology",
                        "companion_logs",
                        "upsert_companion",
                        "remove_companion",
                        "pause_companion",
                        "resume_companion",
                        "circuit_reset",
                        "sync_companion",
                        "stop_companion",
                        "set_component_policy",
                        "get_session_lifecycle",
                        "set_session_lifecycle",
                        "list_session_presets",
                        "apply_session_preset",
                        "upsert_adapter_rule",
                        "remove_adapter_rule",
                        "preview_session_lifecycle",
                        "get_subagent_gc",
                        "set_subagent_gc",
                        "preview_subagent_gc"
                    ]),
                );
            }
            tools.push(ext_tool);
        }
    }

    Value::Array(tools)
}

const BASE_RESOURCES_JSON: &str = r#"[{"uri":"maint://protocol/catalog","name":"protocol_catalog","title":"MCP 6-Cluster Protocol & Tool Governance Matrix","mimeType":"application/json"},{"uri":"maint://config/capabilities","name":"capabilities","title":"Host Capabilities & Tool Cache Paths","mimeType":"application/json"},{"uri":"maint://config/domains","name":"config_domains","title":"8-Domain Configuration Plane & Generations","mimeType":"application/json"},{"uri":"maint://config/catalog","name":"config_catalog","title":"Consolidated 5-Target Configuration Inventory & Hashes","mimeType":"application/json"},{"uri":"maint://config/target/policy","name":"config_policy","title":"Config Target: policy.json (+ policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/network","name":"config_network","title":"Config Target: network.json (+ network.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/logging_policy","name":"config_logging_policy","title":"Config Target: logging-policy.json (+ logging-policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/catalog_overrides","name":"config_catalog_overrides","title":"Config Target: Compiled SSOT + catalog-overrides.local.json","mimeType":"application/json"},{"uri":"maint://config/target/third_party_extensions","name":"config_third_party_extensions","title":"Config Target: third-party-extensions.json (Medium-IL User Scope)","mimeType":"application/json"},{"uri":"maint://config/zones","name":"recognition_zones","title":"Effective Recognition Zones Registry","mimeType":"application/json"},{"uri":"maint://config/rules","name":"cleanup_rules","title":"Effective Probe & Cleanup Rules Registry","mimeType":"application/json"},{"uri":"maint://config/extensions","name":"extensions_registry","title":"Agent Adapters, Optional Components & Custom Measures","mimeType":"application/json"},{"uri":"maint://extensions/topology","name":"extensions_topology","title":"Extension Dependency DAG & Live Lifecycle Topology","mimeType":"application/json"},{"uri":"maint://config/schema","name":"cli_mcp_schema","title":"CLI & MCP Schema Contract","mimeType":"application/json"},{"uri":"maint://runtime/daemons","name":"runtime_daemons","title":"Dual-IL Daemon Live Status & Queue","mimeType":"application/json"},{"uri":"maint://reports/audit-latest","name":"audit_latest","title":"Latest Host Audit Report","mimeType":"application/json"},{"uri":"maint://reports/audit-history","name":"audit_history","title":"Audit History Metrics Time-Series","mimeType":"application/json"},{"uri":"maint://logs/health","name":"logs_health","title":"Logging Storage Budget, Rotation & Self-Telemetry Health","mimeType":"application/json"},{"uri":"maint://reports/autogc-latest","name":"autogc_latest","title":"Latest Auto-GC Report","mimeType":"application/json"},{"uri":"maint://reports/memcache","name":"memcache_report","title":"Memory Cache & Runtime Trend Report","mimeType":"application/json"},{"uri":"maint://reports/gc-trend","name":"gc_trend_report","title":"Auto-GC & Disk Clean Reclaim Trend","mimeType":"application/json"},{"uri":"maint://analytics/sessions","name":"sessions_report","title":"AI Assistant Sessions & Token Analytics","mimeType":"text/markdown"},{"uri":"maint://analytics/session-lifecycle","name":"session_lifecycle","title":"AI Session Opt-In Lifecycle Policy & State","mimeType":"application/json"},{"uri":"maint://analytics/sessions-ir","name":"sessions_ir","title":"Normalized AI Session IR Stream (JSONL)","mimeType":"application/x-ndjson"},{"uri":"maint://config/gateway-interop","name":"gateway_interop","title":"Session Governance & Gateway Interop Profile","mimeType":"application/json"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_RESOURCES_JSON: &str = r#"[{"uri":"maint://telemetry/snapshot","name":"telemetry_snapshot","title":"Headless Telemetry Snapshot V1 (JSON)","mimeType":"application/json"},{"uri":"maint://telemetry/series","name":"telemetry_series","title":"Normalized Quantitative Series V1 (JSON)","mimeType":"application/json"},{"uri":"maint://telemetry/openmetrics","name":"telemetry_openmetrics","title":"CNCF OpenMetrics 1.0 Exposition Text","mimeType":"application/openmetrics-text; version=1.0.0; charset=utf-8"},{"uri":"maint://telemetry/otlp-metrics","name":"telemetry_otlp","title":"OpenTelemetry OTLP/HTTP JSON Metrics V1","mimeType":"application/json"},{"uri":"maint://telemetry/endpoints","name":"telemetry_endpoints","title":"Open Bus HTTP/SSE & Named Pipe Endpoints","mimeType":"application/json"},{"uri":"maint://telemetry/push-stream","name":"telemetry_push_stream","title":"CNCF CloudEvents v1.0 Push Stream (NDJSON)","mimeType":"application/x-ndjson"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_DISCOVERY_RESOURCES_JSON: &str = r#"[{"uri":"maint://telemetry/schema","name":"telemetry_schema","title":"Telemetry JSON Schema Draft 2020-12 Contract","mimeType":"application/schema+json"},{"uri":"maint://telemetry/asyncapi","name":"telemetry_asyncapi","title":"Maint Open Telemetry Bus AsyncAPI 3.0 Spec","mimeType":"application/yaml"}]"#;

pub(super) fn resource_defs(ctx: &McpExposureContext) -> Value {
    let mut res = parse_array(BASE_RESOURCES_JSON);
    #[cfg(feature = "telemetry-digest")]
    if ctx.telemetry_enabled {
        res.extend(parse_array(TELEMETRY_RESOURCES_JSON));
        if ctx.schema_discovery_enabled {
            res.extend(parse_array(TELEMETRY_DISCOVERY_RESOURCES_JSON));
        }
    }
    if ctx.prod_initialized {
        res.push(parse_val(r#"{"uri":"maint://releases/deployments","name":"deployments_ledger","title":"Production Deployments Ledger (last 20)","mimeType":"application/json"}"#));
    }
    if ctx.manual_present {
        res.push(parse_val(r#"{"uri":"maint://manual/guide","name":"host_manual","title":"Host Maintenance Manual Anchor","mimeType":"text/markdown"}"#));
    }
    Value::Array(res)
}

const BASE_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://config/target/{target}","name":"config_target","title":"Inspect Maint Config Target","description":"Read effective JSON for one of the 5 consolidated Maint configuration targets (policy, network, logging_policy, catalog_overrides, third_party_extensions).","mimeType":"application/json"},{"uriTemplate":"maint://reports/logs{?hours,domain,level,opId,traceId}","name":"filtered_logs_report","title":"Filtered Maint Log Analytics","description":"Query compact Maint log triage analytics filtered by time window, domain, level, opId, or causal traceId.","mimeType":"application/json"},{"uriTemplate":"maint://reports/memcache{?hours}","name":"windowed_memcache_report","title":"Windowed Memory Cache Trend Report","description":"Query headless Maint memory cache hit-rate and runtime trend analytics for the requested trailing hours.","mimeType":"application/json"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://telemetry/snapshot{?window,bucket}","name":"windowed_telemetry_snapshot","title":"Windowed Telemetry Snapshot","description":"Query headless Maint telemetry snapshot over a preset or custom window and bucket granularity.","mimeType":"application/json"},{"uriTemplate":"maint://telemetry/series{?window,bucket,domain}","name":"filtered_telemetry_series","title":"Domain-Filtered Telemetry Quantitative Series","description":"Query normalized quantitative KPI curves optionally filtered by window, bucket granularity, and domain.","mimeType":"application/json"}]"#;

pub(super) fn resource_template_defs(ctx: &McpExposureContext) -> Value {
    #[cfg(feature = "telemetry-digest")]
    let templates = {
        let mut t = parse_array(BASE_TEMPLATES_JSON);
        if ctx.telemetry_enabled {
            t.extend(parse_array(TELEMETRY_TEMPLATES_JSON));
        }
        t
    };
    #[cfg(not(feature = "telemetry-digest"))]
    let templates = {
        let _ = ctx;
        parse_array(BASE_TEMPLATES_JSON)
    };
    Value::Array(templates)
}

const PROMPTS_JSON: &str = r#"[{"name":"maint_routine_checkup","title":"Routine Host Health Checkup","description":"Guided safe checkup workflow matching the host maintenance manual.","arguments":[{"name":"scope","description":"Audit scope (Quick | Full | Security | Network | Context)","required":false}]},{"name":"maint_disk_triage","title":"Disk & Dev Drive Pressure Triage","description":"Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.","arguments":[]}]"#;

pub(super) fn prompt_defs() -> Value {
    parse_val(PROMPTS_JSON)
}
