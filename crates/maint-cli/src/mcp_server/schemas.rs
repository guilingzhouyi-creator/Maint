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
    ];
    if ctx.proxy_configured {
        targets.push("net");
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

pub(super) fn tool_defs(ctx: &McpExposureContext) -> Value {
    let mut tools = vec![
        json!({
            "name": "maint_audit",
            "description": "Run hardware/OS/network/security/agent audit and return verdict + triage.nextActions (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["Quick", "Full", "Security", "Network", "Context"], "default": "Quick" },
                    "noWsl": { "type": "boolean", "default": true },
                    "includeContext": { "type": "boolean", "default": false },
                    "allZones": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "maint_reports",
            "description": "Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only).",
            "annotations": annotations_ro(),
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "schemaVersion": { "type": "string" },
                    "generatedAtUtc": { "type": "string" },
                    "window": { "type": "object" },
                    "kpis": { "type": "object" },
                    "curves": { "type": "array" },
                    "domains": { "type": "object" },
                    "openmetrics": { "type": "string" },
                    "otlp": { "type": "object" },
                    "schema": { "type": "object" },
                    "artifacts": { "type": "object" }
                }
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["logs", "memcache", "gc", "sessions", "digest"] },
                    "section": {
                        "type": "string",
                        "enum": [
                            "summary",
                            "agent",
                            "trace",
                            "categories",
                            "daily",
                            "recent",
                            "insights",
                            "kpis",
                            "curves",
                            "domains",
                            "openmetrics",
                            "otlp",
                            "schema",
                            "all",
                            "tiers",
                            "reclaim",
                            "search",
                            "archives",
                            "gateway"
                        ],
                        "default": "summary"
                    },
                    "domain": { "type": "string" },
                    "level": { "type": "string" },
                    "component": { "type": "string" },
                    "opId": { "type": "string" },
                    "compact": { "type": "boolean", "default": true },
                    "query": { "type": "string" },
                    "agent": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 },
                    "hours": { "type": "integer", "default": 24 },
                    "window": { "type": "string", "enum": ["rolling_7d", "calendar_week", "24h", "14d", "30d", "custom"] },
                    "days": { "type": "number" },
                    "fromUtc": { "type": "string" },
                    "toUtc": { "type": "string" },
                    "bucket": { "type": "string", "enum": ["auto", "hour", "day"] },
                    "tzOffsetMinutes": { "type": "integer" },
                    "refresh": { "type": "boolean", "default": false }
                },
                "required": ["kind"]
            }
        }),
        json!({
            "name": "maint_plan",
            "description": "Build a fingerprinted, 30m-TTL remediation plan JSON file from dry-run scans including L1-L4 session governance steps (`sessions` target) (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": ["clean", "autogc", "dedup", "sessions", "all"], "default": "clean" },
                    "categories": { "type": "array", "items": { "type": "string" } },
                    "reclaimCategories": { "type": "array", "items": { "type": "string" } },
                    "includeColdSeal": { "type": "boolean" },
                    "dedupRoot": { "type": "string" },
                    "dedupMinKb": { "type": "integer", "default": 256 },
                    "dedupAlgo": { "type": "string", "enum": ["blake3", "sha256"] },
                    "dedupMode": { "type": "string", "enum": ["auto", "refs_clone", "ntfs_immutable_hardlink", "dry_run"] },
                    "summaryOnly": { "type": "boolean", "default": ctx.summary_only_plans },
                    "maxSteps": { "type": "integer", "default": 25 }
                }
            }
        }),
    ];

    if ctx.expose_mutations {
        tools.extend([
            json!({
                "name": "maint_maintain",
                "description": "Unified maintenance executor (`autogc`, `clean`, `dedup`, `governor`, `distill`). Defaults to dryRun=true; requires dryRun=false + approve=true to mutate.",
                "annotations": annotations_mut(true, false),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["autogc", "clean", "dedup", "governor", "distill"] },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false },
                        "categories": { "type": "array", "items": { "type": "string" } },
                        "onlyZones": { "type": "array", "items": { "type": "string" } },
                        "allSafe": { "type": "boolean", "default": true },
                        "autoCompactCold": { "type": "boolean", "default": false },
                        "includeDormantScan": { "type": "boolean", "default": false },
                        "forceCargoSweep": { "type": "boolean", "default": false },
                        "compactOnly": { "type": "boolean", "default": false },
                        "ignoreBootQuiet": { "type": "boolean", "default": false },
                        "ignoreHwGuard": { "type": "boolean", "default": false },
                        "includeWsl": { "type": "boolean", "default": false },
                        "path": { "type": "string" },
                        "minKb": { "type": "integer", "default": 64 },
                        "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                        "maxGroupsReported": { "type": "integer", "default": 50 },
                        "watermarkMode": { "type": "string", "enum": ["gb", "pct"] },
                        "yellowGb": { "type": "number" },
                        "redGb": { "type": "number" },
                        "yellowPct": { "type": "number" },
                        "redPct": { "type": "number" },
                        "mode": {
                            "type": "string",
                            "default": "audit"
                        },
                        "agent": { "type": "string" },
                        "sessionId": { "type": "string" },
                        "archiveId": { "type": "string" },
                        "query": { "type": "string" },
                        "sources": { "type": "array", "items": { "type": "string" } },
                        "reason": { "type": "string", "default": "mcp" }
                    },
                    "required": ["action"]
                }
            }),
            json!({
                "name": "maint_zones",
                "description": "Inspect, validate, probe candidates, discover AutoGC paths, register/unregister zones/rules/custom AutoGC paths, apply disk presets, or customize wsl_clean / autogc / host governance settings (code_roots, hardware_guard, scan_zones, thresholds, daemon_schedule) in policy.local.json.",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["list", "validate", "probe_candidate", "discover_autogc_paths", "register_zone", "unregister_zone", "register_rule", "unregister_rule", "register_autogc_path", "unregister_autogc_path", "get_wsl_policy", "set_wsl_policy", "get_autogc_policy", "set_autogc_policy", "list_presets", "apply_disk_preset", "get_governance_policy", "set_governance_policy"], "default": "list" },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false },
                        "zone": { "type": "object" },
                        "rule": { "type": "object" },
                        "autogcRule": { "type": "object" },
                        "path": { "type": "string" },
                        "matcher": { "type": "object" },
                        "mode": { "type": "string", "enum": ["audit", "autogc"], "default": "audit" },
                        "limit": { "type": "integer", "default": 15 },
                        "wslPolicy": { "type": "object" },
                        "autogcPolicy": { "type": "object" },
                        "preset": { "type": "string", "enum": ["read_only", "silent_hygiene", "dev_aggressive"] },
                        "governancePolicy": { "type": "object" },
                        "id": { "type": "string" },
                        "name": { "type": "string" }
                    }
                }
            }),
            json!({
                "name": "maint_apply_plan",
                "description": "Apply a validated plan via quarantine or LZX compression (T1 safe, requires approve=true and dryRun=false to mutate).",
                "annotations": annotations_mut(true, false),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "planPath": { "type": "string" },
                        "approve": { "type": "boolean", "default": false },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run }
                    },
                    "required": ["planPath"]
                }
            }),
        ]);
    }

    if ctx.profile != McpExposureProfile::Core {
        tools.push(json!({
            "name": "maint_config",
            "description": "Unified configuration control plane across all 7 Maint config files (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`). Supports `inventory`, `get`, `validate`, `schema`, and (when `expose_mutation_tools=true` + `dryRun=false, approve=true`) `.local.json` `patch`/`set`/`reset_overlay` with immutable protected-prefix guards and daemon hot-reload.",
            "annotations": annotations_mut(false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["inventory", "get", "validate", "schema", "set", "patch", "reset_overlay"],
                        "default": "inventory"
                    },
                    "target": {
                        "type": "string",
                        "enum": [
                            "policy",
                            "logging_policy",
                            "ports",
                            "dns_doh",
                            "agent_catalog",
                            "governance_matrix",
                            "elevation_registry"
                        ]
                    },
                    "pointer": { "type": "string" },
                    "view": {
                        "type": "string",
                        "enum": ["effective", "base", "local_overlay"],
                        "default": "effective"
                    },
                    "value": {},
                    "mergeObjects": { "type": "boolean", "default": true },
                    "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                    "approve": { "type": "boolean", "default": false }
                }
            },
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "target": { "type": "string" },
                    "targets": { "type": "array" },
                    "dryRun": { "type": "boolean" },
                    "persisted": { "type": "boolean" },
                    "diffs": { "type": "array" },
                    "hotReloadSignaled": { "type": "object" }
                }
            }
        }));
        if ctx.expose_mutations {
            tools.push(json!({
                "name": "maint_net_config",
                "description": "Inspect, normalize, preset-switch, or customize network ports & stack governance (ports.json, DoH, WinHTTP, supervisor policies) with dry-run validation and daemon hot-reload.",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["get", "list_presets", "apply_preset", "set_config", "tz_probe"],
                            "default": "get"
                        },
                        "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "proxypair_doh"] },
                        "deep": { "type": "boolean", "default": false },
                        "networkSsotPath": { "type": "string" },
                        "networkProfile": { "type": "object" },
                        "portsConfig": { "type": "object" },
                        "dnsDohConfig": { "type": "object" },
                        "processFamilies": { "type": "object" },
                        "approve": { "type": "boolean", "default": false },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run }
                    }
                }
            }));
            tools.push(json!({
                "name": "maint_rollback_plan",
                "description": "Restore items from a plan's rollback manifest (T1 safe).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "planPath": { "type": "string" },
                        "dryRun": { "type": "boolean", "default": false }
                    },
                    "required": ["planPath"]
                }
            }));
        }
        let targets = dynamic_inspect_targets(ctx);
        tools.push(json!({
            "name": "maint_inspect",
            "description": "Consolidated host/subsystem inspector dynamically scoped to active host capabilities (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": targets },
                    "path": { "type": "string" },
                    "minKb": { "type": "integer", "default": 64 },
                    "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                    "limit": { "type": "integer", "default": 100 },
                    "maxGroups": { "type": "integer", "default": 20 },
                    "hours": { "type": "integer", "default": 168 },
                    "forceRefresh": { "type": "boolean", "default": false },
                    "action": { "type": "string", "enum": ["list", "show", "discover_optional"], "default": "list" },
                    "version": { "type": "string" },
                    "since": { "type": "string" },
                    "to": { "type": "string" },
                    "setupDir": { "type": "string" },
                    "deep": { "type": "boolean", "default": false },
                    "expectDaemons": { "type": "boolean", "default": false },
                    "expectNetworkProxy": { "type": "boolean", "default": false }
                },
                "required": ["target"]
            }
        }));
        if ctx.should_expose_extensions() {
            tools.push(json!({
                "name": "maint_extensions",
                "description": "Dynamically discover, inspect, add/toggle agent_adapters, optional component policies (memory_bridge, context_governance, inference_governance, dev_memory_sync, session_governance), and custom command measures in policy.local.json (dryRun=true default, approve=true to write, shell wrappers rejected).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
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
                                "set_component_policy"
                            ],
                            "default": "list"
                        },
                        "id": { "type": "string" },
                        "enabled": { "type": "boolean" },
                        "force": { "type": "boolean", "default": false },
                        "adapter": { "type": "object" },
                        "measure": { "type": "object" },
                        "customMarker": { "type": "object" },
                        "component": {
                            "type": "string",
                            "enum": [
                                "memory_bridge",
                                "context_governance",
                                "inference_governance",
                                "dev_memory_sync",
                                "session_governance",
                                "telemetry_digest",
                                "extras"
                            ]
                        },
                        "config": { "type": "object" },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false }
                    }
                }
            }));
        }
    }

    if ctx.profile == McpExposureProfile::Full {
        tools.extend([
            json!({
                "name": "maint_capabilities",
                "description": "Probe host hardware, volumes, WSL distros, GPU/NVML, toolchain caches, and rule catalogs (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
            json!({
                "name": "maint_daemon_status",
                "description": "Inspect High/Medium resident daemon state snapshots and mutex liveness (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
            json!({
                "name": "maint_dedup",
                "description": "Read-only 3-stage duplicate file finder respecting protected paths (T0 dry-run).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "minKb": { "type": "integer", "default": 64 },
                        "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                        "limit": { "type": "integer", "default": 100 }
                    },
                    "required": ["path"]
                }
            }),
            json!({
                "name": "maint_path_collisions",
                "description": "Detect duplicate executable names shadowing each other along PATH (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "maxGroups": { "type": "integer", "default": 20 } }
                }
            }),
            json!({
                "name": "maint_eventlog",
                "description": "Query recent Windows System/Application Warning/Error Event Log entries (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "hours": { "type": "integer", "default": 168 } }
                }
            }),
            json!({
                "name": "maint_context",
                "description": "Collect multi-assistant context health, transcript/ledger metrics, and handoff telemetry (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "forceRefresh": { "type": "boolean" } } }
            }),
            json!({
                "name": "maint_tasks_status",
                "description": "Inspect windowless Scheduled Task catalog (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
        ]);
        if ctx.proxy_configured {
            tools.push(json!({
                "name": "maint_net_verify",
                "description": "Validate port-band allocation, WinNAT excluded ranges, PortProxy, and DoH DNS configuration (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "setupDir": { "type": "string" } } }
            }));
        }
        if ctx.prod_initialized {
            tools.extend([
                json!({
                    "name": "maint_verify_prod",
                    "description": "Verify production home PE32+ zero-debug headers, VersionInfo, manifest/CHANGELOG parity, and daemon health (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "expectDaemons": { "type": "boolean" }, "expectNetworkProxy": { "type": "boolean" } }
                    }
                }),
                json!({
                    "name": "maint_releases",
                    "description": "Inspect deployed rollout history ledger or read a specific version's optimization dossier (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "action": { "type": "string", "enum": ["list", "show"] }, "version": { "type": "string" } }
                    }
                }),
            ]);
        }
        #[cfg(feature = "dev-ops")]
        if ctx.repo_present {
            tools.push(json!({
                "name": "maint_changelog_preview",
                "description": "Inspect Conventional Commits since previous tag, recommended SemVer bump, and CHANGELOG preview (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "since": { "type": "string" }, "to": { "type": "string" } } }
            }));
        }
    }

    Value::Array(tools)
}

pub(super) fn resource_defs(ctx: &McpExposureContext) -> Value {
    let mut res = vec![
        json!({ "uri": "maint://config/capabilities", "name": "Host Capabilities & Tool Cache Paths", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/catalog", "name": "Universal 7-Target Configuration Inventory & Hashes", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/policy", "name": "Config Target: policy.json (+ policy.local.json)", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/logging_policy", "name": "Config Target: logging-policy.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/ports", "name": "Config Target: ports.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/dns_doh", "name": "Config Target: dns-doh-config.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/agent_catalog", "name": "Config Target: agent-catalog.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/governance_matrix", "name": "Config Target: governance-matrix.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/elevation_registry", "name": "Config Target: elevation-registry.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/zones", "name": "Effective Recognition Zones Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/rules", "name": "Effective Probe & Cleanup Rules Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/extensions", "name": "Agent Adapters, Optional Components & Custom Measures", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/schema", "name": "CLI & MCP Schema Contract", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/audit-latest", "name": "Latest Host Audit Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/autogc-latest", "name": "Latest Auto-GC Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://analytics/sessions", "name": "AI Assistant Sessions & Token Analytics", "mimeType": "text/markdown" }),
        json!({ "uri": "maint://analytics/sessions-ir", "name": "Normalized AI Session IR Stream (JSONL)", "mimeType": "application/x-ndjson" }),
        json!({ "uri": "maint://config/gateway-interop", "name": "Session Governance & Gateway Interop Profile", "mimeType": "application/json" }),
    ];
    #[cfg(feature = "telemetry-digest")]
    res.extend([
        json!({ "uri": "maint://telemetry/snapshot", "name": "Headless Telemetry Snapshot V1 (JSON)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/digest", "name": "Headless Telemetry Snapshot V1 (Alias)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/series", "name": "Normalized Quantitative Series V1 (JSON)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/curves", "name": "Normalized Quantitative Series V1 (Alias)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/openmetrics", "name": "CNCF OpenMetrics 1.0 Exposition Text", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" }),
        json!({ "uri": "maint://telemetry/otlp-metrics", "name": "OpenTelemetry OTLP/HTTP JSON Metrics V1", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/push-stream", "name": "CNCF CloudEvents v1.0 Push Stream (NDJSON)", "mimeType": "application/x-ndjson" }),
        json!({ "uri": "maint://telemetry/schema", "name": "Telemetry JSON Schema Draft 2020-12 Contract", "mimeType": "application/schema+json" }),
        json!({ "uri": "maint://telemetry/asyncapi", "name": "Maint Open Telemetry Bus AsyncAPI 3.0 Spec", "mimeType": "application/yaml" }),
    ]);
    if ctx.prod_initialized {
        res.push(json!({
            "uri": "maint://releases/deployments",
            "name": "Production Deployments Ledger (last 20)",
            "mimeType": "application/json"
        }));
    }
    if ctx.manual_present {
        res.push(json!({
            "uri": "maint://manual/guide",
            "name": "Host Maintenance Manual Anchor",
            "mimeType": "text/markdown"
        }));
    }
    Value::Array(res)
}

pub(super) fn prompt_defs() -> Value {
    json!([
        {
            "name": "maint_routine_checkup",
            "description": "Guided safe checkup workflow matching the host maintenance manual.",
            "arguments": [
                { "name": "scope", "description": "Audit scope (Quick | Full)", "required": false }
            ]
        },
        {
            "name": "maint_disk_triage",
            "description": "Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.",
            "arguments": []
        }
    ])
}
