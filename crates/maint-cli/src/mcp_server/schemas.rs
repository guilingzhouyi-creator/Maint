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

fn maint_maintain_properties(ctx: &McpExposureContext) -> Value {
    let mut props = serde_json::Map::new();
    let part1 = json!({
        "action": { "type": "string", "enum": ["autogc", "clean", "dedup", "governor", "distill"] },
        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
        "approve": { "type": "boolean", "default": false },
        "categories": { "type": "array", "items": { "type": "string" } },
        "onlyZones": { "type": "array", "items": { "type": "string" } },
        "allZones": { "type": "boolean", "default": false },
        "allSafe": { "type": "boolean", "default": true },
        "autoCompactCold": { "type": "boolean", "default": false },
        "includeDormantScan": { "type": "boolean", "default": false },
        "includeGit": { "type": "boolean", "default": false },
        "forceCargoSweep": { "type": "boolean", "default": false },
        "compactOnly": { "type": "boolean", "default": false },
        "ignoreBootQuiet": { "type": "boolean", "default": false },
        "ignoreHwGuard": { "type": "boolean", "default": false },
        "includeWsl": { "type": "boolean", "default": false },
        "maxTempDays": { "type": "integer", "default": 7 },
        "path": { "type": "string" },
        "minKb": { "type": "integer", "default": 64 },
        "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
        "scanBackend": { "type": "string", "enum": ["auto", "mft", "worksteal"], "default": "auto" },
        "maxGroupsReported": { "type": "integer", "default": 50 }
    });
    let part2 = json!({
        "watermarkMode": { "type": "string", "enum": ["gb", "pct"] },
        "yellowGb": { "type": "number" },
        "redGb": { "type": "number" },
        "yellowPct": { "type": "number" },
        "redPct": { "type": "number" },
        "forceMemcacheReport": { "type": "boolean", "default": false },
        "forceLogDistill": { "type": "boolean", "default": false },
        "skipWsl": { "type": "boolean", "default": false },
        "wslOnly": { "type": "boolean", "default": false },
        "inferenceOnly": { "type": "boolean", "default": false },
        "immediateIfIdle": { "type": "boolean", "default": false },
        "skipMagpie": { "type": "boolean", "default": false },
        "fullLedgerSync": { "type": "boolean", "default": false },
        "mode": {
            "type": "string",
            "enum": [
                "audit",
                "audit-only",
                "distill",
                "clean",
                "export-ir",
                "seal",
                "restore",
                "auto_by_volume",
                "auto",
                "refs_clone",
                "ntfs_immutable_hardlink",
                "dry_run"
            ],
            "default": "audit"
        },
        "agent": { "type": "string" },
        "sessionId": { "type": "string" },
        "archiveId": { "type": "string" },
        "query": { "type": "string" },
        "sources": { "type": "array", "items": { "type": "string" } },
        "lifecycleAuto": { "type": "boolean", "default": false },
        "forceInterval": { "type": "boolean", "default": false },
        "agents": { "type": "array", "items": { "type": "string" } },
        "reclaimCategories": { "type": "array", "items": { "type": "string" } },
        "includeL1Compact": { "type": "boolean" },
        "includeL4Seal": { "type": "boolean" },
        "syncDevmem": { "type": "boolean" },
        "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"] },
        "subagentMinAgeDays": { "type": "integer", "minimum": 1 },
        "backfillFtsLimit": { "type": "integer", "minimum": 0 },
        "reason": { "type": "string", "default": "mcp" }
    });
    if let Value::Object(m) = part1 {
        props.extend(m);
    }
    if let Value::Object(m) = part2 {
        props.extend(m);
    }
    Value::Object(props)
}

pub(super) fn tool_defs(ctx: &McpExposureContext) -> Value {
    let mut tools = vec![
        json!({
            "name": "maint_audit",
            "title": "Run Host Governance Audit",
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
            },
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": true,
                "properties": {
                    "verdict": { "type": "string" },
                    "scope": { "type": "string" },
                    "constraints": { "type": "object" },
                    "triage": { "type": "object" }
                }
            }
        }),
        json!({
            "name": "maint_reports",
            "title": "Inspect Headless Telemetry & Analytics Reports",
            "description": "Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only unless refresh/push is requested).",
            "annotations": annotations_ro(),
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok"],
                "additionalProperties": true,
                "properties": {
                    "ok": { "type": "boolean" },
                    "enabled": { "type": "boolean" },
                    "skipped": { "type": "boolean" },
                    "schemaVersion": { "type": "string" },
                    "generatedAtUtc": { "type": "string" },
                    "window": { "type": "object" },
                    "kpis": { "type": "object" },
                    "curves": { "type": "array" },
                    "domains": { "type": "object" },
                    "summary": { "type": "object" },
                    "insights": { "type": "array" },
                    "openmetrics": { "type": "string" },
                    "otlp": { "type": "object" },
                    "schema": { "type": "object" },
                    "artifacts": { "type": "object" },
                    "pushOutcome": { "type": "object" }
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
                            "subagents",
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
                    "includeExternal": { "type": "boolean", "default": false },
                    "includeLive": { "type": "boolean", "default": false },
                    "syncHistory": { "type": "boolean", "default": false },
                    "query": { "type": "string" },
                    "agent": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 },
                    "hours": { "type": "integer", "default": 24 },
                    "window": {
                        "type": "string",
                        "enum": [
                            "rolling_7d",
                            "calendar_week",
                            "rolling_24h",
                            "24h",
                            "rolling_14d",
                            "14d",
                            "rolling_30d",
                            "30d",
                            "custom",
                            "custom_days"
                        ]
                    },
                    "days": { "type": "number" },
                    "fromUtc": { "type": "string" },
                    "toUtc": { "type": "string" },
                    "bucket": { "type": "string", "enum": ["auto", "hour", "day"] },
                    "tzOffsetMinutes": { "type": "integer" },
                    "refresh": { "type": "boolean", "default": false },
                    "push": { "type": "boolean", "default": false }
                },
                "required": ["kind"]
            }
        }),
        json!({
            "name": "maint_plan",
            "title": "Build Reversible Remediation Plan",
            "description": "Build and save a fingerprinted, 30m-TTL remediation plan JSON file from dry-run scans including L1-L4 session governance steps (`sessions` target) (T0 dry-run scan; writes plan manifest under out_dir/plans).",
            "annotations": annotations_mut(false, true),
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
            },
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok", "planPath"],
                "additionalProperties": true,
                "properties": {
                    "ok": { "type": "boolean" },
                    "planPath": { "type": "string" },
                    "planId": { "type": "string" },
                    "stepCount": { "type": "integer" },
                    "estimatedMb": { "type": "number" },
                    "plan": { "type": "object" }
                }
            }
        }),
    ];

    if ctx.expose_mutations {
        tools.extend([
            json!({
                "name": "maint_maintain",
                "title": "Execute Maintenance Action",
                "description": "Unified maintenance executor (`autogc`, `clean`, `dedup`, `governor`, `distill`). Defaults to dryRun=true; requires dryRun=false + approve=true to mutate.",
                "annotations": annotations_mut(true, false),
                "inputSchema": {
                    "type": "object",
                    "properties": maint_maintain_properties(ctx),
                    "required": ["action"]
                }
            }),
            json!({
                "name": "maint_zones",
                "title": "Manage Recognition Zones & Disk Governance",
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
                "title": "Apply Fingerprinted Remediation Plan",
                "description": "Apply a validated plan via quarantine, LZX/Xpress4k compression, dedup, or cold session seal (T1 safe, requires approve=true and dryRun=false to mutate).",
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
            json!({
                "name": "maint_rollback_plan",
                "title": "Rollback Applied Plan",
                "description": "Restore items from a plan's rollback manifest losslessly (T1 safe).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "planPath": { "type": "string" },
                        "dryRun": { "type": "boolean", "default": false }
                    },
                    "required": ["planPath"]
                }
            }),
        ]);
    }

    if ctx.profile != McpExposureProfile::Core {
        let config_actions = if ctx.expose_mutations {
            json!([
                "inventory",
                "get",
                "validate",
                "schema",
                "set",
                "patch",
                "reset_overlay"
            ])
        } else {
            json!(["inventory", "get", "validate", "schema"])
        };
        let config_annotations = if ctx.expose_mutations {
            annotations_mut(false, true)
        } else {
            annotations_ro()
        };
        tools.push(json!({
            "name": "maint_config",
            "title": "Inspect & Patch Maint Configuration",
            "description": "Unified configuration control plane across all 7 Maint config files (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`). Supports `inventory`, `get`, `validate`, `schema`, and (when `expose_mutation_tools=true` + `dryRun=false, approve=true`) `.local.json` `patch`/`set`/`reset_overlay` with immutable protected-prefix guards and daemon hot-reload.",
            "annotations": config_annotations,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": config_actions,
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
                "additionalProperties": true,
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
                "title": "Configure Network Ports & DoH Policy",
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
                "name": "maint_daemon_reload",
                "title": "Hot-Reload Resident Daemons",
                "description": "Signal resident High/Medium Maint daemons to reload config overlays and verify updated generation/hash (T1 safe; requires dryRun=false + approve=true to signal).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false }
                    }
                },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "required": ["ok"],
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "dryRun": { "type": "boolean" },
                        "signaled": { "type": "object" }
                    }
                }
            }));
        }
        let targets = dynamic_inspect_targets(ctx);
        tools.push(json!({
            "name": "maint_inspect",
            "title": "Consolidated Subsystem Inspector",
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
        if ctx.profile != McpExposureProfile::Core && ctx.expose_mutations {
            tools.push(json!({
                "name": "maint_tasks",
                "title": "Manage Scheduled Task Lifecycle",
                "description": "Register/unregister single custom tasks into Task Scheduler COM + policy.local.json, run/stop/enable/disable individual tasks, or batch install/uninstall catalog tasks (dryRun=true default, approve=true required for mutations).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "status",
                                "register",
                                "unregister",
                                "run",
                                "stop",
                                "enable",
                                "disable",
                                "install_all",
                                "uninstall_all"
                            ],
                            "default": "status"
                        },
                        "target": { "type": "string" },
                        "task": { "type": "object" },
                        "registerElevation": { "type": "boolean", "default": false },
                        "removeConfig": { "type": "boolean", "default": true },
                        "includeElevated": { "type": "boolean", "default": false },
                        "includeDigestTask": { "type": "boolean", "default": false },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false }
                    }
                }
            }));
        }
        if ctx.should_expose_extensions() {
            let ext_actions = if ctx.expose_mutations {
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
                    "upsert_companion",
                    "remove_companion",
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
                ])
            } else {
                json!([
                    "list",
                    "show",
                    "discover_optional",
                    "probe_custom_markers",
                    "list_companions",
                    "get_session_lifecycle",
                    "list_session_presets",
                    "preview_session_lifecycle",
                    "get_subagent_gc",
                    "preview_subagent_gc"
                ])
            };
            let ext_annotations = if ctx.expose_mutations {
                annotations_mut(false, true)
            } else {
                annotations_ro()
            };
            tools.push(json!({
                "name": "maint_extensions",
                "title": "Manage Agent Adapters & Optional Extensions",
                "description": "Dynamically discover, inspect, add/toggle agent_adapters, optional component policies (memory_bridge, context_governance, inference_governance, dev_memory_sync, session_governance, session_auto_lifecycle, subagent_gc, gemini_governance, telemetry_digest), SubAgent GC customization (get_subagent_gc, set_subagent_gc, preview_subagent_gc), per-adapter reclaim/compression rules, session lifecycle presets, and custom command measures in policy.local.json (dryRun=true default, approve=true to write, shell wrappers rejected).",
                "annotations": ext_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ext_actions,
                            "default": "list"
                        },
                        "id": { "type": "string" },
                        "enabled": { "type": "boolean" },
                        "force": { "type": "boolean", "default": false },
                        "mergeObjects": { "type": "boolean", "default": true },
                        "adapter": { "type": "object" },
                        "measure": { "type": "object" },
                        "customMarker": { "type": "object" },
                        "companion": { "type": "object" },
                        "waitSec": { "type": "integer", "minimum": 0 },
                        "stopIfDepDown": { "type": "boolean", "default": false },
                        "component": {
                            "type": "string",
                            "enum": [
                                "memory_bridge",
                                "context_governance",
                                "inference_governance",
                                "dev_memory_sync",
                                "session_governance",
                                "session_auto_lifecycle",
                                "subagent_gc",
                                "gemini_governance",
                                "telemetry_digest",
                                "extras"
                            ]
                        },
                        "config": { "type": "object" },
                        "sessionPolicy": { "type": "object" },
                        "subagentGcPolicy": { "type": "object" },
                        "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"] },
                        "subagentMinAgeDays": { "type": "integer", "minimum": 1 },
                        "preset": {
                            "type": "string",
                            "enum": [
                                "disabled_readonly",
                                "distill_and_lzx",
                                "balanced_hygiene",
                                "full_lifecycle_vault"
                            ]
                        },
                        "adapterId": { "type": "string" },
                        "ruleId": { "type": "string" },
                        "adapterOverride": { "type": "object" },
                        "ruleOverride": { "type": "object" },
                        "extraRule": { "type": "object" },
                        "agents": { "type": "array", "items": { "type": "string" } },
                        "reclaimCategories": { "type": "array", "items": { "type": "string" } },
                        "includeL1Compact": { "type": "boolean" },
                        "includeL4Seal": { "type": "boolean" },
                        "syncDevmem": { "type": "boolean" },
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
                "title": "Probe Host Capabilities",
                "description": "Probe host hardware, volumes, WSL distros, GPU/NVML, toolchain caches, and rule catalogs (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "registry": { "type": "object" }
                    }
                }
            }),
            json!({
                "name": "maint_daemon_status",
                "title": "Inspect Resident Daemon Status",
                "description": "Inspect High/Medium resident daemon state snapshots and mutex liveness (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "userDaemon": { "type": "object" },
                        "sysDaemon": { "type": "object" }
                    }
                }
            }),
            json!({
                "name": "maint_dedup",
                "title": "Find Duplicate Files (Dry-Run)",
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
                "title": "Detect PATH Executable Collisions",
                "description": "Detect duplicate executable names shadowing each other along PATH (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "maxGroups": { "type": "integer", "default": 20 } }
                }
            }),
            json!({
                "name": "maint_eventlog",
                "title": "Query Windows Event Log Anomalies",
                "description": "Query recent Windows System/Application Warning/Error Event Log entries (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "hours": { "type": "integer", "default": 168 } }
                }
            }),
            json!({
                "name": "maint_context",
                "title": "Collect AI Assistant Context Telemetry",
                "description": "Collect multi-assistant context health, transcript/ledger metrics, and handoff telemetry (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "forceRefresh": { "type": "boolean" } } }
            }),
            json!({
                "name": "maint_tasks_status",
                "title": "Inspect Scheduled Task Catalog",
                "description": "Inspect windowless Scheduled Task catalog and live COM state/lastRunTime/lastTaskResult telemetry (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "includeElevated": { "type": "boolean" },
                        "includeDigestTask": { "type": "boolean" }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "tasks": { "type": "array" }
                    }
                }
            }),
            json!({
                "name": "maint_docs_verify",
                "title": "Verify Contract & Manual Parity",
                "description": "Verify governance matrix, port contract, and host documentation parity (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "setupDir": { "type": "string" } }
                },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "required": ["ok"],
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "failedCount": { "type": "integer" }
                    }
                }
            }),
            json!({
                "name": "maint_token_ledger",
                "title": "Inspect AI Token Usage Ledger",
                "description": "Inspect AI assistant token usage and cost analytics from the local SQLite usage ledger (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                },
                "outputSchema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "required": ["ok"],
                    "additionalProperties": true,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "exists": { "type": "boolean" },
                        "report": { "type": "object" }
                    }
                }
            }),
        ]);
        if ctx.proxy_configured {
            tools.extend([
                json!({
                    "name": "maint_net_verify",
                    "title": "Verify Network & Port Contract",
                    "description": "Validate port-band allocation, WinNAT excluded ranges, PortProxy, and DoH DNS configuration (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": { "type": "object", "properties": { "setupDir": { "type": "string" } } }
                }),
                json!({
                    "name": "maint_doh_status",
                    "title": "Inspect DoH Guard & Supervisor Health",
                    "description": "Inspect DNS-over-HTTPS supervisor liveness and last recorded DNS health snapshot (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": { "type": "object", "properties": { "setupDir": { "type": "string" } } },
                    "outputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "required": ["ok", "supervisorAlive"],
                        "additionalProperties": true,
                        "properties": {
                            "ok": { "type": "boolean" },
                            "supervisorAlive": { "type": "boolean" },
                            "dnsHealth": { "type": "object" }
                        }
                    }
                }),
            ]);
        }
        if ctx.prod_initialized {
            tools.extend([
                json!({
                    "name": "maint_verify_prod",
                    "title": "Verify Production Installation",
                    "description": "Verify production home PE32+ zero-debug headers, VersionInfo, manifest/CHANGELOG parity, and daemon health (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "expectDaemons": { "type": "boolean" }, "expectNetworkProxy": { "type": "boolean" } }
                    },
                    "outputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "ok": { "type": "boolean" },
                            "checks": { "type": "array" }
                        }
                    }
                }),
                json!({
                    "name": "maint_releases",
                    "title": "Inspect Release Rollout Ledger",
                    "description": "Inspect deployed rollout history ledger or read a specific version's optimization dossier (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "action": { "type": "string", "enum": ["list", "show"] }, "version": { "type": "string" } }
                    },
                    "outputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "ok": { "type": "boolean" },
                            "deployments": { "type": "array" }
                        }
                    }
                }),
            ]);
        }
        #[cfg(feature = "dev-ops")]
        if ctx.repo_present {
            tools.push(json!({
                "name": "maint_changelog_preview",
                "title": "Preview Conventional Commit Changelog",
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
        json!({ "uri": "maint://config/capabilities", "name": "capabilities", "title": "Host Capabilities & Tool Cache Paths", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/catalog", "name": "config_catalog", "title": "Universal 7-Target Configuration Inventory & Hashes", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/policy", "name": "config_policy", "title": "Config Target: policy.json (+ policy.local.json)", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/logging_policy", "name": "config_logging_policy", "title": "Config Target: logging-policy.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/ports", "name": "config_ports", "title": "Config Target: ports.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/dns_doh", "name": "config_dns_doh", "title": "Config Target: dns-doh-config.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/agent_catalog", "name": "config_agent_catalog", "title": "Config Target: agent-catalog.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/governance_matrix", "name": "config_governance_matrix", "title": "Config Target: governance-matrix.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/elevation_registry", "name": "config_elevation_registry", "title": "Config Target: elevation-registry.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/zones", "name": "recognition_zones", "title": "Effective Recognition Zones Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/rules", "name": "cleanup_rules", "title": "Effective Probe & Cleanup Rules Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/extensions", "name": "extensions_registry", "title": "Agent Adapters, Optional Components & Custom Measures", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/schema", "name": "cli_mcp_schema", "title": "CLI & MCP Schema Contract", "mimeType": "application/json" }),
        json!({ "uri": "maint://runtime/daemons", "name": "runtime_daemons", "title": "Dual-IL Daemon Live Status & Queue", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/audit-latest", "name": "audit_latest", "title": "Latest Host Audit Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/audit-history", "name": "audit_history", "title": "Audit History Metrics Time-Series", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/autogc-latest", "name": "autogc_latest", "title": "Latest Auto-GC Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/memcache", "name": "memcache_report", "title": "Memory Cache & Runtime Trend Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/gc-trend", "name": "gc_trend_report", "title": "Auto-GC & Disk Clean Reclaim Trend", "mimeType": "application/json" }),
        json!({ "uri": "maint://analytics/sessions", "name": "sessions_report", "title": "AI Assistant Sessions & Token Analytics", "mimeType": "text/markdown" }),
        json!({ "uri": "maint://analytics/session-lifecycle", "name": "session_lifecycle", "title": "AI Session Opt-In Lifecycle Policy & State", "mimeType": "application/json" }),
        json!({ "uri": "maint://analytics/sessions-ir", "name": "sessions_ir", "title": "Normalized AI Session IR Stream (JSONL)", "mimeType": "application/x-ndjson" }),
        json!({ "uri": "maint://config/gateway-interop", "name": "gateway_interop", "title": "Session Governance & Gateway Interop Profile", "mimeType": "application/json" }),
    ];
    #[cfg(feature = "telemetry-digest")]
    if ctx.telemetry_enabled {
        res.extend([
            json!({ "uri": "maint://telemetry/snapshot", "name": "telemetry_snapshot", "title": "Headless Telemetry Snapshot V1 (JSON)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/digest", "name": "telemetry_digest", "title": "Headless Telemetry Snapshot V1 (Alias)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/series", "name": "telemetry_series", "title": "Normalized Quantitative Series V1 (JSON)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/curves", "name": "telemetry_curves", "title": "Normalized Quantitative Series V1 (Alias)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/openmetrics", "name": "telemetry_openmetrics", "title": "CNCF OpenMetrics 1.0 Exposition Text", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" }),
            json!({ "uri": "maint://telemetry/otlp-metrics", "name": "telemetry_otlp", "title": "OpenTelemetry OTLP/HTTP JSON Metrics V1", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/endpoints", "name": "telemetry_endpoints", "title": "Open Bus HTTP/SSE & Named Pipe Endpoints", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/push-stream", "name": "telemetry_push_stream", "title": "CNCF CloudEvents v1.0 Push Stream (NDJSON)", "mimeType": "application/x-ndjson" }),
        ]);
        if ctx.schema_discovery_enabled {
            res.extend([
                json!({ "uri": "maint://telemetry/schema", "name": "telemetry_schema", "title": "Telemetry JSON Schema Draft 2020-12 Contract", "mimeType": "application/schema+json" }),
                json!({ "uri": "maint://telemetry/asyncapi", "name": "telemetry_asyncapi", "title": "Maint Open Telemetry Bus AsyncAPI 3.0 Spec", "mimeType": "application/yaml" }),
            ]);
        }
    }
    if ctx.prod_initialized {
        res.push(json!({
            "uri": "maint://releases/deployments",
            "name": "deployments_ledger",
            "title": "Production Deployments Ledger (last 20)",
            "mimeType": "application/json"
        }));
    }
    if ctx.manual_present {
        res.push(json!({
            "uri": "maint://manual/guide",
            "name": "host_manual",
            "title": "Host Maintenance Manual Anchor",
            "mimeType": "text/markdown"
        }));
    }
    Value::Array(res)
}

pub(super) fn resource_template_defs(ctx: &McpExposureContext) -> Value {
    #[allow(unused_mut)]
    let mut templates = vec![
        json!({
            "uriTemplate": "maint://config/target/{target}",
            "name": "config_target",
            "title": "Inspect Maint Config Target",
            "description": "Read effective JSON for one of the 7 Maint configuration targets (policy, logging_policy, ports, dns_doh, agent_catalog, governance_matrix, elevation_registry).",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "maint://reports/logs{?hours,domain,level}",
            "name": "filtered_logs_report",
            "title": "Filtered Maint Log Analytics",
            "description": "Query compact Maint log triage analytics filtered by time window, domain, and log level.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "maint://reports/memcache{?hours}",
            "name": "windowed_memcache_report",
            "title": "Windowed Memory Cache Trend Report",
            "description": "Query headless Maint memory cache hit-rate and runtime trend analytics for the requested trailing hours.",
            "mimeType": "application/json"
        }),
    ];
    #[cfg(feature = "telemetry-digest")]
    if ctx.telemetry_enabled {
        templates.push(json!({
            "uriTemplate": "maint://telemetry/digest{?window,bucket}",
            "name": "windowed_telemetry_digest",
            "title": "Windowed Telemetry Digest Snapshot",
            "description": "Query headless Maint telemetry digest over a preset or custom window and bucket granularity.",
            "mimeType": "application/json"
        }));
        templates.push(json!({
            "uriTemplate": "maint://telemetry/series{?window,bucket,domain}",
            "name": "filtered_telemetry_series",
            "title": "Domain-Filtered Telemetry Quantitative Series",
            "description": "Query normalized quantitative KPI curves optionally filtered by window, bucket granularity, and domain.",
            "mimeType": "application/json"
        }));
    }
    #[cfg(not(feature = "telemetry-digest"))]
    let _ = ctx;
    Value::Array(templates)
}

pub(super) fn prompt_defs() -> Value {
    json!([
        {
            "name": "maint_routine_checkup",
            "title": "Routine Host Health Checkup",
            "description": "Guided safe checkup workflow matching the host maintenance manual.",
            "arguments": [
                { "name": "scope", "description": "Audit scope (Quick | Full | Security | Network | Context)", "required": false }
            ]
        },
        {
            "name": "maint_disk_triage",
            "title": "Disk & Dev Drive Pressure Triage",
            "description": "Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.",
            "arguments": []
        }
    ])
}
