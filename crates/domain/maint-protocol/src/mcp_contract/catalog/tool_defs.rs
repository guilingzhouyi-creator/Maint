//! Typed, profile-scoped JSON Schema definitions (`maint_observe`, `maint_telemetry`,
//! `maint_remediate`, `maint_storage_policy`).

use serde_json::{Map, Value, json};
use std::sync::OnceLock;

#[inline]
pub(super) fn str_enum_array(items: &[&str]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|s| Value::String((*s).to_owned()))
            .collect(),
    )
}

#[inline]
pub(super) fn set_prop_enum(schema: &mut Value, prop: &str, items: &[&str]) {
    if let Some(p) = schema
        .get_mut("properties")
        .and_then(|v| v.get_mut(prop))
        .and_then(Value::as_object_mut)
    {
        p.insert("enum".to_owned(), str_enum_array(items));
    }
}

#[inline]
pub(super) fn set_prop_bool_default(schema: &mut Value, prop: &str, default_val: bool) {
    if let Some(p) = schema
        .get_mut("properties")
        .and_then(|v| v.get_mut(prop))
        .and_then(Value::as_object_mut)
    {
        p.insert("default".to_owned(), Value::Bool(default_val));
    }
}

pub(super) fn observe_input_schema(actions: &[&str], targets: &[&str]) -> Value {
    static TEMPLATE: OnceLock<Value> = OnceLock::new();
    let mut schema = TEMPLATE
        .get_or_init(|| {
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "default": "audit", "description": "Audit or inspect action" },
                    "cachedOnly": { "type": "boolean", "default": false, "description": "Read cached audit snapshot" },
                    "scope": { "type": "string", "enum": ["Quick", "Full", "Security", "Network", "Context"], "default": "Quick", "description": "Host audit depth scope" },
                    "noWsl": { "type": "boolean", "default": true, "description": "Skip Linux guest checks" },
                    "includeContext": { "type": "boolean", "default": false, "description": "Include context budget scan" },
                    "allZones": { "type": "boolean", "default": false, "description": "Scan every configured zone" },
                    "target": { "type": "string", "description": "Subsystem target to inspect" },
                    "path": { "type": "string", "description": "Path for rule probe" },
                    "mode": { "type": "string", "enum": ["audit", "storage_reclaim"], "default": "audit", "description": "Candidate rule probe mode" },
                    "rule": { "$ref": "#/$defs/RecognitionRule", "description": "Inline recognition rule spec" },
                    "reclaimRule": { "$ref": "#/$defs/ReclaimRule", "description": "Inline storage reclaim rule" },
                    "matcher": { "$ref": "#/$defs/CandidateMatcher", "description": "Inline project marker matcher" },
                    "minKb": { "type": "integer", "minimum": 1, "default": 64, "description": "Min duplicate size KiB" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100, "description": "Max result rows returned" },
                    "maxGroups": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "Max duplicate hash groups" },
                    "hours": { "type": "integer", "minimum": 1, "maximum": 8760, "default": 168, "description": "Trailing lookback window hours" },
                    "forceRefresh": { "type": "boolean", "default": false, "description": "Bypass cache recompute ledger" },
                    "inspectAction": { "type": "string", "enum": ["list", "show", "discover_optional"], "default": "list", "description": "Compat rule inspector action" },
                    "version": { "type": "string", "description": "Release version to inspect" },
                    "since": { "type": "string", "description": "Start date or revision" },
                    "to": { "type": "string", "description": "End date or revision" },
                    "setupDir": { "type": "string", "description": "Repository setup root path" },
                    "deep": { "type": "boolean", "default": false, "description": "Run deep egress probe" },
                    "expectDaemons": { "type": "boolean", "default": false, "description": "Require live daemon processes" },
                    "expectNetworkProxy": { "type": "boolean", "default": false, "description": "Require active network proxy" }
                },
                "$defs": {
                    "RecognitionRule": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "zoneId": { "type": "string" },
                            "name": { "type": "string" },
                            "matcher": { "$ref": "#/$defs/CandidateMatcher" },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "ReclaimRule": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "zoneId": { "type": "string" },
                            "category": { "type": "string" },
                            "matcher": { "$ref": "#/$defs/CandidateMatcher" },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "CandidateMatcher": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["kind"],
                        "properties": {
                            "kind": { "type": "string", "minLength": 1 }
                        }
                    }
                }
            })
        })
        .clone();
    set_prop_enum(&mut schema, "action", actions);
    set_prop_enum(&mut schema, "target", targets);
    if targets.contains(&"project_caches") {
        super::super::project_cache::extend(&mut schema);
    }
    if actions.contains(&"collect") {
        let spec = super::super::collect::schema();
        schema["properties"]["probes"] = spec["input"]["properties"]["probes"].clone();
        for keyword in ["if", "then", "else"] {
            schema[keyword] = spec["condition"][keyword].clone();
        }
    }
    for action in ["workflow", "capabilities"] {
        if actions.contains(&action) {
            super::super::collect::extend(&mut schema, action);
        }
    }
    schema
}

pub(super) fn telemetry_input_schema(read_only_push: bool) -> Value {
    static RO_TEMPLATE: OnceLock<Value> = OnceLock::new();
    static RW_TEMPLATE: OnceLock<Value> = OnceLock::new();
    let build = |ro: bool| {
        let mut refresh = json!({ "type": "boolean", "default": false, "description": "Recompute digest before returning" });
        let mut push = json!({ "type": "boolean", "default": false, "description": "Dispatch push to subscribers" });
        if ro {
            if let Some(m) = refresh.as_object_mut() {
                m.insert("enum".to_owned(), json!([false]));
            }
            if let Some(m) = push.as_object_mut() {
                m.insert("enum".to_owned(), json!([false]));
            }
        }
        json!({
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": { "type": "string", "enum": ["logs", "memory_file_cache", "storage_reclaim", "sessions", "digest", "network"], "description": "Telemetry report category selector" },
                "section": { "type": "string", "enum": ["summary", "agent", "trace", "categories", "daily", "recent", "insights", "kpis", "curves", "domains", "openmetrics", "otlp", "schema", "all", "tiers", "reclaim", "subagents", "search", "archives", "gateway", "health", "targets"], "default": "summary", "description": "Report subsection or format" },
                "domain": { "type": "string", "description": "Filter by logical domain" },
                "level": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"], "description": "Filter logs by severity" },
                "component": { "type": "string", "description": "Filter by emitting component" },
                "opId": { "type": "string", "description": "Filter by operation ID" },
                "traceId": { "type": "string", "description": "Filter by trace ID" },
                "scope": { "type": "string", "enum": ["all", "core", "third_party"], "default": "all", "description": "Filter by component scope" },
                "compact": { "type": "boolean", "default": true, "description": "Omit verbose payload details" },
                "includeExternal": { "type": "boolean", "default": false, "description": "Include external log summaries" },
                "includeLive": { "type": "boolean", "default": false, "description": "Include active session files" },
                "syncHistory": { "type": "boolean", "default": false, "description": "Sync historical ledger first" },
                "query": { "type": "string", "description": "Session search query text" },
                "agent": { "type": "string", "description": "Filter metrics by agent" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 20, "description": "Max rows per section" },
                "hours": { "type": "integer", "minimum": 1, "maximum": 8760, "default": 24, "description": "Trailing lookback window hours" },
                "window": { "type": "string", "enum": ["24h", "7d", "14d", "30d", "calendar_week", "custom"], "description": "Named aggregation time window" },
                "days": { "type": "number", "minimum": 0.05, "maximum": 3650, "description": "Custom lookback duration days" },
                "fromUtc": { "type": "string", "description": "Custom window start UTC" },
                "toUtc": { "type": "string", "description": "Custom window end UTC" },
                "bucket": { "type": "string", "enum": ["auto", "hour", "day"], "description": "Time-series aggregation bucket size" },
                "tzOffsetMinutes": { "type": "integer", "minimum": -720, "maximum": 840, "description": "Local timezone offset minutes" },
                "refresh": refresh,
                "push": push
            }
        })
    };
    if read_only_push {
        RO_TEMPLATE.get_or_init(|| build(true)).clone()
    } else {
        RW_TEMPLATE.get_or_init(|| build(false)).clone()
    }
}

pub(super) fn remediate_input_schema(
    expose_mutations: bool,
    actions: &[&str],
    default_dry_run: bool,
    summary_only_plans: bool,
) -> Value {
    if !expose_mutations {
        static RO_TEMPLATE: OnceLock<Value> = OnceLock::new();
        let mut schema = RO_TEMPLATE
            .get_or_init(|| {
                json!({
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": { "type": "string", "enum": ["plan"], "default": "plan", "description": "Generate read-only remediation execution plan" },
                        "target": { "type": "string", "enum": ["clean", "storage_reclaim", "dedup", "sessions", "all"], "default": "clean", "description": "Target domain for plan generation" },
                        "dryRun": { "type": "boolean", "default": true, "description": "Preview planned operations without writes" },
                        "summaryOnly": { "type": "boolean", "default": false, "description": "Return compact step count summary" },
                        "maxSteps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 25, "description": "Maximum plan steps in response" },
                        "includeColdSeal": { "type": "boolean", "description": "Include cold vault archival steps" },
                        "onlyZones": { "type": "array", "items": { "type": "string" }, "description": "Restrict scan to listed zones" },
                        "allZones": { "type": "boolean", "default": false, "description": "Scan every configured zone depth" },
                        "dedupRoot": { "type": "string", "description": "Root path for duplicate scan" },
                        "dedupMinKb": { "type": "integer", "minimum": 1, "default": 256, "description": "Minimum duplicate file size KiB" },
                        "mode": { "type": "string", "enum": ["auto", "auto_by_volume", "refs_clone", "ntfs_immutable_hardlink", "dry_run"], "default": "dry_run", "description": "Deduplication link planning strategy mode" },
                        "categories": { "type": "array", "items": { "type": "string" }, "description": "Filter cleanup rules by category" },
                        "reclaimCategories": { "type": "array", "items": { "type": "string" }, "description": "Session categories to reclaim" },
                        "reason": { "type": "string", "default": "mcp", "description": "Audit trail reason annotation string" }
                    }
                })
            })
            .clone();
        set_prop_bool_default(&mut schema, "summaryOnly", summary_only_plans);
        return schema;
    }
    static RW_TEMPLATE: OnceLock<Value> = OnceLock::new();
    let mut schema = RW_TEMPLATE
        .get_or_init(|| {
            let mut props = Map::new();
            let part1 = json!({
                "action": { "type": "string", "default": "plan", "description": "Remediation action to run" },
                "target": { "type": "string", "enum": ["clean", "storage_reclaim", "dedup", "sessions", "all"], "default": "clean", "description": "Plan target domain selector" },
                "planPath": { "type": "string", "description": "Saved plan JSON path" },
                "olderThanDays": { "type": "integer", "minimum": 1, "description": "Min quarantine age days" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview without disk writes" },
                "approve": { "type": "boolean", "default": false, "description": "Authorize mutating execution run" },
                "summaryOnly": { "type": "boolean", "default": false, "description": "Return step count summary" },
                "maxSteps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 25, "description": "Max plan steps returned" },
                "includeColdSeal": { "type": "boolean", "description": "Include cold vault steps" },
                "dedupRoot": { "type": "string", "description": "Plan dedup root path" },
                "dedupMinKb": { "type": "integer", "minimum": 1, "default": 256, "description": "Min plan dedup KiB" },
                "categories": { "type": "array", "items": { "type": "string" }, "description": "Filter rules by category" },
                "onlyZones": { "type": "array", "items": { "type": "string" }, "description": "Restrict to listed zones" },
                "allZones": { "type": "boolean", "default": false, "description": "Scan all zones (plan/reclaim)" },
                "allSafe": { "type": "boolean", "default": true, "description": "Apply all reversible rules" },
                "autoCompactCold": { "type": "boolean", "default": false, "description": "Compress stale build artifacts" },
                "includeDormantScan": { "type": "boolean", "default": false, "description": "Include dormant workspace scan" },
                "includeGit": { "type": "boolean", "default": false, "description": "Pack eligible Git objects" },
                "forceCargoSweep": { "type": "boolean", "default": false, "description": "Bypass cargo age threshold" },
                "compactOnly": { "type": "boolean", "default": false, "description": "Compress files without deletion" },
                "ignoreBootQuiet": { "type": "boolean", "default": false, "description": "Bypass post-boot quiet delay" },
                "ignoreHwGuard": { "type": "boolean", "default": false, "description": "Bypass thermal busy guard" },
                "includeWsl": { "type": "boolean", "default": false, "description": "Include Linux guest cleanup" },
                "maxTempDays": { "type": "integer", "minimum": 1, "default": 7, "description": "Min temp retention days" },
                "path": { "type": "string", "description": "Dedup target root dir" },
                "minKb": { "type": "integer", "minimum": 1, "default": 64, "description": "Min dedup file KiB" },
                "scanBackend": { "type": "string", "enum": ["auto", "mft", "worksteal"], "default": "auto", "description": "Volume scan backend mode" }
            });
            if let Value::Object(m) = part1 {
                props.extend(m);
            }
            let part2 = json!({
                "maxGroupsReported": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Max duplicate hash groups" },
                "watermarkMode": { "type": "string", "enum": ["gb", "pct"], "description": "Volume space watermark unit" },
                "yellowGb": { "type": "number", "minimum": 0, "description": "Warn free GiB override" },
                "redGb": { "type": "number", "minimum": 0, "description": "Critical free GiB override" },
                "yellowPct": { "type": "number", "minimum": 0, "maximum": 100, "description": "Warn free % override" },
                "redPct": { "type": "number", "minimum": 0, "maximum": 100, "description": "Critical free % override" },
                "forceMemoryFileCacheReport": { "type": "boolean", "default": false, "description": "Force cache report pass" },
                "forceLogDistill": { "type": "boolean", "default": false, "description": "Force log distillation run" },
                "skipWsl": { "type": "boolean", "default": false, "description": "Skip Linux guest trim" },
                "wslOnly": { "type": "boolean", "default": false, "description": "Linux guest governor only" },
                "inferenceOnly": { "type": "boolean", "default": false, "description": "Run inference check only" },
                "immediateIfIdle": { "type": "boolean", "default": false, "description": "Unload idle worker now" },
                "skipGateway": { "type": "boolean", "default": false, "description": "Skip gateway archive pass" },
                "fullLedgerSync": { "type": "boolean", "default": false, "description": "Resync full usage ledger" },
                "mode": { "type": "string", "enum": ["audit", "distill", "clean", "export-ir", "seal", "restore", "auto", "auto_by_volume", "refs_clone", "ntfs_immutable_hardlink", "dry_run"], "default": "audit", "description": "Distill or dedup mode" },
                "agent": { "type": "string", "description": "Filter by agent name" },
                "sessionId": { "type": "string", "description": "Target specific session ID" },
                "archiveId": { "type": "string", "description": "Archive bundle ID string" },
                "query": { "type": "string", "description": "Session search filter query" },
                "sources": { "type": "array", "items": { "type": "string" }, "description": "Explicit distillation source paths" },
                "lifecycleAuto": { "type": "boolean", "default": false, "description": "Run session lifecycle policy" },
                "forceInterval": { "type": "boolean", "default": false, "description": "Bypass interval cooldown guard" },
                "agents": { "type": "array", "items": { "type": "string" }, "description": "Target AI agent list" },
                "reclaimCategories": { "type": "array", "items": { "type": "string" }, "description": "Session categories to reclaim" },
                "includeL1Compact": { "type": "boolean", "description": "Compact hot session transcripts" },
                "includeL4Seal": { "type": "boolean", "description": "Seal cold archive bundles" },
                "syncMemoryBridge": { "type": "boolean", "description": "Sync to memory bridge" },
                "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"], "description": "Subagent GC strategy mode" },
                "subagentMinAgeDays": { "type": "integer", "minimum": 1, "description": "Min subagent age days" },
                "backfillFtsLimit": { "type": "integer", "minimum": 0, "description": "Max FTS backfill count" },
                "reason": { "type": "string", "default": "mcp", "description": "Audit trail reason text" }
            });
            if let Value::Object(m) = part2 {
                props.extend(m);
            }
            json!({
                "type": "object",
                "required": ["action"],
                "properties": Value::Object(props)
            })
        })
        .clone();
    set_prop_enum(&mut schema, "action", actions);
    set_prop_bool_default(&mut schema, "dryRun", default_dry_run);
    schema
}

pub(super) fn storage_policy_input_schema(actions: &[&str], default_dry_run: bool) -> Value {
    static TEMPLATE: OnceLock<Value> = OnceLock::new();
    let mut schema = TEMPLATE
        .get_or_init(|| {
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "default": "list", "description": "Storage policy action selector" },
                    "dryRun": { "type": "boolean", "default": true, "description": "Preview without persisting policy" },
                    "approve": { "type": "boolean", "default": false, "description": "Authorize policy persistence write" },
                    "zone": { "$ref": "#/$defs/RecognitionZone", "description": "Recognition zone spec object" },
                    "rule": { "$ref": "#/$defs/RecognitionRule", "description": "Cleanup rule spec object" },
                    "reclaimRule": { "$ref": "#/$defs/ReclaimRule", "description": "Storage reclaim rule spec" },
                    "wslPolicy": { "$ref": "#/$defs/WslPolicy", "description": "Linux guest cleanup policy" },
                    "reclaimPolicy": { "$ref": "#/$defs/ReclaimPolicy", "description": "Storage reclaim policy patch" },
                    "preset": { "type": "string", "enum": ["read_only", "silent_hygiene", "dev_aggressive"], "description": "Predefined disk governance preset" },
                    "governancePolicy": { "$ref": "#/$defs/StorageGovPolicy", "description": "Storage governance policy patch" },
                    "id": { "type": "string", "description": "Zone or rule ID" },
                    "name": { "type": "string", "description": "Zone or rule name" }
                },
                "$defs": {
                    "RecognitionZone": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "label": { "type": "string" },
                            "ttlHours": { "type": "number", "minimum": 0 },
                            "heavy": { "type": "boolean" },
                            "usesDevDrive": { "type": "boolean" },
                            "requiresCapabilities": { "type": "array", "items": { "type": "string" } },
                            "blindspotSkipNames": { "type": "array", "items": { "type": "string" } },
                            "replaceBlindspotSkipNames": { "type": "boolean" },
                            "usnWatchPrefixes": { "type": "array", "items": { "type": "string" } },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "RecognitionRule": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "zoneId": { "type": "string" },
                            "name": { "type": "string" },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "ReclaimRule": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "zoneId": { "type": "string" },
                            "category": { "type": "string" },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "WslPolicy": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "includeInClean": { "type": "boolean" },
                            "includeInAutogc": { "type": "boolean" },
                            "cleanMergedWorktrees": { "type": "boolean" },
                            "keepVscVersions": { "type": "integer", "minimum": 0 },
                            "keepNvmVersions": { "type": "integer", "minimum": 0 },
                            "cleanOpencodeEvents": { "type": "boolean" },
                            "protectedPrefixes": { "type": "array", "items": { "type": "string" } },
                            "rules": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
                        }
                    },
                    "ReclaimPolicy": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "auto_safe_tier1": { "type": "boolean" },
                            "watermark_mode": { "type": "string", "enum": ["gb", "pct"] },
                            "watermark_yellow_gb": { "type": "number", "minimum": 0 },
                            "watermark_red_gb": { "type": "number", "minimum": 0 }
                        }
                    },
                    "StorageGovPolicy": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "codeRoots": { "type": "array", "items": { "type": "string" } },
                            "protectedPrefixes": { "type": "array", "items": { "type": "string" } },
                            "watchedDataDrives": { "type": "array", "items": { "type": "string" } },
                            "hardwareGuard": { "type": "object", "additionalProperties": true },
                            "scanZones": { "type": "object", "additionalProperties": true },
                            "thresholds": { "type": "object", "additionalProperties": true },
                            "daemonSchedule": { "type": "object", "additionalProperties": true },
                            "mcp": { "type": "object", "additionalProperties": true }
                        }
                    }
                }
            })
        })
        .clone();
    set_prop_enum(&mut schema, "action", actions);
    set_prop_bool_default(&mut schema, "dryRun", default_dry_run);
    schema
}
