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
                    "action": { "type": "string", "default": "audit", "description": "Audit host or inspect subsystem" },
                    "cachedOnly": { "type": "boolean", "default": false, "description": "Read latest cached audit snapshot" },
                    "scope": { "type": "string", "enum": ["Quick", "Full", "Security", "Network", "Context"], "default": "Quick", "description": "Host audit depth scope selector" },
                    "noWsl": { "type": "boolean", "default": true, "description": "Skip Linux guest filesystem checks" },
                    "includeContext": { "type": "boolean", "default": false, "description": "Include instruction context budget scan" },
                    "allZones": { "type": "boolean", "default": false, "description": "Scan every configured zone depth" },
                    "target": { "type": "string", "description": "Subsystem target to inspect dynamically" },
                    "rootIndex":{"type":"integer","minimum":0,"default":0,"description":"Select policy code_roots entry for project_caches inspection"},
                    "path": { "type": "string", "description": "Filesystem path for rule probe" },
                    "mode": { "type": "string", "enum": ["audit", "storage_reclaim"], "default": "audit", "description": "Candidate rule probe evaluation mode" },
                    "rule": { "$ref": "#/$defs/RecognitionRule", "description": "Inline recognition rule specification object" },
                    "reclaimRule": { "$ref": "#/$defs/ReclaimRule", "description": "Inline storage reclaim rule specification" },
                    "matcher": { "$ref": "#/$defs/CandidateMatcher", "description": "Inline project marker matcher object" },
                    "minKb": { "type": "integer", "minimum": 1, "default": 64, "description": "Minimum duplicate file size KiB" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100, "description": "Maximum result rows to return" },
                    "maxGroups": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "Maximum duplicate hash groups reported" },
                    "hours": { "type": "integer", "minimum": 1, "maximum": 8760, "default": 168, "description": "Trailing lookback window in hours" },
                    "forceRefresh": { "type": "boolean", "default": false, "description": "Bypass cache and recompute ledger" },
                    "inspectAction": { "type": "string", "enum": ["list", "show", "discover_optional"], "default": "list", "description": "Sub-action for compatibility rule inspector" },
                    "version": { "type": "string", "description": "Release version identifier to inspect" },
                    "since": { "type": "string", "description": "Start date or revision reference" },
                    "to": { "type": "string", "description": "End date or revision reference" },
                    "setupDir": { "type": "string", "description": "Repository setup root directory path" },
                    "deep": { "type": "boolean", "default": false, "description": "Execute deep network egress probe" },
                    "expectDaemons": { "type": "boolean", "default": false, "description": "Require live background daemon processes" },
                    "expectNetworkProxy": { "type": "boolean", "default": false, "description": "Require active network proxy verification" }
                },
                "$defs": {
                    "RecognitionRule": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "pathPattern"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "pathPattern": { "type": "string", "minLength": 1 },
                            "zone": { "type": "string" },
                            "minMib": { "type": "integer", "minimum": 0 },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "ReclaimRule": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "root"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "root": { "type": "string", "minLength": 1 },
                            "maxAgeDays": { "type": "integer", "minimum": 1 },
                            "algorithm": { "type": "string", "enum": ["delete", "quarantine", "compress"] },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "CandidateMatcher": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "markers"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "markers": { "type": "array", "items": { "type": "string" } },
                            "category": { "type": "string" }
                        }
                    }
                }
            })
        })
        .clone();
    set_prop_enum(&mut schema, "action", actions);
    set_prop_enum(&mut schema, "target", targets);
    if !targets.contains(&"project_caches")
        && let Some(props) = schema["properties"].as_object_mut()
    {
        props.remove("rootIndex");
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
        let mut refresh = json!({ "type": "boolean", "default": false, "description": "Recompute digest snapshot before returning" });
        let mut push = json!({ "type": "boolean", "default": false, "description": "Dispatch telemetry push to subscribers" });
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
                "kind": { "type": "string", "enum": ["logs", "memory_file_cache", "storage_reclaim", "sessions", "digest"], "description": "Telemetry domain report category selector" },
                "section": { "type": "string", "enum": ["summary", "agent", "trace", "categories", "daily", "recent", "insights", "kpis", "curves", "domains", "openmetrics", "otlp", "schema", "all", "tiers", "reclaim", "subagents", "search", "archives", "gateway", "health"], "default": "summary", "description": "Report subsection or export format" },
                "domain": { "type": "string", "description": "Filter report by logical domain" },
                "level": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"], "description": "Filter log entries by severity" },
                "component": { "type": "string", "description": "Filter logs by emitting component" },
                "opId": { "type": "string", "description": "Filter logs by operation identifier" },
                "traceId": { "type": "string", "description": "Filter logs by trace identifier" },
                "scope": { "type": "string", "enum": ["all", "core", "third_party"], "default": "all", "description": "Filter by component origin scope" },
                "compact": { "type": "boolean", "default": true, "description": "Omit verbose raw payload details" },
                "includeExternal": { "type": "boolean", "default": false, "description": "Include external log source summaries" },
                "includeLive": { "type": "boolean", "default": false, "description": "Include currently active session files" },
                "syncHistory": { "type": "boolean", "default": false, "description": "Synchronize historical ledger before reading" },
                "query": { "type": "string", "description": "Full-text search query for sessions" },
                "agent": { "type": "string", "description": "Filter telemetry metrics by agent" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 20, "description": "Maximum rows returned per section" },
                "hours": { "type": "integer", "minimum": 1, "maximum": 8760, "default": 24, "description": "Trailing lookback window in hours" },
                "window": { "type": "string", "enum": ["24h", "7d", "14d", "30d", "calendar_week", "custom"], "description": "Named telemetry aggregation time window" },
                "days": { "type": "number", "minimum": 0.05, "maximum": 3650, "description": "Custom lookback duration in days" },
                "fromUtc": { "type": "string", "description": "Custom window start UTC timestamp" },
                "toUtc": { "type": "string", "description": "Custom window end UTC timestamp" },
                "bucket": { "type": "string", "enum": ["auto", "hour", "day"], "description": "Time-series aggregation bucket size" },
                "tzOffsetMinutes": { "type": "integer", "minimum": -720, "maximum": 840, "description": "Local timezone offset in minutes" },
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
                "action": { "type": "string", "default": "plan", "description": "Remediation operation to execute" },
                "target": { "type": "string", "enum": ["clean", "storage_reclaim", "dedup", "sessions", "all"], "default": "clean", "description": "Target domain for plan generation" },
                "planPath": { "type": "string", "description": "Saved plan JSON file path" },
                "olderThanDays": { "type": "integer", "minimum": 1, "description": "Minimum quarantine age in days" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview changes without disk writes" },
                "approve": { "type": "boolean", "default": false, "description": "Explicit authorization for mutating execution" },
                "summaryOnly": { "type": "boolean", "default": false, "description": "Return compact step count summary" },
                "maxSteps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 25, "description": "Maximum plan steps in response" },
                "includeColdSeal": { "type": "boolean", "description": "Include cold vault archival steps" },
                "dedupRoot": { "type": "string", "description": "Root path for plan dedup" },
                "dedupMinKb": { "type": "integer", "minimum": 1, "default": 256, "description": "Minimum plan dedup size KiB" },
                "categories": { "type": "array", "items": { "type": "string" }, "description": "Filter cleanup rules by category" },
                "onlyZones": { "type": "array", "items": { "type": "string" }, "description": "Restrict scan to listed zones" },
                "allZones": { "type": "boolean", "default": false, "description": "Scan every configured zone depth (plan/storage_reclaim; ignored by clean)" },
                "allSafe": { "type": "boolean", "default": true, "description": "Apply all reversible cleanup rules" },
                "autoCompactCold": { "type": "boolean", "default": false, "description": "Transparently compress stale build artifacts" },
                "includeDormantScan": { "type": "boolean", "default": false, "description": "Include dormant workspace artifact scan" },
                "includeGit": { "type": "boolean", "default": false, "description": "Pack eligible repository Git objects" },
                "forceCargoSweep": { "type": "boolean", "default": false, "description": "Bypass cargo artifact freshness threshold" },
                "compactOnly": { "type": "boolean", "default": false, "description": "Compress files without deleting anything" },
                "ignoreBootQuiet": { "type": "boolean", "default": false, "description": "Bypass post-boot stabilization delay" },
                "ignoreHwGuard": { "type": "boolean", "default": false, "description": "Bypass thermal and busy guard" },
                "includeWsl": { "type": "boolean", "default": false, "description": "Include Linux guest artifact cleanup" },
                "maxTempDays": { "type": "integer", "minimum": 1, "default": 7, "description": "Minimum temp file retention days" },
                "path": { "type": "string", "description": "Target root directory for dedup" },
                "minKb": { "type": "integer", "minimum": 1, "default": 64, "description": "Minimum file size KiB dedup" },
                "scanBackend": { "type": "string", "enum": ["auto", "mft", "worksteal"], "default": "auto", "description": "Filesystem volume scan backend strategy" }
            });
            if let Value::Object(m) = part1 {
                props.extend(m);
            }
            let part2 = json!({
                "maxGroupsReported": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Maximum duplicate hash groups reported" },
                "watermarkMode": { "type": "string", "enum": ["gb", "pct"], "description": "Volume space pressure watermark unit" },
                "yellowGb": { "type": "number", "minimum": 0, "description": "Warning free GiB watermark override" },
                "redGb": { "type": "number", "minimum": 0, "description": "Critical free GiB watermark override" },
                "yellowPct": { "type": "number", "minimum": 0, "maximum": 100, "description": "Warning free percent watermark override" },
                "redPct": { "type": "number", "minimum": 0, "maximum": 100, "description": "Critical free percent watermark override" },
                "forceMemoryFileCacheReport": { "type": "boolean", "default": false, "description": "Force cache report generation pass" },
                "forceLogDistill": { "type": "boolean", "default": false, "description": "Force diagnostic log distillation run" },
                "skipWsl": { "type": "boolean", "default": false, "description": "Skip Linux guest memory trim" },
                "wslOnly": { "type": "boolean", "default": false, "description": "Run Linux guest governor only" },
                "inferenceOnly": { "type": "boolean", "default": false, "description": "Run inference worker check only" },
                "immediateIfIdle": { "type": "boolean", "default": false, "description": "Unload idle inference worker immediately" },
                "skipGateway": { "type": "boolean", "default": false, "description": "Skip gateway archive compaction pass" },
                "fullLedgerSync": { "type": "boolean", "default": false, "description": "Resync full session usage ledger" },
                "mode": { "type": "string", "enum": ["audit", "distill", "clean", "export-ir", "seal", "restore", "auto", "auto_by_volume", "refs_clone", "ntfs_immutable_hardlink", "dry_run"], "default": "audit", "description": "Distillation or deduplication execution mode" },
                "agent": { "type": "string", "description": "Filter operation by agent name" },
                "sessionId": { "type": "string", "description": "Target specific session identifier string" },
                "archiveId": { "type": "string", "description": "Archive bundle identifier to restore" },
                "query": { "type": "string", "description": "Search filter for session selection" },
                "sources": { "type": "array", "items": { "type": "string" }, "description": "Explicit source paths for distillation" },
                "lifecycleAuto": { "type": "boolean", "default": false, "description": "Execute configured session lifecycle policy" },
                "forceInterval": { "type": "boolean", "default": false, "description": "Bypass minimum interval cooldown guard" },
                "agents": { "type": "array", "items": { "type": "string" }, "description": "Target AI agents for lifecycle" },
                "reclaimCategories": { "type": "array", "items": { "type": "string" }, "description": "Session artifact categories to reclaim" },
                "includeL1Compact": { "type": "boolean", "description": "Compact hot-tier session transcripts" },
                "includeL4Seal": { "type": "boolean", "description": "Seal cold archive vault bundles" },
                "syncMemoryBridge": { "type": "boolean", "description": "Synchronize summaries to memory bridge" },
                "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"], "description": "Subagent workspace cleanup strategy mode" },
                "subagentMinAgeDays": { "type": "integer", "minimum": 1, "description": "Minimum age days before cleanup" },
                "backfillFtsLimit": { "type": "integer", "minimum": 0, "description": "Maximum FTS backfill session count" },
                "reason": { "type": "string", "default": "mcp", "description": "Audit trail reason annotation string" }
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
                    "action": { "type": "string", "default": "list", "description": "Storage zone or policy action" },
                    "dryRun": { "type": "boolean", "default": true, "description": "Preview changes without persisting policy" },
                    "approve": { "type": "boolean", "default": false, "description": "Explicit authorization to persist policy" },
                    "zone": { "$ref": "#/$defs/RecognitionZone", "description": "Recognition zone definition to register" },
                    "rule": { "$ref": "#/$defs/RecognitionRule", "description": "Cleanup rule specification to register" },
                    "reclaimRule": { "$ref": "#/$defs/ReclaimRule", "description": "Storage reclaim rule to register" },
                    "wslPolicy": { "$ref": "#/$defs/WslPolicy", "description": "Linux guest artifact cleanup policy" },
                    "reclaimPolicy": { "$ref": "#/$defs/ReclaimPolicy", "description": "Automated storage reclaim policy patch" },
                    "preset": { "type": "string", "enum": ["read_only", "silent_hygiene", "dev_aggressive"], "description": "Predefined disk governance posture preset" },
                    "governancePolicy": { "$ref": "#/$defs/StorageGovPolicy", "description": "Storage governance threshold patch object" },
                    "id": { "type": "string", "description": "Zone or rule identifier string" },
                    "name": { "type": "string", "description": "Human-readable zone or rule name" }
                },
                "$defs": {
                    "RecognitionZone": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "root"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "root": { "type": "string", "minLength": 1 },
                            "kind": { "type": "string", "enum": ["build", "cache", "logs", "sessions", "custom"] },
                            "maxDepth": { "type": "integer", "minimum": 1, "maximum": 32 }
                        }
                    },
                    "RecognitionRule": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "pathPattern"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "pathPattern": { "type": "string", "minLength": 1 },
                            "zone": { "type": "string" },
                            "minMib": { "type": "integer", "minimum": 0 },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "ReclaimRule": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "root"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "root": { "type": "string", "minLength": 1 },
                            "maxAgeDays": { "type": "integer", "minimum": 1 },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "WslPolicy": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "distro": { "type": "string" },
                            "tempRetentionDays": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "ReclaimPolicy": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "autoSafe": { "type": "boolean" },
                            "watermarkMode": { "type": "string", "enum": ["gb", "pct"] },
                            "yellowGb": { "type": "number", "minimum": 0 },
                            "redGb": { "type": "number", "minimum": 0 }
                        }
                    },
                    "StorageGovPolicy": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "hotWindowDays": { "type": "integer", "minimum": 1 },
                            "ntfsCompressAfterDays": { "type": "integer", "minimum": 1 },
                            "healthyTotalDiskGb": { "type": "number", "minimum": 0 }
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
