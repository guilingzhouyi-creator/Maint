//! Typed profile-scoped JSON Schema definitions (`maint_control_plane`, `maint_extensions`).

use super::tool_defs::{set_prop_bool_default, set_prop_enum};
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

pub(super) fn control_plane_input_schema(
    open_bus_ro: bool,
    expose_mutations: bool,
    actions: &[&str],
    default_dry_run: bool,
) -> Value {
    if open_bus_ro {
        static OPEN_BUS_TEMPLATE: OnceLock<Value> = OnceLock::new();
        return OPEN_BUS_TEMPLATE
            .get_or_init(|| {
                json!({
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": { "type": "string", "enum": ["config.domains", "config.get"], "default": "config.domains", "description": "Read-only configuration query action" },
                        "target": { "type": "string", "description": "Configuration target file identifier" },
                        "domain": { "type": "string", "enum": ["core_host", "storage_gc", "network", "observability_logs", "daemon_runtime", "sessions_memory", "governance_ssot", "user_extensions"], "description": "Logical configuration domain identifier" },
                        "pointer": { "type": "string", "description": "RFC 6901 JSON Pointer path" },
                        "view": { "type": "string", "enum": ["effective", "base", "local_overlay"], "default": "effective", "description": "Merged or layer-specific config view" }
                    }
                })
            })
            .clone();
    }

    let build_ro_props = || {
        let mut props = Map::new();
        let ro_part = json!({
            "action": { "type": "string", "default": "config.inventory", "description": "Control plane action name" },
            "target": { "type": "string", "description": "Config file or task" },
            "domain": { "type": "string", "enum": ["core_host", "storage_gc", "network", "observability_logs", "daemon_runtime", "sessions_memory", "governance_ssot", "user_extensions"], "description": "Logical config domain ID" },
            "pointer": { "type": "string", "description": "RFC 6901 JSON Pointer" },
            "view": { "type": "string", "enum": ["effective", "base", "local_overlay"], "default": "effective", "description": "Effective or overlay view" },
            "fix": { "type": "boolean", "default": false, "description": "Apply config doctor repairs" },
            "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "relay_doh"], "description": "Network config posture preset" },
            "governancePreset": { "type": "string", "enum": ["strict_noninteractive", "agent_sandbox", "headless_server", "microkernel_minimal"], "description": "Built-in governance profile preset" },
            "lastKnownGoodGeneration": { "type": "integer", "minimum": 1, "maximum": 7, "description": "Last-known-good network generation index" },
            "stackId": { "type": "string", "description": "Managed network stack ID" },
            "generation": { "type": "integer", "minimum": 1, "description": "Governance generation for rollback" },
            "userScope": { "type": "boolean", "default": false, "description": "Target user config store" },
            "includeElevated": { "type": "boolean", "default": false, "description": "Include elevated scheduled tasks" },
            "includeDigestTask": { "type": "boolean", "default": false, "description": "Include digest scheduled task" },
            "peerId": { "type": "string", "description": "Federated peer server ID" },
            "path": { "type": "string", "description": "Path checked against scope" }
        });
        if let Value::Object(m) = ro_part {
            props.extend(m);
        }
        props
    };

    if !expose_mutations {
        static RO_TEMPLATE: OnceLock<Value> = OnceLock::new();
        let mut schema = RO_TEMPLATE
            .get_or_init(
                || json!({ "type": "object", "properties": Value::Object(build_ro_props()) }),
            )
            .clone();
        set_prop_enum(&mut schema, "action", actions);
        return schema;
    }

    static RW_TEMPLATE: OnceLock<Value> = OnceLock::new();
    let mut schema = RW_TEMPLATE
        .get_or_init(|| {
            let mut props = build_ro_props();
            let mut_part = json!({
                "value": { "description": "JSON value or patch" },
                "mergeObjects": { "type": "boolean", "default": true, "description": "Deep-merge objects on patch" },
                "governanceProfile": { "$ref": "#/$defs/GovernanceProfile", "description": "Declarative capability governance profile" },
                "preconditionEtag": { "type": "string", "description": "Expected profile SHA-256 tag" },
                "networkProfile": { "$ref": "#/$defs/NetworkProfilePatch", "description": "Network profile settings patch" },
                "portsConfig": { "$ref": "#/$defs/PortsConfigPatch", "description": "Local port map patch" },
                "dnsDohConfig": { "$ref": "#/$defs/DnsDohPatch", "description": "DoH resolver settings patch" },
                "processFamilies": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Executable to family map" },
                "networkStack": { "$ref": "#/$defs/NetworkStackSpec", "description": "Managed network stack spec" },
                "task": { "$ref": "#/$defs/ScheduledTaskSpec", "description": "Scheduled task registration spec" },
                "registerElevation": { "type": "boolean", "default": false, "description": "Register elevated scheduled task" },
                "removeConfig": { "type": "boolean", "default": true, "description": "Remove task from config" },
                "optional": { "type": "boolean", "default": false, "description": "Mark task as optional" },
                "owner": { "type": "string", "description": "Owning subsystem component name" },
                "logComponent": { "type": "string", "description": "Component name for logs" },
                "tool": { "type": "string", "description": "Tool invoked on peer" },
                "toolArgs": { "type": "object", "additionalProperties": true, "description": "Args forwarded to peer" },
                "topic": { "type": "string", "description": "Async wake notification topic" },
                "reason": { "type": "string", "description": "Audit trail mutation reason" },
                "urgency": { "type": "string", "enum": ["normal", "high"], "description": "Async wake delivery priority" },
                "idempotencyKey": { "type": "string", "description": "Mutating dispatch dedup key" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview without persisting state" },
                "approve": { "type": "boolean", "default": false, "description": "Authorize control plane mutation" }
            });
            if let Value::Object(m) = mut_part {
                props.extend(m);
            }
            json!({
                "type": "object",
                "properties": Value::Object(props),
                "$defs": {
                    "GovernanceProfile": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["schemaVersion", "profileId"],
                        "properties": {
                            "schemaVersion": { "type": "integer", "const": 5 },
                            "profileId": { "type": "string", "minLength": 1 },
                            "denyAgentSubprocesses": { "type": "boolean" },
                            "failClosedLedger": { "type": "boolean" },
                            "defaultPermitTtlSecs": { "type": "integer", "minimum": 1, "maximum": 3600 },
                            "maxDelegationDepth": { "type": "integer", "minimum": 0, "maximum": 8 },
                            "principalCeilings": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
                            "protectedUriPrefixes": { "type": "array", "items": { "type": "string" } },
                            "allowedMutationUriPrefixes": { "type": "array", "items": { "type": "string" } },
                            "namespaceBindings": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
                        }
                    },
                    "NetworkProfilePatch": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "relay_doh"] },
                            "proxy_env_cascade": { "type": "boolean" },
                            "timezone_cascade": { "type": "boolean" }
                        }
                    },
                    "PortsConfigPatch": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "schema": { "type": "integer", "minimum": 1 },
                            "roles": { "type": "object", "additionalProperties": true }
                        }
                    },
                    "DnsDohPatch": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "provider_name": { "type": "string" }
                        }
                    },
                    "NetworkStackSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "enabled": { "type": "boolean" },
                            "routeMode": { "type": "string", "enum": ["direct_first", "proxy_first", "direct_only", "custom"] }
                        }
                    },
                    "ScheduledTaskSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "taskPath": { "type": "string" },
                            "enabled": { "type": "boolean" }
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

pub(super) fn extensions_input_schema(
    expose_mutations: bool,
    actions: &[&str],
    default_dry_run: bool,
) -> Value {
    let build_ro_props = || {
        let mut props = Map::new();
        let ro_part = json!({
            "action": { "type": "string", "default": "list", "description": "Extension or companion action" },
            "id": { "type": "string", "description": "Extension or companion ID" },
            "userScope": { "type": "boolean", "default": false, "description": "Target user extensions store" },
            "noLiveness": { "type": "boolean", "default": false, "description": "Skip HTTP liveness probe" },
            "includeAppLogs": { "type": "boolean", "default": false, "description": "Include companion stderr logs" },
            "clusterErrors": { "type": "boolean", "default": false, "description": "Group repeated log errors" },
            "lines": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Max log lines returned" },
            "adapterId": { "type": "string", "description": "Target agent adapter ID" },
            "ruleId": { "type": "string", "description": "Target adapter rule ID" },
            "agents": { "type": "array", "items": { "type": "string" }, "description": "Filter preview by agents" },
            "reclaimCategories": { "type": "array", "items": { "type": "string" }, "description": "Session categories for preview" }
        });
        if let Value::Object(m) = ro_part {
            props.extend(m);
        }
        props
    };

    if !expose_mutations {
        static RO_TEMPLATE: OnceLock<Value> = OnceLock::new();
        let mut schema = RO_TEMPLATE
            .get_or_init(
                || json!({ "type": "object", "properties": Value::Object(build_ro_props()) }),
            )
            .clone();
        set_prop_enum(&mut schema, "action", actions);
        return schema;
    }

    static RW_TEMPLATE: OnceLock<Value> = OnceLock::new();
    let mut schema = RW_TEMPLATE
        .get_or_init(|| {
            let mut props = build_ro_props();
            let mut_part = json!({
                "enabled": { "type": "boolean", "description": "Enable or disable entry" },
                "force": { "type": "boolean", "default": false, "description": "Force stop or overwrite" },
                "mergeObjects": { "type": "boolean", "default": true, "description": "Deep-merge objects on update" },
                "adapter": { "$ref": "#/$defs/IdSpec", "description": "Agent workspace adapter spec" },
                "measure": { "$ref": "#/$defs/CustomMeasureSpec", "description": "Allowlisted custom measure spec" },
                "customMarker": { "$ref": "#/$defs/ProjectMarkerSpec", "description": "Custom project marker spec" },
                "companion": { "$ref": "#/$defs/CompanionSpec", "description": "Background companion supervisor spec" },
                "waitSec": { "type": "integer", "maximum": maint_core::companion::MAX_WAIT_SECONDS, "minimum": 0, "description": "Transition wait timeout seconds" },
                "stopIfDepDown": { "type": "boolean", "default": false, "description": "Stop when dependency fails" },
                "ttlSec": { "type": "integer", "minimum": 0, "description": "Temporary pause TTL seconds" },
                "reason": { "type": "string", "description": "Audit trail mutation reason" },
                "component": { "type": "string", "enum": ["memory_bridge", "context_governance", "inference_governance", "session_governance", "session_auto_lifecycle", "subagent_gc", "agent_storage_governance", "telemetry_digest", "extras"], "description": "Optional subsystem component selector" },
                "config": { "type": "object", "additionalProperties": true, "description": "Optional component config patch" },
                "sessionPolicy": { "$ref": "#/$defs/SessionPolicySpec", "description": "Session lifecycle policy patch" },
                "subagentGcPolicy": { "$ref": "#/$defs/SubagentGcPolicySpec", "description": "Subagent cleanup policy settings" },
                "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"], "description": "Subagent workspace cleanup mode" },
                "subagentMinAgeDays": { "type": "integer", "minimum": 1, "description": "Min age days cleanup" },
                "preset": { "type": "string", "enum": ["disabled_readonly", "distill_and_lzx", "balanced_hygiene", "full_lifecycle_vault"], "description": "Built-in session lifecycle preset" },
                "adapterOverride": { "$ref": "#/$defs/IdSpec", "description": "Partial override for adapter" },
                "ruleOverride": { "$ref": "#/$defs/IdSpec", "description": "Override for built-in rule" },
                "extraRule": { "$ref": "#/$defs/IdSpec", "description": "Custom rule for adapter" },
                "includeL1Compact": { "type": "boolean", "description": "Compact hot session transcripts" },
                "includeL4Seal": { "type": "boolean", "description": "Seal cold archive bundles" },
                "syncMemoryBridge": { "type": "boolean", "description": "Sync summaries to bridge" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview without persisting config" },
                "approve": { "type": "boolean", "default": false, "description": "Authorize extension config mutation" }
            });
            if let Value::Object(m) = mut_part {
                props.extend(m);
            }
            json!({
                "type": "object",
                "properties": Value::Object(props),
                "$defs": {
                    "IdSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "CustomMeasureSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id", "command"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "command": { "type": "string", "minLength": 1 },
                            "enabled": { "type": "boolean" }
                        }
                    },
                    "ProjectMarkerSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id", "markers"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "markers": { "type": "array", "items": { "type": "string" } }
                        }
                    },
                    "CompanionSpec": super::companion_schema::wire_summary(),
                    "SessionPolicySpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "intervalHours": { "type": "number", "minimum": 1, "maximum": 168 }
                        }
                    },
                    "SubagentGcPolicySpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {
                            "mode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"] },
                            "minAgeDays": { "type": "integer", "minimum": 1 }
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
