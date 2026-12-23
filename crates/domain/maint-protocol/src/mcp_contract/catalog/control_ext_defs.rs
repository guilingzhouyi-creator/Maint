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
            "action": { "type": "string", "default": "config.inventory", "description": "Control plane action to execute" },
            "target": { "type": "string", "description": "Config file or task target" },
            "domain": { "type": "string", "enum": ["core_host", "storage_gc", "network", "observability_logs", "daemon_runtime", "sessions_memory", "governance_ssot", "user_extensions"], "description": "Logical configuration domain identifier" },
            "pointer": { "type": "string", "description": "RFC 6901 JSON Pointer path" },
            "view": { "type": "string", "enum": ["effective", "base", "local_overlay"], "default": "effective", "description": "Merged or layer-specific config view" },
            "fix": { "type": "boolean", "default": false, "description": "Apply configuration doctor repairs" },
            "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "relay_doh"], "description": "Network configuration posture preset" },
            "governancePreset": { "type": "string", "enum": ["strict_noninteractive", "agent_sandbox", "headless_server", "microkernel_minimal"], "description": "Built-in capability governance profile preset" },
            "lastKnownGoodGeneration": { "type": "integer", "minimum": 1, "maximum": 7, "description": "Last-known-good network generation index" },
            "stackId": { "type": "string", "description": "Managed network stack identifier" },
            "generation": { "type": "integer", "minimum": 1, "description": "Governance profile generation for rollback" },
            "userScope": { "type": "boolean", "default": false, "description": "Scope operation to user store" },
            "includeElevated": { "type": "boolean", "default": false, "description": "Include elevated system scheduled tasks" },
            "includeDigestTask": { "type": "boolean", "default": false, "description": "Include telemetry digest scheduled task" },
            "peerId": { "type": "string", "description": "Registered federated peer server identifier" },
            "path": { "type": "string", "description": "Filesystem path checked against scope" }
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
                "value": { "description": "JSON value or patch object" },
                "mergeObjects": { "type": "boolean", "default": true, "description": "Deep-merge objects when patching" },
                "governanceProfile": { "$ref": "#/$defs/GovernanceProfile", "description": "Custom declarative capability governance profile" },
                "preconditionEtag": { "type": "string", "description": "Expected profile SHA-256 lock tag" },
                "networkProfile": { "$ref": "#/$defs/NetworkProfilePatch", "description": "Network profile runtime settings patch" },
                "portsConfig": { "$ref": "#/$defs/PortsConfigPatch", "description": "Local port band map patch" },
                "dnsDohConfig": { "$ref": "#/$defs/DnsDohPatch", "description": "DNS-over-HTTPS resolver settings patch" },
                "processFamilies": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Executable to family label map" },
                "networkStack": { "$ref": "#/$defs/NetworkStackSpec", "description": "Managed network stack specification" },
                "task": { "$ref": "#/$defs/ScheduledTaskSpec", "description": "Scheduled task registration specification" },
                "registerElevation": { "type": "boolean", "default": false, "description": "Register task with elevated privileges" },
                "removeConfig": { "type": "boolean", "default": true, "description": "Remove task entry from config" },
                "optional": { "type": "boolean", "default": false, "description": "Mark scheduled task as optional" },
                "owner": { "type": "string", "description": "Owning subsystem component name string" },
                "logComponent": { "type": "string", "description": "Component name for log routing" },
                "tool": { "type": "string", "description": "Tool name invoked on peer" },
                "toolArgs": { "type": "object", "additionalProperties": true, "description": "Arguments forwarded to peer tool" },
                "topic": { "type": "string", "description": "Asynchronous wake notification topic string" },
                "reason": { "type": "string", "description": "Audit trail reason for mutation" },
                "urgency": { "type": "string", "enum": ["normal", "high"], "description": "Async wake delivery priority level" },
                "idempotencyKey": { "type": "string", "description": "Deduplication key for mutating dispatch" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview changes without persisting state" },
                "approve": { "type": "boolean", "default": false, "description": "Explicit authorization for control mutation" }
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
                            "allowedMutationUriPrefixes": { "type": "array", "items": { "type": "string" } }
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
            "action": { "type": "string", "default": "list", "description": "Extension or companion lifecycle action" },
            "id": { "type": "string", "description": "Extension or companion identifier string" },
            "userScope": { "type": "boolean", "default": false, "description": "Target user-scoped extensions store" },
            "includeAppLogs": { "type": "boolean", "default": false, "description": "Include companion application stderr logs" },
            "clusterErrors": { "type": "boolean", "default": false, "description": "Group repeated log error entries" },
            "lines": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum log lines to return" },
            "adapterId": { "type": "string", "description": "Target agent adapter identifier string" },
            "ruleId": { "type": "string", "description": "Target adapter rule identifier string" },
            "agents": { "type": "array", "items": { "type": "string" }, "description": "Filter lifecycle preview by agents" },
            "reclaimCategories": { "type": "array", "items": { "type": "string" }, "description": "Session artifact categories for preview" }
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
                "enabled": { "type": "boolean", "description": "Enable or disable target entry" },
                "force": { "type": "boolean", "default": false, "description": "Force stop or overwrite entry" },
                "mergeObjects": { "type": "boolean", "default": true, "description": "Deep-merge objects when updating" },
                "adapter": { "$ref": "#/$defs/IdSpec", "description": "Agent workspace adapter specification object" },
                "measure": { "$ref": "#/$defs/CustomMeasureSpec", "description": "Allowlisted custom command measure spec" },
                "customMarker": { "$ref": "#/$defs/ProjectMarkerSpec", "description": "Custom project marker discovery spec" },
                "companion": { "$ref": "#/$defs/CompanionSpec", "description": "Background companion supervisor specification object" },
                "waitSec": { "type": "integer", "minimum": 0, "description": "Seconds to wait for transition" },
                "stopIfDepDown": { "type": "boolean", "default": false, "description": "Stop companion if dependency fails" },
                "ttlSec": { "type": "integer", "minimum": 0, "description": "Temporary pause duration in seconds" },
                "reason": { "type": "string", "description": "Audit trail reason for mutation" },
                "component": { "type": "string", "enum": ["memory_bridge", "context_governance", "inference_governance", "session_governance", "session_auto_lifecycle", "subagent_gc", "agent_storage_governance", "telemetry_digest", "extras"], "description": "Optional subsystem component name selector" },
                "config": { "type": "object", "additionalProperties": true, "description": "Optional component configuration patch object" },
                "sessionPolicy": { "$ref": "#/$defs/SessionPolicySpec", "description": "Session lifecycle policy patch object" },
                "subagentGcPolicy": { "$ref": "#/$defs/SubagentGcPolicySpec", "description": "Subagent cleanup policy settings object" },
                "subagentGcMode": { "type": "string", "enum": ["off", "trim_artifacts", "quarantine_after_distill", "seal_cold_vault"], "description": "Subagent workspace cleanup strategy mode" },
                "subagentMinAgeDays": { "type": "integer", "minimum": 1, "description": "Minimum age days before cleanup" },
                "preset": { "type": "string", "enum": ["disabled_readonly", "distill_and_lzx", "balanced_hygiene", "full_lifecycle_vault"], "description": "Built-in session lifecycle preset name" },
                "adapterOverride": { "$ref": "#/$defs/IdSpec", "description": "Partial override for existing adapter" },
                "ruleOverride": { "$ref": "#/$defs/IdSpec", "description": "Override for built-in adapter rule" },
                "extraRule": { "$ref": "#/$defs/IdSpec", "description": "Custom rule appended to adapter" },
                "includeL1Compact": { "type": "boolean", "description": "Compact hot-tier session transcripts" },
                "includeL4Seal": { "type": "boolean", "description": "Seal cold archive vault bundles" },
                "syncMemoryBridge": { "type": "boolean", "description": "Synchronize summaries to memory bridge" },
                "dryRun": { "type": "boolean", "default": true, "description": "Preview changes without persisting config" },
                "approve": { "type": "boolean", "default": false, "description": "Explicit authorization for extension mutation" }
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
                    "CompanionSpec": {
                        "type": "object",
                        "additionalProperties": true,
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "enabled": { "type": "boolean" },
                            "exe": { "type": "string" }
                        }
                    },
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
