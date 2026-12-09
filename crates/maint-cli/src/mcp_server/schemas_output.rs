use serde_json::{json, Value};

fn base_output_schema(extra_props: Value) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("ok".to_owned(), json!({ "type": "boolean" }));
    if let Value::Object(m) = extra_props {
        props.extend(m);
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["ok"],
        "additionalProperties": true,
        "properties": Value::Object(props)
    })
}

pub(super) fn out_schema_maintain() -> Value {
    base_output_schema(json!({
        "action": { "type": "string" },
        "dryRun": { "type": "boolean" },
        "reclaimableGb": { "type": "number" },
        "reclaimedMb": { "type": "number" },
        "watermark": { "type": "string" },
        "verdict": { "type": "string" }
    }))
}

pub(super) fn out_schema_zones() -> Value {
    base_output_schema(json!({
        "action": { "type": "string" },
        "dryRun": { "type": "boolean" },
        "persisted": { "type": "boolean" },
        "zones": { "type": "array" },
        "rules": { "type": "array" },
        "candidates": { "type": "array" }
    }))
}

pub(super) fn out_schema_apply_plan() -> Value {
    base_output_schema(json!({
        "dryRun": { "type": "boolean" },
        "appliedCount": { "type": "integer" },
        "skippedCount": { "type": "integer" },
        "reclaimedMb": { "type": "number" },
        "rollbackManifestPath": { "type": "string" }
    }))
}

pub(super) fn out_schema_rollback_plan() -> Value {
    base_output_schema(json!({
        "dryRun": { "type": "boolean" },
        "restoredCount": { "type": "integer" },
        "failedCount": { "type": "integer" }
    }))
}

pub(super) fn out_schema_net_config() -> Value {
    base_output_schema(json!({
        "action": { "type": "string" },
        "dryRun": { "type": "boolean" },
        "persisted": { "type": "boolean" },
        "preset": { "type": "string" },
        "hotReloadSignaled": { "type": "object" }
    }))
}

pub(super) fn out_schema_inspect() -> Value {
    base_output_schema(json!({
        "target": { "type": "string" },
        "version": { "type": "string" },
        "binaryStale": { "type": "boolean" },
        "exists": { "type": "boolean" },
        "collisionCount": { "type": "integer" },
        "report": { "type": "object" }
    }))
}

pub(super) fn out_schema_tasks() -> Value {
    base_output_schema(json!({
        "action": { "type": "string" },
        "dryRun": { "type": "boolean" },
        "tasks": { "type": "array" },
        "healthyCount": { "type": "integer" }
    }))
}

pub(super) fn out_schema_extensions() -> Value {
    base_output_schema(json!({
        "action": { "type": "string" },
        "dryRun": { "type": "boolean" },
        "persisted": { "type": "boolean" },
        "adapters": { "type": "array" },
        "companions": { "type": "array" }
    }))
}
