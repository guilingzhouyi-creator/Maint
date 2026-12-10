use serde_json::{json, Value};

fn base_output_schema(fields: &[(&str, &str)]) -> Value {
    let mut props = serde_json::Map::with_capacity(fields.len() + 1);
    props.insert("ok".to_owned(), json!({ "type": "boolean" }));
    for &(name, ty) in fields {
        let mut entry = serde_json::Map::with_capacity(1);
        entry.insert("type".to_owned(), Value::String(ty.to_owned()));
        props.insert(name.to_owned(), Value::Object(entry));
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
    base_output_schema(&[
        ("action", "string"),
        ("dryRun", "boolean"),
        ("reclaimableGb", "number"),
        ("reclaimedMb", "number"),
        ("watermark", "string"),
        ("verdict", "string"),
    ])
}

pub(super) fn out_schema_zones() -> Value {
    base_output_schema(&[
        ("action", "string"),
        ("dryRun", "boolean"),
        ("persisted", "boolean"),
        ("zones", "array"),
        ("rules", "array"),
        ("candidates", "array"),
    ])
}

pub(super) fn out_schema_apply_plan() -> Value {
    base_output_schema(&[
        ("dryRun", "boolean"),
        ("appliedCount", "integer"),
        ("skippedCount", "integer"),
        ("reclaimedMb", "number"),
        ("rollbackManifestPath", "string"),
    ])
}

pub(super) fn out_schema_rollback_plan() -> Value {
    base_output_schema(&[
        ("dryRun", "boolean"),
        ("restoredCount", "integer"),
        ("failedCount", "integer"),
    ])
}

pub(super) fn out_schema_net_config() -> Value {
    base_output_schema(&[
        ("action", "string"),
        ("dryRun", "boolean"),
        ("persisted", "boolean"),
        ("preset", "string"),
        ("hotReloadSignaled", "object"),
    ])
}

pub(super) fn out_schema_inspect() -> Value {
    base_output_schema(&[
        ("target", "string"),
        ("version", "string"),
        ("binaryStale", "boolean"),
        ("exists", "boolean"),
        ("collisionCount", "integer"),
        ("report", "object"),
    ])
}

pub(super) fn out_schema_tasks() -> Value {
    base_output_schema(&[
        ("action", "string"),
        ("dryRun", "boolean"),
        ("tasks", "array"),
        ("healthyCount", "integer"),
    ])
}

pub(super) fn out_schema_extensions() -> Value {
    base_output_schema(&[
        ("action", "string"),
        ("dryRun", "boolean"),
        ("persisted", "boolean"),
        ("adapters", "array"),
        ("companions", "array"),
    ])
}
