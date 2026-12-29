//! Canonical Draft 2020-12 `outputSchema` definitions for all 6 orthogonal `maint_*` cluster tools.

use serde_json::{Value, json};

/// Build a canonical Draft 2020-12 `outputSchema` object from typed property tuples.
#[must_use]
pub fn build_output_schema(fields: &[(&str, &str)], required: &[&str]) -> Value {
    let mut props = serde_json::Map::with_capacity(fields.len() + 2);
    props.insert("ok".to_owned(), json!({ "type": "boolean" }));
    props.insert("truncated".to_owned(), json!({ "type": "boolean" }));
    for &(name, ty) in fields {
        let mut entry = serde_json::Map::with_capacity(1);
        entry.insert("type".to_owned(), Value::String(ty.to_owned()));
        props.insert(name.to_owned(), Value::Object(entry));
    }
    let req: Vec<Value> = if required.is_empty() {
        vec![Value::String("ok".to_owned())]
    } else {
        required
            .iter()
            .map(|r| Value::String((*r).to_owned()))
            .collect()
    };
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": req,
        "additionalProperties": true,
        "properties": Value::Object(props)
    })
}

pub(super) fn canonical_tool_output_schema_ref(name: &str) -> Option<&'static Value> {
    use std::sync::OnceLock;
    static OBS: OnceLock<Value> = OnceLock::new();
    static TEL: OnceLock<Value> = OnceLock::new();
    static REM: OnceLock<Value> = OnceLock::new();
    static STO: OnceLock<Value> = OnceLock::new();
    static CP: OnceLock<Value> = OnceLock::new();
    static EXT: OnceLock<Value> = OnceLock::new();
    match name {
        "maint_observe" => Some(OBS.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_telemetry" => Some(TEL.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_remediate" => Some(REM.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_storage_policy" => {
            Some(STO.get_or_init(|| canonical_tool_output_schema_uncached(name)))
        }
        "maint_control_plane" => {
            Some(CP.get_or_init(|| canonical_tool_output_schema_uncached(name)))
        }
        "maint_extensions" => Some(EXT.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        _ => None,
    }
}

/// Canonical shared `outputSchema` for any of the 6 physical cluster `maint_*` tools.
#[must_use]
pub fn canonical_tool_output_schema(name: &str) -> Value {
    match canonical_tool_output_schema_ref(name) {
        Some(v) => v.clone(),
        None => canonical_tool_output_schema_uncached(name),
    }
}

fn canonical_tool_output_schema_uncached(name: &str) -> Value {
    match name {
        "maint_observe" => build_output_schema(
            &[
                ("schemaVersion", "string"),
                ("results", "array"),
                ("verdict", "string"),
                ("scope", "string"),
                ("constraints", "object"),
                ("triage", "object"),
                ("drives", "object"),
                ("baseline", "object"),
                ("summary", "object"),
                ("target", "string"),
                ("version", "string"),
                ("binaryStale", "boolean"),
                ("exists", "boolean"),
                ("collisionCount", "integer"),
                ("report", "object"),
            ],
            &["ok"],
        ),
        "maint_telemetry" => build_output_schema(
            &[
                ("enabled", "boolean"),
                ("skipped", "boolean"),
                ("schemaVersion", "string"),
                ("generatedAtUtc", "string"),
                ("window", "object"),
                ("kpis", "object"),
                ("curves", "array"),
                ("domains", "object"),
                ("summary", "object"),
                ("insights", "array"),
                ("openmetrics", "string"),
                ("otlp", "object"),
                ("schema", "object"),
                ("artifacts", "object"),
                ("pushOutcome", "object"),
                ("nextCursor", "string"),
            ],
            &["ok"],
        ),
        "maint_remediate" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("planPath", "string"),
                ("planId", "string"),
                ("stepCount", "integer"),
                ("estimatedMb", "number"),
                ("plan", "object"),
                ("appliedCount", "integer"),
                ("skippedCount", "integer"),
                ("restoredCount", "integer"),
                ("failedCount", "integer"),
                ("rollbackManifestPath", "string"),
                ("reclaimableGb", "number"),
                ("reclaimedMb", "number"),
                ("watermark", "string"),
                ("drives", "object"),
                ("triage", "object"),
                ("verdict", "string"),
            ],
            &["ok"],
        ),
        "maint_storage_policy" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("zones", "array"),
                ("rules", "array"),
                ("candidates", "array"),
            ],
            &["ok"],
        ),
        "maint_control_plane" => build_output_schema(
            &[
                ("action", "string"),
                ("target", "string"),
                ("domain", "string"),
                ("targets", "array"),
                ("domains", "array"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("diffs", "array"),
                ("preset", "string"),
                ("hotReloadSignaled", "object"),
                ("signaled", "object"),
                ("tasks", "array"),
                ("healthyCount", "integer"),
            ],
            &["ok"],
        ),
        "maint_extensions" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("adapters", "array"),
                ("companions", "array"),
            ],
            &["ok"],
        ),
        _ => build_output_schema(&[], &["ok"]),
    }
}
