//! Contract parity checks for bundled Draft 2020-12 JSON schemas in `maint-protocol`.

use serde_json::{Value, json};

#[test]
fn policy_schema_cargo_pruner_mode_enum_matches_runtime() -> Result<(), Box<dyn std::error::Error>>
{
    let raw = include_str!("../assets/config_schema/policy.json");
    let schema: Value = maint_core::from_json_bytes(raw.as_bytes())?;
    let enum_vals = schema
        .pointer("/$defs/StorageReclaimCfg/properties/cargo_pruner_mode/enum")
        .and_then(Value::as_array)
        .ok_or("missing cargo_pruner_mode enum in policy.json schema")?;
    let expected = vec![json!("native"), json!("external_sweep")];
    if enum_vals != &expected {
        return Err(format!(
            "policy.json schema cargo_pruner_mode enum drifted: got {enum_vals:?}, expected {expected:?}"
        )
        .into());
    }
    Ok(())
}
