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

#[test]
fn mcp_governance_profile_schema_version_matches_core_constant()
-> Result<(), Box<dyn std::error::Error>> {
    let expected = serde_json::json!(maint_core::limits::GOV_PROFILE_SCHEMA_VERSION);
    let gov_schema = maint_protocol::governance_config::governance_profile_json_schema();
    let got = gov_schema.pointer("/properties/schemaVersion/const");
    if got != Some(&expected) {
        return Err(format!(
            "governance_profile_json_schema schemaVersion const drifted: got {got:?}, expected Some({expected:?})"
        )
        .into());
    }
    Ok(())
}

#[test]
fn policy_schema_mcp_and_resource_keys_match_runtime() -> Result<(), Box<dyn std::error::Error>> {
    let policy: maint_core::Policy = serde_json::from_value(json!({
        "mcp": {"profile":"standard","expose_mutation_tools":false,"peers":[{"id":"sample"}]},
        "resource_gc": {}
    }))?;
    if policy.mcp.expose_mutation_tools
        || policy.mcp.peers.len() != 1
        || policy.resource_gc.is_none()
    {
        return Err("MCP read-only policy was not decoded".into());
    }
    let schema = maint_protocol::policy_json_schema();
    let runtime = serde_json::to_value(&policy.mcp)?;
    for (value, properties) in [
        (&runtime, &schema["$defs"]["McpProfileCfg"]["properties"]),
        (
            &runtime["peers"][0],
            &schema["$defs"]["McpProfileCfg"]["properties"]["peers"]["items"]["properties"],
        ),
        (
            &serde_json::to_value(policy.resource_gc)?,
            &schema["properties"]["resource_gc"]["properties"],
        ),
    ] {
        let actual = value.as_object().ok_or("expected serialized settings")?;
        let expected = properties.as_object().ok_or("missing schema properties")?;
        if actual.len() != expected.len() || actual.keys().any(|name| !expected.contains_key(name))
        {
            return Err(
                format!("policy schema keys differ from serialized settings {value}").into(),
            );
        }
    }
    Ok(())
}
