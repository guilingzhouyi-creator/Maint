use super::cached_schema;
use serde_json::Value;
use std::sync::OnceLock;

/// Draft 2020-12 JSON Schema for `policy(.local).json` (`maint_core::config::Policy`).
#[must_use]
pub fn policy_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/policy.json"),
    )
}
