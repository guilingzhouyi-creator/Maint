use super::cached_schema;
use serde_json::Value;
use std::sync::OnceLock;

/// Draft 2020-12 JSON Schema for `network(.local).json` (`maint_core::config::NetworkConfig`).
#[must_use]
pub fn network_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/network.json"),
    )
}

/// Draft 2020-12 JSON Schema for `logging-policy(.local).json` (`maint_core::config::LoggingPolicy`).
#[must_use]
pub fn logging_policy_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/logging_policy.json"),
    )
}

/// Draft 2020-12 JSON Schema for neutral external `integrations(.local).json`.
#[must_use]
pub fn integrations_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/integrations.json"),
    )
}
